"""Pure low-level StorageRepository and immutable append-only version derivation engine (Task 1.5).

Implements ``docs/ARCHITECTURE_v2.1.md`` (§1.2, §2.3, §3.2, §4.1, P-02) and
``DEVELOPMENT_ROADMAP.md`` Task 1.5:
- Zero dynamic hooks and zero Phase 3 cognitive/ACL/Rigor/Crypto policy logic.
- Reuses ``VaultFileStore`` (Task 1.3) and ``SqliteDerivedStore`` (Task 1.4) cleanly.
- Authoritative immutable files (``.md``, ``capsule.yaml``, ``audit/state_events.jsonl``,
  ``audit/feedback.jsonl``) are the sole source of truth for ``ever_activated``,
  ``effective_status``, and reverse ``superseded_by``.
- Deterministic, order-independent fork detection over the ``prev_event_hash`` causal DAG
  with bidirectional ``conflict_quarantined`` isolation, downstream descendant quarantine
  propagation, non-stalling ``last_processed_event_*`` cursor advancement (distinct from
  ``last_applied_event_*``), and explicit ``RESOLVE_CONFLICT`` lineage restoration.
- Single SQLite transaction (``BEGIN IMMEDIATE``) enforcing predecessor demotion to
  ``superseded`` BEFORE new-version promotion to ``active`` + ``ever_activated = 1``.
- Append-only rollback (``reverted_from``, zero cycles, zero mutation to historical ``.md``).

Strict scope boundaries (Task 1.5):
- No Phase 2 ``TransactionalStore`` / ``locks.py`` / ``journal.py`` / ``recovery.py``.
- No Phase 3 ``MemoryKernel`` / ``CallerGuard`` / Rigor / AES-GCM / Keychain.
- No Task 1.6 CLI or vector/ONNX logic.
"""

from __future__ import annotations

import json
import sqlite3
from collections import deque
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from synapse_core.config import SynapseConfig
from synapse_core.kernel.models import (
    BindingScope,
    CapsuleMetadata,
    EdgeType,
    EffectiveStatus,
    FeedbackEvent,
    FeedbackType,
    InitialStatus,
    MemoryEdge,
    MemoryNode,
    PrivacyLevel,
    SpaceScope,
    StateEvent,
    StateEventType,
    TrustTier,
    generate_ulid,
)
from synapse_core.storage.fts_tokenizer import tokenize_document
from synapse_core.storage.sqlite_store import LexicalSearchHit, SqliteDerivedStore
from synapse_core.storage.vault_files import (
    VaultFileCorruptError,
    VaultFileStore,
    WriteResult,
    compute_sha256_bytes,
    compute_sha256_file,
)


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class RepositoryError(RuntimeError):
    """Base error for low-level StorageRepository operations."""


class NodeNotFoundError(RepositoryError):
    """Raised when a referenced authoritative node ID does not exist."""


class InvalidStateTransitionError(RepositoryError):
    """Raised when a state event violates the immutable lifecycle state machine."""


class VersionConflictError(RepositoryError):
    """Raised on duplicate formal successor, active slot collision, or quarantined lineage."""


class VersionDerivationError(RepositoryError):
    """Raised when authoritative state event data is internally contradictory (e.g. forged event_id)."""


# ---------------------------------------------------------------------------
# Derived Projection Dataclasses
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class DerivedNodeState:
    """Deterministically derived runtime state for one authoritative non-secret node."""

    node_id: str
    effective_status: EffectiveStatus
    ever_activated: int
    superseded_by: str | None
    trust_tier: TrustTier


@dataclass(frozen=True, slots=True)
class DerivedProjection:
    """Complete deterministic projection derived from immutable nodes and state events."""

    nodes: dict[str, DerivedNodeState]
    superseded_by_edges: tuple[MemoryEdge, ...]
    last_processed_event_id: str | None
    last_processed_event_hash: str | None
    last_applied_event_id: str | None
    last_applied_event_hash: str | None
    quarantined_event_ids: tuple[str, ...]
    quarantined_node_ids: tuple[str, ...]
    duplicate_event_ids: tuple[str, ...]
    resolved_fork_event_ids: tuple[str, ...]
    unresolved_fork_groups: tuple[tuple[str, ...], ...] = ()
    rejected_event_ids: tuple[str, ...] = ()


# ---------------------------------------------------------------------------
# Pure Deterministic Version Derivation Engine (§2.3 & P-02)
# ---------------------------------------------------------------------------


def _utc_now_z() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _active_slot_key(node: MemoryNode) -> tuple[Any, ...] | None:
    """Return canonical active slot uniqueness tuple matching SQLite partial unique indexes 1–4."""
    if node.binding_scope == BindingScope.ENTITY_DEFAULT:
        return ("entity_default", node.capsule_id, node.entity_ref, node.slot_key)
    if node.binding_scope == BindingScope.CONTEXT_OVERRIDE:
        return (
            "context_override",
            node.capsule_id,
            node.entity_ref,
            node.context_id,
            node.slot_key,
        )
    return None


def _supersedes_ancestors(node_id: str, nodes: Mapping[str, MemoryNode]) -> set[str]:
    visited: set[str] = set()
    cur = nodes.get(node_id)
    while cur is not None and cur.supersedes is not None and cur.supersedes not in visited:
        visited.add(cur.supersedes)
        cur = nodes.get(cur.supersedes)
    return visited


def _compute_causal_ancestors(
    event_id: str, parent_of: Mapping[str, str | None]
) -> set[str]:
    visited: set[str] = set()
    cur = parent_of.get(event_id)
    while cur is not None and cur not in visited:
        visited.add(cur)
        cur = parent_of.get(cur)
    return visited


def derive_version_projection(
    nodes: Mapping[str, MemoryNode],
    raw_events: Sequence[tuple[str, StateEvent]],
) -> DerivedProjection:
    """Deterministically derive node statuses, ``ever_activated``, and reverse ``superseded_by``.

    Properties guaranteed by construction:
    - Order-independent fork quarantine: causally concurrent competing ``APPROVE``
      events (determined by the ``prev_event_hash`` DAG, never JSONL row order) are
      symmetrically marked ``conflict_quarantined`` along with all causal and
      ``supersedes``/``reverted_from`` descendants.
    - Never mutates raw events or historical nodes.
    - Duplicate identical ``event_id`` lines are idempotently ignored; conflicting
      duplicate ``event_id`` lines raise ``VersionDerivationError``.
    - Strict status priority (§2.3):
      ``conflict_quarantined`` (unresolved fork) > explicit terminal (``rejected``/``archived``)
      > derived ``superseded`` > ``active`` > ``candidate``.
    """
    # Step 0: Reject corrupt cyclic supersedes chains immediately (zero silent cycles)
    visit_state: dict[str, int] = {}  # 1 = visiting, 2 = visited
    for start_nid in sorted(nodes.keys()):
        if visit_state.get(start_nid) == 2:
            continue
        cur: str | None = start_nid
        path_nodes: list[str] = []
        while cur is not None and cur in nodes:
            st_code = visit_state.get(cur, 0)
            if st_code == 1:
                raise VersionDerivationError(
                    f"Cycle detected in supersedes chain involving node {cur!r}"
                )
            if st_code == 2:
                break
            visit_state[cur] = 1
            path_nodes.append(cur)
            cur = nodes[cur].supersedes
        for pn in path_nodes:
            visit_state[pn] = 2

    # Step 1: Deduplicate events & capture processing tail cursor
    unique_events: list[tuple[str, StateEvent]] = []
    seen_hash_by_eid: dict[str, str] = {}
    hash_to_eid: dict[str, str] = {}
    event_by_id: dict[str, StateEvent] = {}
    duplicate_event_ids: list[str] = []

    last_processed_event_id: str | None = None
    last_processed_event_hash: str | None = None

    for line_sha, ev in raw_events:
        last_processed_event_id = ev.event_id
        last_processed_event_hash = line_sha
        if ev.event_id in seen_hash_by_eid:
            if seen_hash_by_eid[ev.event_id] != line_sha:
                raise VersionDerivationError(
                    f"Conflicting duplicate event_id {ev.event_id!r} in state_events.jsonl"
                )
            duplicate_event_ids.append(ev.event_id)
            continue
        seen_hash_by_eid[ev.event_id] = line_sha
        hash_to_eid[line_sha] = ev.event_id
        event_by_id[ev.event_id] = ev
        unique_events.append((line_sha, ev))

    # Step 2: Build causal parent DAG from prev_event_hash
    parent_of: dict[str, str | None] = {}
    for _line_sha, ev in unique_events:
        parent_eid = hash_to_eid.get(ev.prev_event_hash) if ev.prev_event_hash else None
        if parent_eid == ev.event_id:
            parent_eid = None
        parent_of[ev.event_id] = parent_eid

    ancestors_cache: dict[str, set[str]] = {
        ev.event_id: _compute_causal_ancestors(ev.event_id, parent_of)
        for _h, ev in unique_events
    }

    def _is_concurrent(eid1: str, eid2: str) -> bool:
        return (
            eid1 != eid2
            and eid1 not in ancestors_cache[eid2]
            and eid2 not in ancestors_cache[eid1]
        )

    # Step 3: Detect static initial_status=='active' forks (multiple active files targeting same pred/slot)
    static_fork_nodes: set[str] = set()
    active_by_pred: dict[str, list[str]] = {}
    active_by_slot: dict[tuple[Any, ...], list[str]] = {}
    for nid, node in nodes.items():
        if node.initial_status != InitialStatus.ACTIVE:
            continue
        if node.supersedes is not None:
            active_by_pred.setdefault(node.supersedes, []).append(nid)
        slot = _active_slot_key(node)
        if slot is not None:
            active_by_slot.setdefault(slot, []).append(nid)

    for _pred, nids in active_by_pred.items():
        if len(nids) > 1:
            static_fork_nodes.update(nids)

    for _slot, nids in active_by_slot.items():
        if len(nids) <= 1:
            continue
        # Heads in this slot: initial_status==active nodes that are NOT a transitive
        # supersedes ancestor of another initial_status==active node in the same slot
        # (handles chains with intermediate candidate->APPROVE versions like V1->V2->V3(cand)->V4).
        transitive_ancestors_in_slot: set[str] = set()
        for nid in nids:
            transitive_ancestors_in_slot.update(_supersedes_ancestors(nid, nodes) & set(nids))
        heads = [nid for nid in nids if nid not in transitive_ancestors_in_slot]
        if len(heads) > 1:
            static_fork_nodes.update(heads)

    # Step 4: Detect causally concurrent APPROVE fork clusters (100% order-independent).
    # Exclude malformed events whose expected_predecessor_id disagrees with target node.supersedes
    # so invalid events are deterministically rejected in Step 7 rather than forging false forks.
    approve_events: list[StateEvent] = [
        ev
        for _h, ev in unique_events
        if ev.event_type == StateEventType.APPROVE
        and ev.target_node_id in nodes
        and (
            ev.expected_predecessor_id is None
            or ev.expected_predecessor_id == nodes[ev.target_node_id].supersedes
        )
    ]
    conflict_adj: dict[str, set[str]] = {ev.event_id: set() for ev in approve_events}
    for i in range(len(approve_events)):
        e1 = approve_events[i]
        n1 = nodes[e1.target_node_id]
        pred1 = e1.expected_predecessor_id or n1.supersedes
        slot1 = _active_slot_key(n1)
        for j in range(i + 1, len(approve_events)):
            e2 = approve_events[j]
            if e1.target_node_id == e2.target_node_id:
                continue
            if not _is_concurrent(e1.event_id, e2.event_id):
                continue
            n2 = nodes[e2.target_node_id]
            pred2 = e2.expected_predecessor_id or n2.supersedes
            slot2 = _active_slot_key(n2)
            same_pred = pred1 is not None and pred1 == pred2
            same_slot = (
                slot1 is not None
                and slot1 == slot2
                and n1.id not in _supersedes_ancestors(n2.id, nodes)
                and n2.id not in _supersedes_ancestors(n1.id, nodes)
            )
            if same_pred or same_slot:
                conflict_adj[e1.event_id].add(e2.event_id)
                conflict_adj[e2.event_id].add(e1.event_id)

    # Connected components of size >= 2 form canonical fork groups; their causal minimal
    # elements (roots with no ancestor inside the same component) are the fork root events.
    fork_groups: list[frozenset[str]] = []
    visited_approve: set[str] = set()
    for eid in sorted(conflict_adj.keys()):
        if eid in visited_approve or not conflict_adj[eid]:
            continue
        comp: set[str] = set()
        queue = deque([eid])
        while queue:
            cur = queue.popleft()
            if cur in comp:
                continue
            comp.add(cur)
            for nxt in conflict_adj[cur]:
                if nxt not in comp:
                    queue.append(nxt)
        visited_approve.update(comp)
        if len(comp) >= 2:
            roots = frozenset(m for m in comp if not (ancestors_cache[m] & comp))
            fork_groups.append(roots if len(roots) >= 2 else frozenset(comp))

    # Step 5: Evaluate RESOLVE_CONFLICT events.
    # Only COMPLETE resolutions (covering all roots of at least one fork group) can
    # conflict with each other as forked resolutions; an obsolete/incomplete RESOLVE_CONFLICT
    # invalidated by a late-arriving branch must NOT deadlock a newer complete resolution.
    resolve_events: list[StateEvent] = [
        ev for _h, ev in unique_events if ev.event_type == StateEventType.RESOLVE_CONFLICT
    ]
    complete_resolve_groups: dict[str, set[int]] = {}
    for er in resolve_events:
        if er.target_node_id not in nodes:
            continue
        cited = set(er.resolved_conflict_event_ids)
        covered = {idx for idx, grp in enumerate(fork_groups) if grp.issubset(cited)}
        if covered:
            complete_resolve_groups[er.event_id] = covered

    forked_resolve_ids: set[str] = set()
    complete_res_list = [er for er in resolve_events if er.event_id in complete_resolve_groups]
    for i in range(len(complete_res_list)):
        r1 = complete_res_list[i]
        g1 = complete_resolve_groups[r1.event_id]
        for j in range(i + 1, len(complete_res_list)):
            r2 = complete_res_list[j]
            g2 = complete_resolve_groups[r2.event_id]
            if (g1 & g2) and _is_concurrent(r1.event_id, r2.event_id):
                forked_resolve_ids.add(r1.event_id)
                forked_resolve_ids.add(r2.event_id)

    resolved_group_indices: set[int] = set()
    valid_resolutions: dict[str, StateEvent] = {}
    resolved_fork_roots: set[str] = set()
    losing_branch_nodes: set[str] = set()
    # Map each resolved fork root event_id -> the resolving RESOLVE_CONFLICT event_id
    resolution_for_root: dict[str, str] = {}

    for er in complete_res_list:
        if er.event_id in forked_resolve_ids:
            continue
        cited = set(er.resolved_conflict_event_ids)
        matched_any = False
        for idx, grp in enumerate(fork_groups):
            if idx in resolved_group_indices:
                continue
            if grp.issubset(cited):
                matched_any = True
                resolved_group_indices.add(idx)
                resolved_fork_roots.update(grp)
                for root_eid in grp:
                    resolution_for_root[root_eid] = er.event_id
                    root_target = event_by_id[root_eid].target_node_id
                    if root_target != er.target_node_id:
                        losing_branch_nodes.add(root_target)
        if matched_any:
            valid_resolutions[er.event_id] = er

    # Propagate losing_branch_nodes down supersedes / reverted_from chains
    # (never touching the chosen winning_node_id or its ancestors)
    winning_targets = {er.target_node_id for er in valid_resolutions.values()}
    changed = True
    while changed:
        changed = False
        for nid, node in nodes.items():
            if nid in losing_branch_nodes or nid in winning_targets:
                continue
            if node.supersedes in losing_branch_nodes or node.reverted_from in losing_branch_nodes:
                losing_branch_nodes.add(nid)
                changed = True

    # Step 6: Compute unresolved quarantined events & quarantined nodes (fixed-point propagation)
    unresolved_fork_groups: list[tuple[str, ...]] = []
    unresolved_fork_roots: set[str] = set()
    for idx, grp in enumerate(fork_groups):
        if idx not in resolved_group_indices:
            unresolved_fork_groups.append(tuple(sorted(grp)))
            unresolved_fork_roots.update(grp)

    # Obsolete/incomplete RESOLVE_CONFLICT events (e.g. invalidated by a late-arriving 3rd branch):
    # - If their cited events intersect an UNRESOLVED fork group, quarantine the obsolete
    #   resolution so all of its causal descendants inherit quarantine cleanly.
    # - If their cited events intersect a RESOLVED fork group, suppress the obsolete resolution
    #   and its pre-final-resolution descendants so they cannot execute after the final resolution.
    invalidated_unresolved_resolutions: set[str] = set()
    invalidated_resolved_resolutions: set[str] = set()
    for er in resolve_events:
        if er.event_id in valid_resolutions or er.event_id in forked_resolve_ids:
            continue
        cited = set(er.resolved_conflict_event_ids)
        if cited & unresolved_fork_roots:
            invalidated_unresolved_resolutions.add(er.event_id)
        elif cited & resolved_fork_roots:
            invalidated_resolved_resolutions.add(er.event_id)

    quarantined_events: set[str] = (
        set(unresolved_fork_roots) | set(forked_resolve_ids) | invalidated_unresolved_resolutions
    )
    # Events from resolved forks, obsolete resolutions, & their pre-resolution causal descendants
    # are suppressed from direct execution (canonical lineage is established solely by valid RESOLVE_CONFLICT).
    suppressed_fork_events: set[str] = set(resolved_fork_roots) | invalidated_resolved_resolutions

    # Identify pre-resolution descendants of resolved fork roots (events whose causal chain
    # reaches a resolved fork root WITHOUT passing through the resolving RESOLVE_CONFLICT).
    def _descends_from_without_barrier(
        eid: str, roots: set[str], barriers: set[str]
    ) -> bool:
        visited: set[str] = set()
        cur = parent_of.get(eid)
        while cur is not None and cur not in visited:
            if cur in barriers:
                return False
            if cur in roots:
                return True
            visited.add(cur)
            cur = parent_of.get(cur)
        return False

    valid_resolution_ids = set(valid_resolutions.keys())
    suppressed_roots = resolved_fork_roots | invalidated_resolved_resolutions
    for _h, ev in unique_events:
        if ev.event_id in valid_resolution_ids:
            continue
        if _descends_from_without_barrier(ev.event_id, suppressed_roots, valid_resolution_ids):
            suppressed_fork_events.add(ev.event_id)
        if ev.target_node_id in losing_branch_nodes:
            suppressed_fork_events.add(ev.event_id)

    # Nodes already cleanly activated BEFORE / outside any fork (either initial_status==active
    # not in a static fork, or approved by a clean non-forked APPROVE event) MUST NOT be
    # turned into conflict_quarantined by a rogue downstream ARCHIVE/REJECT on a forked branch.
    all_tainted_roots = (
        unresolved_fork_roots
        | resolved_fork_roots
        | invalidated_unresolved_resolutions
        | invalidated_resolved_resolutions
        | forked_resolve_ids
    )
    clean_pre_activated_nodes: set[str] = {
        nid
        for nid, node in nodes.items()
        if node.initial_status == InitialStatus.ACTIVE and nid not in static_fork_nodes
    }
    for _h, ev in unique_events:
        if (
            ev.event_type == StateEventType.APPROVE
            and ev.event_id not in all_tainted_roots
            and not _descends_from_without_barrier(
                ev.event_id, all_tainted_roots, valid_resolution_ids
            )
            and ev.target_node_id in nodes
        ):
            clean_pre_activated_nodes.add(ev.target_node_id)

    quarantined_nodes: set[str] = set(static_fork_nodes)
    for root_eid in unresolved_fork_roots:
        quarantined_nodes.add(event_by_id[root_eid].target_node_id)
    for bad_res_eid in forked_resolve_ids | invalidated_unresolved_resolutions:
        tgt = event_by_id[bad_res_eid].target_node_id
        if tgt in nodes and tgt not in clean_pre_activated_nodes:
            quarantined_nodes.add(tgt)

    # Fixed-point propagation for unresolved quarantine (P-02 ironclad rule)
    changed = True
    while changed:
        changed = False
        # 1) Event causal inheritance via prev_event_hash (stopped only by a valid RESOLVE_CONFLICT)
        for _h, ev in unique_events:
            if ev.event_id in quarantined_events or ev.event_id in valid_resolution_ids:
                continue
            parent_eid = parent_of.get(ev.event_id)
            if parent_eid is not None and parent_eid in quarantined_events:
                quarantined_events.add(ev.event_id)
                changed = True
            elif ev.target_node_id in quarantined_nodes:
                quarantined_events.add(ev.event_id)
                changed = True

        # 2) Node inheritance via supersedes / reverted_from chains
        for nid, node in nodes.items():
            if nid in quarantined_nodes:
                continue
            if node.supersedes in quarantined_nodes or node.reverted_from in quarantined_nodes:
                quarantined_nodes.add(nid)
                changed = True

        # 3) Unactivated candidate nodes targeted by quarantined APPROVE events inherit quarantine
        # (Clean pre-activated ancestors like V1 are protected from rogue branch ARCHIVE/REJECT.)
        for q_eid in list(quarantined_events):
            q_ev = event_by_id[q_eid]
            tgt = q_ev.target_node_id
            if tgt in nodes and tgt not in quarantined_nodes and tgt not in clean_pre_activated_nodes:
                node = nodes[tgt]
                if q_ev.event_type == StateEventType.APPROVE or node.supersedes in quarantined_nodes:
                    quarantined_nodes.add(tgt)
                    changed = True

    # Step 7: Deterministic state replay on non-quarantined, non-suppressed events
    ever_activated: dict[str, int] = {}
    explicit_terminal: dict[str, EffectiveStatus | None] = {}
    approved_via_event: dict[str, bool] = {}
    formal_successor_of: dict[str, str] = {}

    for nid, node in nodes.items():
        if nid in quarantined_nodes:
            ever_activated[nid] = 0
            explicit_terminal[nid] = None
            approved_via_event[nid] = False
        elif nid in losing_branch_nodes:
            ever_activated[nid] = 0
            explicit_terminal[nid] = EffectiveStatus.REJECTED
            approved_via_event[nid] = False
        else:
            is_init_active = node.initial_status == InitialStatus.ACTIVE
            ever_activated[nid] = 1 if is_init_active else 0
            explicit_terminal[nid] = None
            approved_via_event[nid] = False
            if is_init_active and node.supersedes is not None:
                formal_successor_of[node.supersedes] = nid

    # Track currently active owner per slot so linear (non-concurrent) slot collisions
    # are rejected deterministically during replay rather than surfacing late in SQLite.
    # Order-independent: if both an ancestor (e.g. V2) and its transitive descendant
    # (e.g. rollback V4 superseding intermediate candidate V3) have initial_status='active',
    # the descendant head owns the slot.
    active_slot_owner: dict[tuple[Any, ...], str] = {}
    for nid, node in nodes.items():
        if (
            ever_activated[nid] == 1
            and explicit_terminal[nid] is None
            and nid not in formal_successor_of
        ):
            slot = _active_slot_key(node)
            if slot is not None:
                prev_owner = active_slot_owner.get(slot)
                if prev_owner is None or prev_owner in _supersedes_ancestors(nid, nodes):
                    active_slot_owner[slot] = nid

    def _can_activate_candidate(tid: str, ev: StateEvent) -> bool:
        node = nodes[tid]
        if ev.expected_predecessor_id is not None and ev.expected_predecessor_id != node.supersedes:
            return False
        pred = node.supersedes
        if pred is not None:
            if pred not in nodes or pred in quarantined_nodes:
                return False
            if pred in formal_successor_of and formal_successor_of[pred] != tid:
                return False
        if node.reverted_from is not None:
            if node.reverted_from not in nodes or node.reverted_from in quarantined_nodes:
                return False
        slot = _active_slot_key(node)
        if slot is not None:
            owner = active_slot_owner.get(slot)
            if (
                owner is not None
                and owner != tid
                and owner != pred
                and tid not in _supersedes_ancestors(owner, nodes)
            ):
                return False
        return True

    def _activate_candidate(tid: str) -> None:
        node = nodes[tid]
        pred = node.supersedes
        ever_activated[tid] = 1
        approved_via_event[tid] = True
        if pred is not None:
            formal_successor_of[pred] = tid
            pred_slot = _active_slot_key(nodes[pred])
            if pred_slot is not None and active_slot_owner.get(pred_slot) == pred:
                del active_slot_owner[pred_slot]
        slot = _active_slot_key(node)
        if slot is not None and tid not in formal_successor_of:
            cur_owner = active_slot_owner.get(slot)
            if cur_owner is None or tid not in _supersedes_ancestors(cur_owner, nodes):
                active_slot_owner[slot] = tid

    last_applied_event_id: str | None = None
    last_applied_event_hash: str | None = None
    rejected_events: list[str] = []

    for line_sha, ev in unique_events:
        if ev.event_id in quarantined_events or ev.event_id in suppressed_fork_events:
            continue
        tid = ev.target_node_id
        if tid not in nodes:
            rejected_events.append(ev.event_id)
            continue
        node = nodes[tid]

        if ev.event_type == StateEventType.APPROVE:
            if explicit_terminal[tid] is not None or ever_activated[tid] == 1:
                rejected_events.append(ev.event_id)
                continue
            if not _can_activate_candidate(tid, ev):
                rejected_events.append(ev.event_id)
                continue
            _activate_candidate(tid)
            last_applied_event_id = ev.event_id
            last_applied_event_hash = line_sha

        elif ev.event_type == StateEventType.RESOLVE_CONFLICT:
            if ev.event_id not in valid_resolutions:
                rejected_events.append(ev.event_id)
                continue
            if ev.expected_predecessor_id is not None and ev.expected_predecessor_id != node.supersedes:
                rejected_events.append(ev.event_id)
                continue
            if explicit_terminal[tid] is not None or tid in formal_successor_of:
                rejected_events.append(ev.event_id)
                continue
            if ever_activated[tid] == 0:
                if not _can_activate_candidate(tid, ev):
                    rejected_events.append(ev.event_id)
                    continue
                _activate_candidate(tid)
            last_applied_event_id = ev.event_id
            last_applied_event_hash = line_sha

        elif ev.event_type == StateEventType.REJECT:
            # Terminal states (rejected / archived / superseded) are irreversible.
            if explicit_terminal[tid] is not None or tid in formal_successor_of:
                rejected_events.append(ev.event_id)
                continue
            explicit_terminal[tid] = EffectiveStatus.REJECTED
            slot = _active_slot_key(node)
            if slot is not None and active_slot_owner.get(slot) == tid:
                del active_slot_owner[slot]
            last_applied_event_id = ev.event_id
            last_applied_event_hash = line_sha

        elif ev.event_type == StateEventType.ARCHIVE:
            if explicit_terminal[tid] is not None or tid in formal_successor_of:
                rejected_events.append(ev.event_id)
                continue
            explicit_terminal[tid] = EffectiveStatus.ARCHIVED
            slot = _active_slot_key(node)
            if slot is not None and active_slot_owner.get(slot) == tid:
                del active_slot_owner[slot]
            last_applied_event_id = ev.event_id
            last_applied_event_hash = line_sha

    # Step 8: Derive reverse superseded_by strictly from ever_activated == 1 non-quarantined nodes
    superseded_by: dict[str, str] = {}
    for nid, node in nodes.items():
        if nid in quarantined_nodes:
            continue
        if node.supersedes is not None and ever_activated[nid] == 1:
            superseded_by[node.supersedes] = nid

    # Step 9: Compute final DerivedNodeState with strict §2.3 status priority
    derived_nodes: dict[str, DerivedNodeState] = {}
    for nid, node in nodes.items():
        if nid in quarantined_nodes:
            eff = EffectiveStatus.CONFLICT_QUARANTINED
            ever_act = 0
            rev_ptr = None
            tier = node.trust_tier
        else:
            ever_act = ever_activated[nid]
            rev_ptr = superseded_by.get(nid)
            term = explicit_terminal[nid]
            if term is not None:
                eff = term
            elif rev_ptr is not None:
                eff = EffectiveStatus.SUPERSEDED
            elif ever_act == 1:
                eff = EffectiveStatus.ACTIVE
            else:
                eff = EffectiveStatus.CANDIDATE
            tier = (
                TrustTier.VERIFIED
                if approved_via_event[nid]
                else node.trust_tier
            )
        derived_nodes[nid] = DerivedNodeState(
            node_id=nid,
            effective_status=eff,
            ever_activated=ever_act,
            superseded_by=rev_ptr,
            trust_tier=tier,
        )

    derived_edges = tuple(
        MemoryEdge(
            source_id=pred_id,
            target_id=succ_id,
            edge_type=EdgeType.SUPERSEDED_BY,
            weight=1.0,
            derived=True,
        )
        for pred_id, succ_id in sorted(superseded_by.items())
        if pred_id in nodes and succ_id in nodes
    )

    return DerivedProjection(
        nodes=derived_nodes,
        superseded_by_edges=derived_edges,
        last_processed_event_id=last_processed_event_id,
        last_processed_event_hash=last_processed_event_hash,
        last_applied_event_id=last_applied_event_id,
        last_applied_event_hash=last_applied_event_hash,
        quarantined_event_ids=tuple(sorted(quarantined_events)),
        quarantined_node_ids=tuple(sorted(quarantined_nodes)),
        duplicate_event_ids=tuple(duplicate_event_ids),
        resolved_fork_event_ids=tuple(sorted(resolved_fork_roots)),
        unresolved_fork_groups=tuple(unresolved_fork_groups),
        rejected_event_ids=tuple(rejected_events),
    )


def validate_state_event_against_projection(
    event: StateEvent,
    nodes: Mapping[str, MemoryNode],
    proj: DerivedProjection,
) -> tuple[MemoryNode, DerivedNodeState]:
    """Validate a ``StateEvent`` against caught-up nodes and ``DerivedProjection``.

    Single-source pure validator shared by ``StorageRepository.append_state_event()``
    and ``TransactionalStore.append_state_event()`` so invalid events (including
    ``expected_predecessor_id != node.supersedes``) are rejected BEFORE any write to
    authoritative ``audit/state_events.jsonl``.
    """
    tid = event.target_node_id
    if tid not in nodes:
        raise NodeNotFoundError(f"Target node {tid!r} does not exist")
    node = nodes[tid]
    st = proj.nodes[tid]

    if event.event_type == StateEventType.APPROVE:
        if st.effective_status == EffectiveStatus.CONFLICT_QUARANTINED:
            raise VersionConflictError(
                f"Node {tid!r} is conflict_quarantined; use RESOLVE_CONFLICT first."
            )
        if st.effective_status != EffectiveStatus.CANDIDATE:
            raise InvalidStateTransitionError(
                f"APPROVE requires candidate status, but {tid!r} is {st.effective_status.value!r}"
            )
        if (
            event.expected_predecessor_id is not None
            and event.expected_predecessor_id != node.supersedes
        ):
            raise VersionConflictError(
                f"APPROVE expected_predecessor_id={event.expected_predecessor_id!r} "
                f"does not match target node supersedes={node.supersedes!r}"
            )
        pred = node.supersedes
        if pred is not None:
            if pred not in nodes:
                raise NodeNotFoundError(f"Predecessor node {pred!r} does not exist")
            pred_st = proj.nodes[pred]
            if pred_st.effective_status == EffectiveStatus.CONFLICT_QUARANTINED:
                raise VersionConflictError(
                    f"Predecessor {pred!r} is conflict_quarantined."
                )
            if pred_st.superseded_by is not None and pred_st.superseded_by != tid:
                raise VersionConflictError(
                    f"Predecessor {pred!r} already has formal successor {pred_st.superseded_by!r}"
                )
        if node.reverted_from is not None:
            if node.reverted_from not in nodes:
                raise NodeNotFoundError(
                    f"Rollback target historical node {node.reverted_from!r} does not exist"
                )
            if proj.nodes[node.reverted_from].effective_status == EffectiveStatus.CONFLICT_QUARANTINED:
                raise VersionConflictError(
                    f"Rollback target {node.reverted_from!r} is conflict_quarantined."
                )
        slot = _active_slot_key(node)
        if slot is not None:
            for other_id, other_node in nodes.items():
                if other_id == tid or other_id == pred:
                    continue
                if (
                    proj.nodes[other_id].effective_status == EffectiveStatus.ACTIVE
                    and _active_slot_key(other_node) == slot
                ):
                    raise VersionConflictError(
                        f"Active slot already occupied by {other_id!r}"
                    )

    elif event.event_type in (StateEventType.REJECT, StateEventType.ARCHIVE):
        if st.effective_status == EffectiveStatus.CONFLICT_QUARANTINED:
            raise VersionConflictError(
                f"Node {tid!r} is conflict_quarantined; use RESOLVE_CONFLICT first."
            )
        if st.effective_status not in (
            EffectiveStatus.CANDIDATE,
            EffectiveStatus.ACTIVE,
        ):
            raise InvalidStateTransitionError(
                f"{event.event_type.value} forbidden on terminal status "
                f"{st.effective_status.value!r} for {tid!r}"
            )

    elif event.event_type == StateEventType.RESOLVE_CONFLICT:
        if (
            event.expected_predecessor_id is not None
            and event.expected_predecessor_id != node.supersedes
        ):
            raise VersionConflictError(
                f"RESOLVE_CONFLICT expected_predecessor_id={event.expected_predecessor_id!r} "
                f"does not match target node supersedes={node.supersedes!r}"
            )
        cited_set = set(event.resolved_conflict_event_ids)
        matched_groups = [
            grp for grp in proj.unresolved_fork_groups if set(grp).issubset(cited_set)
        ]
        if not matched_groups:
            raise InvalidStateTransitionError(
                "RESOLVE_CONFLICT must cite ALL root conflict event IDs of at least "
                "one unresolved fork group"
            )
        if st.effective_status in (
            EffectiveStatus.REJECTED,
            EffectiveStatus.ARCHIVED,
            EffectiveStatus.SUPERSEDED,
        ):
            raise InvalidStateTransitionError(
                f"RESOLVE_CONFLICT winning target {tid!r} cannot be in terminal status "
                f"{st.effective_status.value!r}"
            )
        if node.supersedes is not None and node.supersedes not in nodes:
            raise NodeNotFoundError(f"Predecessor node {node.supersedes!r} does not exist")
        if node.reverted_from is not None and node.reverted_from not in nodes:
            raise NodeNotFoundError(
                f"Rollback target historical node {node.reverted_from!r} does not exist"
            )

    return node, st


# ---------------------------------------------------------------------------
# Pure Low-Level StorageRepository (Phase 1 Bottom Layer — Zero Dynamic Hooks)
# ---------------------------------------------------------------------------


class StorageRepository:
    """Pure low-level storage & immutable version repository (Phase 1 / Task 1.5).

    Explicitly composes ``VaultFileStore`` (authoritative files) and
    ``SqliteDerivedStore`` (disposable derived index) without dynamic hooks or
    Phase 3 cognitive/ACL/Rigor/Crypto policy logic.
    """

    def __init__(
        self,
        config: SynapseConfig,
        *,
        prefer_fullfsync: bool = True,
        lock_timeout_sec: float = 10.0,
    ) -> None:
        self._config = config
        self._files = VaultFileStore(
            config,
            prefer_fullfsync=prefer_fullfsync,
            lock_timeout_sec=lock_timeout_sec,
        )
        self._sqlite = SqliteDerivedStore(config)

    @property
    def config(self) -> SynapseConfig:
        return self._config

    @property
    def files(self) -> VaultFileStore:
        return self._files

    @property
    def sqlite(self) -> SqliteDerivedStore:
        return self._sqlite

    def initialize(self) -> None:
        """Initialize the disposable SQLite derived index schema under ``vault.lock``."""
        with self._files.vault_lock():
            self._sqlite.initialize()

    # --- Authoritative Vault Scanning Helpers (Read-Only) ---

    def _scan_authoritative_capsules(self) -> list[CapsuleMetadata]:
        capsules: list[CapsuleMetadata] = []
        cap_dir = self._config.capsules_dir
        if not cap_dir.exists() or cap_dir.is_symlink() or not cap_dir.is_dir():
            return capsules
        for child in sorted(cap_dir.iterdir()):
            if child.is_symlink() or not child.is_dir():
                continue
            meta_file = child / "capsule.yaml"
            if meta_file.exists() and not meta_file.is_symlink() and meta_file.is_file():
                capsules.append(self._files.read_capsule_metadata(child.name))
        return capsules

    def _scan_authoritative_nodes(
        self,
    ) -> tuple[dict[str, MemoryNode], dict[str, tuple[str, str]]]:
        """Scan all authoritative non-secret ``.md`` files under ``core_self/`` and ``capsules/``."""
        nodes: dict[str, MemoryNode] = {}
        file_meta: dict[str, tuple[str, str]] = {}
        vault_root = self._config.vault_root

        for base_dir in (self._config.core_self_dir, self._config.capsules_dir):
            if not base_dir.exists() or base_dir.is_symlink() or not base_dir.is_dir():
                continue
            for md_path in sorted(base_dir.rglob("*.md")):
                if md_path.is_symlink() or not md_path.is_file():
                    continue
                if md_path.name.startswith("."):
                    continue
                node = self._files.read_node(md_path)
                relpath = md_path.relative_to(vault_root).as_posix()
                sha = compute_sha256_file(md_path)
                nodes[node.id] = node
                file_meta[node.id] = (relpath, sha)
        return nodes, file_meta

    def _read_raw_state_events(self) -> list[tuple[str, StateEvent]]:
        path = self._config.state_events_path
        if not path.exists():
            return []
        raw = path.read_bytes()
        if not raw:
            return []
        if not raw.endswith(b"\n"):
            raise VaultFileCorruptError(
                f"Authoritative state_events.jsonl has truncated non-newline tail: {path}"
            )
        out: list[tuple[str, StateEvent]] = []
        for idx, line_bytes in enumerate(raw.splitlines(keepends=True), start=1):
            try:
                obj = json.loads(line_bytes.decode("utf-8"))
                ev = StateEvent.model_validate(obj)
            except Exception as exc:
                raise VaultFileCorruptError(
                    f"Invalid StateEvent at line {idx} of state_events.jsonl: {exc}"
                ) from exc
            out.append((compute_sha256_bytes(line_bytes), ev))
        return out

    def _compute_feedback_ltp(self) -> dict[str, tuple[int, str | None]]:
        if not self._config.feedback_log_path.exists():
            return {}
        events: list[FeedbackEvent] = self._files.read_feedback_events()
        ltp: dict[str, int] = {}
        last_acc: dict[str, str] = {}
        for ev in events:
            if ev.feedback_type in (FeedbackType.ACCESS, FeedbackType.ADOPT):
                ltp[ev.target_node_id] = ltp.get(ev.target_node_id, 0) + 1
                ts = ev.model_dump(mode="json")["created_at"]
                prev_ts = last_acc.get(ev.target_node_id)
                if prev_ts is None or ts > prev_ts:
                    last_acc[ev.target_node_id] = ts
        return {nid: (cnt, last_acc.get(nid)) for nid, cnt in ltp.items()}

    # --- Low-Level SQLite Projection Helpers (caller holds BEGIN IMMEDIATE tx) ---

    def _sql_upsert_node_row(
        self,
        conn: sqlite3.Connection,
        node: MemoryNode,
        *,
        effective_status: EffectiveStatus,
        ever_activated: int,
        superseded_by: str | None,
        trust_tier: TrustTier,
        file_relpath: str,
        file_sha256: str,
        ltp_count: int = 0,
        last_accessed_at: str | None = None,
    ) -> None:
        if node.privacy_level == PrivacyLevel.VAULT_SECRET:
            return
        d = node.model_dump(mode="json")
        toks = tokenize_document(node.title, node.content)
        conn.execute(
            """
            INSERT INTO memory_nodes (
                id, schema_version, privacy_level, capsule_id, public_alias,
                zone, scope, entity_ref, title, content,
                binding_scope, slot_key, context_id,
                initial_status, effective_status, ever_activated,
                supersedes, superseded_by, reverted_from,
                immune, trust_tier,
                provenance_json, modalities_json, context_triggers_json,
                created_at, ltp_count, last_accessed_at,
                file_relpath, file_sha256, crypto_header_json
            ) VALUES (
                ?, ?, ?, ?, ?,
                ?, ?, ?, ?, ?,
                ?, ?, ?,
                ?, ?, ?,
                ?, ?, ?,
                ?, ?,
                ?, ?, ?,
                ?, ?, ?,
                ?, ?, NULL
            )
            ON CONFLICT(id) DO UPDATE SET
                schema_version = excluded.schema_version,
                privacy_level = excluded.privacy_level,
                capsule_id = excluded.capsule_id,
                public_alias = excluded.public_alias,
                zone = excluded.zone,
                scope = excluded.scope,
                entity_ref = excluded.entity_ref,
                title = excluded.title,
                content = excluded.content,
                binding_scope = excluded.binding_scope,
                slot_key = excluded.slot_key,
                context_id = excluded.context_id,
                initial_status = excluded.initial_status,
                effective_status = excluded.effective_status,
                ever_activated = excluded.ever_activated,
                supersedes = excluded.supersedes,
                superseded_by = excluded.superseded_by,
                reverted_from = excluded.reverted_from,
                immune = excluded.immune,
                trust_tier = excluded.trust_tier,
                provenance_json = excluded.provenance_json,
                modalities_json = excluded.modalities_json,
                context_triggers_json = excluded.context_triggers_json,
                created_at = excluded.created_at,
                ltp_count = excluded.ltp_count,
                last_accessed_at = excluded.last_accessed_at,
                file_relpath = excluded.file_relpath,
                file_sha256 = excluded.file_sha256,
                crypto_header_json = NULL
            """,
            (
                d["id"],
                d["schema_version"],
                d["privacy_level"],
                d["capsule_id"],
                d["public_alias"],
                d["zone"],
                d["scope"],
                d["entity_ref"],
                d["title"],
                d["content"],
                d["binding_scope"],
                d["slot_key"],
                d["context_id"],
                d["initial_status"],
                effective_status.value,
                int(ever_activated),
                d["supersedes"],
                superseded_by,
                d["reverted_from"],
                1 if d["immune"] else 0,
                trust_tier.value,
                json.dumps(d["provenance"], ensure_ascii=False) if d["provenance"] is not None else None,
                json.dumps(d["modalities"], ensure_ascii=False),
                json.dumps(d["context_triggers"], ensure_ascii=False),
                d["created_at"],
                int(ltp_count),
                last_accessed_at,
                file_relpath,
                file_sha256,
            ),
        )
        conn.execute("DELETE FROM memory_fts WHERE node_id = ?", (d["id"],))
        conn.execute(
            """
            INSERT INTO memory_fts (node_id, fts_model_exact, fts_title_tokens, fts_body_tokens)
            VALUES (?, ?, ?, ?)
            """,
            (d["id"], toks.fts_model_exact, toks.fts_title_tokens, toks.fts_body_tokens),
        )

    def _sql_upsert_edge(self, conn: sqlite3.Connection, edge: MemoryEdge) -> None:
        conn.execute(
            """
            INSERT INTO memory_edges (source_id, target_id, edge_type, weight, derived)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(source_id, target_id, edge_type) DO UPDATE SET
                weight = excluded.weight,
                derived = excluded.derived
            """,
            (
                edge.source_id,
                edge.target_id,
                edge.edge_type.value,
                float(edge.weight),
                1 if edge.derived else 0,
            ),
        )

    def _sql_update_projection_meta(
        self,
        conn: sqlite3.Connection,
        *,
        last_processed_event_id: str | None,
        last_processed_event_hash: str | None,
        last_applied_event_id: str | None,
        last_applied_event_hash: str | None,
    ) -> None:
        conn.execute(
            """
            UPDATE projection_meta
            SET last_processed_event_id = ?,
                last_processed_event_hash = ?,
                last_applied_event_id = ?,
                last_applied_event_hash = ?,
                updated_at = ?
            WHERE singleton_id = 1
            """,
            (
                last_processed_event_id,
                last_processed_event_hash,
                last_applied_event_id,
                last_applied_event_hash,
                _utc_now_z(),
            ),
        )

    def _sync_full_projection_in_tx(self, conn: sqlite3.Connection) -> DerivedProjection:
        """Recompute and sync entire derived SQLite projection from authoritative disk inside open tx."""
        capsules = self._scan_authoritative_capsules()
        nodes, file_meta = self._scan_authoritative_nodes()
        raw_events = self._read_raw_state_events()
        ltp_map = self._compute_feedback_ltp()
        proj = derive_version_projection(nodes, raw_events)

        now = _utc_now_z()
        conn.execute("DELETE FROM memory_edges")
        conn.execute("DELETE FROM memory_fts")
        conn.execute("DELETE FROM memory_nodes WHERE privacy_level != 'vault_secret'")
        conn.execute("DELETE FROM capsules")

        for cap in capsules:
            cd = cap.model_dump(mode="json")
            conn.execute(
                """
                INSERT INTO capsules (
                    capsule_id, schema_version, rigor_profile, capsule_status,
                    frozen_at, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    cd["capsule_id"],
                    cd["schema_version"],
                    cd["rigor_profile"],
                    cd["capsule_status"],
                    cd["frozen_at"],
                    cd["created_at"],
                    now,
                ),
            )

        for nid in sorted(nodes.keys()):
            node = nodes[nid]
            st = proj.nodes[nid]
            relpath, sha = file_meta[nid]
            ltp_cnt, last_acc = ltp_map.get(nid, (0, None))
            self._sql_upsert_node_row(
                conn,
                node,
                effective_status=st.effective_status,
                ever_activated=st.ever_activated,
                superseded_by=st.superseded_by,
                trust_tier=st.trust_tier,
                file_relpath=relpath,
                file_sha256=sha,
                ltp_count=ltp_cnt,
                last_accessed_at=last_acc,
            )

        # Authoritative relations[] edges (only when target exists in memory_nodes)
        for nid in sorted(nodes.keys()):
            node = nodes[nid]
            for rel in node.relations:
                if rel.target_id in nodes:
                    self._sql_upsert_edge(
                        conn,
                        MemoryEdge(
                            source_id=node.id,
                            target_id=rel.target_id,
                            edge_type=EdgeType(rel.type.value),
                            weight=rel.weight,
                            derived=False,
                        ),
                    )

        # Derived SUPERSEDED_BY edges
        for edge in proj.superseded_by_edges:
            self._sql_upsert_edge(conn, edge)

        self._sql_update_projection_meta(
            conn,
            last_processed_event_id=proj.last_processed_event_id,
            last_processed_event_hash=proj.last_processed_event_hash,
            last_applied_event_id=proj.last_applied_event_id,
            last_applied_event_hash=proj.last_applied_event_hash,
        )
        return proj

    def _ensure_caught_up_in_tx(
        self, conn: sqlite3.Connection
    ) -> tuple[dict[str, MemoryNode], list[tuple[str, StateEvent]], DerivedProjection, bool]:
        """Verify SQLite ``projection_meta`` matches ``state_events.jsonl`` tail; catch up if stale.

        Returns ``(nodes, raw_events, projection, did_catch_up)``.
        """
        meta_row = conn.execute(
            "SELECT last_processed_event_id, last_processed_event_hash FROM projection_meta WHERE singleton_id = 1"
        ).fetchone()
        raw_events = self._read_raw_state_events()
        tail_id = raw_events[-1][1].event_id if raw_events else None
        tail_hash = raw_events[-1][0] if raw_events else None

        meta_id = meta_row["last_processed_event_id"] if meta_row is not None else None
        meta_hash = meta_row["last_processed_event_hash"] if meta_row is not None else None

        nodes, _file_meta = self._scan_authoritative_nodes()
        db_node_count = int(
            conn.execute(
                "SELECT COUNT(*) FROM memory_nodes WHERE privacy_level != 'vault_secret'"
            ).fetchone()[0]
        )

        if meta_id != tail_id or meta_hash != tail_hash or db_node_count != len(nodes):
            proj = self._sync_full_projection_in_tx(conn)
            return nodes, raw_events, proj, True

        proj = derive_version_projection(nodes, raw_events)
        return nodes, raw_events, proj, False

    # --- Public Repository API ---

    def save_capsule(
        self,
        meta: CapsuleMetadata,
        *,
        idempotency_key: str | None = None,
    ) -> WriteResult:
        """Persist ``capsule.yaml`` atomically and project into SQLite under ``vault.lock``."""
        with self._files.vault_lock():
            self._sqlite.initialize()
            res = self._files.write_capsule_metadata(meta, idempotency_key=idempotency_key)
            self._sqlite.upsert_capsule(meta)
            return res

    def save_node(
        self,
        node: MemoryNode,
        *,
        idempotency_key: str | None = None,
    ) -> WriteResult:
        """Persist an immutable non-secret ``MemoryNode`` and project in one SQLite transaction.

        Strictly obeys global lock order ``vault.lock -> SQLite(BEGIN IMMEDIATE)`` and
        enforces single-transaction predecessor demotion to ``superseded`` BEFORE
        inserting an ``initial_status == 'active'`` superseding node into the same slot.
        """
        with self._files.vault_lock():
            self._sqlite.initialize()
            with self._sqlite.connect() as conn:
                conn.execute("BEGIN IMMEDIATE")
                caught_up = False
                savepoint_started = False
                try:
                    nodes, raw_events, proj, caught_up = self._ensure_caught_up_in_tx(conn)
                    conn.execute("SAVEPOINT sp_save_node")
                    savepoint_started = True

                    # Pre-check immutability, predecessor existence, formal successor & slot uniqueness
                    if node.supersedes is not None:
                        if node.supersedes not in nodes:
                            raise NodeNotFoundError(
                                f"Predecessor node {node.supersedes!r} does not exist"
                            )
                        pred_state = proj.nodes[node.supersedes]
                        if pred_state.effective_status == EffectiveStatus.CONFLICT_QUARANTINED:
                            raise VersionConflictError(
                                f"Cannot create version superseding quarantined node {node.supersedes!r}"
                            )
                        if node.initial_status == InitialStatus.ACTIVE:
                            if pred_state.superseded_by is not None and pred_state.superseded_by != node.id:
                                raise VersionConflictError(
                                    f"Predecessor {node.supersedes!r} already has formal successor "
                                    f"{pred_state.superseded_by!r}"
                                )

                    if node.reverted_from is not None and node.reverted_from not in nodes:
                        raise NodeNotFoundError(
                            f"Rollback target historical node {node.reverted_from!r} does not exist"
                        )

                    if node.initial_status == InitialStatus.ACTIVE:
                        slot = _active_slot_key(node)
                        if slot is not None:
                            for other_id, other_node in nodes.items():
                                if other_id == node.id or other_id == node.supersedes:
                                    continue
                                if (
                                    proj.nodes[other_id].effective_status == EffectiveStatus.ACTIVE
                                    and _active_slot_key(other_node) == slot
                                ):
                                    raise VersionConflictError(
                                        f"Active slot conflict with existing active node {other_id!r}; "
                                        f"specify supersedes={other_id!r} to replace it."
                                    )

                    # Persist authoritative immutable .md file via Task 1.3 VaultFileStore
                    write_res = self._files.write_node(node, idempotency_key=idempotency_key)

                    # Single SQLite transaction: STEP 1 demote predecessor FIRST, STEP 2 insert node!
                    if node.initial_status == InitialStatus.ACTIVE and node.supersedes is not None:
                        pred_state = proj.nodes[node.supersedes]
                        if pred_state.effective_status not in (
                            EffectiveStatus.REJECTED,
                            EffectiveStatus.ARCHIVED,
                        ):
                            conn.execute(
                                """
                                UPDATE memory_nodes
                                SET effective_status = 'superseded', superseded_by = ?
                                WHERE id = ?
                                """,
                                (node.id, node.supersedes),
                            )
                        else:
                            conn.execute(
                                "UPDATE memory_nodes SET superseded_by = ? WHERE id = ?",
                                (node.id, node.supersedes),
                            )

                    eff_status = (
                        EffectiveStatus.ACTIVE
                        if node.initial_status == InitialStatus.ACTIVE
                        else EffectiveStatus.CANDIDATE
                    )
                    ever_act = 1 if node.initial_status == InitialStatus.ACTIVE else 0
                    self._sql_upsert_node_row(
                        conn,
                        node,
                        effective_status=eff_status,
                        ever_activated=ever_act,
                        superseded_by=None,
                        trust_tier=node.trust_tier,
                        file_relpath=write_res.relpath,
                        file_sha256=write_res.sha256,
                    )

                    # Authoritative relations[] + derived SUPERSEDED_BY edge
                    for rel in node.relations:
                        if rel.target_id in nodes:
                            self._sql_upsert_edge(
                                conn,
                                MemoryEdge(
                                    source_id=node.id,
                                    target_id=rel.target_id,
                                    edge_type=EdgeType(rel.type.value),
                                    weight=rel.weight,
                                    derived=False,
                                ),
                            )
                    if node.initial_status == InitialStatus.ACTIVE and node.supersedes is not None:
                        self._sql_upsert_edge(
                            conn,
                            MemoryEdge(
                                source_id=node.supersedes,
                                target_id=node.id,
                                edge_type=EdgeType.SUPERSEDED_BY,
                                weight=1.0,
                                derived=True,
                            ),
                        )

                    conn.execute("RELEASE SAVEPOINT sp_save_node")
                    conn.commit()
                    return write_res
                except Exception:
                    if savepoint_started and caught_up:
                        conn.execute("ROLLBACK TO SAVEPOINT sp_save_node")
                        conn.execute("RELEASE SAVEPOINT sp_save_node")
                        conn.commit()
                    else:
                        conn.rollback()
                    raise

    def create_rollback_node(
        self,
        *,
        current_head_id: str,
        target_historical_id: str,
        initial_status: InitialStatus = InitialStatus.ACTIVE,
        created_at: str | None = None,
        idempotency_key: str | None = None,
    ) -> tuple[MemoryNode, WriteResult]:
        """Append-only rollback creating a brand-new immutable node with ``reverted_from``.

        Never modifies historical ``.md`` files and guarantees an acyclic version chain.
        """
        if current_head_id == target_historical_id:
            raise InvalidStateTransitionError(
                "current_head_id and target_historical_id must differ for rollback"
            )
        with self._files.vault_lock():
            self._sqlite.initialize()
            nodes, _meta = self._scan_authoritative_nodes()
            if current_head_id not in nodes:
                raise NodeNotFoundError(f"Current head node {current_head_id!r} not found")
            if target_historical_id not in nodes:
                raise NodeNotFoundError(f"Historical target node {target_historical_id!r} not found")

            ancestors = _supersedes_ancestors(current_head_id, nodes)
            if target_historical_id not in ancestors:
                raise InvalidStateTransitionError(
                    f"Rollback target {target_historical_id!r} is not an ancestor of {current_head_id!r}"
                )
            raw_events = self._read_raw_state_events()
            proj = derive_version_projection(nodes, raw_events)
            if proj.nodes[current_head_id].effective_status == EffectiveStatus.CONFLICT_QUARANTINED:
                raise VersionConflictError(
                    f"Cannot roll back from quarantined node {current_head_id!r}"
                )
            if proj.nodes[target_historical_id].ever_activated != 1:
                raise InvalidStateTransitionError(
                    f"Rollback target {target_historical_id!r} was never formally activated"
                )

            historical = nodes[target_historical_id]
            base_dict = historical.model_dump(mode="json")
            base_dict["id"] = generate_ulid()
            base_dict["supersedes"] = current_head_id
            base_dict["reverted_from"] = target_historical_id
            base_dict["initial_status"] = initial_status.value
            base_dict["created_at"] = created_at or _utc_now_z()
            if initial_status == InitialStatus.CANDIDATE and base_dict["trust_tier"] == TrustTier.VERIFIED.value:
                base_dict["trust_tier"] = TrustTier.OBSERVED.value

            rollback_node = MemoryNode.model_validate(base_dict)
            write_res = self.save_node(rollback_node, idempotency_key=idempotency_key)
            return rollback_node, write_res

    def append_state_event(
        self,
        event: StateEvent,
        *,
        idempotency_key: str | None = None,
    ) -> StateEvent:
        """Validate against caught-up authoritative state, append ``StateEvent``, and project atomically.

        Strictly obeys global lock order ``vault.lock -> SQLite(BEGIN IMMEDIATE)``.
        """
        with self._files.vault_lock():
            self._sqlite.initialize()
            with self._sqlite.connect() as conn:
                conn.execute("BEGIN IMMEDIATE")
                caught_up = False
                savepoint_started = False
                try:
                    nodes, raw_events, proj, caught_up = self._ensure_caught_up_in_tx(conn)
                    conn.execute("SAVEPOINT sp_append_event")
                    savepoint_started = True

                    # Idempotency check if exact event_id was already recorded
                    for _h, existing_ev in raw_events:
                        if existing_ev.event_id == event.event_id:
                            if existing_ev == event:
                                conn.commit()
                                return existing_ev
                            raise VersionConflictError(
                                f"event_id {event.event_id!r} already exists with different payload"
                            )

                    # Validate against caught-up authoritative projection via single-source validator
                    node, st = validate_state_event_against_projection(event, nodes, proj)
                    tid = node.id

                    # Fill causal prev_event_hash automatically from authoritative tail if omitted
                    tail_hash = raw_events[-1][0] if raw_events else None
                    if event.prev_event_hash is None and tail_hash is not None:
                        event = event.model_copy(update={"prev_event_hash": tail_hash})

                    # Persist authoritative StateEvent line durably via Task 1.3 VaultFileStore
                    write_res = self._files.append_state_event(event, idempotency_key=idempotency_key)
                    line_sha = write_res.sha256

                    # Project inside the SINGLE SQLite transaction!
                    if event.event_type == StateEventType.APPROVE:
                        pred = node.supersedes
                        # STEP 1: Demote predecessor to superseded FIRST (frees partial unique slot!)
                        if pred is not None:
                            pred_st = proj.nodes[pred]
                            if pred_st.effective_status not in (
                                EffectiveStatus.REJECTED,
                                EffectiveStatus.ARCHIVED,
                            ):
                                conn.execute(
                                    """
                                    UPDATE memory_nodes
                                    SET effective_status = 'superseded', superseded_by = ?
                                    WHERE id = ?
                                    """,
                                    (tid, pred),
                                )
                            else:
                                conn.execute(
                                    "UPDATE memory_nodes SET superseded_by = ? WHERE id = ?",
                                    (tid, pred),
                                )
                        # STEP 2: Promote target node to active + ever_activated = 1 + verified
                        new_tier = TrustTier.VERIFIED.value
                        conn.execute(
                            """
                            UPDATE memory_nodes
                            SET effective_status = 'active',
                                ever_activated = 1,
                                trust_tier = ?
                            WHERE id = ?
                            """,
                            (new_tier, tid),
                        )
                        if pred is not None:
                            self._sql_upsert_edge(
                                conn,
                                MemoryEdge(
                                    source_id=pred,
                                    target_id=tid,
                                    edge_type=EdgeType.SUPERSEDED_BY,
                                    weight=1.0,
                                    derived=True,
                                ),
                            )
                        self._sql_update_projection_meta(
                            conn,
                            last_processed_event_id=event.event_id,
                            last_processed_event_hash=line_sha,
                            last_applied_event_id=event.event_id,
                            last_applied_event_hash=line_sha,
                        )

                    elif event.event_type in (StateEventType.REJECT, StateEventType.ARCHIVE):
                        target_status = (
                            EffectiveStatus.REJECTED.value
                            if event.event_type == StateEventType.REJECT
                            else EffectiveStatus.ARCHIVED.value
                        )
                        # Note: ever_activated is NEVER touched / decremented!
                        conn.execute(
                            "UPDATE memory_nodes SET effective_status = ? WHERE id = ?",
                            (target_status, tid),
                        )
                        self._sql_update_projection_meta(
                            conn,
                            last_processed_event_id=event.event_id,
                            last_processed_event_hash=line_sha,
                            last_applied_event_id=event.event_id,
                            last_applied_event_hash=line_sha,
                        )

                    elif event.event_type == StateEventType.RESOLVE_CONFLICT:
                        # Re-derive complete resolved lineage cleanly in the same single transaction
                        self._sync_full_projection_in_tx(conn)

                    conn.execute("RELEASE SAVEPOINT sp_append_event")
                    conn.commit()
                    return event
                except Exception:
                    if savepoint_started and caught_up:
                        conn.execute("ROLLBACK TO SAVEPOINT sp_append_event")
                        conn.execute("RELEASE SAVEPOINT sp_append_event")
                        conn.commit()
                    else:
                        conn.rollback()
                    raise

    # --- Convenience State Transition Methods ---

    def approve_node(
        self,
        node_id: str,
        *,
        actor: str,
        reason: str | None = None,
        created_at: str | None = None,
        idempotency_key: str | None = None,
    ) -> StateEvent:
        nodes, _ = self._scan_authoritative_nodes()
        if node_id not in nodes:
            raise NodeNotFoundError(f"Target node {node_id!r} does not exist")
        ev = StateEvent(
            event_id=generate_ulid(),
            event_type=StateEventType.APPROVE,
            target_node_id=node_id,
            actor=actor,
            created_at=created_at or _utc_now_z(),
            expected_predecessor_id=nodes[node_id].supersedes,
            reason=reason,
        )
        return self.append_state_event(ev, idempotency_key=idempotency_key)

    def reject_node(
        self,
        node_id: str,
        *,
        actor: str,
        reason: str | None = None,
        created_at: str | None = None,
        idempotency_key: str | None = None,
    ) -> StateEvent:
        ev = StateEvent(
            event_id=generate_ulid(),
            event_type=StateEventType.REJECT,
            target_node_id=node_id,
            actor=actor,
            created_at=created_at or _utc_now_z(),
            reason=reason,
        )
        return self.append_state_event(ev, idempotency_key=idempotency_key)

    def archive_node(
        self,
        node_id: str,
        *,
        actor: str,
        reason: str | None = None,
        created_at: str | None = None,
        idempotency_key: str | None = None,
    ) -> StateEvent:
        ev = StateEvent(
            event_id=generate_ulid(),
            event_type=StateEventType.ARCHIVE,
            target_node_id=node_id,
            actor=actor,
            created_at=created_at or _utc_now_z(),
            reason=reason,
        )
        return self.append_state_event(ev, idempotency_key=idempotency_key)

    def resolve_conflict(
        self,
        *,
        winning_node_id: str,
        resolved_conflict_event_ids: Sequence[str],
        actor: str,
        reason: str,
        created_at: str | None = None,
        idempotency_key: str | None = None,
    ) -> StateEvent:
        nodes, _ = self._scan_authoritative_nodes()
        if winning_node_id not in nodes:
            raise NodeNotFoundError(f"Winning node {winning_node_id!r} does not exist")
        ev = StateEvent(
            event_id=generate_ulid(),
            event_type=StateEventType.RESOLVE_CONFLICT,
            target_node_id=winning_node_id,
            actor=actor,
            created_at=created_at or _utc_now_z(),
            expected_predecessor_id=nodes[winning_node_id].supersedes,
            resolved_conflict_event_ids=tuple(resolved_conflict_event_ids),
            reason=reason,
        )
        return self.append_state_event(ev, idempotency_key=idempotency_key)

    def append_feedback(
        self,
        event: FeedbackEvent,
        *,
        idempotency_key: str | None = None,
    ) -> WriteResult:
        """Append a ``FeedbackEvent`` durably and increment derived ``ltp_count`` under ``vault.lock``."""
        with self._files.vault_lock():
            self._sqlite.initialize()
            res = self._files.append_feedback_event(event, idempotency_key=idempotency_key)
            if not res.idempotent_replay and event.feedback_type in (
                FeedbackType.ACCESS,
                FeedbackType.ADOPT,
            ):
                ts = event.model_dump(mode="json")["created_at"]
                with self._sqlite.connect() as conn:
                    conn.execute(
                        """
                        UPDATE memory_nodes
                        SET ltp_count = ltp_count + 1,
                            last_accessed_at = CASE
                                WHEN last_accessed_at IS NULL OR ? > last_accessed_at THEN ?
                                ELSE last_accessed_at
                            END
                        WHERE id = ?
                        """,
                        (ts, ts, event.target_node_id),
                    )
                    conn.commit()
            return res

    # --- Full Authoritative Replay & Rebuild ---

    def rebuild_from_vault(self) -> DerivedProjection:
        """Rebuild the entire derived SQLite projection strictly from authoritative Vault files.

        Strictly obeys global lock order ``vault.lock -> SQLite(BEGIN IMMEDIATE)``.
        """
        with self._files.vault_lock():
            self._sqlite.initialize()
            with self._sqlite.connect() as conn:
                conn.execute("BEGIN IMMEDIATE")
                try:
                    proj = self._sync_full_projection_in_tx(conn)
                    conn.commit()
                    return proj
                except Exception:
                    conn.rollback()
                    raise

    # --- Low-Level Read Helpers ---

    def get_node_record(self, node_id: str) -> dict[str, Any] | None:
        return self._sqlite.get_node(node_id)

    def list_node_records(self) -> list[dict[str, Any]]:
        return self._sqlite.list_nodes()

    def search_lexical(
        self,
        query: str,
        *,
        limit: int = 5,
        theta_lexical: float = 0.0,
        exact_model_only: bool = False,
    ) -> list[LexicalSearchHit]:
        return self._sqlite.search_fts(
            query,
            limit=limit,
            theta_lexical=theta_lexical,
            exact_model_only=exact_model_only,
        )


__all__ = [
    "DerivedNodeState",
    "DerivedProjection",
    "InvalidStateTransitionError",
    "NodeNotFoundError",
    "RepositoryError",
    "StorageRepository",
    "VersionConflictError",
    "VersionDerivationError",
    "derive_version_projection",
    "validate_state_event_against_projection",
]
