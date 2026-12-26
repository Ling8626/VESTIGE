"""Unit and concurrency tests for Task 1.5: StorageRepository & immutable version derivation.

Verifies ``docs/ARCHITECTURE_v2.1.md`` (§1.2, §2.3, §3.2, §4.1, P-02) and
``DEVELOPMENT_ROADMAP.md`` Task 1.5 strictly inside ``tmp_path``:
- Immutable `.md` append-only version chains & rollback (`reverted_from`, zero cycles,
  0 byte changes to historical files).
- Single-SQLite-transaction demote-predecessor-before-promote-new-version ordering.
- Full state machine (`candidate`, `active`, `superseded`, `archived`, `rejected`,
  `conflict_quarantined`), `candidate -> archived/rejected` (`ever_activated=0`) never
  superseding predecessors, irreversible terminals, and non-resurrection after formal
  successor rejection/archival.
- Authoritative event replay defeating raw SQLite `DELETE + INSERT` `ever_activated`
  tampering.
- Strict idempotency on duplicate `event_id` replay and separation of
  `last_processed_event_*` vs `last_applied_event_*` cursors.
- Order-independent cross-device Git-merge fork detection, bidirectional quarantine,
  downstream descendant quarantine propagation, and explicit `RESOLVE_CONFLICT` recovery.
- Multi-process concurrent activation race & stale SQLite projection catch-up before precheck.
"""

from __future__ import annotations

import multiprocessing
from pathlib import Path
from typing import Any

import pytest

from synapse_core.config import SynapseConfig, VaultPathGuard
from synapse_core.kernel.models import (
    CapsuleMetadata,
    CapsuleStatus,
    EffectiveStatus,
    MemoryNode,
    RigorProfile,
    StateEvent,
    StateEventType,
    generate_ulid,
)
from synapse_core.storage.repository import (
    InvalidStateTransitionError,
    StorageRepository,
    VersionConflictError,
    derive_version_projection,
)
from synapse_core.storage.vault_files import compute_sha256_bytes, compute_sha256_file


def _make_repo(tmp_path: Path) -> tuple[SynapseConfig, StorageRepository]:
    code_root = tmp_path / "code"
    vault_root = tmp_path / "vault"
    VaultPathGuard.assert_not_formal_vault(vault_root)
    VaultPathGuard.initialize_vault_skeleton(vault_root)
    cfg = SynapseConfig(vault_root=vault_root, code_root=code_root)
    repo = StorageRepository(cfg)
    repo.initialize()
    return cfg, repo


def _make_node(**overrides: Any) -> MemoryNode:
    data: dict[str, Any] = {
        "id": generate_ulid(),
        "schema_version": "2.1.2",
        "capsule_id": "cap_alpha_01",
        "zone": "factual",
        "scope": "entity_sandbox",
        "entity_ref": "entity:partner_a",
        "title": "默认交付条款 v1",
        "content": "默认交付方式：DDP 深圳。",
        "binding_scope": "entity_default",
        "slot_key": "terms.delivery",
        "context_id": None,
        "initial_status": "active",
        "supersedes": None,
        "reverted_from": None,
        "trust_tier": "verified",
        "created_at": "2026-12-12T08:00:00Z",
        "privacy_level": "personal",
    }
    data.update(overrides)
    return MemoryNode.model_validate(data)


def _mp_approve_worker(
    vault_root_str: str,
    code_root_str: str,
    target_node_id: str,
    actor: str,
    barrier_file: str,
) -> tuple[str, str]:
    """Subprocess worker competing to approve a candidate superseding the same predecessor."""
    import time

    cfg = SynapseConfig(vault_root=Path(vault_root_str), code_root=Path(code_root_str))
    repo = StorageRepository(cfg)
    # Wait for sibling worker to be ready so both hit approve_node simultaneously.
    ready = Path(barrier_file)
    deadline = time.monotonic() + 5.0
    while not ready.exists() and time.monotonic() < deadline:
        time.sleep(0.005)
    try:
        ev = repo.approve_node(target_node_id, actor=actor, reason="concurrent approve test")
        return ("OK", ev.event_id)
    except VersionConflictError as exc:
        return ("CONFLICT", str(exc))
    except Exception as exc:  # pragma: no cover - diagnostic capture
        return ("ERROR", f"{type(exc).__name__}: {exc}")


# ---------------------------------------------------------------------------
# 1. Immutable Append-Only Versioning, Single-Tx Demote-Before-Promote & Rollback
# ---------------------------------------------------------------------------


def test_immutable_version_chain_and_append_only_rollback_zero_byte_mutation(
    tmp_path: Path,
) -> None:
    _cfg, repo = _make_repo(tmp_path)
    cap = CapsuleMetadata(
        capsule_id="cap_alpha_01",
        rigor_profile=RigorProfile.STRICT,
        capsule_status=CapsuleStatus.ACTIVE,
        created_at="2026-12-12T07:00:00Z",
    )
    repo.save_capsule(cap)

    v1 = _make_node(id=generate_ulid(), title="条款 v1", content="DDP 深圳")
    r1 = repo.save_node(v1)
    v1_sha_initial = compute_sha256_file(r1.path)

    # V2 directly supersedes V1 in the EXACT SAME entity_default slot (single SQLite tx:
    # must demote V1 -> superseded BEFORE inserting V2 -> active).
    v2 = _make_node(id=generate_ulid(), title="条款 v2", content="FOB 深圳", supersedes=v1.id)
    r2 = repo.save_node(v2)
    v2_sha_initial = compute_sha256_file(r2.path)

    v3 = _make_node(id=generate_ulid(), title="条款 v3", content="CIF 鹿特丹", supersedes=v2.id)
    r3 = repo.save_node(v3)
    v3_sha_initial = compute_sha256_file(r3.path)

    # Append-only rollback back to V1: creates brand-new immutable V4 (supersedes=V3, reverted_from=V1)
    v4, r4 = repo.create_rollback_node(
        current_head_id=v3.id,
        target_historical_id=v1.id,
    )
    assert v4.id not in {v1.id, v2.id, v3.id}
    assert v4.supersedes == v3.id
    assert v4.reverted_from == v1.id
    assert v4.title == v1.title
    assert v4.content == v1.content
    assert r4.path.exists()

    # Historical .md files MUST have ZERO byte changes!
    assert compute_sha256_file(r1.path) == v1_sha_initial
    assert compute_sha256_file(r2.path) == v2_sha_initial
    assert compute_sha256_file(r3.path) == v3_sha_initial

    # Verify derived statuses, ever_activated, reverse superseded_by chain, and zero cycles
    n1 = repo.get_node_record(v1.id)
    n2 = repo.get_node_record(v2.id)
    n3 = repo.get_node_record(v3.id)
    n4 = repo.get_node_record(v4.id)
    assert n1 is not None and n2 is not None and n3 is not None and n4 is not None

    assert (n1["effective_status"], n1["ever_activated"], n1["superseded_by"]) == ("superseded", 1, v2.id)
    assert (n2["effective_status"], n2["ever_activated"], n2["superseded_by"]) == ("superseded", 1, v3.id)
    assert (n3["effective_status"], n3["ever_activated"], n3["superseded_by"]) == ("superseded", 1, v4.id)
    assert (n4["effective_status"], n4["ever_activated"], n4["superseded_by"]) == ("active", 1, None)
    assert n4["reverted_from"] == v1.id

    # Verify derived SUPERSEDED_BY edges match the exact acyclic chain V1 -> V2 -> V3 -> V4
    edges = [
        (e["source_id"], e["target_id"], e["edge_type"], e["derived"])
        for e in repo.sqlite.get_edges()
        if e["edge_type"] == "SUPERSEDED_BY"
    ]
    assert set(edges) == {
        (v1.id, v2.id, "SUPERSEDED_BY", 1),
        (v2.id, v3.id, "SUPERSEDED_BY", 1),
        (v3.id, v4.id, "SUPERSEDED_BY", 1),
    }


# ---------------------------------------------------------------------------
# 2. Candidate Lifecycle, Archived/Rejected Non-Supersession, Non-Resurrection & Core Self
# ---------------------------------------------------------------------------


def test_candidate_archived_rejected_non_supersession_and_non_resurrection(tmp_path: Path) -> None:
    _cfg, repo = _make_repo(tmp_path)
    v1 = _make_node(id=generate_ulid(), title="正式版 V1", content="DDP")
    r1 = repo.save_node(v1)
    v1_sha = compute_sha256_file(r1.path)

    # Candidate V2a (supersedes V1) MUST NOT supersede V1
    v2a = _make_node(
        id=generate_ulid(),
        title="候选 V2a",
        content="FOB 候选",
        initial_status="candidate",
        trust_tier="observed",
        supersedes=v1.id,
    )
    repo.save_node(v2a)
    assert repo.get_node_record(v1.id)["effective_status"] == "active"  # type: ignore[index]
    assert repo.get_node_record(v2a.id)["effective_status"] == "candidate"  # type: ignore[index]
    assert repo.get_node_record(v2a.id)["ever_activated"] == 0  # type: ignore[index]

    # candidate -> archived: ever_activated stays 0, V1 stays active!
    repo.archive_node(v2a.id, actor="user", reason="expired candidate")
    n2a = repo.get_node_record(v2a.id)
    assert n2a is not None
    assert (n2a["effective_status"], n2a["ever_activated"]) == ("archived", 0)
    assert repo.get_node_record(v1.id)["effective_status"] == "active"  # type: ignore[index]
    assert repo.get_node_record(v1.id)["superseded_by"] is None  # type: ignore[index]

    # Candidate V2b -> rejected: ever_activated stays 0, V1 STILL active!
    v2b = _make_node(
        id=generate_ulid(),
        title="候选 V2b",
        content="EXW 候选",
        initial_status="candidate",
        trust_tier="inferred",
        supersedes=v1.id,
    )
    repo.save_node(v2b)
    repo.reject_node(v2b.id, actor="user", reason="wrong term")
    n2b = repo.get_node_record(v2b.id)
    assert n2b is not None
    assert (n2b["effective_status"], n2b["ever_activated"]) == ("rejected", 0)
    assert repo.get_node_record(v1.id)["effective_status"] == "active"  # type: ignore[index]

    # Candidate V3 -> APPROVE: V3 becomes active (ever_activated=1), V1 demotes to superseded!
    v3 = _make_node(
        id=generate_ulid(),
        title="候选 V3",
        content="FOB 正式生效",
        initial_status="candidate",
        trust_tier="observed",
        supersedes=v1.id,
    )
    repo.save_node(v3)
    repo.approve_node(v3.id, actor="human:owner", reason="approved V3")
    assert repo.get_node_record(v1.id)["effective_status"] == "superseded"  # type: ignore[index]
    assert repo.get_node_record(v1.id)["superseded_by"] == v3.id  # type: ignore[index]
    assert repo.get_node_record(v3.id)["effective_status"] == "active"  # type: ignore[index]
    assert repo.get_node_record(v3.id)["ever_activated"] == 1  # type: ignore[index]

    # Rejecting already-activated V3 keeps ever_activated=1 and MUST NOT resurrect V1!
    repo.reject_node(v3.id, actor="human:owner", reason="post-activation recall")
    n3 = repo.get_node_record(v3.id)
    n1 = repo.get_node_record(v1.id)
    assert n3 is not None and n1 is not None
    assert (n3["effective_status"], n3["ever_activated"]) == ("rejected", 1)
    assert (n1["effective_status"], n1["superseded_by"]) == ("superseded", v3.id)

    # A new candidate V4 targeting the SAME V1 cannot be formally approved because V3 has ever_activated=1
    v4 = _make_node(
        id=generate_ulid(),
        title="非法重复后继 V4",
        content="试图再次取代 V1",
        initial_status="candidate",
        trust_tier="observed",
        supersedes=v1.id,
    )
    repo.save_node(v4)
    with pytest.raises(VersionConflictError):
        repo.approve_node(v4.id, actor="human:owner", reason="should fail")

    # Terminal states are strictly irreversible
    with pytest.raises(InvalidStateTransitionError):
        repo.approve_node(v2a.id, actor="human:owner")
    with pytest.raises(InvalidStateTransitionError):
        repo.approve_node(v2b.id, actor="human:owner")
    with pytest.raises(InvalidStateTransitionError):
        repo.approve_node(v3.id, actor="human:owner")
    with pytest.raises(InvalidStateTransitionError):
        repo.archive_node(v1.id, actor="human:owner")

    # Core Self candidate promotion derives trust_tier='verified' in SQLite while .md stays immutable
    cs_cand = _make_node(
        id=generate_ulid(),
        capsule_id="core_self",
        scope="core_self",
        entity_ref=None,
        zone="preference",
        binding_scope="standalone",
        slot_key=None,
        title="核心原则候选",
        content="优先结构化列举权衡点。",
        initial_status="candidate",
        trust_tier="inferred",
    )
    cs_res = repo.save_node(cs_cand)
    cs_sha = compute_sha256_file(cs_res.path)
    repo.approve_node(cs_cand.id, actor="human:owner", reason="promote to Core Self")
    cs_row = repo.get_node_record(cs_cand.id)
    assert cs_row is not None
    assert (cs_row["effective_status"], cs_row["ever_activated"], cs_row["trust_tier"]) == (
        "active",
        1,
        "verified",
    )
    assert compute_sha256_file(cs_res.path) == cs_sha
    assert compute_sha256_file(r1.path) == v1_sha


# ---------------------------------------------------------------------------
# 3. DB DELETE+INSERT Tamper Recovery & Duplicate event_id Replay Idempotency
# ---------------------------------------------------------------------------


def test_delete_insert_tamper_rebuilt_from_events_and_duplicate_event_id_idempotent(
    tmp_path: Path,
) -> None:
    cfg, repo = _make_repo(tmp_path)
    v1 = _make_node(id=generate_ulid(), title="V1", content="Base V1")
    repo.save_node(v1)
    v2 = _make_node(
        id=generate_ulid(),
        title="V2",
        content="Promoted then archived",
        initial_status="candidate",
        trust_tier="observed",
        supersedes=v1.id,
    )
    r2 = repo.save_node(v2)
    ev_approve = repo.approve_node(v2.id, actor="human:owner", reason="activate V2")
    ev_archive = repo.archive_node(v2.id, actor="human:owner", reason="archive V2")

    assert repo.get_node_record(v2.id)["ever_activated"] == 1  # type: ignore[index]

    # Tamper SQLite directly via DELETE + INSERT to zero out ever_activated (bypassing BEFORE UPDATE)
    with repo.sqlite.connect() as conn:
        conn.execute("DELETE FROM memory_nodes WHERE id = ?", (v2.id,))
        conn.execute(
            """
            INSERT INTO memory_nodes (
                id, schema_version, privacy_level, capsule_id, zone, scope, entity_ref,
                title, content, binding_scope, slot_key, context_id,
                initial_status, effective_status, ever_activated, supersedes,
                immune, trust_tier, created_at, file_relpath, file_sha256
            ) VALUES (
                ?, '2.1.2', 'personal', 'cap_alpha_01', 'factual', 'entity_sandbox', 'entity:partner_a',
                'V2', 'Promoted then archived', 'entity_default', 'terms.delivery', NULL,
                'candidate', 'archived', 0, ?,
                1, 'observed', '2026-12-12T08:00:00Z', ?, ?
            )
            """,
            (v2.id, v1.id, r2.relpath, r2.sha256),
        )
        conn.commit()
    assert repo.get_node_record(v2.id)["ever_activated"] == 0  # type: ignore[index]

    # Rebuild from immutable vault files + state_events.jsonl MUST restore ever_activated = 1!
    repo.rebuild_from_vault()
    n2_restored = repo.get_node_record(v2.id)
    n1_restored = repo.get_node_record(v1.id)
    assert n2_restored is not None and n1_restored is not None
    assert (n2_restored["effective_status"], n2_restored["ever_activated"]) == ("archived", 1)
    assert (n1_restored["effective_status"], n1_restored["superseded_by"]) == ("superseded", v2.id)

    # Inject duplicate identical event_id line into state_events.jsonl and replay twice -> strictly idempotent
    dup_line = (ev_approve.model_dump_json() + "\n").encode("utf-8")
    with open(cfg.state_events_path, "ab") as f:
        f.write(dup_line)

    proj1 = repo.rebuild_from_vault()
    proj2 = repo.rebuild_from_vault()
    assert proj1.nodes[v2.id].ever_activated == 1
    assert proj1.nodes[v2.id].effective_status == EffectiveStatus.ARCHIVED
    assert proj1.nodes[v1.id].effective_status == EffectiveStatus.SUPERSEDED
    assert proj1.duplicate_event_ids == (ev_approve.event_id,)
    assert proj2.nodes == proj1.nodes
    assert proj2.last_applied_event_id == ev_archive.event_id


# ---------------------------------------------------------------------------
# 4. Cross-Device Fork Bidirectional Quarantine, Descendant Propagation & RESOLVE_CONFLICT
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("merge_order", ["ab_block", "ba_block", "interleaved"])
def test_cross_device_fork_quarantine_propagation_order_independence_and_resolve_conflict(
    tmp_path: Path,
    merge_order: str,
) -> None:
    cfg, repo = _make_repo(tmp_path)

    # Common base state before devices diverge: V0 -> V1 (approved by E0)
    v0 = _make_node(id=generate_ulid(), title="V0", content="Initial V0")
    repo.save_node(v0)
    v1 = _make_node(
        id=generate_ulid(),
        title="V1",
        content="Canonical V1",
        initial_status="candidate",
        trust_tier="observed",
        supersedes=v0.id,
    )
    repo.save_node(v1)
    e0 = repo.approve_node(v1.id, actor="human:owner", reason="common ancestor approval")
    _evts, _last_id, h0 = repo.files.read_state_events_with_tail()
    assert h0 is not None

    # Create competing candidate branches and their downstream dependents:
    # Branch A: V2a (supersedes V1) -> V3a (supersedes V2a)
    # Branch B: V2b (supersedes V1) -> V3b (supersedes V2b)
    v2a = _make_node(
        id=generate_ulid(),
        title="Branch A V2a",
        content="Device A proposes FOB",
        initial_status="candidate",
        trust_tier="observed",
        supersedes=v1.id,
    )
    v3a = _make_node(
        id=generate_ulid(),
        title="Branch A V3a",
        content="Device A follow-up V3a",
        initial_status="candidate",
        trust_tier="observed",
        supersedes=v2a.id,
    )
    v2b = _make_node(
        id=generate_ulid(),
        title="Branch B V2b",
        content="Device B proposes CIF",
        initial_status="candidate",
        trust_tier="observed",
        supersedes=v1.id,
    )
    v3b = _make_node(
        id=generate_ulid(),
        title="Branch B V3b",
        content="Device B follow-up V3b",
        initial_status="candidate",
        trust_tier="observed",
        supersedes=v2b.id,
    )
    for n in (v2a, v3a, v2b, v3b):
        repo.save_node(n)

    # Craft offline Git-merged forked events (both E_A1 and E_B1 descend from H0!)
    e_a1 = StateEvent(
        event_id=generate_ulid(),
        event_type=StateEventType.APPROVE,
        target_node_id=v2a.id,
        actor="device:mac_a",
        created_at="2026-12-12T09:00:00Z",
        prev_event_hash=h0,
        expected_predecessor_id=v1.id,
        reason="offline approve A",
    )
    h_a1 = compute_sha256_bytes((e_a1.model_dump_json() + "\n").encode("utf-8"))
    e_a2 = StateEvent(
        event_id=generate_ulid(),
        event_type=StateEventType.APPROVE,
        target_node_id=v3a.id,
        actor="device:mac_a",
        created_at="2026-12-12T09:05:00Z",
        prev_event_hash=h_a1,
        expected_predecessor_id=v2a.id,
        reason="offline follow-up A",
    )
    e_b1 = StateEvent(
        event_id=generate_ulid(),
        event_type=StateEventType.APPROVE,
        target_node_id=v2b.id,
        actor="device:mac_b",
        created_at="2026-12-12T09:01:00Z",
        prev_event_hash=h0,
        expected_predecessor_id=v1.id,
        reason="offline approve B",
    )
    h_b1 = compute_sha256_bytes((e_b1.model_dump_json() + "\n").encode("utf-8"))
    e_b2 = StateEvent(
        event_id=generate_ulid(),
        event_type=StateEventType.APPROVE,
        target_node_id=v3b.id,
        actor="device:mac_b",
        created_at="2026-12-12T09:06:00Z",
        prev_event_hash=h_b1,
        expected_predecessor_id=v2b.id,
        reason="offline follow-up B",
    )

    if merge_order == "ab_block":
        merged_events = [e_a1, e_a2, e_b1, e_b2]
    elif merge_order == "ba_block":
        merged_events = [e_b1, e_b2, e_a1, e_a2]
    else:
        merged_events = [e_a1, e_b1, e_a2, e_b2]

    # Append merged fork directly to state_events.jsonl (simulating external git merge)
    with open(cfg.state_events_path, "ab") as f:
        for ev in merged_events:
            f.write((ev.model_dump_json() + "\n").encode("utf-8"))
    raw_log_before_replay = cfg.state_events_path.read_bytes()

    # Rebuild / replay MUST NEVER pick a winner by line order and NEVER mutate original events!
    proj = repo.rebuild_from_vault()
    assert cfg.state_events_path.read_bytes() == raw_log_before_replay

    # V1 remains active & unsuperseded; ALL 4 forked nodes (roots + descendants) are quarantined!
    assert repo.get_node_record(v1.id)["effective_status"] == "active"  # type: ignore[index]
    assert repo.get_node_record(v1.id)["superseded_by"] is None  # type: ignore[index]
    for nid in (v2a.id, v3a.id, v2b.id, v3b.id):
        row = repo.get_node_record(nid)
        assert row is not None
        assert row["effective_status"] == "conflict_quarantined", f"{nid} in {merge_order}"
        assert row["ever_activated"] == 0

    assert set(proj.quarantined_event_ids) == {e_a1.event_id, e_a2.event_id, e_b1.event_id, e_b2.event_id}

    # Processing cursor MUST advance to the very last merged event without stalling, while
    # last_applied_event_id stays at E0 (last event that actually took effect)!
    meta = repo.sqlite.get_projection_meta()
    last_merged_ev = merged_events[-1]
    last_merged_hash = compute_sha256_bytes((last_merged_ev.model_dump_json() + "\n").encode("utf-8"))
    assert meta["last_processed_event_id"] == last_merged_ev.event_id
    assert meta["last_processed_event_hash"] == last_merged_hash
    assert meta["last_applied_event_id"] == e0.event_id

    # While quarantined, normal approve on a quarantined node MUST be rejected
    with pytest.raises(VersionConflictError):
        repo.approve_node(v3a.id, actor="human:owner", reason="cannot approve quarantined branch")

    # Explicit RESOLVE_CONFLICT citing BOTH conflicting root events and picking V2a as winner
    e_res = repo.resolve_conflict(
        winning_node_id=v2a.id,
        resolved_conflict_event_ids=(e_a1.event_id, e_b1.event_id),
        actor="human:owner",
        reason="Audit confirmed branch A (FOB) is canonical.",
    )
    assert repo.get_node_record(v1.id)["effective_status"] == "superseded"  # type: ignore[index]
    assert repo.get_node_record(v1.id)["superseded_by"] == v2a.id  # type: ignore[index]
    assert repo.get_node_record(v2a.id)["effective_status"] == "active"  # type: ignore[index]
    assert repo.get_node_record(v2a.id)["ever_activated"] == 1  # type: ignore[index]

    # Losing branch V2b & V3b are cleanly retired (rejected, ever_activated=0)
    assert repo.get_node_record(v2b.id)["effective_status"] == "rejected"  # type: ignore[index]
    assert repo.get_node_record(v2b.id)["ever_activated"] == 0  # type: ignore[index]
    assert repo.get_node_record(v3b.id)["effective_status"] == "rejected"  # type: ignore[index]
    assert repo.get_node_record(v3b.id)["ever_activated"] == 0  # type: ignore[index]

    # Pre-resolution quarantined E_A2 did NOT silently promote V3a; V3a returns to candidate
    assert repo.get_node_record(v3a.id)["effective_status"] == "candidate"  # type: ignore[index]
    assert repo.get_node_record(v3a.id)["ever_activated"] == 0  # type: ignore[index]

    # Cursors both advance to E_res
    meta_after = repo.sqlite.get_projection_meta()
    assert meta_after["last_processed_event_id"] == e_res.event_id
    assert meta_after["last_applied_event_id"] == e_res.event_id

    # Post-resolution fresh APPROVE(V3a) now cleanly advances the restored canonical lineage!
    repo.approve_node(v3a.id, actor="human:owner", reason="post-resolution approve V3a")
    assert repo.get_node_record(v2a.id)["effective_status"] == "superseded"  # type: ignore[index]
    assert repo.get_node_record(v2a.id)["superseded_by"] == v3a.id  # type: ignore[index]
    assert repo.get_node_record(v3a.id)["effective_status"] == "active"  # type: ignore[index]
    assert repo.get_node_record(v3a.id)["ever_activated"] == 1  # type: ignore[index]

    # Deleting .synapse/index.db and rebuilding reproduces the exact resolved lineage!
    repo.sqlite.delete_database_files()
    repo.rebuild_from_vault()
    assert repo.get_node_record(v1.id)["effective_status"] == "superseded"  # type: ignore[index]
    assert repo.get_node_record(v2a.id)["effective_status"] == "superseded"  # type: ignore[index]
    assert repo.get_node_record(v3a.id)["effective_status"] == "active"  # type: ignore[index]
    assert repo.get_node_record(v2b.id)["effective_status"] == "rejected"  # type: ignore[index]
    assert repo.get_node_record(v3b.id)["effective_status"] == "rejected"  # type: ignore[index]


# ---------------------------------------------------------------------------
# 5. Concurrent Local Activation Race & Stale SQLite Projection Catch-Up
# ---------------------------------------------------------------------------


def test_multiprocess_concurrent_candidate_approval_and_stale_projection_catchup(
    tmp_path: Path,
) -> None:
    cfg, repo = _make_repo(tmp_path)
    v1 = _make_node(id=generate_ulid(), title="V1", content="Base V1")
    repo.save_node(v1)
    v2a = _make_node(
        id=generate_ulid(),
        title="V2a",
        content="Competing candidate A",
        initial_status="candidate",
        trust_tier="observed",
        supersedes=v1.id,
    )
    v2b = _make_node(
        id=generate_ulid(),
        title="V2b",
        content="Competing candidate B",
        initial_status="candidate",
        trust_tier="observed",
        supersedes=v1.id,
    )
    repo.save_node(v2a)
    repo.save_node(v2b)

    barrier = tmp_path / "go.flag"
    ctx = multiprocessing.get_context("spawn")
    with ctx.Pool(processes=2) as pool:
        async_res = pool.starmap_async(
            _mp_approve_worker,
            [
                (str(cfg.vault_root), str(cfg.code_root), v2a.id, "worker:a", str(barrier)),
                (str(cfg.vault_root), str(cfg.code_root), v2b.id, "worker:b", str(barrier)),
            ],
        )
        barrier.write_text("go", encoding="utf-8")
        outcomes = async_res.get(timeout=15.0)

    statuses = sorted(o[0] for o in outcomes)
    assert statuses == ["CONFLICT", "OK"], f"Unexpected concurrent outcomes: {outcomes}"

    # Authoritative event log MUST contain ONLY 1 APPROVE event (loser blocked BEFORE append!)
    events = repo.files.read_state_events()
    assert len(events) == 1
    winner_id = events[0].target_node_id
    loser_id = v2b.id if winner_id == v2a.id else v2a.id
    assert repo.get_node_record(v1.id)["effective_status"] == "superseded"  # type: ignore[index]
    assert repo.get_node_record(v1.id)["superseded_by"] == winner_id  # type: ignore[index]
    assert repo.get_node_record(winner_id)["effective_status"] == "active"  # type: ignore[index]
    assert repo.get_node_record(loser_id)["effective_status"] == "candidate"  # type: ignore[index]
    assert repo.get_node_record(loser_id)["ever_activated"] == 0  # type: ignore[index]

    # Part B: Simulate lagging SQLite projection (new event appended to state_events.jsonl behind SQLite's back)
    cfg2, repo2 = _make_repo(tmp_path / "lag_case")
    u1 = _make_node(id=generate_ulid(), title="U1", content="Base U1")
    repo2.save_node(u1)
    u2a = _make_node(
        id=generate_ulid(),
        title="U2a",
        content="Candidate U2a",
        initial_status="candidate",
        trust_tier="observed",
        supersedes=u1.id,
    )
    u2b = _make_node(
        id=generate_ulid(),
        title="U2b",
        content="Candidate U2b",
        initial_status="candidate",
        trust_tier="observed",
        supersedes=u1.id,
    )
    repo2.save_node(u2a)
    repo2.save_node(u2b)

    # Bypass SQLite: write APPROVE(U2a) directly to authoritative state_events.jsonl
    external_ev = StateEvent(
        event_id=generate_ulid(),
        event_type=StateEventType.APPROVE,
        target_node_id=u2a.id,
        actor="external:cli",
        created_at="2026-12-12T10:00:00Z",
        prev_event_hash=None,
        expected_predecessor_id=u1.id,
        reason="external approve",
    )
    repo2.files.append_state_event(external_ev)
    # SQLite still lags behind (u1 still looks active in stale SQLite!)
    assert repo2.get_node_record(u1.id)["effective_status"] == "active"  # type: ignore[index]

    # Attempting to approve U2b MUST catch up from state_events.jsonl FIRST and REJECT U2b!
    with pytest.raises(VersionConflictError):
        repo2.approve_node(u2b.id, actor="human:owner", reason="must fail after catch-up")

    assert len(repo2.files.read_state_events()) == 1
    assert repo2.get_node_record(u1.id)["effective_status"] == "superseded"  # type: ignore[index]
    assert repo2.get_node_record(u2a.id)["effective_status"] == "active"  # type: ignore[index]
    assert repo2.get_node_record(u2b.id)["effective_status"] == "candidate"  # type: ignore[index]

    # Smoke-check pure derivation helper directly
    pure_proj = derive_version_projection(
        nodes={u1.id: u1, u2a.id: u2a, u2b.id: u2b},
        raw_events=[
            (compute_sha256_bytes((external_ev.model_dump_json() + "\n").encode("utf-8")), external_ev)
        ],
    )
    assert pure_proj.nodes[u2a.id].effective_status == EffectiveStatus.ACTIVE
    assert pure_proj.nodes[u1.id].superseded_by == u2a.id


# ---------------------------------------------------------------------------
# 6. Round-2 Red-Team Adversarial Tests (State Machine, Forks, Cycles & Safety)
# ---------------------------------------------------------------------------


def test_round2_adversarial_rogue_event_in_quarantined_branch_cannot_corrupt_approved_ancestor(
    tmp_path: Path,
) -> None:
    """Attack 3: V1 was created as candidate and approved by E0 before the fork.
    A rogue ARCHIVE(V1) inside quarantined Branch B must be quarantined/ignored and
    MUST NOT turn V1 itself into conflict_quarantined or archived!
    """
    cfg, repo = _make_repo(tmp_path)
    v0 = _make_node(id=generate_ulid(), title="V0", content="V0")
    repo.save_node(v0)
    v1 = _make_node(
        id=generate_ulid(),
        title="V1",
        content="Approved candidate V1",
        initial_status="candidate",
        trust_tier="observed",
        supersedes=v0.id,
    )
    repo.save_node(v1)
    e0 = repo.approve_node(v1.id, actor="human:owner", reason="activate V1")
    _, _, h0 = repo.files.read_state_events_with_tail()
    assert h0 is not None

    v2a = _make_node(
        id=generate_ulid(),
        title="V2a",
        content="Branch A",
        initial_status="candidate",
        trust_tier="observed",
        supersedes=v1.id,
    )
    v2b = _make_node(
        id=generate_ulid(),
        title="V2b",
        content="Branch B",
        initial_status="candidate",
        trust_tier="observed",
        supersedes=v1.id,
    )
    repo.save_node(v2a)
    repo.save_node(v2b)

    e_a1 = StateEvent(
        event_id=generate_ulid(),
        event_type=StateEventType.APPROVE,
        target_node_id=v2a.id,
        actor="dev:a",
        created_at="2026-12-12T11:00:00Z",
        prev_event_hash=h0,
        expected_predecessor_id=v1.id,
    )
    e_b1 = StateEvent(
        event_id=generate_ulid(),
        event_type=StateEventType.APPROVE,
        target_node_id=v2b.id,
        actor="dev:b",
        created_at="2026-12-12T11:01:00Z",
        prev_event_hash=h0,
        expected_predecessor_id=v1.id,
    )
    h_b1 = compute_sha256_bytes((e_b1.model_dump_json() + "\n").encode("utf-8"))
    # Rogue downstream ARCHIVE targeting clean approved ancestor V1 on Branch B!
    e_b2_rogue = StateEvent(
        event_id=generate_ulid(),
        event_type=StateEventType.ARCHIVE,
        target_node_id=v1.id,
        actor="dev:b",
        created_at="2026-12-12T11:02:00Z",
        prev_event_hash=h_b1,
        reason="rogue archive on quarantined branch",
    )
    with open(cfg.state_events_path, "ab") as f:
        for ev in (e_a1, e_b1, e_b2_rogue):
            f.write((ev.model_dump_json() + "\n").encode("utf-8"))

    proj = repo.rebuild_from_vault()
    assert e_b2_rogue.event_id in proj.quarantined_event_ids
    # V1 MUST remain cleanly active with ever_activated=1, and V0 MUST remain superseded by V1!
    assert repo.get_node_record(v1.id)["effective_status"] == "active"  # type: ignore[index]
    assert repo.get_node_record(v1.id)["ever_activated"] == 1  # type: ignore[index]
    assert repo.get_node_record(v0.id)["effective_status"] == "superseded"  # type: ignore[index]
    assert repo.get_node_record(v0.id)["superseded_by"] == v1.id  # type: ignore[index]
    assert repo.sqlite.get_projection_meta()["last_applied_event_id"] == e0.event_id


def test_round2_adversarial_partial_resolve_rejected_merged_winner_keep_v1_and_3way_fork(
    tmp_path: Path,
) -> None:
    """Attacks 1, 2 & 6:
    - Partial RESOLVE_CONFLICT omitting one fork root MUST be rejected BEFORE appending to JSONL.
    - 3-way fork requires citing all 3 roots; resolving with brand-new V2_merged works cleanly.
    - Keeping V1 intact via RESOLVE_CONFLICT(winning_node_id=V1) retires all competing branches.
    - Concurrent forked RESOLVE_CONFLICT events quarantine both without picking winner by line order.
    """
    cfg, repo = _make_repo(tmp_path / "three_way")
    v1 = _make_node(id=generate_ulid(), title="V1", content="Base V1")
    repo.save_node(v1)
    branches = [
        _make_node(
            id=generate_ulid(),
            title=f"Branch {i}",
            content=f"Proposal {i}",
            initial_status="candidate",
            trust_tier="observed",
            supersedes=v1.id,
        )
        for i in range(3)
    ]
    for b in branches:
        repo.save_node(b)

    fork_evts = [
        StateEvent(
            event_id=generate_ulid(),
            event_type=StateEventType.APPROVE,
            target_node_id=b.id,
            actor=f"dev:{i}",
            created_at=f"2026-12-12T12:0{i}:00Z",
            prev_event_hash=None,
            expected_predecessor_id=v1.id,
        )
        for i, b in enumerate(branches)
    ]
    with open(cfg.state_events_path, "ab") as f:
        for ev in fork_evts:
            f.write((ev.model_dump_json() + "\n").encode("utf-8"))
    repo.rebuild_from_vault()

    # Partial resolution citing only 2 of 3 roots MUST raise BEFORE writing to state_events.jsonl!
    with pytest.raises(InvalidStateTransitionError):
        repo.resolve_conflict(
            winning_node_id=branches[0].id,
            resolved_conflict_event_ids=(fork_evts[0].event_id, fork_evts[1].event_id),
            actor="human:owner",
            reason="incomplete resolution missing 3rd branch",
        )
    assert len(repo.files.read_state_events()) == 3  # zero junk event appended!

    # Resolve 3-way fork using a brand-new merged canonical candidate node V2_merged
    v2_merged = _make_node(
        id=generate_ulid(),
        title="Merged Canonical V2",
        content="Synthesized from 3 conflicting devices",
        initial_status="candidate",
        trust_tier="observed",
        supersedes=v1.id,
    )
    repo.save_node(v2_merged)
    repo.resolve_conflict(
        winning_node_id=v2_merged.id,
        resolved_conflict_event_ids=tuple(e.event_id for e in fork_evts),
        actor="human:owner",
        reason="Adopted merged V2_merged across 3-way fork.",
    )
    assert repo.get_node_record(v1.id)["effective_status"] == "superseded"  # type: ignore[index]
    assert repo.get_node_record(v1.id)["superseded_by"] == v2_merged.id  # type: ignore[index]
    assert repo.get_node_record(v2_merged.id)["effective_status"] == "active"  # type: ignore[index]
    assert repo.get_node_record(v2_merged.id)["ever_activated"] == 1  # type: ignore[index]
    for b in branches:
        assert repo.get_node_record(b.id)["effective_status"] == "rejected"  # type: ignore[index]
        assert repo.get_node_record(b.id)["ever_activated"] == 0  # type: ignore[index]

    # Case B: Keep V1 intact via RESOLVE_CONFLICT(winning_node_id=V1)
    cfg_keep, repo_keep = _make_repo(tmp_path / "keep_v1")
    kv1 = _make_node(id=generate_ulid(), title="KV1", content="Keep me")
    repo_keep.save_node(kv1)
    ka = _make_node(id=generate_ulid(), title="KA", content="A", initial_status="candidate", trust_tier="observed", supersedes=kv1.id)
    kb = _make_node(id=generate_ulid(), title="KB", content="B", initial_status="candidate", trust_tier="observed", supersedes=kv1.id)
    repo_keep.save_node(ka)
    repo_keep.save_node(kb)
    ea = StateEvent(event_id=generate_ulid(), event_type=StateEventType.APPROVE, target_node_id=ka.id, actor="d:a", created_at="2026-12-12T12:10:00Z", expected_predecessor_id=kv1.id)
    eb = StateEvent(event_id=generate_ulid(), event_type=StateEventType.APPROVE, target_node_id=kb.id, actor="d:b", created_at="2026-12-12T12:11:00Z", expected_predecessor_id=kv1.id)
    with open(cfg_keep.state_events_path, "ab") as f:
        for ev in (ea, eb):
            f.write((ev.model_dump_json() + "\n").encode("utf-8"))
    repo_keep.rebuild_from_vault()

    repo_keep.resolve_conflict(
        winning_node_id=kv1.id,
        resolved_conflict_event_ids=(ea.event_id, eb.event_id),
        actor="human:owner",
        reason="Reject both offline branches and retain KV1.",
    )
    assert repo_keep.get_node_record(kv1.id)["effective_status"] == "active"  # type: ignore[index]
    assert repo_keep.get_node_record(kv1.id)["superseded_by"] is None  # type: ignore[index]
    assert repo_keep.get_node_record(ka.id)["effective_status"] == "rejected"  # type: ignore[index]
    assert repo_keep.get_node_record(kb.id)["effective_status"] == "rejected"  # type: ignore[index]

    # Case C: Concurrent forked RESOLVE_CONFLICT events MUST quarantine both (pure derivation check)
    r1 = StateEvent(
        event_id=generate_ulid(),
        event_type=StateEventType.RESOLVE_CONFLICT,
        target_node_id=ka.id,
        actor="d:a",
        created_at="2026-12-12T12:20:00Z",
        prev_event_hash=None,
        resolved_conflict_event_ids=(ea.event_id, eb.event_id),
        reason="dev A picks KA",
    )
    r2 = StateEvent(
        event_id=generate_ulid(),
        event_type=StateEventType.RESOLVE_CONFLICT,
        target_node_id=kb.id,
        actor="d:b",
        created_at="2026-12-12T12:21:00Z",
        prev_event_hash=None,
        resolved_conflict_event_ids=(ea.event_id, eb.event_id),
        reason="dev B picks KB",
    )
    raw_fork_res = [
        (compute_sha256_bytes((ev.model_dump_json() + "\n").encode("utf-8")), ev)
        for ev in (ea, eb, r1, r2)
    ]
    proj_fr = derive_version_projection({kv1.id: kv1, ka.id: ka, kb.id: kb}, raw_fork_res)
    assert proj_fr.nodes[kv1.id].effective_status == EffectiveStatus.ACTIVE
    assert proj_fr.nodes[ka.id].effective_status == EffectiveStatus.CONFLICT_QUARANTINED
    assert proj_fr.nodes[kb.id].effective_status == EffectiveStatus.CONFLICT_QUARANTINED
    assert {r1.event_id, r2.event_id}.issubset(set(proj_fr.quarantined_event_ids))


def test_round2_adversarial_supersedes_cycle_detection_immutable_overwrite_and_feedback_ltp(
    tmp_path: Path,
) -> None:
    """Attacks 4 & 5:
    - Corrupt cyclic supersedes chain (A <-> B) raises VersionDerivationError.
    - Overwriting existing immutable node with different content raises ImmutableNodeOverwriteError.
    - Feedback LTP counts survive delete + rebuild_from_vault().
    """
    from synapse_core.kernel.models import FeedbackEvent, FeedbackType
    from synapse_core.storage.repository import VersionDerivationError
    from synapse_core.storage.vault_files import ImmutableNodeOverwriteError

    id_a = generate_ulid()
    id_b = generate_ulid()
    node_a = _make_node(id=id_a, binding_scope="standalone", slot_key=None, supersedes=id_b)
    node_b = _make_node(id=id_b, binding_scope="standalone", slot_key=None, supersedes=id_a)
    with pytest.raises(VersionDerivationError, match="(?i)cycle"):
        derive_version_projection({id_a: node_a, id_b: node_b}, [])

    _cfg, repo = _make_repo(tmp_path)
    n1 = _make_node(id=generate_ulid(), title="Original", content="Immutable body")
    r1 = repo.save_node(n1)
    tampered = n1.model_copy(update={"content": "Tampered body"})
    with pytest.raises(ImmutableNodeOverwriteError):
        repo.save_node(tampered)
    assert compute_sha256_file(r1.path) == r1.sha256

    # Feedback LTP count preserved across full DB wipe + rebuild_from_vault
    fb1 = FeedbackEvent(
        event_id=generate_ulid(),
        target_node_id=n1.id,
        feedback_type=FeedbackType.ACCESS,
        actor="agent:test",
        created_at="2026-12-12T13:00:00Z",
    )
    fb2 = FeedbackEvent(
        event_id=generate_ulid(),
        target_node_id=n1.id,
        feedback_type=FeedbackType.ADOPT,
        actor="agent:test",
        created_at="2026-12-12T13:05:00Z",
    )
    repo.append_feedback(fb1)
    repo.append_feedback(fb2)
    assert repo.get_node_record(n1.id)["ltp_count"] == 2  # type: ignore[index]

    repo.sqlite.delete_database_files()
    repo.rebuild_from_vault()
    rebuilt = repo.get_node_record(n1.id)
    assert rebuilt is not None
    assert rebuilt["ltp_count"] == 2
    assert rebuilt["last_accessed_at"] == "2026-12-12T13:05:00Z"
