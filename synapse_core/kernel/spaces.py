"""Space Topology Governance Engine for Synapse-Core v2.1.2 (Phase 3 / Task 3.1).

Implements ``docs/ARCHITECTURE_v2.1.md`` (§2.1, §2.4) and ``DEVELOPMENT_ROADMAP.md``
Task 3.1:
- **Core Self promotion gate**: unconfirmed/AI writes may only enter as
  ``(candidate, observed|inferred)``; activation to ``(active, verified)`` requires
  explicit human ``APPROVE``.
- **Memory Capsules in-place logical archival (D-2)**: registers capsules and enforces
  the state machine ``active -> distilling [read-only] -> frozen -> active`` plus
  ``distilling -> active`` cancel rollback strictly by updating
  ``capsules/<id>/capsule.yaml`` (never moves directories and never writes to legacy
  ``frozen_capsules/``).
- **Kernel-level Frozen hard retrieval filter**: normal lexical search and listing
  exclude ``frozen`` capsules 100% at the SQLite query level; penetration requires the
  triple gate (``include_frozen=True`` + ``allow_frozen_read=True`` + capsule permitted)
  and labels frozen hits with ``[FROZEN_HISTORICAL]``.
- **Entity Sandbox isolation**: blocks cross-entity links/spreading inside ``strict``
  capsules and supports hard ``entity_ref`` filtering.
"""

from __future__ import annotations

from collections.abc import Collection, Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from synapse_core.kernel.models import (
    BindingScope,
    CapsuleMetadata,
    CapsuleStatus,
    InitialStatus,
    MemoryNode,
    RigorProfile,
    SpaceScope,
    StateEvent,
    TrustTier,
)
from synapse_core.storage.fts_tokenizer import (
    CUSTOM_BM25_WEIGHTS,
    bm25_to_lexical_score,
    build_custom_fts5_query,
)
from synapse_core.storage.transactional_store import TransactionalStore
from synapse_core.storage.vault_files import WriteResult

FROZEN_HISTORICAL_TAG = "[FROZEN_HISTORICAL]"

ALLOWED_CAPSULE_TRANSITIONS: dict[CapsuleStatus, frozenset[CapsuleStatus]] = {
    CapsuleStatus.ACTIVE: frozenset({CapsuleStatus.DISTILLING}),
    CapsuleStatus.DISTILLING: frozenset({CapsuleStatus.FROZEN, CapsuleStatus.ACTIVE}),
    CapsuleStatus.FROZEN: frozenset({CapsuleStatus.ACTIVE}),
}


class SpaceTopologyError(RuntimeError):
    """Base error for space topology governance violations."""


class CapsuleNotFoundError(SpaceTopologyError):
    """Raised when an operation references an unregistered capsule."""


class CapsuleAlreadyExistsError(SpaceTopologyError):
    """Raised when attempting to register an already existing capsule ID."""


class CapsuleStateTransitionError(SpaceTopologyError):
    """Raised on disallowed capsule lifecycle transitions."""


class CapsuleReadOnlyError(SpaceTopologyError):
    """Raised when writing into a ``distilling`` or ``frozen`` capsule."""


class CoreSelfPromotionError(SpaceTopologyError):
    """Raised when unconfirmed writes attempt to activate Core Self or invalid promotion occurs."""


class EntitySandboxBoundaryError(SpaceTopologyError):
    """Raised when a ``strict`` capsule node links across distinct ``entity_ref`` sandboxes."""


@dataclass(frozen=True, slots=True)
class SpaceSearchHit:
    """Hard-filtered lexical search result carrying space status and optional frozen tag."""

    node_id: str
    capsule_id: str
    capsule_status: str
    entity_ref: str | None
    effective_status: str
    trust_tier: str
    title: str
    score: float
    frozen_tag: str | None = None


def _utc_now_z() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def validate_core_self_write(node: MemoryNode, *, human_confirmed: bool = False) -> None:
    """Enforce §2.1 Core Self anti-pollution promotion gate."""
    if node.scope != SpaceScope.CORE_SELF or node.capsule_id != "core_self":
        raise CoreSelfPromotionError("Core Self validator requires scope='core_self' and capsule_id='core_self'")
    if node.entity_ref is not None:
        raise CoreSelfPromotionError("Core Self nodes cannot bind to a concrete entity_ref")
    if node.binding_scope == BindingScope.CONTEXT_OVERRIDE:
        raise CoreSelfPromotionError("Core Self forbids binding_scope='context_override'")

    if not human_confirmed:
        if node.initial_status != InitialStatus.CANDIDATE:
            raise CoreSelfPromotionError(
                "Unconfirmed/AI Core Self writes must use initial_status='candidate' and require human APPROVE."
            )
        if node.trust_tier not in (TrustTier.OBSERVED, TrustTier.INFERRED):
            raise CoreSelfPromotionError(
                "Unconfirmed/AI Core Self candidates must have trust_tier 'observed' or 'inferred'."
            )
    elif node.initial_status == InitialStatus.ACTIVE and node.trust_tier != TrustTier.VERIFIED:
        raise CoreSelfPromotionError("Active Core Self nodes require trust_tier='verified'.")


def validate_capsule_transition(current: CapsuleStatus, target: CapsuleStatus) -> None:
    """Verify ``current -> target`` obeys the D-2 capsule lifecycle state machine."""
    if target not in ALLOWED_CAPSULE_TRANSITIONS.get(current, frozenset()):
        raise CapsuleStateTransitionError(
            f"Disallowed capsule state transition: {current.value!r} -> {target.value!r}"
        )


def validate_capsule_writable(capsule: CapsuleMetadata) -> None:
    """Verify a capsule is ``active`` (blocks writes in ``distilling`` and ``frozen``)."""
    if capsule.capsule_status != CapsuleStatus.ACTIVE:
        raise CapsuleReadOnlyError(
            f"Capsule {capsule.capsule_id!r} is in {capsule.capsule_status.value!r} state "
            "and refuses new writes."
        )


def can_spread_edge(
    source_node: Mapping[str, Any],
    target_node: Mapping[str, Any],
    source_rigor: RigorProfile,
) -> bool:
    """Return False when spreading would cross distinct entity sandboxes inside a ``strict`` capsule."""
    if source_rigor != RigorProfile.STRICT:
        return True
    src_ent = source_node.get("entity_ref")
    tgt_ent = target_node.get("entity_ref")
    if src_ent is not None and tgt_ent is not None and src_ent != tgt_ent:
        return False
    return True


def validate_entity_sandbox_links(
    node: MemoryNode,
    capsule: CapsuleMetadata,
    lookup_target: Any,
) -> None:
    """Enforce §2.1 Entity Sandbox cross-entity edge guard for ``strict`` capsules."""
    if capsule.rigor_profile != RigorProfile.STRICT or node.entity_ref is None:
        return

    candidate_targets: list[str] = [rel.target_id for rel in node.relations]
    if node.supersedes is not None:
        candidate_targets.append(node.supersedes)
    if node.reverted_from is not None:
        candidate_targets.append(node.reverted_from)

    for target_id in candidate_targets:
        target = lookup_target(target_id)
        if target is None:
            continue
        tgt_ent = target.get("entity_ref")
        if tgt_ent is not None and tgt_ent != node.entity_ref:
            raise EntitySandboxBoundaryError(
                f"Strict capsule {capsule.capsule_id!r} forbids linking entity {node.entity_ref!r} "
                f"to distinct entity {tgt_ent!r} (target node {target_id!r})."
            )


class SpaceTopologyEngine:
    """Kernel-layer spatial governance over ``TransactionalStore`` (zero dynamic hooks)."""

    def __init__(self, store: TransactionalStore) -> None:
        store.assert_ready_for_service()
        self._store = store

    # --- Capsule Registry & In-Place State Machine (D-2) ---

    def get_capsule(self, capsule_id: str) -> CapsuleMetadata | None:
        row = self._store.repository.sqlite.get_capsule(capsule_id)
        if row is None:
            return None
        return CapsuleMetadata(
            capsule_id=row["capsule_id"],
            schema_version=row["schema_version"],
            rigor_profile=RigorProfile(row["rigor_profile"]),
            capsule_status=CapsuleStatus(row["capsule_status"]),
            frozen_at=row["frozen_at"],
            created_at=row["created_at"],
        )

    def list_capsules(self, *, status: CapsuleStatus | None = None) -> list[CapsuleMetadata]:
        with self._store.repository.sqlite.connect() as conn:
            if status is None:
                rows = conn.execute("SELECT * FROM capsules ORDER BY capsule_id").fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM capsules WHERE capsule_status = ? ORDER BY capsule_id",
                    (status.value,),
                ).fetchall()
        return [
            CapsuleMetadata(
                capsule_id=r["capsule_id"],
                schema_version=r["schema_version"],
                rigor_profile=RigorProfile(r["rigor_profile"]),
                capsule_status=CapsuleStatus(r["capsule_status"]),
                frozen_at=r["frozen_at"],
                created_at=r["created_at"],
            )
            for r in rows
        ]

    def register_capsule(
        self,
        capsule_id: str,
        *,
        rigor_profile: RigorProfile,
        created_at: str | None = None,
        idempotency_key: str | None = None,
    ) -> CapsuleMetadata:
        if capsule_id == "core_self":
            raise SpaceTopologyError("capsule_id 'core_self' is reserved and cannot be registered as a capsule")
        if self.get_capsule(capsule_id) is not None:
            raise CapsuleAlreadyExistsError(f"Capsule {capsule_id!r} is already registered")
        meta = CapsuleMetadata(
            capsule_id=capsule_id,
            rigor_profile=rigor_profile,
            capsule_status=CapsuleStatus.ACTIVE,
            frozen_at=None,
            created_at=created_at or _utc_now_z(),
        )
        self._store.save_capsule(meta, idempotency_key=idempotency_key)
        return meta

    def transition_capsule_status(
        self,
        capsule_id: str,
        target_status: CapsuleStatus,
        *,
        frozen_at: str | None = None,
        idempotency_key: str | None = None,
    ) -> CapsuleMetadata:
        current = self.get_capsule(capsule_id)
        if current is None:
            raise CapsuleNotFoundError(f"Capsule {capsule_id!r} is not registered")
        validate_capsule_transition(current.capsule_status, target_status)

        new_frozen_at: str | None = None
        if target_status == CapsuleStatus.FROZEN:
            now_dt = datetime.now(timezone.utc)
            eff_dt = max(now_dt, current.created_at)
            new_frozen_at = frozen_at or eff_dt.strftime("%Y-%m-%dT%H:%M:%SZ")

        updated = CapsuleMetadata(
            capsule_id=current.capsule_id,
            schema_version=current.schema_version,
            rigor_profile=current.rigor_profile,
            capsule_status=target_status,
            frozen_at=new_frozen_at,
            created_at=current.created_at,
        )
        # D-2 In-place archival: ONLY updates capsules/<id>/capsule.yaml; zero directory moves.
        self._store.save_capsule(updated, idempotency_key=idempotency_key)
        return updated

    def begin_distillation(self, capsule_id: str, *, idempotency_key: str | None = None) -> CapsuleMetadata:
        return self.transition_capsule_status(
            capsule_id, CapsuleStatus.DISTILLING, idempotency_key=idempotency_key
        )

    def cancel_distillation(self, capsule_id: str, *, idempotency_key: str | None = None) -> CapsuleMetadata:
        return self.transition_capsule_status(
            capsule_id, CapsuleStatus.ACTIVE, idempotency_key=idempotency_key
        )

    def freeze_capsule(
        self,
        capsule_id: str,
        *,
        frozen_at: str | None = None,
        idempotency_key: str | None = None,
    ) -> CapsuleMetadata:
        return self.transition_capsule_status(
            capsule_id, CapsuleStatus.FROZEN, frozen_at=frozen_at, idempotency_key=idempotency_key
        )

    def unfreeze_capsule(self, capsule_id: str, *, idempotency_key: str | None = None) -> CapsuleMetadata:
        return self.transition_capsule_status(
            capsule_id, CapsuleStatus.ACTIVE, idempotency_key=idempotency_key
        )

    # --- Governed Node Write & Core Self Promotion ---

    def write_node(
        self,
        node: MemoryNode,
        *,
        human_confirmed: bool = False,
        idempotency_key: str | None = None,
    ) -> WriteResult:
        """Persist a node after enforcing Core Self, Capsule state, and Entity Sandbox boundaries."""
        if node.scope == SpaceScope.CORE_SELF:
            validate_core_self_write(node, human_confirmed=human_confirmed)
        else:
            capsule = self.get_capsule(node.capsule_id)
            if capsule is None:
                raise CapsuleNotFoundError(f"Capsule {node.capsule_id!r} is not registered")
            validate_capsule_writable(capsule)
            validate_entity_sandbox_links(node, capsule, self._store.get_node_record)
        return self._store.save_node(node, idempotency_key=idempotency_key)

    def promote_core_self_candidate(
        self,
        node_id: str,
        *,
        actor: str,
        human_confirmed: bool = True,
        reason: str | None = None,
        created_at: str | None = None,
        idempotency_key: str | None = None,
    ) -> StateEvent:
        """Promote a ``Core Self`` candidate to ``(active, verified)`` via human ``APPROVE``."""
        if not human_confirmed:
            raise CoreSelfPromotionError("Core Self candidate promotion requires human_confirmed=True")
        rec = self._store.get_node_record(node_id)
        if rec is None:
            raise CoreSelfPromotionError(f"Core Self candidate node {node_id!r} not found")
        if rec["scope"] != SpaceScope.CORE_SELF.value or rec["capsule_id"] != "core_self":
            raise CoreSelfPromotionError(f"Node {node_id!r} is not a Core Self node")
        if rec["effective_status"] != "candidate":
            raise CoreSelfPromotionError(
                f"Core Self node {node_id!r} has status {rec['effective_status']!r}, expected 'candidate'"
            )
        return self._store.approve_node(
            node_id,
            actor=actor,
            reason=reason,
            created_at=created_at,
            idempotency_key=idempotency_key,
        )

    # --- Entity Sandbox Query & Kernel-Level Frozen Hard-Filtered Retrieval ---

    def list_entities(self, capsule_id: str) -> list[str]:
        with self._store.repository.sqlite.connect() as conn:
            rows = conn.execute(
                "SELECT DISTINCT entity_ref FROM memory_nodes "
                "WHERE capsule_id = ? AND entity_ref IS NOT NULL ORDER BY entity_ref",
                (capsule_id,),
            ).fetchall()
        return [str(r[0]) for r in rows]

    def _build_space_filter_sql(
        self,
        *,
        capsule_ids: Collection[str] | None,
        entity_ref: str | None,
        include_frozen: bool,
        allow_frozen_read: bool,
        allowed_capsules: Collection[str] | None,
    ) -> tuple[str, list[Any]]:
        allow_penetration = bool(include_frozen and allow_frozen_read)
        clauses = ["m.effective_status = 'active'", "m.privacy_level != 'vault_secret'"]
        params: list[Any] = []

        if allow_penetration:
            clauses.append("(m.scope = 'core_self' OR c.capsule_status IN ('active', 'distilling', 'frozen'))")
        else:
            clauses.append("(m.scope = 'core_self' OR c.capsule_status IN ('active', 'distilling'))")

        effective_caps: set[str] | None = None
        if capsule_ids is not None:
            effective_caps = set(capsule_ids)
        if allowed_capsules is not None:
            allowed_set = set(allowed_capsules)
            effective_caps = allowed_set if effective_caps is None else (effective_caps & allowed_set)

        if effective_caps is not None:
            if not effective_caps:
                clauses.append("1 = 0")
            else:
                sorted_caps = sorted(effective_caps)
                placeholders = ", ".join("?" for _ in sorted_caps)
                clauses.append(f"m.capsule_id IN ({placeholders})")
                params.extend(sorted_caps)

        if entity_ref is not None:
            clauses.append("m.entity_ref = ?")
            params.append(entity_ref)

        return " AND ".join(clauses), params

    def list_active_nodes(
        self,
        *,
        capsule_ids: Collection[str] | None = None,
        entity_ref: str | None = None,
        include_frozen: bool = False,
        allow_frozen_read: bool = False,
        allowed_capsules: Collection[str] | None = None,
    ) -> list[dict[str, Any]]:
        where_sql, params = self._build_space_filter_sql(
            capsule_ids=capsule_ids,
            entity_ref=entity_ref,
            include_frozen=include_frozen,
            allow_frozen_read=allow_frozen_read,
            allowed_capsules=allowed_capsules,
        )
        sql = (
            "SELECT m.*, COALESCE(c.capsule_status, 'active') AS capsule_status "
            "FROM memory_nodes m "
            "LEFT JOIN capsules c ON c.capsule_id = m.capsule_id "
            f"WHERE {where_sql} ORDER BY m.created_at, m.id"
        )
        with self._store.repository.sqlite.connect() as conn:
            return [dict(r) for r in conn.execute(sql, params).fetchall()]

    def search_lexical(
        self,
        query: str,
        *,
        limit: int = 5,
        theta_lexical: float = 0.0,
        exact_model_only: bool = False,
        capsule_ids: Collection[str] | None = None,
        entity_ref: str | None = None,
        include_frozen: bool = False,
        allow_frozen_read: bool = False,
        allowed_capsules: Collection[str] | None = None,
    ) -> list[SpaceSearchHit]:
        """Kernel-level FTS5 lexical search enforcing hard Frozen/Entity/Capsule filtering."""
        fts_query = build_custom_fts5_query(query, exact_model_only=exact_model_only)
        if not fts_query or limit <= 0:
            return []

        where_sql, filter_params = self._build_space_filter_sql(
            capsule_ids=capsule_ids,
            entity_ref=entity_ref,
            include_frozen=include_frozen,
            allow_frozen_read=allow_frozen_read,
            allowed_capsules=allowed_capsules,
        )
        w_id, w_model, w_title, w_body = CUSTOM_BM25_WEIGHTS
        sql = (
            "SELECT m.id, m.capsule_id, COALESCE(c.capsule_status, 'active') AS capsule_status, "
            "m.entity_ref, m.effective_status, m.trust_tier, m.title, "
            "bm25(memory_fts, ?, ?, ?, ?) AS raw_bm25 "
            "FROM memory_fts "
            "JOIN memory_nodes m ON m.id = memory_fts.node_id "
            "LEFT JOIN capsules c ON c.capsule_id = m.capsule_id "
            f"WHERE memory_fts MATCH ? AND {where_sql} "
            "ORDER BY raw_bm25 ASC, m.id ASC"
        )
        params: list[Any] = [w_id, w_model, w_title, w_body, fts_query, *filter_params]

        hits: list[SpaceSearchHit] = []
        with self._store.repository.sqlite.connect() as conn:
            for row in conn.execute(sql, params):
                score = bm25_to_lexical_score(float(row["raw_bm25"]))
                if score < theta_lexical:
                    continue
                c_status = str(row["capsule_status"])
                hits.append(
                    SpaceSearchHit(
                        node_id=str(row["id"]),
                        capsule_id=str(row["capsule_id"]),
                        capsule_status=c_status,
                        entity_ref=row["entity_ref"],
                        effective_status=str(row["effective_status"]),
                        trust_tier=str(row["trust_tier"]),
                        title=str(row["title"]),
                        score=score,
                        frozen_tag=FROZEN_HISTORICAL_TAG if c_status == CapsuleStatus.FROZEN.value else None,
                    )
                )
                if len(hits) >= limit:
                    break
        return hits


__all__ = [
    "ALLOWED_CAPSULE_TRANSITIONS",
    "FROZEN_HISTORICAL_TAG",
    "CapsuleAlreadyExistsError",
    "CapsuleNotFoundError",
    "CapsuleReadOnlyError",
    "CapsuleStateTransitionError",
    "CoreSelfPromotionError",
    "EntitySandboxBoundaryError",
    "SpaceSearchHit",
    "SpaceTopologyEngine",
    "SpaceTopologyError",
    "can_spread_edge",
    "validate_capsule_transition",
    "validate_capsule_writable",
    "validate_core_self_write",
    "validate_entity_sandbox_links",
]
