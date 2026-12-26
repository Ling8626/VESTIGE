"""Host-driven Slow-Channel Sleep Consolidation Protocol for Synapse-Core v2.1.2 (Task 6.1).

Implements ``DEVELOPMENT_ROADMAP.md`` Task 6.1 and ``docs/ARCHITECTURE_v2.1.md`` (§2.2, §2.4):
- Zero built-in LLM API Keys and zero external network/LLM SDK imports: the host agent
  orchestrates distillation via two explicit primitives:
  1. ``prepare()`` (``memory_sleep_prepare``): strictly read-only, CallerGuard-filtered
     clustering of unconsolidated active ``episodic`` / ``working`` nodes by
     ``(capsule_id, entity_ref)`` (strictly isolating entities inside ``Strict`` capsules,
     excluding ``frozen``/``distilling`` capsules, ``vault_secret`` stubs, and sources
     already covered by an active or pending-candidate ``DERIVED_FROM`` edge).
  2. ``commit()`` (``memory_sleep_commit``): validates ``summary`` / ``procedural`` proposals
     with mandatory non-empty ``source_node_ids``, persists 100% ``DERIVED_FROM`` outgoing
     edges into authoritative ``.md`` YAML ``relations[]``, routes through
     ``MemoryKernel.retain(..., source=WriteSource.SLEEP_CONSOLIDATION, human_confirmed=False)``
     (enforcing ``CallerGuard``, ``CredentialFirewall``, ``SpaceTopology``, and ``Rigor``),
     never mutates original experience ``.md`` files, and guarantees:
       - ``Strict`` capsule: ALL sleep outputs (``summary`` & ``procedural``) enter as
         ``candidate`` into ``review_inbox/`` until human ``APPROVE``; ``procedural``
         enforces non-null ``provenance`` (explicit or inherited from source nodes).
       - ``Balanced`` capsule: ``procedural`` enters as ``candidate`` into ``review_inbox/``;
         ``summary`` activates as ``inferred`` with ``[INFERRED]``.
       - ``Fluid`` capsule: auto-activates as ``inferred`` with ``[INFERRED]``.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from synapse_core.interfaces.sdk import assert_caller_scope_request
from synapse_core.kernel.conflict import ReviewItem
from synapse_core.kernel.memory_kernel import MemoryKernel
from synapse_core.kernel.models import (
    BindingScope,
    CapsuleMetadata,
    CapsuleStatus,
    InitialStatus,
    MemoryNode,
    PrivacyLevel,
    Provenance,
    RelationRef,
    RelationType,
    RigorProfile,
    SecretExposureError,
    SpaceScope,
    TrustTier,
    Zone,
    generate_ulid,
)
from synapse_core.kernel.rigor import INFERRED_BADGE, RigorPolicyError, WriteSource
from synapse_core.kernel.security import (
    CallerAuthError,
    CallerGuard,
    CallerPermissionError,
    VerifiedCaller,
    privacy_rank,
)
from synapse_core.kernel.spaces import (
    CapsuleNotFoundError,
    CoreSelfPromotionError,
    EntitySandboxBoundaryError,
    validate_capsule_writable,
)
from synapse_core.storage.repository import NodeNotFoundError

_CROCKFORD_B32 = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
_SOURCE_ZONES: frozenset[str] = frozenset({Zone.EPISODIC.value, Zone.WORKING.value})
_TARGET_ZONES: frozenset[Zone] = frozenset({Zone.SUMMARY, Zone.PROCEDURAL})
_SLEEP_IDEM_EPOCH_MS = 1_796_000_000_000


class SleepConsolidationError(ValueError):
    """Raised when a sleep consolidation prepare/commit request violates protocol rules."""


@dataclass(frozen=True, slots=True)
class SleepSourceSummary:
    """Compact read-only snapshot of an unconsolidated experience node for the host LLM."""

    node_id: str
    capsule_id: str
    zone: str
    scope: str
    entity_ref: str | None
    title: str
    content: str
    privacy_level: str
    trust_tier: str
    ltp_count: int
    created_at: str
    has_provenance: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "node_id": self.node_id,
            "capsule_id": self.capsule_id,
            "zone": self.zone,
            "scope": self.scope,
            "entity_ref": self.entity_ref,
            "title": self.title,
            "content": self.content,
            "privacy_level": self.privacy_level,
            "trust_tier": self.trust_tier,
            "ltp_count": self.ltp_count,
            "created_at": self.created_at,
            "has_provenance": self.has_provenance,
        }


@dataclass(frozen=True, slots=True)
class SleepCluster:
    """Isolated unconsolidated experience cluster grouped by ``(capsule_id, entity_ref)``."""

    cluster_id: str
    capsule_id: str
    rigor_profile: str
    entity_ref: str | None
    source_node_ids: tuple[str, ...]
    sources: tuple[SleepSourceSummary, ...]
    recommended_zones: tuple[str, ...]
    strict_candidate_required: bool
    procedural_candidate_required: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "cluster_id": self.cluster_id,
            "capsule_id": self.capsule_id,
            "rigor_profile": self.rigor_profile,
            "entity_ref": self.entity_ref,
            "source_node_ids": list(self.source_node_ids),
            "sources": [s.to_dict() for s in self.sources],
            "recommended_zones": list(self.recommended_zones),
            "strict_candidate_required": self.strict_candidate_required,
            "procedural_candidate_required": self.procedural_candidate_required,
        }


@dataclass(frozen=True, slots=True)
class SleepPrepareResult:
    """Read-only output returned by ``SleepConsolidationProtocol.prepare()``."""

    clusters: tuple[SleepCluster, ...]
    total_unconsolidated_nodes: int
    skipped_already_consolidated_count: int
    read_only: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "read_only": self.read_only,
            "cluster_count": len(self.clusters),
            "total_unconsolidated_nodes": self.total_unconsolidated_nodes,
            "skipped_already_consolidated_count": self.skipped_already_consolidated_count,
            "clusters": [c.to_dict() for c in self.clusters],
        }


@dataclass(frozen=True, slots=True)
class SleepProposal:
    """Host-distilled summary/procedural consolidation proposal submitted to ``commit()``."""

    capsule_id: str
    zone: Zone | str
    title: str
    content: str
    source_node_ids: Sequence[str]
    entity_ref: str | None = None
    privacy_level: PrivacyLevel | str | None = None
    provenance: Provenance | Mapping[str, Any] | None = None
    binding_scope: BindingScope | str = BindingScope.STANDALONE
    slot_key: str | None = None
    context_id: str | None = None
    reason: str | None = None
    idempotency_key: str | None = None
    node_id: str | None = None
    created_at: str | None = None


@dataclass(frozen=True, slots=True)
class SleepCommitResult:
    """Deterministic outcome of committing a host-distilled sleep proposal."""

    node_id: str
    capsule_id: str
    rigor_profile: str
    zone: str
    scope: str
    entity_ref: str | None
    initial_status: str
    effective_status: str
    ever_activated: int
    trust_tier: str
    required_badge: str | None
    derived_from_ids: tuple[str, ...]
    review_id: str | None
    idempotent_replay: bool
    file_relpath: str
    file_sha256: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "node_id": self.node_id,
            "capsule_id": self.capsule_id,
            "rigor_profile": self.rigor_profile,
            "zone": self.zone,
            "scope": self.scope,
            "entity_ref": self.entity_ref,
            "initial_status": self.initial_status,
            "effective_status": self.effective_status,
            "ever_activated": self.ever_activated,
            "trust_tier": self.trust_tier,
            "required_badge": self.required_badge,
            "derived_from_ids": list(self.derived_from_ids),
            "review_id": self.review_id,
            "idempotent_replay": self.idempotent_replay,
            "file_relpath": self.file_relpath,
            "file_sha256": self.file_sha256,
        }


def _utc_now_z() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _deterministic_ulid_from_key(idempotency_key: str) -> str:
    """Derive a canonical 26-char Crockford Base32 ULID strictly from ``idempotency_key``."""
    digest = hashlib.sha256(f"synapse-sleep-v2.1.2:{idempotency_key}".encode("utf-8")).digest()
    ts_ms = _SLEEP_IDEM_EPOCH_MS + int.from_bytes(digest[:2], "big")
    rand_int = int.from_bytes(digest[2:12], "big")
    value = (ts_ms << 80) | rand_int
    chars = ["0"] * 26
    for idx in range(25, -1, -1):
        chars[idx] = _CROCKFORD_B32[value & 0x1F]
        value >>= 5
    return "".join(chars)


def _deterministic_ts_after_sources(src_recs: Sequence[Mapping[str, Any]]) -> str:
    """Return a deterministic UTC ISO-8601 timestamp 1 second after the latest source node."""
    latest = datetime(2026, 12, 1, 0, 0, 0, tzinfo=timezone.utc)
    for rec in src_recs:
        raw = rec.get("created_at")
        if isinstance(raw, str) and raw.strip():
            dt = datetime.fromisoformat(raw.strip().replace("Z", "+00:00")).astimezone(timezone.utc)
            if dt > latest:
                latest = dt
    return (latest + timedelta(seconds=1)).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_target_zone(raw_zone: Zone | str) -> Zone:
    try:
        zone = raw_zone if isinstance(raw_zone, Zone) else Zone(str(raw_zone).strip())
    except ValueError as exc:
        raise SleepConsolidationError(f"Invalid target zone: {raw_zone!r}") from exc
    if zone not in _TARGET_ZONES:
        raise SleepConsolidationError(
            f"Sleep consolidation only permits 'summary' or 'procedural' zones (got {zone.value!r})."
        )
    return zone


def _dedupe_source_ids(raw_ids: Sequence[str]) -> tuple[str, ...]:
    if isinstance(raw_ids, (str, bytes)) or not isinstance(raw_ids, Sequence):
        raise SleepConsolidationError("source_node_ids must be a non-empty sequence of node IDs.")
    seen: set[str] = set()
    ordered: list[str] = []
    for item in raw_ids:
        if not isinstance(item, str) or not item.strip():
            raise SleepConsolidationError("Every item in source_node_ids must be a non-empty string.")
        sid = item.strip()
        if sid not in seen:
            seen.add(sid)
            ordered.append(sid)
    if not ordered:
        raise SleepConsolidationError("source_node_ids cannot be empty; DERIVED_FROM provenance is mandatory.")
    return tuple(ordered)


def _resolve_scope_and_entity(
    rigor: RigorProfile,
    src_recs: Sequence[Mapping[str, Any]],
    requested_entity: str | None,
) -> tuple[SpaceScope, str | None]:
    req_ent = requested_entity.strip() if isinstance(requested_entity, str) and requested_entity.strip() else None
    src_ent_values = {rec.get("entity_ref") for rec in src_recs}
    non_null_entities = {str(e) for e in src_ent_values if e is not None}

    if rigor == RigorProfile.STRICT:
        if len(src_ent_values) > 1:
            raise EntitySandboxBoundaryError(
                "Strict capsule sleep consolidation forbids mixing distinct entities or entity/capsule scopes."
            )
        only_src_ent = next(iter(non_null_entities)) if non_null_entities else None
        if req_ent is not None and req_ent != only_src_ent:
            raise EntitySandboxBoundaryError(
                f"Strict capsule sleep proposal entity_ref {req_ent!r} conflicts with source entity {only_src_ent!r}."
            )
        if only_src_ent is not None:
            return SpaceScope.ENTITY_SANDBOX, only_src_ent
        return SpaceScope.CAPSULE, None

    if req_ent is not None:
        return SpaceScope.ENTITY_SANDBOX, req_ent
    if len(src_ent_values) == 1 and len(non_null_entities) == 1:
        return SpaceScope.ENTITY_SANDBOX, next(iter(non_null_entities))
    return SpaceScope.CAPSULE, None


def _resolve_privacy_level(
    src_recs: Sequence[Mapping[str, Any]],
    requested: PrivacyLevel | str | None,
) -> PrivacyLevel:
    max_src_priv = max(
        (PrivacyLevel(str(r["privacy_level"])) for r in src_recs),
        key=privacy_rank,
    )
    if requested is None:
        return max_src_priv
    try:
        eff = requested if isinstance(requested, PrivacyLevel) else PrivacyLevel(str(requested).strip())
    except ValueError as exc:
        raise SleepConsolidationError(f"Invalid privacy_level: {requested!r}") from exc
    if eff == PrivacyLevel.VAULT_SECRET:
        raise SecretExposureError("Sleep consolidation forbids creating vault_secret nodes.")
    if privacy_rank(eff) < privacy_rank(max_src_priv):
        raise SleepConsolidationError(
            f"Privacy downgrade forbidden: sources require at least {max_src_priv.value!r}, got {eff.value!r}."
        )
    return eff


def _resolve_provenance(
    rigor: RigorProfile,
    zone: Zone,
    src_recs: Sequence[Mapping[str, Any]],
    requested: Provenance | Mapping[str, Any] | None,
) -> Provenance | None:
    resolved: Provenance | None = None
    if isinstance(requested, Provenance):
        resolved = requested
    elif isinstance(requested, Mapping):
        resolved = Provenance.model_validate(dict(requested))
    elif requested is not None:
        raise SleepConsolidationError("Field 'provenance' must be a Provenance object or mapping.")
    else:
        for rec in src_recs:
            raw_json = rec.get("provenance_json")
            if isinstance(raw_json, str) and raw_json.strip():
                resolved = Provenance.model_validate(json.loads(raw_json))
                break

    if rigor == RigorProfile.STRICT and zone == Zone.PROCEDURAL and resolved is None:
        raise RigorPolicyError(
            "Strict capsule sleep-consolidated procedural rule requires non-null provenance."
        )
    return resolved


class SleepConsolidationProtocol:
    """Host-driven two-phase slow-channel consolidation engine (zero built-in LLM API keys)."""

    def __init__(
        self,
        kernel: MemoryKernel,
        *,
        caller_guard: CallerGuard | None = None,
        require_caller: bool = True,
    ) -> None:
        self._kernel = kernel
        self._store = kernel.store
        self._require_caller = require_caller
        self._guard = caller_guard or kernel.caller_guard or CallerGuard()

    def _verify_caller(self, caller: VerifiedCaller | None) -> VerifiedCaller:
        if caller is None:
            raise CallerAuthError("VerifiedCaller is required for sleep consolidation operations.")
        return self._guard.assert_verified_caller(caller)

    def _active_capsule_map(self) -> dict[str, CapsuleMetadata]:
        return {
            cap.capsule_id: cap
            for cap in self._kernel.spaces.list_capsules(status=CapsuleStatus.ACTIVE)
        }

    def _consolidated_source_ids(self) -> set[str]:
        """Return target node IDs already referenced by active or pending-candidate DERIVED_FROM edges."""
        with self._store.repository.sqlite.connect() as conn:
            rows = conn.execute(
                "SELECT DISTINCT e.target_id "
                "FROM memory_edges e "
                "JOIN memory_nodes src ON src.id = e.source_id "
                "WHERE e.edge_type = 'DERIVED_FROM' "
                "AND src.effective_status IN ('active', 'candidate')"
            ).fetchall()
        return {str(r["target_id"]) for r in rows}

    def prepare(
        self,
        *,
        caller: VerifiedCaller,
        capsule_ids: Collection[str] | None = None,
        entity_ref: str | None = None,
        min_cluster_size: int = 1,
        max_clusters: int = 20,
        max_nodes_per_cluster: int = 20,
    ) -> SleepPrepareResult:
        """Strictly read-only scan returning unconsolidated ``(capsule_id, entity_ref)`` clusters."""
        verified = self._verify_caller(caller)
        if min_cluster_size < 1 or not (1 <= max_clusters <= 100) or not (1 <= max_nodes_per_cluster <= 100):
            raise SleepConsolidationError("Invalid cluster pagination bounds for sleep prepare.")

        req_caps = list(capsule_ids) if capsule_ids is not None else None
        assert_caller_scope_request(verified, capsule_ids=req_caps, include_frozen=False)
        allowed_caps = self._guard.effective_allowed_capsules(verified, req_caps)
        active_caps = self._active_capsule_map()
        max_priv_rank = privacy_rank(verified.profile.max_privacy_level)
        already_done = self._consolidated_source_ids()
        ent_filter = entity_ref.strip() if isinstance(entity_ref, str) and entity_ref.strip() else None

        with self._store.repository.sqlite.connect() as conn:
            rows = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM memory_nodes "
                    "WHERE effective_status = 'active' "
                    "AND privacy_level != 'vault_secret' "
                    "AND scope != 'core_self' "
                    "AND zone IN ('episodic', 'working') "
                    "ORDER BY capsule_id ASC, COALESCE(entity_ref, '') ASC, created_at ASC, id ASC"
                ).fetchall()
            ]

        grouped: dict[tuple[str, str | None], list[SleepSourceSummary]] = {}
        skipped_done = 0
        for r in rows:
            cid = str(r["capsule_id"])
            if cid not in active_caps:
                continue
            if allowed_caps is not None and cid not in allowed_caps:
                continue
            if privacy_rank(PrivacyLevel(str(r["privacy_level"]))) > max_priv_rank:
                continue
            r_ent = r.get("entity_ref")
            if ent_filter is not None and r_ent != ent_filter:
                continue
            nid = str(r["id"])
            if nid in already_done:
                skipped_done += 1
                continue
            grouped.setdefault((cid, r_ent), []).append(
                SleepSourceSummary(
                    node_id=nid,
                    capsule_id=cid,
                    zone=str(r["zone"]),
                    scope=str(r["scope"]),
                    entity_ref=r_ent,
                    title=str(r.get("title") or ""),
                    content=str(r.get("content") or ""),
                    privacy_level=str(r["privacy_level"]),
                    trust_tier=str(r["trust_tier"]),
                    ltp_count=int(r.get("ltp_count") or 0),
                    created_at=str(r.get("created_at") or ""),
                    has_provenance=bool(r.get("provenance_json")),
                )
            )

        clusters: list[SleepCluster] = []
        total_nodes = 0
        for (cid, ent_key), items in grouped.items():
            if len(items) < min_cluster_size:
                continue
            sliced = tuple(items[:max_nodes_per_cluster])
            rigor = active_caps[cid].rigor_profile
            clusters.append(
                SleepCluster(
                    cluster_id=f"{cid}::{ent_key or '_capsule'}",
                    capsule_id=cid,
                    rigor_profile=rigor.value,
                    entity_ref=ent_key,
                    source_node_ids=tuple(s.node_id for s in sliced),
                    sources=sliced,
                    recommended_zones=(Zone.SUMMARY.value, Zone.PROCEDURAL.value),
                    strict_candidate_required=(rigor == RigorProfile.STRICT),
                    procedural_candidate_required=(rigor in (RigorProfile.STRICT, RigorProfile.BALANCED)),
                )
            )
            total_nodes += len(sliced)
            if len(clusters) >= max_clusters:
                break

        return SleepPrepareResult(
            clusters=tuple(clusters),
            total_unconsolidated_nodes=total_nodes,
            skipped_already_consolidated_count=skipped_done,
            read_only=True,
        )

    def _validate_and_load_sources(
        self,
        verified: VerifiedCaller,
        target_capsule_id: str,
        source_ids: Sequence[str],
    ) -> list[dict[str, Any]]:
        recs: list[dict[str, Any]] = []
        for sid in source_ids:
            rec = self._store.get_node_record(sid)
            if rec is None:
                raise NodeNotFoundError(f"Source node {sid!r} not found.")
            if (
                str(rec["privacy_level"]) == PrivacyLevel.VAULT_SECRET.value
                or str(rec["effective_status"]) == "locked_opaque"
            ):
                raise SecretExposureError("vault_secret nodes cannot be used as sleep consolidation sources.")
            if str(rec["effective_status"]) != "active":
                raise SleepConsolidationError(
                    f"Source node {sid!r} is not active (status={rec['effective_status']!r})."
                )
            src_cap = str(rec["capsule_id"])
            src_cap_meta = self._kernel.spaces.get_capsule(src_cap) if src_cap != SpaceScope.CORE_SELF.value else None
            src_cap_status = src_cap_meta.capsule_status if src_cap_meta is not None else CapsuleStatus.ACTIVE
            self._guard.assert_can_read(
                verified,
                capsule_id=src_cap,
                privacy_level=PrivacyLevel(str(rec["privacy_level"])),
                capsule_status=src_cap_status,
                include_frozen=False,
            )
            if src_cap != target_capsule_id:
                raise SleepConsolidationError(
                    f"Cross-capsule sleep source rejected: {sid!r} belongs to {src_cap!r}, not {target_capsule_id!r}."
                )
            recs.append(rec)
        return recs

    def _ensure_sleep_review_ticket(
        self,
        node: MemoryNode,
        *,
        rigor: RigorProfile,
        reason: str | None,
    ) -> str:
        for existing in self._kernel.review_inbox.list_pending():
            if existing.node_id == node.id:
                return existing.review_id
        review_id = f"rev_{generate_ulid()}"
        item = ReviewItem(
            review_id=review_id,
            node_id=node.id,
            existing_active_node_id=None,
            capsule_id=node.capsule_id,
            scope=node.scope.value,
            entity_ref=node.entity_ref,
            slot_key=node.slot_key,
            reason=reason or f"sleep_consolidation_{rigor.value}_{node.zone.value}_candidate",
            created_at=_utc_now_z(),
            file_relpath=f"review_inbox/{review_id}.yaml",
        )
        self._kernel.review_inbox.write(item)
        return review_id

    def _build_sleep_node(
        self,
        proposal: SleepProposal,
        *,
        capsule: CapsuleMetadata,
        target_zone: Zone,
        eff_scope: SpaceScope,
        eff_entity: str | None,
        eff_privacy: PrivacyLevel,
        eff_provenance: Provenance | None,
        source_ids: tuple[str, ...],
        src_recs: Sequence[Mapping[str, Any]],
    ) -> tuple[MemoryNode, str | None]:
        force_candidate = (
            capsule.rigor_profile == RigorProfile.STRICT
            or (capsule.rigor_profile == RigorProfile.BALANCED and target_zone == Zone.PROCEDURAL)
        )
        bscope = (
            proposal.binding_scope
            if isinstance(proposal.binding_scope, BindingScope)
            else BindingScope(str(proposal.binding_scope).strip())
        )
        idem_key = (
            proposal.idempotency_key.strip()
            if isinstance(proposal.idempotency_key, str) and proposal.idempotency_key.strip()
            else None
        )
        node_id = (
            proposal.node_id.strip()
            if isinstance(proposal.node_id, str) and proposal.node_id.strip()
            else (_deterministic_ulid_from_key(idem_key) if idem_key is not None else generate_ulid())
        )
        created_at = (
            proposal.created_at.strip()
            if isinstance(proposal.created_at, str) and proposal.created_at.strip()
            else (_deterministic_ts_after_sources(src_recs) if idem_key is not None else _utc_now_z())
        )
        relations = [
            RelationRef(type=RelationType.DERIVED_FROM, target_id=sid, weight=1.0)
            for sid in source_ids
        ]
        node = MemoryNode(
            id=node_id,
            capsule_id=capsule.capsule_id,
            zone=target_zone,
            scope=eff_scope,
            entity_ref=eff_entity,
            title=proposal.title,
            content=proposal.content,
            binding_scope=bscope,
            slot_key=proposal.slot_key,
            context_id=proposal.context_id,
            initial_status=InitialStatus.CANDIDATE if force_candidate else InitialStatus.ACTIVE,
            relations=relations,
            immune=True,
            trust_tier=TrustTier.INFERRED,
            provenance=eff_provenance,
            created_at=created_at,
            privacy_level=eff_privacy,
        )
        return node, idem_key

    def commit(
        self,
        proposal: SleepProposal,
        *,
        caller: VerifiedCaller,
    ) -> SleepCommitResult:
        """Persist a host-distilled ``summary`` / ``procedural`` node with 100% ``DERIVED_FROM`` edges."""
        verified = self._verify_caller(caller)
        if not verified.profile.allow_write:
            raise CallerPermissionError(
                f"Caller {verified.profile.profile_id!r} lacks write privilege for sleep commit."
            )

        target_cap_id = proposal.capsule_id.strip() if isinstance(proposal.capsule_id, str) else ""
        if not target_cap_id:
            raise SleepConsolidationError("Field 'capsule_id' must be a non-empty string.")
        if target_cap_id == SpaceScope.CORE_SELF.value:
            raise CoreSelfPromotionError(
                "Sleep consolidation cannot write directly into Core Self; use Career Distiller for promotion."
            )

        target_zone = _parse_target_zone(proposal.zone)
        source_ids = _dedupe_source_ids(proposal.source_node_ids)

        capsule = self._kernel.spaces.get_capsule(target_cap_id)
        if capsule is None:
            raise CapsuleNotFoundError(f"Capsule {target_cap_id!r} is not registered.")
        validate_capsule_writable(capsule)

        src_recs = self._validate_and_load_sources(verified, target_cap_id, source_ids)
        eff_scope, eff_entity = _resolve_scope_and_entity(
            capsule.rigor_profile, src_recs, proposal.entity_ref
        )
        eff_privacy = _resolve_privacy_level(src_recs, proposal.privacy_level)
        self._guard.assert_can_write(verified, capsule_id=target_cap_id, privacy_level=eff_privacy)
        eff_provenance = _resolve_provenance(
            capsule.rigor_profile, target_zone, src_recs, proposal.provenance
        )
        node, idem_key = self._build_sleep_node(
            proposal,
            capsule=capsule,
            target_zone=target_zone,
            eff_scope=eff_scope,
            eff_entity=eff_entity,
            eff_privacy=eff_privacy,
            eff_provenance=eff_provenance,
            source_ids=source_ids,
            src_recs=src_recs,
        )

        retain_res = self._kernel.retain(
            node,
            source=WriteSource.SLEEP_CONSOLIDATION,
            human_confirmed=False,
            reason=proposal.reason,
            idempotency_key=idem_key,
            caller=verified,
        )

        review_id: str | None = retain_res.review_item.review_id if retain_res.review_item else None
        if retain_res.node.initial_status == InitialStatus.CANDIDATE and review_id is None:
            review_id = self._ensure_sleep_review_ticket(
                retain_res.node, rigor=capsule.rigor_profile, reason=proposal.reason
            )

        persisted = self._store.get_node_record(retain_res.node.id)
        eff_status = str(persisted["effective_status"]) if persisted else retain_res.node.initial_status.value
        ever_act = int(persisted["ever_activated"]) if persisted else (1 if eff_status == "active" else 0)
        persisted_trust = str(persisted["trust_tier"]) if persisted else retain_res.node.trust_tier.value
        badge = INFERRED_BADGE if persisted_trust == TrustTier.INFERRED.value else retain_res.required_badge

        return SleepCommitResult(
            node_id=retain_res.node.id,
            capsule_id=retain_res.node.capsule_id,
            rigor_profile=capsule.rigor_profile.value,
            zone=retain_res.node.zone.value,
            scope=retain_res.node.scope.value,
            entity_ref=retain_res.node.entity_ref,
            initial_status=retain_res.node.initial_status.value,
            effective_status=eff_status,
            ever_activated=ever_act,
            trust_tier=persisted_trust,
            required_badge=badge,
            derived_from_ids=source_ids,
            review_id=review_id,
            idempotent_replay=retain_res.write_result.idempotent_replay,
            file_relpath=retain_res.write_result.relpath,
            file_sha256=retain_res.write_result.sha256,
        )


__all__ = [
    "SleepCluster",
    "SleepCommitResult",
    "SleepConsolidationError",
    "SleepConsolidationProtocol",
    "SleepPrepareResult",
    "SleepProposal",
    "SleepSourceSummary",
]
