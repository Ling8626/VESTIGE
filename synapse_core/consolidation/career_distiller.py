"""Host-driven Career Distiller & Anti-Generalization Guardrails for Synapse-Core v2.1.2 (Task 6.2).

Implements ``DEVELOPMENT_ROADMAP.md`` Task 6.2 and ``docs/ARCHITECTURE_v2.1.md`` (§2.1 D-2,
§2.4 Table B, §4.4):
- Zero built-in LLM API Keys and zero external network/LLM SDK imports.
- Pre-freeze cross-career distillation workflow:
  1. ``begin_distillation()`` / ``cancel_distillation()``: transitions target capsule into
     read-only ``distilling`` preparation state under ``CallerGuard``.
  2. ``prepare()``: strictly CallerGuard-filtered scan of abstract ``entity_ref == None``
     candidates in the target capsule, counting cross-capsule corroboration across other
     authorized capsules (prioritizing ``corroborating_capsule_count >= 2``) while excluding
     entity-bound records, numeric domain details, and ``vault_secret`` stubs.
  3. ``nominate_core_self()``: enforces 100% hard anti-generalization guardrails blocking
     any entity-bound proposal/source (``entity_ref != null``), explicit ``<type>:<slug>``
     references, prices/currencies, tax/percentage parameters, product model codes, and
     concrete payment/lead-time numeric parameters; permits ONLY pure abstract methodologies
     to enter ``Core Self`` as ``candidate`` with 100% ``DERIVED_FROM`` edges persisted in
     authoritative ``.md`` YAML ``relations[]``, corroboration counts, and ``review_inbox/``
     routing (never active until human ``APPROVE``).
  4. ``approve_nomination()``: human-only promotion of ``Core Self`` candidate to
     ``(active, verified)``.
  5. ``finalize_freeze()``: D-2 in-place logical archival updating ``capsules/<id>/capsule.yaml``
     to ``frozen`` with non-null ``frozen_at`` while leaving all original ``.md`` paths and
     SHA-256 untouched and keeping legacy ``frozen_capsules/`` 100% empty.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from synapse_core.config import LEGACY_FROZEN_DIR_NAME
from synapse_core.kernel.conflict import AdjudicationResult, ReviewDecision
from synapse_core.kernel.memory_kernel import MemoryKernel
from synapse_core.kernel.models import (
    BindingScope,
    CapsuleMetadata,
    CapsuleStatus,
    InitialStatus,
    MemoryNode,
    PrivacyLevel,
    RelationRef,
    RelationType,
    SecretExposureError,
    SpaceScope,
    TrustTier,
    Zone,
    generate_ulid,
)
from synapse_core.kernel.rigor import WriteSource
from synapse_core.kernel.security import (
    CallerAuthError,
    CallerGuard,
    CallerPermissionError,
    CredentialFirewallError,
    VerifiedCaller,
    privacy_rank,
    scan_for_credentials,
)
from synapse_core.kernel.spaces import (
    CapsuleNotFoundError,
    CapsuleReadOnlyError,
    CoreSelfPromotionError,
)
from synapse_core.storage.repository import NodeNotFoundError

_CROCKFORD_B32 = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
_CAREER_IDEM_EPOCH_MS = 1_797_000_000_000
_ELIGIBLE_SOURCE_ZONES: frozenset[str] = frozenset(
    {Zone.SUMMARY.value, Zone.PROCEDURAL.value, Zone.PREFERENCE.value, Zone.FACTUAL.value}
)
_CORE_SELF_NOMINATION_ZONES: frozenset[Zone] = frozenset(
    {Zone.PREFERENCE, Zone.PROCEDURAL, Zone.SUMMARY, Zone.FACTUAL}
)

# Anti-Generalization hard-blocking patterns (ARCHITECTURE §4.4 & Task 6.2)
_ENTITY_REF_TEXT_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:org|proj|project|client|customer|vendor|supplier|person|"
    r"account|company|entity|team|sku|order|contract):[a-z0-9][a-z0-9._-]{0,63}(?![A-Za-z0-9._-])",
    re.IGNORECASE,
)
_CURRENCY_PRICE_RE = re.compile(
    r"(?:[$¥€£]\s*\d+(?:[.,]\d+)?|"
    r"\b(?:USD|EUR|CNY|RMB|GBP|JPY|HKD)\s*\d+(?:[.,]\d+)?\b|"
    r"\b\d+(?:[.,]\d+)?\s*(?:USD|EUR|CNY|RMB|GBP|JPY|HKD)\b|"
    r"\d+(?:[.,]\d+)?\s*(?:美元|美金|人民币|欧元|英镑|万元|元/件|元/吨|元))",
    re.IGNORECASE,
)
_PERCENT_TAX_RE = re.compile(
    r"(?:\d+(?:\.\d+)?\s*(?:%|％|个百分点)|"
    r"(?:税率|增值税|关税|毛利率|折扣|佣金|配比|占比)\s*[:：=]?\s*\d+(?:\.\d+)?)",
    re.IGNORECASE,
)
_MODEL_CODE_RE = re.compile(
    r"(?:(?<![A-Za-z0-9])(?=[A-Za-z0-9_-]*[A-Za-z])(?=[A-Za-z0-9_-]*\d)[A-Za-z0-9]+(?:[-_][A-Za-z0-9]+)+(?![A-Za-z0-9])|"
    r"(?<![A-Za-z0-9])\d+\s*[xX×*]\s*\d+[A-Za-z]*(?![A-Za-z0-9])|"
    r"(?<![A-Za-z0-9])(?:v\d+\.\d+(?:\.\d+)?|\d+(?:\.\d+)?\s*(?:mm|cm|km|kg|mg|ml|ghz|mhz|gb|tb|mb|kw|ma|ohm))(?![A-Za-z0-9]))",
    re.IGNORECASE,
)
_TERM_LEADTIME_RE = re.compile(
    r"(?:\b(?:NET|T\+|L/C|D/P|D/A)\s*[-]?\s*\d+\b|"
    r"(?:账期|交期|交付周期|付款周期|清关|提前|有效期|质保|SLA|lead\s*time|payment\s*term|delivery)"
    r"\s*[:：=]?\s*(?:为|在|内|前)?\s*\d+\s*(?:天|日|工作日|小时|周|个月|days?|hours?|weeks?|months?)|"
    r"\d+\s*(?:天|日|工作日|小时)(?:账期|交期|交付|清关|付款|回款|内完成))",
    re.IGNORECASE,
)
_CJK_RUN_RE = re.compile(r"[\u4e00-\u9fff]{2,}")
_ASCII_WORD_RE = re.compile(r"[a-z]{3,}")


class CareerDistillationError(ValueError):
    """Raised when a career distillation prepare/nominate/freeze request is invalid."""


class AntiGeneralizationError(CareerDistillationError):
    """Raised when concrete entity details or domain numeric parameters attempt Core Self entry."""

    def __init__(self, message: str, *, reasons: Sequence[str]) -> None:
        super().__init__(message)
        self.reasons: tuple[str, ...] = tuple(sorted(set(reasons)))


@dataclass(frozen=True, slots=True)
class CareerDistillCandidate:
    """Eligible abstract methodology candidate discovered during pre-freeze preparation."""

    node_id: str
    capsule_id: str
    zone: str
    title: str
    content: str
    privacy_level: str
    trust_tier: str
    corroborating_capsule_count: int
    corroborating_capsules: tuple[str, ...]
    corroborating_node_ids: tuple[str, ...]
    cross_capsule_priority: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "node_id": self.node_id,
            "capsule_id": self.capsule_id,
            "zone": self.zone,
            "title": self.title,
            "content": self.content,
            "privacy_level": self.privacy_level,
            "trust_tier": self.trust_tier,
            "corroborating_capsule_count": self.corroborating_capsule_count,
            "corroborating_capsules": list(self.corroborating_capsules),
            "corroborating_node_ids": list(self.corroborating_node_ids),
            "cross_capsule_priority": self.cross_capsule_priority,
        }


@dataclass(frozen=True, slots=True)
class CareerDistillPrepareResult:
    """Summary returned by ``CareerDistiller.prepare()``."""

    target_capsule_id: str
    capsule_status: str
    eligible_candidates: tuple[CareerDistillCandidate, ...]
    blocked_entity_bound_count: int
    blocked_numeric_detail_count: int
    read_only: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "target_capsule_id": self.target_capsule_id,
            "capsule_status": self.capsule_status,
            "read_only": self.read_only,
            "eligible_count": len(self.eligible_candidates),
            "blocked_entity_bound_count": self.blocked_entity_bound_count,
            "blocked_numeric_detail_count": self.blocked_numeric_detail_count,
            "eligible_candidates": [c.to_dict() for c in self.eligible_candidates],
        }


@dataclass(frozen=True, slots=True)
class CoreSelfNominationProposal:
    """Host-distilled cross-domain abstract methodology nominated to ``Core Self``."""

    target_capsule_id: str
    zone: Zone | str
    title: str
    content: str
    source_node_ids: Sequence[str]
    entity_ref: str | None = None
    binding_scope: BindingScope | str = BindingScope.STANDALONE
    slot_key: str | None = None
    context_id: str | None = None
    privacy_level: PrivacyLevel | str | None = None
    trust_tier: TrustTier | str = TrustTier.INFERRED
    reason: str | None = None
    idempotency_key: str | None = None
    node_id: str | None = None
    created_at: str | None = None


@dataclass(frozen=True, slots=True)
class CareerNominationResult:
    """Outcome of nominating an abstract methodology as a ``Core Self`` candidate."""

    node_id: str
    capsule_id: str
    scope: str
    zone: str
    initial_status: str
    effective_status: str
    ever_activated: int
    trust_tier: str
    corroborating_capsule_count: int
    corroborating_capsules: tuple[str, ...]
    derived_from_ids: tuple[str, ...]
    review_id: str | None
    idempotent_replay: bool
    file_relpath: str
    file_sha256: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "node_id": self.node_id,
            "capsule_id": self.capsule_id,
            "scope": self.scope,
            "zone": self.zone,
            "initial_status": self.initial_status,
            "effective_status": self.effective_status,
            "ever_activated": self.ever_activated,
            "trust_tier": self.trust_tier,
            "corroborating_capsule_count": self.corroborating_capsule_count,
            "corroborating_capsules": list(self.corroborating_capsules),
            "derived_from_ids": list(self.derived_from_ids),
            "review_id": self.review_id,
            "idempotent_replay": self.idempotent_replay,
            "file_relpath": self.file_relpath,
            "file_sha256": self.file_sha256,
        }


@dataclass(frozen=True, slots=True)
class CareerFreezeResult:
    """Outcome of D-2 in-place logical archival of a distilled capsule."""

    capsule_id: str
    capsule_status: str
    frozen_at: str | None
    capsule_yaml_relpath: str
    legacy_frozen_dir_empty: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "capsule_id": self.capsule_id,
            "capsule_status": self.capsule_status,
            "frozen_at": self.frozen_at,
            "capsule_yaml_relpath": self.capsule_yaml_relpath,
            "legacy_frozen_dir_empty": self.legacy_frozen_dir_empty,
        }


def _utc_now_z() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _deterministic_ulid_from_key(idempotency_key: str) -> str:
    digest = hashlib.sha256(f"synapse-career-v2.1.2:{idempotency_key}".encode("utf-8")).digest()
    ts_ms = _CAREER_IDEM_EPOCH_MS + int.from_bytes(digest[:2], "big")
    rand_int = int.from_bytes(digest[2:12], "big")
    value = (ts_ms << 80) | rand_int
    chars = ["0"] * 26
    for idx in range(25, -1, -1):
        chars[idx] = _CROCKFORD_B32[value & 0x1F]
        value >>= 5
    return "".join(chars)


def _deterministic_ts_after_sources(src_recs: Sequence[Mapping[str, Any]]) -> str:
    latest = datetime(2026, 12, 1, 0, 0, 0, tzinfo=timezone.utc)
    for rec in src_recs:
        raw = rec.get("created_at")
        if isinstance(raw, str) and raw.strip():
            dt = datetime.fromisoformat(raw.strip().replace("Z", "+00:00")).astimezone(timezone.utc)
            if dt > latest:
                latest = dt
    return (latest + timedelta(seconds=1)).strftime("%Y-%m-%dT%H:%M:%SZ")


def detect_anti_generalization_violations(title: str, content: str) -> tuple[str, ...]:
    """Scan ``title`` and ``content`` for concrete entity identifiers or domain numeric parameters."""
    text = f"{title}\n{content}"
    reasons: list[str] = []
    if _ENTITY_REF_TEXT_RE.search(text):
        reasons.append("explicit_entity_ref_in_text")
    if _CURRENCY_PRICE_RE.search(text):
        reasons.append("currency_or_price_parameter")
    if _PERCENT_TAX_RE.search(text):
        reasons.append("percentage_or_tax_parameter")
    if _MODEL_CODE_RE.search(text):
        reasons.append("product_model_code")
    if _TERM_LEADTIME_RE.search(text):
        reasons.append("term_or_leadtime_parameter")
    return tuple(reasons)


def _extract_concept_tokens(text: str) -> set[str]:
    """Extract deterministic CJK 2-grams and lowercase ASCII keywords for corroboration matching."""
    tokens: set[str] = set()
    for run in _CJK_RUN_RE.findall(text):
        for idx in range(len(run) - 1):
            tokens.add(run[idx : idx + 2])
    for word in _ASCII_WORD_RE.findall(text.lower()):
        tokens.add(word)
    return tokens


def _nodes_corroborate(row_a: Mapping[str, Any], tok_a: set[str], row_b: Mapping[str, Any], tok_b: set[str]) -> bool:
    slot_a, slot_b = row_a.get("slot_key"), row_b.get("slot_key")
    if slot_a and slot_b and str(slot_a) == str(slot_b):
        return True
    if not tok_a or not tok_b:
        return False
    shared = len(tok_a & tok_b)
    if shared < 3:
        return False
    min_size = min(len(tok_a), len(tok_b))
    return (shared / max(1, min_size)) >= 0.25


def _dedupe_source_ids(raw_ids: Sequence[str]) -> tuple[str, ...]:
    if isinstance(raw_ids, (str, bytes)) or not isinstance(raw_ids, Sequence):
        raise CareerDistillationError("source_node_ids must be a non-empty sequence of node IDs.")
    seen: set[str] = set()
    ordered: list[str] = []
    for item in raw_ids:
        if not isinstance(item, str) or not item.strip():
            raise CareerDistillationError("Every item in source_node_ids must be a non-empty string.")
        sid = item.strip()
        if sid not in seen:
            seen.add(sid)
            ordered.append(sid)
    if not ordered:
        raise CareerDistillationError("source_node_ids cannot be empty; DERIVED_FROM provenance is mandatory.")
    return tuple(ordered)


class CareerDistiller:
    """Host-driven pre-freeze cross-career distiller with 100% anti-generalization guardrails."""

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
            raise CallerAuthError("VerifiedCaller is required for CareerDistiller operations.")
        return self._guard.assert_verified_caller(caller)

    def _require_capsule_write_acl(self, verified: VerifiedCaller, capsule_id: str) -> str:
        cid = capsule_id.strip() if isinstance(capsule_id, str) else ""
        if not cid or cid == SpaceScope.CORE_SELF.value:
            raise CareerDistillationError("Target capsule_id must be a non-empty non-Core-Self capsule.")
        self._guard.assert_can_write(verified, capsule_id=cid, privacy_level=PrivacyLevel.PUBLIC)
        return cid

    def begin_distillation(
        self,
        capsule_id: str,
        *,
        caller: VerifiedCaller,
        idempotency_key: str | None = None,
    ) -> CapsuleMetadata:
        """Lock ``capsule_id`` into read-only ``distilling`` state before elevation/archival."""
        verified = self._verify_caller(caller)
        cid = self._require_capsule_write_acl(verified, capsule_id)
        return self._kernel.spaces.begin_distillation(cid, idempotency_key=idempotency_key)

    def cancel_distillation(
        self,
        capsule_id: str,
        *,
        caller: VerifiedCaller,
        idempotency_key: str | None = None,
    ) -> CapsuleMetadata:
        """Cancel ``distilling`` preparation and return ``capsule_id`` safely to ``active``."""
        verified = self._verify_caller(caller)
        cid = self._require_capsule_write_acl(verified, capsule_id)
        return self._kernel.spaces.cancel_distillation(cid, idempotency_key=idempotency_key)

    def _load_authorized_abstract_pool(
        self, verified: VerifiedCaller, *, include_other_capsules: bool, target_capsule_id: str
    ) -> list[dict[str, Any]]:
        allowed_caps = self._guard.effective_allowed_capsules(verified)
        max_priv_rank = privacy_rank(verified.profile.max_privacy_level)
        readable_caps = {
            c.capsule_id
            for c in self._kernel.spaces.list_capsules()
            if c.capsule_status in (CapsuleStatus.ACTIVE, CapsuleStatus.DISTILLING)
            and (allowed_caps is None or c.capsule_id in allowed_caps)
            and (include_other_capsules or c.capsule_id == target_capsule_id)
        }
        if not readable_caps:
            return []
        placeholders = ", ".join("?" for _ in readable_caps)
        with self._store.repository.sqlite.connect() as conn:
            rows = [
                dict(r)
                for r in conn.execute(
                    f"SELECT * FROM memory_nodes WHERE capsule_id IN ({placeholders}) "
                    "AND effective_status = 'active' AND privacy_level != 'vault_secret' "
                    "AND scope != 'core_self' ORDER BY created_at ASC, id ASC",
                    sorted(readable_caps),
                ).fetchall()
            ]
        return [
            r for r in rows if privacy_rank(PrivacyLevel(str(r["privacy_level"]))) <= max_priv_rank
        ]

    def prepare(
        self,
        target_capsule_id: str,
        *,
        caller: VerifiedCaller,
        begin_distillation: bool = False,
        include_other_capsules: bool = True,
        max_candidates: int = 50,
    ) -> CareerDistillPrepareResult:
        """Scan eligible abstract methodologies in ``target_capsule_id`` with cross-capsule counts."""
        verified = self._verify_caller(caller)
        cid = target_capsule_id.strip() if isinstance(target_capsule_id, str) else ""
        if not cid or cid == SpaceScope.CORE_SELF.value:
            raise CareerDistillationError("target_capsule_id must be a valid non-Core-Self capsule.")
        if not (1 <= max_candidates <= 200):
            raise CareerDistillationError("max_candidates must be in [1, 200].")

        cap = self._kernel.spaces.get_capsule(cid)
        if cap is None:
            raise CapsuleNotFoundError(f"Capsule {cid!r} is not registered.")
        if cap.capsule_status == CapsuleStatus.FROZEN:
            raise CapsuleReadOnlyError(f"Capsule {cid!r} is already frozen.")
        self._guard.assert_can_read(
            verified,
            capsule_id=cid,
            privacy_level=PrivacyLevel.PUBLIC,
            capsule_status=cap.capsule_status,
            include_frozen=False,
        )
        if begin_distillation and cap.capsule_status == CapsuleStatus.ACTIVE:
            cap = self.begin_distillation(cid, caller=verified)

        pool = self._load_authorized_abstract_pool(
            verified, include_other_capsules=include_other_capsules, target_capsule_id=cid
        )
        blocked_entity = 0
        blocked_numeric = 0
        target_eligible: list[tuple[dict[str, Any], set[str]]] = []
        other_eligible: list[tuple[dict[str, Any], set[str]]] = []

        for r in pool:
            is_target = str(r["capsule_id"]) == cid
            if r.get("entity_ref") is not None or str(r["scope"]) == SpaceScope.ENTITY_SANDBOX.value:
                if is_target:
                    blocked_entity += 1
                continue
            if str(r["zone"]) not in _ELIGIBLE_SOURCE_ZONES:
                continue
            title, content = str(r.get("title") or ""), str(r.get("content") or "")
            if detect_anti_generalization_violations(title, content):
                if is_target:
                    blocked_numeric += 1
                continue
            toks = _extract_concept_tokens(f"{title} {content}")
            if is_target:
                target_eligible.append((r, toks))
            else:
                other_eligible.append((r, toks))

        candidates: list[CareerDistillCandidate] = []
        for row, toks in target_eligible:
            corr_caps: set[str] = {cid}
            corr_nids: list[str] = [str(row["id"])]
            for o_row, o_toks in other_eligible:
                if _nodes_corroborate(row, toks, o_row, o_toks):
                    corr_caps.add(str(o_row["capsule_id"]))
                    corr_nids.append(str(o_row["id"]))
            sorted_caps = tuple(sorted(corr_caps))
            candidates.append(
                CareerDistillCandidate(
                    node_id=str(row["id"]),
                    capsule_id=cid,
                    zone=str(row["zone"]),
                    title=str(row.get("title") or ""),
                    content=str(row.get("content") or ""),
                    privacy_level=str(row["privacy_level"]),
                    trust_tier=str(row["trust_tier"]),
                    corroborating_capsule_count=len(sorted_caps),
                    corroborating_capsules=sorted_caps,
                    corroborating_node_ids=tuple(corr_nids),
                    cross_capsule_priority=(len(sorted_caps) >= 2),
                )
            )

        candidates.sort(key=lambda c: (-c.corroborating_capsule_count, c.node_id))
        return CareerDistillPrepareResult(
            target_capsule_id=cid,
            capsule_status=cap.capsule_status.value,
            eligible_candidates=tuple(candidates[:max_candidates]),
            blocked_entity_bound_count=blocked_entity,
            blocked_numeric_detail_count=blocked_numeric,
            read_only=(not begin_distillation),
        )

    def _validate_nomination_sources(
        self,
        verified: VerifiedCaller,
        target_capsule_id: str,
        source_ids: Sequence[str],
    ) -> list[dict[str, Any]]:
        recs: list[dict[str, Any]] = []
        saw_target_cap = False
        for sid in source_ids:
            rec = self._store.get_node_record(sid)
            if rec is None:
                raise NodeNotFoundError(f"Source node {sid!r} not found.")
            if (
                str(rec["privacy_level"]) == PrivacyLevel.VAULT_SECRET.value
                or str(rec["effective_status"]) == "locked_opaque"
            ):
                raise SecretExposureError("vault_secret nodes cannot be distilled into Core Self.")
            if str(rec["effective_status"]) != "active":
                raise CareerDistillationError(f"Source node {sid!r} is not active.")
            src_cap = str(rec["capsule_id"])
            if src_cap == SpaceScope.CORE_SELF.value:
                raise CareerDistillationError("Source nodes must belong to career capsules, not core_self.")
            src_meta = self._kernel.spaces.get_capsule(src_cap)
            src_status = src_meta.capsule_status if src_meta is not None else CapsuleStatus.ACTIVE
            self._guard.assert_can_read(
                verified,
                capsule_id=src_cap,
                privacy_level=PrivacyLevel(str(rec["privacy_level"])),
                capsule_status=src_status,
                include_frozen=False,
            )
            if rec.get("entity_ref") is not None or str(rec["scope"]) == SpaceScope.ENTITY_SANDBOX.value:
                raise AntiGeneralizationError(
                    f"Blocked Core Self nomination: source node {sid!r} is bound to concrete entity {rec.get('entity_ref')!r}.",
                    reasons=("entity_bound_source",),
                )
            if src_cap == target_capsule_id:
                saw_target_cap = True
            recs.append(rec)

        if not saw_target_cap:
            raise CareerDistillationError(
                f"At least one source node must originate from target_capsule_id={target_capsule_id!r}."
            )
        return recs

    def _resolve_nomination_privacy(
        self,
        verified: VerifiedCaller,
        src_recs: Sequence[Mapping[str, Any]],
        requested: PrivacyLevel | str | None,
    ) -> PrivacyLevel:
        max_src_priv = max((PrivacyLevel(str(r["privacy_level"])) for r in src_recs), key=privacy_rank)
        if requested is None:
            eff_priv = max_src_priv
        else:
            eff_priv = (
                requested
                if isinstance(requested, PrivacyLevel)
                else PrivacyLevel(str(requested).strip())
            )
            if eff_priv == PrivacyLevel.VAULT_SECRET:
                raise SecretExposureError("Core Self nomination forbids vault_secret.")
            if privacy_rank(eff_priv) < privacy_rank(max_src_priv):
                raise CareerDistillationError(
                    f"Privacy downgrade forbidden: sources require at least {max_src_priv.value!r}."
                )
        self._guard.assert_can_write(verified, capsule_id=SpaceScope.CORE_SELF.value, privacy_level=eff_priv)
        return eff_priv

    def _build_core_self_node(
        self,
        proposal: CoreSelfNominationProposal,
        *,
        target_cap_id: str,
        zone: Zone,
        bscope: BindingScope,
        eff_priv: PrivacyLevel,
        source_ids: tuple[str, ...],
        src_recs: Sequence[Mapping[str, Any]],
    ) -> tuple[MemoryNode, tuple[str, ...], str | None]:
        req_tier = (
            proposal.trust_tier
            if isinstance(proposal.trust_tier, TrustTier)
            else TrustTier(str(proposal.trust_tier).strip())
        )
        eff_tier = req_tier if req_tier in (TrustTier.OBSERVED, TrustTier.INFERRED) else TrustTier.INFERRED
        corr_caps = tuple(sorted({str(r["capsule_id"]) for r in src_recs}))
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
        node = MemoryNode(
            id=node_id,
            capsule_id=SpaceScope.CORE_SELF.value,
            zone=zone,
            scope=SpaceScope.CORE_SELF,
            entity_ref=None,
            title=proposal.title,
            content=proposal.content,
            binding_scope=bscope,
            slot_key=proposal.slot_key,
            context_id=None,
            initial_status=InitialStatus.CANDIDATE,
            relations=[
                RelationRef(type=RelationType.DERIVED_FROM, target_id=sid, weight=1.0)
                for sid in source_ids
            ],
            immune=True,
            trust_tier=eff_tier,
            provenance=None,
            created_at=created_at,
            privacy_level=eff_priv,
            corroborating_capsule_count=len(corr_caps),
            corroborating_capsules=list(corr_caps),
            distilled_from_capsule=target_cap_id,
        )
        return node, corr_caps, idem_key

    def nominate_core_self(
        self,
        proposal: CoreSelfNominationProposal,
        *,
        caller: VerifiedCaller,
    ) -> CareerNominationResult:
        """Validate anti-generalization guardrails and nominate a ``Core Self`` ``candidate``."""
        verified = self._verify_caller(caller)
        if not verified.profile.allow_write:
            raise CallerPermissionError(
                f"Caller {verified.profile.profile_id!r} lacks write privilege for Core Self nomination."
            )

        target_cap_id = proposal.target_capsule_id.strip() if isinstance(proposal.target_capsule_id, str) else ""
        if not target_cap_id or target_cap_id == SpaceScope.CORE_SELF.value:
            raise CareerDistillationError("target_capsule_id must be a valid non-Core-Self capsule.")
        cap = self._kernel.spaces.get_capsule(target_cap_id)
        if cap is None:
            raise CapsuleNotFoundError(f"Capsule {target_cap_id!r} is not registered.")
        if cap.capsule_status == CapsuleStatus.FROZEN:
            raise CapsuleReadOnlyError(f"Capsule {target_cap_id!r} is already frozen.")

        bscope = (
            proposal.binding_scope
            if isinstance(proposal.binding_scope, BindingScope)
            else BindingScope(str(proposal.binding_scope).strip())
        )
        if bscope == BindingScope.CONTEXT_OVERRIDE:
            raise CoreSelfPromotionError("Core Self forbids binding_scope='context_override'.")

        zone = proposal.zone if isinstance(proposal.zone, Zone) else Zone(str(proposal.zone).strip())
        if zone not in _CORE_SELF_NOMINATION_ZONES:
            raise CareerDistillationError(
                f"Core Self nomination does not permit transient zone {zone.value!r}."
            )

        cred_rules = tuple(
            sorted(set(scan_for_credentials(proposal.title)) | set(scan_for_credentials(proposal.content)))
        )
        if cred_rules:
            raise CredentialFirewallError(
                f"Credential Firewall blocked Core Self nomination (matched rules={list(cred_rules)}).",
                matched_rules=cred_rules,
            )

        if proposal.entity_ref is not None and str(proposal.entity_ref).strip():
            raise AntiGeneralizationError(
                "Blocked Core Self nomination: Core Self proposals must have entity_ref=None.",
                reasons=("entity_bound_proposal",),
            )
        source_ids = _dedupe_source_ids(proposal.source_node_ids)
        src_recs = self._validate_nomination_sources(verified, target_cap_id, source_ids)

        text_violations = detect_anti_generalization_violations(proposal.title, proposal.content)
        if text_violations:
            raise AntiGeneralizationError(
                f"Blocked Core Self nomination due to domain/entity specifics: {list(text_violations)}.",
                reasons=text_violations,
            )

        eff_priv = self._resolve_nomination_privacy(verified, src_recs, proposal.privacy_level)
        node, corr_caps, idem_key = self._build_core_self_node(
            proposal,
            target_cap_id=target_cap_id,
            zone=zone,
            bscope=bscope,
            eff_priv=eff_priv,
            source_ids=source_ids,
            src_recs=src_recs,
        )
        review_reason = (
            proposal.reason
            or f"career_distiller_core_self_nomination [corroborating_capsules={len(corr_caps)}]"
        )
        retain_res = self._kernel.retain(
            node,
            source=WriteSource.SLEEP_CONSOLIDATION,
            human_confirmed=False,
            reason=review_reason,
            idempotency_key=idem_key,
            caller=verified,
        )

        persisted = self._store.get_node_record(retain_res.node.id)
        eff_status = str(persisted["effective_status"]) if persisted else InitialStatus.CANDIDATE.value
        ever_act = int(persisted["ever_activated"]) if persisted else 0
        persisted_trust = str(persisted["trust_tier"]) if persisted else node.trust_tier.value

        return CareerNominationResult(
            node_id=retain_res.node.id,
            capsule_id=SpaceScope.CORE_SELF.value,
            scope=SpaceScope.CORE_SELF.value,
            zone=retain_res.node.zone.value,
            initial_status=retain_res.node.initial_status.value,
            effective_status=eff_status,
            ever_activated=ever_act,
            trust_tier=persisted_trust,
            corroborating_capsule_count=len(corr_caps),
            corroborating_capsules=corr_caps,
            derived_from_ids=source_ids,
            review_id=retain_res.review_item.review_id if retain_res.review_item else None,
            idempotent_replay=retain_res.write_result.idempotent_replay,
            file_relpath=retain_res.write_result.relpath,
            file_sha256=retain_res.write_result.sha256,
        )

    def approve_nomination(
        self,
        review_id: str,
        *,
        caller: VerifiedCaller,
        reason: str | None = None,
        idempotency_key: str | None = None,
    ) -> AdjudicationResult:
        """Human-only approval promoting a ``Core Self`` candidate to ``(active, verified)``."""
        verified = self._verify_caller(caller)
        if not verified.profile.is_human or not verified.profile.allow_write:
            raise CallerPermissionError(
                f"Caller {verified.profile.profile_id!r} must be a human with write privilege to approve Core Self."
            )
        return self._kernel.adjudicate_review(
            review_id,
            decision=ReviewDecision.APPROVE_OVERRIDE,
            actor=verified.profile.profile_id,
            reason=reason,
            idempotency_key=idempotency_key,
            caller=verified,
        )

    def finalize_freeze(
        self,
        capsule_id: str,
        *,
        caller: VerifiedCaller,
        frozen_at: str | None = None,
        idempotency_key: str | None = None,
    ) -> CareerFreezeResult:
        """Complete D-2 in-place logical archival (``distilling -> frozen``) without moving files."""
        verified = self._verify_caller(caller)
        cid = self._require_capsule_write_acl(verified, capsule_id)
        frozen_meta = self._kernel.spaces.freeze_capsule(
            cid, frozen_at=frozen_at, idempotency_key=idempotency_key
        )
        legacy_dir = self._store.config.vault_root / LEGACY_FROZEN_DIR_NAME
        legacy_empty = (not legacy_dir.exists()) or (
            legacy_dir.is_dir() and not any(legacy_dir.iterdir())
        )
        return CareerFreezeResult(
            capsule_id=frozen_meta.capsule_id,
            capsule_status=frozen_meta.capsule_status.value,
            frozen_at=(
                frozen_meta.frozen_at.strftime("%Y-%m-%dT%H:%M:%SZ")
                if frozen_meta.frozen_at is not None
                else None
            ),
            capsule_yaml_relpath=f"capsules/{cid}/capsule.yaml",
            legacy_frozen_dir_empty=legacy_empty,
        )


__all__ = [
    "AntiGeneralizationError",
    "CareerDistillCandidate",
    "CareerDistillPrepareResult",
    "CareerDistillationError",
    "CareerDistiller",
    "CareerFreezeResult",
    "CareerNominationResult",
    "CoreSelfNominationProposal",
    "detect_anti_generalization_violations",
]
