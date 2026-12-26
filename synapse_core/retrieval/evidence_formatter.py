"""Stage 4 epistemic evidence formatter and ranker (Phase 4 / Task 4.2).

Implements ``docs/ARCHITECTURE_v2.1.md`` (§2.3, §4.3, §5.2):
- Filters scored candidates by ``s_hyb >= theta_hybrid`` AFTER scoring and BEFORE Top-K truncation.
- Resolves same-slot ``(capsule_id, entity_ref, slot_key)`` ``context_override`` precedence
  when ``query_context_id`` is active, pinning ``[ACTIVE_CONTEXT_OVERRIDE]`` at top and
  attaching its companion ``[ENTITY_DEFAULT]`` as ``folded_entity_default`` (zero duplication).
- Applies gentle anchor-clustered ``< trust_tie_band`` (0.05) trust tie-breaking
  (``verified > observed > inferred``) so high-relevance ``inferred`` is never crushed
  by low-relevance ``verified``.
- Guarantees mandatory epistemic badges on every returned hit.
"""

from __future__ import annotations

import math
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from synapse_core.kernel.models import BindingScope, CapsuleStatus
from synapse_core.kernel.spaces import FROZEN_HISTORICAL_TAG

ACTIVE_CONTEXT_OVERRIDE_BADGE = "[ACTIVE_CONTEXT_OVERRIDE]"
ENTITY_DEFAULT_BADGE = "[ENTITY_DEFAULT]"

TRUST_BADGES: dict[str, str] = {
    "verified": "[VERIFIED]",
    "observed": "[OBSERVED]",
    "inferred": "[INFERRED]",
}

_TRUST_RANK: dict[str, int] = {
    "verified": 3,
    "observed": 2,
    "inferred": 1,
}

SlotKey = tuple[str, str | None, str]


@dataclass(frozen=True, slots=True)
class EvidenceCandidate:
    """Fully scored Stage-3 candidate entering Stage-4 thresholding and presentation."""

    node_id: str
    capsule_id: str
    capsule_status: str
    scope: str
    entity_ref: str | None
    binding_scope: str
    slot_key: str | None
    context_id: str | None
    title: str
    content: str
    trust_tier: str
    s_lex: float
    s_vec: float
    s_rrf: float
    g_graph: float
    r_actr: float
    s_hyb: float


@dataclass(frozen=True, slots=True)
class FoldedDefaultReference:
    """Folded long-term ``entity_default`` reference attached to an active override hit."""

    node_id: str
    title: str
    content: str
    trust_tier: str
    badges: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class FormattedSearchHit:
    """Final Stage-4 hybrid search hit carrying full scores and mandatory cognitive badges."""

    node_id: str
    capsule_id: str
    capsule_status: str
    scope: str
    entity_ref: str | None
    binding_scope: str
    slot_key: str | None
    context_id: str | None
    title: str
    content: str
    trust_tier: str
    s_lex: float
    s_vec: float
    s_rrf: float
    g_graph: float
    r_actr: float
    s_hyb: float
    badges: tuple[str, ...]
    folded_entity_default: FoldedDefaultReference | None = None


def _slot_key_of(capsule_id: str, entity_ref: str | None, slot_key: str | None) -> SlotKey | None:
    if not slot_key:
        return None
    return (capsule_id, entity_ref, slot_key)


def _build_badges(
    trust_tier: str,
    binding_scope: str,
    capsule_status: str,
    *,
    is_active_override: bool,
) -> tuple[str, ...]:
    trust_badge = TRUST_BADGES.get(trust_tier)
    if trust_badge is None:
        raise ValueError(f"Unknown trust_tier {trust_tier!r} for Stage-4 badge formatting")
    badges: list[str] = [trust_badge]
    if is_active_override:
        badges.append(ACTIVE_CONTEXT_OVERRIDE_BADGE)
    elif binding_scope == BindingScope.ENTITY_DEFAULT.value:
        badges.append(ENTITY_DEFAULT_BADGE)
    if capsule_status == CapsuleStatus.FROZEN.value:
        badges.append(FROZEN_HISTORICAL_TAG)
    return tuple(badges)


def _candidate_from_eligible_row(row: Mapping[str, Any]) -> EvidenceCandidate:
    return EvidenceCandidate(
        node_id=str(row["id"]),
        capsule_id=str(row["capsule_id"]),
        capsule_status=str(row.get("capsule_status") or CapsuleStatus.ACTIVE.value),
        scope=str(row["scope"]),
        entity_ref=row.get("entity_ref"),
        binding_scope=str(row["binding_scope"]),
        slot_key=row.get("slot_key"),
        context_id=row.get("context_id"),
        title=str(row["title"]),
        content=str(row["content"]),
        trust_tier=str(row["trust_tier"]),
        s_lex=0.0,
        s_vec=0.0,
        s_rrf=0.0,
        g_graph=0.0,
        r_actr=1.0,
        s_hyb=0.0,
    )


def _folded_ref_from_source(source: EvidenceCandidate | Mapping[str, Any]) -> FoldedDefaultReference:
    if isinstance(source, EvidenceCandidate):
        return FoldedDefaultReference(
            node_id=source.node_id,
            title=source.title,
            content=source.content,
            trust_tier=source.trust_tier,
            badges=_build_badges(
                source.trust_tier,
                BindingScope.ENTITY_DEFAULT.value,
                source.capsule_status,
                is_active_override=False,
            ),
        )
    tier = str(source["trust_tier"])
    c_status = str(source.get("capsule_status") or CapsuleStatus.ACTIVE.value)
    return FoldedDefaultReference(
        node_id=str(source["id"]),
        title=str(source["title"]),
        content=str(source["content"]),
        trust_tier=tier,
        badges=_build_badges(
            tier,
            BindingScope.ENTITY_DEFAULT.value,
            c_status,
            is_active_override=False,
        ),
    )


def _apply_gentle_trust_tiebreak(
    items: Sequence[EvidenceCandidate],
    *,
    trust_tie_band: float,
) -> list[EvidenceCandidate]:
    """Sort by ``s_hyb`` descending with bounded anchor-clustered ``< trust_tie_band`` tie-break."""
    ordered = sorted(items, key=lambda c: (-c.s_hyb, c.node_id))
    if not ordered or trust_tie_band <= 0.0:
        return ordered

    clusters: list[list[EvidenceCandidate]] = []
    for item in ordered:
        if not clusters or (clusters[-1][0].s_hyb - item.s_hyb) >= trust_tie_band:
            clusters.append([item])
        else:
            clusters[-1].append(item)

    result: list[EvidenceCandidate] = []
    for cluster in clusters:
        cluster.sort(key=lambda c: (-_TRUST_RANK.get(c.trust_tier, 0), -c.s_hyb, c.node_id))
        result.extend(cluster)
    return result


def _index_eligible_slots(
    eligible_nodes: Mapping[str, Mapping[str, Any]],
    query_context_id: str | None,
) -> tuple[dict[SlotKey, Mapping[str, Any]], dict[SlotKey, Mapping[str, Any]]]:
    defaults_by_slot: dict[SlotKey, Mapping[str, Any]] = {}
    overrides_by_slot: dict[SlotKey, Mapping[str, Any]] = {}
    for row in eligible_nodes.values():
        sk = _slot_key_of(str(row["capsule_id"]), row.get("entity_ref"), row.get("slot_key"))
        if sk is None:
            continue
        bscope = str(row.get("binding_scope") or "")
        if bscope == BindingScope.ENTITY_DEFAULT.value:
            defaults_by_slot[sk] = row
        elif (
            query_context_id is not None
            and bscope == BindingScope.CONTEXT_OVERRIDE.value
            and row.get("context_id") == query_context_id
        ):
            overrides_by_slot[sk] = row
    return defaults_by_slot, overrides_by_slot


def _to_hit(
    cand: EvidenceCandidate,
    *,
    is_active_override: bool,
    folded_default: FoldedDefaultReference | None,
) -> FormattedSearchHit:
    return FormattedSearchHit(
        node_id=cand.node_id,
        capsule_id=cand.capsule_id,
        capsule_status=cand.capsule_status,
        scope=cand.scope,
        entity_ref=cand.entity_ref,
        binding_scope=cand.binding_scope,
        slot_key=cand.slot_key,
        context_id=cand.context_id,
        title=cand.title,
        content=cand.content,
        trust_tier=cand.trust_tier,
        s_lex=cand.s_lex,
        s_vec=cand.s_vec,
        s_rrf=cand.s_rrf,
        g_graph=cand.g_graph,
        r_actr=cand.r_actr,
        s_hyb=cand.s_hyb,
        badges=_build_badges(
            cand.trust_tier,
            cand.binding_scope,
            cand.capsule_status,
            is_active_override=is_active_override,
        ),
        folded_entity_default=folded_default,
    )


def format_and_rank_results(
    candidates: Sequence[EvidenceCandidate],
    *,
    eligible_nodes: Mapping[str, Mapping[str, Any]],
    theta_hybrid: float,
    limit: int = 5,
    query_context_id: str | None = None,
    trust_tie_band: float = 0.05,
) -> list[FormattedSearchHit]:
    """Apply Stage-4 thresholding, override folding, gentle tie-break, badges, and Top-K."""
    if not math.isfinite(theta_hybrid) or not (0.0 <= theta_hybrid <= 1.0):
        raise ValueError(f"theta_hybrid must be in [0, 1] (got {theta_hybrid!r})")
    if not math.isfinite(trust_tie_band) or trust_tie_band < 0.0:
        raise ValueError(f"trust_tie_band must be finite and >= 0 (got {trust_tie_band!r})")
    if limit <= 0 or not candidates:
        return []

    cand_by_id = {c.node_id: c for c in candidates}
    passing = [c for c in candidates if c.s_hyb >= theta_hybrid]
    if not passing:
        return []

    defaults_by_slot, overrides_by_slot = _index_eligible_slots(eligible_nodes, query_context_id)
    passing_defaults: dict[SlotKey, EvidenceCandidate] = {}
    for c in passing:
        sk = _slot_key_of(c.capsule_id, c.entity_ref, c.slot_key)
        if sk is not None and c.binding_scope == BindingScope.ENTITY_DEFAULT.value:
            passing_defaults[sk] = c

    pinned_overrides: list[tuple[float, EvidenceCandidate, FoldedDefaultReference | None]] = []
    consumed_slots: set[SlotKey] = set()
    consumed_ids: set[str] = set()

    if query_context_id is not None:
        # 1) Direct active context_override hits in passing
        for c in sorted(passing, key=lambda item: (-item.s_hyb, item.node_id)):
            sk = _slot_key_of(c.capsule_id, c.entity_ref, c.slot_key)
            if (
                sk is None
                or sk in consumed_slots
                or c.binding_scope != BindingScope.CONTEXT_OVERRIDE.value
                or c.context_id != query_context_id
            ):
                continue
            comp = passing_defaults.get(sk) or defaults_by_slot.get(sk)
            folded = _folded_ref_from_source(comp) if comp is not None else None
            slot_score = max(c.s_hyb, comp.s_hyb if isinstance(comp, EvidenceCandidate) else 0.0)
            pinned_overrides.append((slot_score, c, folded))
            consumed_slots.add(sk)
            consumed_ids.add(c.node_id)
            if folded is not None:
                consumed_ids.add(folded.node_id)

        # 2) Passing entity_default whose slot has an active context_override for query_context_id
        for c in sorted(passing, key=lambda item: (-item.s_hyb, item.node_id)):
            sk = _slot_key_of(c.capsule_id, c.entity_ref, c.slot_key)
            if sk is None or sk in consumed_slots or c.binding_scope != BindingScope.ENTITY_DEFAULT.value:
                continue
            ovr_row = overrides_by_slot.get(sk)
            if ovr_row is None:
                continue
            ovr_id = str(ovr_row["id"])
            ovr_cand = cand_by_id.get(ovr_id) or _candidate_from_eligible_row(ovr_row)
            folded = _folded_ref_from_source(c)
            slot_score = max(c.s_hyb, ovr_cand.s_hyb)
            pinned_overrides.append((slot_score, ovr_cand, folded))
            consumed_slots.add(sk)
            consumed_ids.add(ovr_cand.node_id)
            consumed_ids.add(c.node_id)

    pinned_overrides.sort(
        key=lambda item: (-item[0], -_TRUST_RANK.get(item[1].trust_tier, 0), item[1].node_id)
    )
    remaining = [c for c in passing if c.node_id not in consumed_ids]
    ranked_remaining = _apply_gentle_trust_tiebreak(remaining, trust_tie_band=trust_tie_band)

    hits: list[FormattedSearchHit] = [
        _to_hit(ovr_cand, is_active_override=True, folded_default=folded)
        for _score, ovr_cand, folded in pinned_overrides
    ]
    hits.extend(
        _to_hit(cand, is_active_override=False, folded_default=None) for cand in ranked_remaining
    )
    return hits[:limit]


__all__ = [
    "ACTIVE_CONTEXT_OVERRIDE_BADGE",
    "ENTITY_DEFAULT_BADGE",
    "TRUST_BADGES",
    "EvidenceCandidate",
    "FoldedDefaultReference",
    "FormattedSearchHit",
    "format_and_rank_results",
]
