"""Rigor Profiles policy engine (strict / balanced / fluid) for Synapse-Core v2.1.2 (Task 3.2).

Implements ``docs/ARCHITECTURE_v2.1.md`` (§2.2, §2.4 Table B) and
``DEVELOPMENT_ROADMAP.md`` Task 3.2:
- Enforces all cross-table Table B lifecycle & trust_tier invariants across
  ``Core Self`` and ``strict / balanced / fluid`` capsules.
- Enforces ``strict`` provenance requirements on ``factual`` / ``procedural`` nodes,
  mandatory ``[INFERRED]`` annotation on ``strict`` standalone inferred summaries,
  and sleep-consolidation ``procedural`` candidate gates.
- Pure, deterministic policy evaluation with zero storage/IO side effects.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from synapse_core.kernel.models import (
    BindingScope,
    EffectiveStatus,
    InitialStatus,
    MemoryNode,
    RigorProfile,
    SpaceScope,
    TrustTier,
    Zone,
)

INFERRED_BADGE = "[INFERRED]"
_TERMINAL_STATUSES = frozenset(
    {EffectiveStatus.SUPERSEDED, EffectiveStatus.ARCHIVED, EffectiveStatus.REJECTED}
)
_VALID_INITIAL_STATUSES = frozenset({InitialStatus.CANDIDATE.value, InitialStatus.ACTIVE.value})


class RigorPolicyError(ValueError):
    """Raised when a node or state transition violates §2.2 / Table B Rigor policies."""


class WriteSource(StrEnum):
    HUMAN = "human"
    AI_CONVERSATION = "ai_conversation"
    SLEEP_CONSOLIDATION = "sleep_consolidation"
    SYSTEM = "system"


@dataclass(frozen=True, slots=True)
class RigorRuleConfig:
    """Immutable governance parameters for one ``RigorProfile`` (§2.2 & §5.2)."""

    profile: RigorProfile
    require_human_for_default_override: bool
    sleep_procedural_must_be_candidate: bool
    require_provenance_zones: frozenset[Zone]
    allow_cross_entity_spread: bool
    allow_cross_capsule_spread: bool
    allow_cross_fluid_spread: bool
    decay_exponent: float
    ltp_beta: float
    retention_floor: float


@dataclass(frozen=True, slots=True)
class RigorDecision:
    """Result of evaluating a node against Table B and Rigor routing policies."""

    allowed: bool
    requires_review_inbox: bool = False
    required_badge: str | None = None
    reason: str = "ok"


RIGOR_POLICIES: dict[RigorProfile, RigorRuleConfig] = {
    RigorProfile.STRICT: RigorRuleConfig(
        profile=RigorProfile.STRICT,
        require_human_for_default_override=True,
        sleep_procedural_must_be_candidate=True,
        require_provenance_zones=frozenset({Zone.FACTUAL, Zone.PROCEDURAL}),
        allow_cross_entity_spread=False,
        allow_cross_capsule_spread=False,
        allow_cross_fluid_spread=False,
        decay_exponent=0.15,
        ltp_beta=0.15,
        retention_floor=0.70,
    ),
    RigorProfile.BALANCED: RigorRuleConfig(
        profile=RigorProfile.BALANCED,
        require_human_for_default_override=False,
        sleep_procedural_must_be_candidate=True,
        require_provenance_zones=frozenset(),
        allow_cross_entity_spread=True,
        allow_cross_capsule_spread=False,
        allow_cross_fluid_spread=False,
        decay_exponent=0.35,
        ltp_beta=0.20,
        retention_floor=0.30,
    ),
    RigorProfile.FLUID: RigorRuleConfig(
        profile=RigorProfile.FLUID,
        require_human_for_default_override=False,
        sleep_procedural_must_be_candidate=False,
        require_provenance_zones=frozenset(),
        allow_cross_entity_spread=True,
        allow_cross_capsule_spread=False,
        allow_cross_fluid_spread=True,
        decay_exponent=0.55,
        ltp_beta=0.25,
        retention_floor=0.10,
    ),
}


def get_rigor_policy(profile: RigorProfile) -> RigorRuleConfig:
    return RIGOR_POLICIES[profile]


def _validate_strict_capsule(
    *,
    zone: Zone,
    binding_scope: BindingScope,
    effective_status: EffectiveStatus,
    trust_tier: TrustTier,
    provenance_present: bool,
) -> RigorDecision:
    policy = RIGOR_POLICIES[RigorProfile.STRICT]
    if zone in policy.require_provenance_zones and not provenance_present:
        raise RigorPolicyError(
            f"Strict capsule {zone.value!r} nodes require non-null provenance (§2.2)."
        )

    if effective_status in _TERMINAL_STATUSES or effective_status == EffectiveStatus.CANDIDATE:
        return RigorDecision(allowed=True)

    if effective_status != EffectiveStatus.ACTIVE:
        return RigorDecision(allowed=True)

    if zone == Zone.PROCEDURAL or binding_scope == BindingScope.ENTITY_DEFAULT:
        if trust_tier != TrustTier.VERIFIED:
            raise RigorPolicyError(
                f"Strict capsule active {zone.value!r} / {binding_scope.value!r} requires trust_tier='verified' (got {trust_tier.value!r})."
            )
        return RigorDecision(allowed=True)

    if zone == Zone.SUMMARY and binding_scope == BindingScope.STANDALONE:
        badge = INFERRED_BADGE if trust_tier == TrustTier.INFERRED else None
        return RigorDecision(allowed=True, required_badge=badge)

    if trust_tier == TrustTier.INFERRED:
        raise RigorPolicyError(
            f"Strict capsule forbids active inferred {zone.value!r} ({binding_scope.value!r}); "
            "only standalone summary may be active+inferred with [INFERRED]."
        )
    return RigorDecision(allowed=True)


def validate_table_b_combination(
    *,
    scope: SpaceScope,
    rigor_profile: RigorProfile | None,
    zone: Zone,
    binding_scope: BindingScope,
    effective_status: EffectiveStatus,
    trust_tier: TrustTier,
    initial_status: InitialStatus | str | None = None,
    provenance_present: bool = True,
    source: WriteSource = WriteSource.HUMAN,
    is_slot_override_of_existing: bool = False,
) -> RigorDecision:
    """Validate Table B lifecycle/trust invariants and §2.2 Rigor rules."""
    # Global Table B invariants (§2.4)
    if initial_status is not None:
        raw_init = initial_status.value if isinstance(initial_status, InitialStatus) else str(initial_status)
        if raw_init not in _VALID_INITIAL_STATUSES:
            raise RigorPolicyError(
                f"Global Table B violation: initial_status {raw_init!r} must be 'candidate' or 'active'."
            )
    if effective_status == EffectiveStatus.CANDIDATE and trust_tier == TrustTier.VERIFIED:
        raise RigorPolicyError(
            "Global Table B violation: (effective_status='candidate', trust_tier='verified') is forbidden."
        )

    # Core Self Table B rules
    if scope == SpaceScope.CORE_SELF:
        if effective_status == EffectiveStatus.ACTIVE and trust_tier != TrustTier.VERIFIED:
            raise RigorPolicyError(
                f"Core Self Table B violation: active Core Self requires trust_tier='verified' (got {trust_tier.value!r})."
            )
        return RigorDecision(allowed=True)

    if rigor_profile is None:
        raise RigorPolicyError("Capsule/Entity Sandbox validation requires a non-null rigor_profile.")

    policy = RIGOR_POLICIES[rigor_profile]

    # Sleep consolidation procedural gate (§2.2 & Table B)
    if (
        source == WriteSource.SLEEP_CONSOLIDATION
        and zone == Zone.PROCEDURAL
        and policy.sleep_procedural_must_be_candidate
        and effective_status == EffectiveStatus.ACTIVE
    ):
        raise RigorPolicyError(
            f"{rigor_profile.value!r} capsule sleep-consolidated procedural rules must enter as 'candidate'."
        )

    if rigor_profile == RigorProfile.STRICT:
        decision = _validate_strict_capsule(
            zone=zone,
            binding_scope=binding_scope,
            effective_status=effective_status,
            trust_tier=trust_tier,
            provenance_present=provenance_present,
        )
        needs_inbox = (
            policy.require_human_for_default_override
            and binding_scope == BindingScope.ENTITY_DEFAULT
            and is_slot_override_of_existing
            and source != WriteSource.HUMAN
        )
        if needs_inbox and effective_status == EffectiveStatus.ACTIVE:
            raise RigorPolicyError(
                "Strict capsule forbids non-human direct override of active entity_default; route to review_inbox as candidate."
            )
        return RigorDecision(
            allowed=decision.allowed,
            requires_review_inbox=needs_inbox,
            required_badge=decision.required_badge,
            reason="route_to_review_inbox" if needs_inbox else decision.reason,
        )

    # Balanced / Fluid regular writes allow verified | observed | inferred
    return RigorDecision(allowed=True)


def validate_node_rigor(
    node: MemoryNode,
    *,
    rigor_profile: RigorProfile | None,
    effective_status: EffectiveStatus | None = None,
    source: WriteSource = WriteSource.HUMAN,
    is_slot_override_of_existing: bool = False,
) -> RigorDecision:
    """Validate a ``MemoryNode`` against Table B and its capsule's ``RigorProfile``."""
    eff = effective_status or (
        EffectiveStatus.CANDIDATE
        if node.initial_status == InitialStatus.CANDIDATE
        else EffectiveStatus.ACTIVE
    )
    return validate_table_b_combination(
        scope=node.scope,
        rigor_profile=None if node.scope == SpaceScope.CORE_SELF else rigor_profile,
        zone=node.zone,
        binding_scope=node.binding_scope,
        effective_status=eff,
        trust_tier=node.trust_tier,
        initial_status=node.initial_status,
        provenance_present=node.provenance is not None,
        source=source,
        is_slot_override_of_existing=is_slot_override_of_existing,
    )


def can_associate_capsules(
    source_rigor: RigorProfile,
    target_rigor: RigorProfile,
    *,
    same_capsule: bool,
    cross_capsule_authorized: bool = False,
) -> bool:
    """Determine whether association/spreading between two capsules is permitted (§2.2)."""
    if same_capsule:
        return True
    if source_rigor == RigorProfile.STRICT or target_rigor == RigorProfile.STRICT:
        return False
    if source_rigor == RigorProfile.FLUID and target_rigor == RigorProfile.FLUID:
        return True
    return bool(cross_capsule_authorized)


__all__ = [
    "INFERRED_BADGE",
    "RIGOR_POLICIES",
    "RigorDecision",
    "RigorPolicyError",
    "RigorRuleConfig",
    "WriteSource",
    "can_associate_capsules",
    "get_rigor_policy",
    "validate_node_rigor",
    "validate_table_b_combination",
]
