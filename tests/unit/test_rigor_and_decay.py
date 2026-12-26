"""Unit tests for Phase 3 / Task 3.2 — Rigor Profiles (Table B) and Selective ACT-R Decay."""

from __future__ import annotations

import math
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from synapse_core.config import SynapseConfig, VaultPathGuard
from synapse_core.kernel.decay import (
    ActrDecayParams,
    ClockTimezoneError,
    DecayConfigError,
    compute_actr_retention,
    get_default_decay_params,
    simulate_vault_decay,
)
from synapse_core.kernel.models import (
    BindingScope,
    CapsuleMetadata,
    EffectiveStatus,
    InitialStatus,
    MemoryNode,
    PrivacyLevel,
    Provenance,
    RigorProfile,
    SpaceScope,
    TrustTier,
    Zone,
    generate_ulid,
)
from synapse_core.kernel.rigor import (
    INFERRED_BADGE,
    RigorPolicyError,
    WriteSource,
    can_associate_capsules,
    get_rigor_policy,
    validate_node_rigor,
    validate_table_b_combination,
)
from synapse_core.storage.transactional_store import TransactionalStore
from synapse_core.storage.vault_files import compute_sha256_file


def _make_node(
    *,
    capsule_id: str = "cap_strict",
    scope: SpaceScope = SpaceScope.CAPSULE,
    zone: Zone = Zone.FACTUAL,
    entity_ref: str | None = None,
    binding_scope: BindingScope = BindingScope.STANDALONE,
    slot_key: str | None = None,
    context_id: str | None = None,
    initial_status: InitialStatus = InitialStatus.ACTIVE,
    trust_tier: TrustTier = TrustTier.VERIFIED,
    immune: bool | None = None,
    provenance: Provenance | None = None,
    created_at: str = "2026-01-01T00:00:00Z",
) -> MemoryNode:
    kwargs: dict = {
        "id": generate_ulid(),
        "capsule_id": capsule_id,
        "zone": zone,
        "scope": scope,
        "entity_ref": entity_ref,
        "title": "Rigor decay test node",
        "content": "Synthetic domain-agnostic node content",
        "binding_scope": binding_scope,
        "slot_key": slot_key,
        "context_id": context_id,
        "initial_status": initial_status,
        "trust_tier": trust_tier,
        "provenance": provenance,
        "created_at": created_at,
        "privacy_level": PrivacyLevel.PERSONAL,
    }
    if immune is not None:
        kwargs["immune"] = immune
    return MemoryNode(**kwargs)


def _sample_provenance() -> Provenance:
    return Provenance(
        source_type="document",
        source_id="docs/ref.md",
        content_hash="a" * 64,
        captured_at="2026-01-01T00:00:00Z",
        verified_by="human",
    )


# ---------------------------------------------------------------------------
# 1. Table B Complete Legal & Illegal Combination Matrix
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("kwargs", "reason"),
    [
        # Global forbidden: (candidate, verified)
        (
            dict(
                scope=SpaceScope.CAPSULE,
                rigor_profile=RigorProfile.BALANCED,
                zone=Zone.FACTUAL,
                binding_scope=BindingScope.STANDALONE,
                effective_status=EffectiveStatus.CANDIDATE,
                trust_tier=TrustTier.VERIFIED,
            ),
            "global candidate+verified forbidden",
        ),
        # Global forbidden: initial_status in terminal states
        (
            dict(
                scope=SpaceScope.CAPSULE,
                rigor_profile=RigorProfile.FLUID,
                zone=Zone.EPISODIC,
                binding_scope=BindingScope.STANDALONE,
                effective_status=EffectiveStatus.ACTIVE,
                trust_tier=TrustTier.OBSERVED,
                initial_status="archived",
            ),
            "initial_status terminal forbidden",
        ),
        # Core Self forbidden: (active, observed) and (active, inferred)
        (
            dict(
                scope=SpaceScope.CORE_SELF,
                rigor_profile=None,
                zone=Zone.PREFERENCE,
                binding_scope=BindingScope.STANDALONE,
                effective_status=EffectiveStatus.ACTIVE,
                trust_tier=TrustTier.OBSERVED,
            ),
            "core_self active+observed forbidden",
        ),
        (
            dict(
                scope=SpaceScope.CORE_SELF,
                rigor_profile=None,
                zone=Zone.SUMMARY,
                binding_scope=BindingScope.STANDALONE,
                effective_status=EffectiveStatus.ACTIVE,
                trust_tier=TrustTier.INFERRED,
            ),
            "core_self active+inferred forbidden",
        ),
        # Strict Capsule forbidden: procedural active with observed or inferred
        (
            dict(
                scope=SpaceScope.CAPSULE,
                rigor_profile=RigorProfile.STRICT,
                zone=Zone.PROCEDURAL,
                binding_scope=BindingScope.STANDALONE,
                effective_status=EffectiveStatus.ACTIVE,
                trust_tier=TrustTier.OBSERVED,
                provenance_present=True,
            ),
            "strict procedural active requires verified",
        ),
        (
            dict(
                scope=SpaceScope.CAPSULE,
                rigor_profile=RigorProfile.STRICT,
                zone=Zone.PROCEDURAL,
                binding_scope=BindingScope.STANDALONE,
                effective_status=EffectiveStatus.ACTIVE,
                trust_tier=TrustTier.INFERRED,
                provenance_present=True,
            ),
            "strict procedural active+inferred forbidden",
        ),
        # Strict Capsule forbidden: entity_default active with observed or inferred
        (
            dict(
                scope=SpaceScope.ENTITY_SANDBOX,
                rigor_profile=RigorProfile.STRICT,
                zone=Zone.FACTUAL,
                binding_scope=BindingScope.ENTITY_DEFAULT,
                effective_status=EffectiveStatus.ACTIVE,
                trust_tier=TrustTier.OBSERVED,
                provenance_present=True,
            ),
            "strict entity_default active requires verified",
        ),
        (
            dict(
                scope=SpaceScope.ENTITY_SANDBOX,
                rigor_profile=RigorProfile.STRICT,
                zone=Zone.SUMMARY,
                binding_scope=BindingScope.ENTITY_DEFAULT,
                effective_status=EffectiveStatus.ACTIVE,
                trust_tier=TrustTier.INFERRED,
            ),
            "strict entity_default summary active+inferred forbidden",
        ),
        # Strict Capsule forbidden: episodic/working/factual active+inferred
        (
            dict(
                scope=SpaceScope.CAPSULE,
                rigor_profile=RigorProfile.STRICT,
                zone=Zone.EPISODIC,
                binding_scope=BindingScope.STANDALONE,
                effective_status=EffectiveStatus.ACTIVE,
                trust_tier=TrustTier.INFERRED,
            ),
            "strict episodic active+inferred forbidden",
        ),
        (
            dict(
                scope=SpaceScope.CAPSULE,
                rigor_profile=RigorProfile.STRICT,
                zone=Zone.WORKING,
                binding_scope=BindingScope.STANDALONE,
                effective_status=EffectiveStatus.ACTIVE,
                trust_tier=TrustTier.INFERRED,
            ),
            "strict working active+inferred forbidden",
        ),
        (
            dict(
                scope=SpaceScope.CAPSULE,
                rigor_profile=RigorProfile.STRICT,
                zone=Zone.FACTUAL,
                binding_scope=BindingScope.STANDALONE,
                effective_status=EffectiveStatus.ACTIVE,
                trust_tier=TrustTier.INFERRED,
                provenance_present=True,
            ),
            "strict factual active+inferred forbidden",
        ),
        # Strict Capsule forbidden: factual/procedural missing provenance
        (
            dict(
                scope=SpaceScope.CAPSULE,
                rigor_profile=RigorProfile.STRICT,
                zone=Zone.FACTUAL,
                binding_scope=BindingScope.STANDALONE,
                effective_status=EffectiveStatus.ACTIVE,
                trust_tier=TrustTier.VERIFIED,
                provenance_present=False,
            ),
            "strict factual missing provenance forbidden",
        ),
        (
            dict(
                scope=SpaceScope.CAPSULE,
                rigor_profile=RigorProfile.STRICT,
                zone=Zone.PROCEDURAL,
                binding_scope=BindingScope.STANDALONE,
                effective_status=EffectiveStatus.CANDIDATE,
                trust_tier=TrustTier.OBSERVED,
                provenance_present=False,
            ),
            "strict procedural missing provenance forbidden",
        ),
        # Sleep consolidation procedural in strict/balanced cannot enter directly as active
        (
            dict(
                scope=SpaceScope.CAPSULE,
                rigor_profile=RigorProfile.STRICT,
                zone=Zone.PROCEDURAL,
                binding_scope=BindingScope.STANDALONE,
                effective_status=EffectiveStatus.ACTIVE,
                trust_tier=TrustTier.VERIFIED,
                provenance_present=True,
                source=WriteSource.SLEEP_CONSOLIDATION,
            ),
            "strict sleep procedural must be candidate",
        ),
        (
            dict(
                scope=SpaceScope.CAPSULE,
                rigor_profile=RigorProfile.BALANCED,
                zone=Zone.PROCEDURAL,
                binding_scope=BindingScope.STANDALONE,
                effective_status=EffectiveStatus.ACTIVE,
                trust_tier=TrustTier.INFERRED,
                source=WriteSource.SLEEP_CONSOLIDATION,
            ),
            "balanced sleep procedural must be candidate",
        ),
    ],
)
def test_table_b_all_illegal_combinations_rejected(kwargs: dict, reason: str) -> None:
    with pytest.raises(RigorPolicyError, match=r".+"):
        validate_table_b_combination(**kwargs)


def test_table_b_legal_combinations_badges_and_profile_policies() -> None:
    # 1. Core Self legal combinations (candidate observed/inferred, active verified, terminals any)
    for tier in (TrustTier.OBSERVED, TrustTier.INFERRED):
        dec = validate_table_b_combination(
            scope=SpaceScope.CORE_SELF,
            rigor_profile=None,
            zone=Zone.PREFERENCE,
            binding_scope=BindingScope.STANDALONE,
            effective_status=EffectiveStatus.CANDIDATE,
            trust_tier=tier,
        )
        assert dec.allowed is True
    for term in (EffectiveStatus.SUPERSEDED, EffectiveStatus.ARCHIVED, EffectiveStatus.REJECTED):
        for tier in TrustTier:
            assert validate_table_b_combination(
                scope=SpaceScope.CORE_SELF,
                rigor_profile=None,
                zone=Zone.PREFERENCE,
                binding_scope=BindingScope.STANDALONE,
                effective_status=term,
                trust_tier=tier,
            ).allowed is True

    # 2. Strict standalone summary (active, inferred) allowed WITH mandatory [INFERRED] badge
    strict_sum = _make_node(
        capsule_id="cap_strict",
        zone=Zone.SUMMARY,
        binding_scope=BindingScope.STANDALONE,
        initial_status=InitialStatus.ACTIVE,
        trust_tier=TrustTier.INFERRED,
    )
    dec_sum = validate_node_rigor(strict_sum, rigor_profile=RigorProfile.STRICT)
    assert dec_sum.allowed is True
    assert dec_sum.required_badge == INFERRED_BADGE

    # 3. Strict episodic/working allow (active, observed) without provenance
    for z in (Zone.EPISODIC, Zone.WORKING):
        n = _make_node(
            capsule_id="cap_strict",
            zone=z,
            initial_status=InitialStatus.ACTIVE,
            trust_tier=TrustTier.OBSERVED,
            provenance=None,
        )
        assert validate_node_rigor(n, rigor_profile=RigorProfile.STRICT).allowed is True

    # 4. Strict AI default slot change routes to review_inbox
    ai_strict_def = _make_node(
        capsule_id="cap_strict",
        scope=SpaceScope.ENTITY_SANDBOX,
        entity_ref="org:one",
        zone=Zone.FACTUAL,
        binding_scope=BindingScope.ENTITY_DEFAULT,
        slot_key="terms",
        initial_status=InitialStatus.CANDIDATE,
        trust_tier=TrustTier.OBSERVED,
        provenance=_sample_provenance(),
    )
    dec_route = validate_node_rigor(
        ai_strict_def,
        rigor_profile=RigorProfile.STRICT,
        source=WriteSource.AI_CONVERSATION,
        is_slot_override_of_existing=True,
    )
    assert dec_route.allowed is True
    assert dec_route.requires_review_inbox is True

    # 5. Balanced & Fluid allow regular (active, verified|observed|inferred) and Fluid allows sleep procedural active
    for prof in (RigorProfile.BALANCED, RigorProfile.FLUID):
        for tier in TrustTier:
            assert validate_table_b_combination(
                scope=SpaceScope.CAPSULE,
                rigor_profile=prof,
                zone=Zone.FACTUAL,
                binding_scope=BindingScope.STANDALONE,
                effective_status=EffectiveStatus.ACTIVE,
                trust_tier=tier,
            ).allowed is True
    assert validate_table_b_combination(
        scope=SpaceScope.CAPSULE,
        rigor_profile=RigorProfile.FLUID,
        zone=Zone.PROCEDURAL,
        binding_scope=BindingScope.STANDALONE,
        effective_status=EffectiveStatus.ACTIVE,
        trust_tier=TrustTier.INFERRED,
        source=WriteSource.SLEEP_CONSOLIDATION,
    ).allowed is True

    # 6. Cross-capsule association policies (§2.2)
    assert get_rigor_policy(RigorProfile.STRICT).allow_cross_entity_spread is False
    assert can_associate_capsules(RigorProfile.STRICT, RigorProfile.STRICT, same_capsule=False) is False
    assert can_associate_capsules(RigorProfile.BALANCED, RigorProfile.BALANCED, same_capsule=True) is True
    assert can_associate_capsules(RigorProfile.BALANCED, RigorProfile.BALANCED, same_capsule=False) is False
    assert can_associate_capsules(
        RigorProfile.BALANCED, RigorProfile.BALANCED, same_capsule=False, cross_capsule_authorized=True
    ) is True
    assert can_associate_capsules(RigorProfile.FLUID, RigorProfile.FLUID, same_capsule=False) is True
    assert can_associate_capsules(RigorProfile.FLUID, RigorProfile.STRICT, same_capsule=False) is False


# ---------------------------------------------------------------------------
# 2. Selective ACT-R Decay (+365 Days, Clock Rollback, UTC, Zero File Mutation)
# ---------------------------------------------------------------------------


def test_actr_decay_365_days_immune_stays_1_non_immune_decays_and_files_intact(
    tmp_path: Path,
) -> None:
    vault_root = tmp_path / "decay_vault"
    VaultPathGuard.assert_not_formal_vault(vault_root)
    VaultPathGuard.initialize_vault_skeleton(vault_root)
    cfg = SynapseConfig(vault_root=vault_root, code_root=tmp_path / "code")
    store = TransactionalStore.open(config=cfg)

    for cid, prof in (
        ("cap_strict", RigorProfile.STRICT),
        ("cap_balanced", RigorProfile.BALANCED),
        ("cap_fluid", RigorProfile.FLUID),
    ):
        store.save_capsule(
            CapsuleMetadata(capsule_id=cid, rigor_profile=prof, created_at="2026-01-01T00:00:00Z")
        )

    immune_fact = _make_node(
        capsule_id="cap_strict",
        zone=Zone.FACTUAL,
        immune=True,
        provenance=_sample_provenance(),
        created_at="2026-01-01T00:00:00Z",
    )
    ep_strict = _make_node(
        capsule_id="cap_strict",
        zone=Zone.EPISODIC,
        immune=False,
        trust_tier=TrustTier.OBSERVED,
        created_at="2026-01-01T00:00:00Z",
    )
    ep_fluid = _make_node(
        capsule_id="cap_fluid",
        zone=Zone.EPISODIC,
        immune=False,
        trust_tier=TrustTier.OBSERVED,
        created_at="2026-01-01T00:00:00Z",
    )
    for n in (immune_fact, ep_strict, ep_fluid):
        store.save_node(n)

    # Record SHA-256 of all files on disk BEFORE +365 day decay simulation
    files_before = {
        p.relative_to(vault_root).as_posix(): compute_sha256_file(p)
        for p in sorted(vault_root.rglob("*.md"))
    }

    records = store.list_node_records()
    results = simulate_vault_decay(
        records,
        rigor_by_capsule={
            "cap_strict": RigorProfile.STRICT,
            "cap_balanced": RigorProfile.BALANCED,
            "cap_fluid": RigorProfile.FLUID,
        },
        now="2026-01-01T00:00:00Z",
        simulated_offset_days=365.0,
    )
    by_id = {r.node_id: r for r in results}

    # Immune stays strictly 1.0 after +365 days
    assert by_id[immune_fact.id].immune is True
    assert by_id[immune_fact.id].retention == 1.0

    # Non-immune nodes decay; strict episodic keeps a higher floor than fluid episodic
    r_strict = by_id[ep_strict.id]
    r_fluid = by_id[ep_fluid.id]
    assert r_strict.delta_days == pytest.approx(365.0)
    assert get_default_decay_params(RigorProfile.STRICT).r_min <= r_strict.retention < 1.0
    assert get_default_decay_params(RigorProfile.FLUID).r_min <= r_fluid.retention < r_strict.retention

    # Zero physical file deletion or modification!
    files_after = {
        p.relative_to(vault_root).as_posix(): compute_sha256_file(p)
        for p in sorted(vault_root.rglob("*.md"))
    }
    assert files_after == files_before


def test_actr_decay_clock_rollback_ltp_formula_and_utc_guards() -> None:
    params = ActrDecayParams(d_decay=0.5, beta_ltp=0.2, r_min=0.1)

    # 1. Clock rollback (now < last_timestamp, delta_t < 0) clamps cleanly to delta_days == 0.0
    rollback = compute_actr_retention(
        immune=False,
        last_timestamp="2026-12-15T12:00:00Z",
        now="2026-12-10T00:00:00Z",
        ltp_count=0,
        params=params,
    )
    assert rollback.clock_rollback_clamped is True
    assert rollback.raw_delta_seconds < 0
    assert rollback.delta_days == 0.0
    assert rollback.retention == 1.0

    # 2. Exact ARCHITECTURE §5.2 formula check with LTP reinforcement and clipping
    res_no_ltp = compute_actr_retention(
        immune=False,
        last_timestamp="2026-01-01T00:00:00Z",
        now="2026-01-31T00:00:00Z",  # 30 days
        ltp_count=0,
        params=params,
    )
    res_with_ltp = compute_actr_retention(
        immune=False,
        last_timestamp="2026-01-01T00:00:00Z",
        now="2026-01-31T00:00:00Z",
        ltp_count=10,
        params=params,
    )
    expected_no_ltp = max(0.1, min(1.0, (1.0 + 30.0) ** (-0.5)))
    expected_with_ltp = max(0.1, min(1.0, ((1.0 + 30.0) ** (-0.5)) * (1.0 + 0.2 * math.log(11.0))))
    assert res_no_ltp.retention == pytest.approx(expected_no_ltp)
    assert res_with_ltp.retention == pytest.approx(expected_with_ltp)
    assert res_with_ltp.retention > res_no_ltp.retention

    # 3. Naive datetime rejected (strict UTC enforcement)
    with pytest.raises(ClockTimezoneError):
        compute_actr_retention(
            immune=False,
            last_timestamp=datetime(2026, 1, 1, 0, 0, 0),  # naive!
            now=datetime(2026, 1, 2, 0, 0, 0, tzinfo=timezone.utc),
            params=params,
        )

    # 4. Invalid parameter boundaries rejected
    with pytest.raises(DecayConfigError):
        ActrDecayParams(d_decay=0.0, beta_ltp=0.1, r_min=0.2)
    with pytest.raises(DecayConfigError):
        ActrDecayParams(d_decay=0.3, beta_ltp=-0.1, r_min=0.2)
    with pytest.raises(DecayConfigError):
        ActrDecayParams(d_decay=0.3, beta_ltp=0.1, r_min=0.0)
    with pytest.raises(DecayConfigError):
        ActrDecayParams(d_decay=0.3, beta_ltp=0.1, r_min=1.5)
    with pytest.raises(DecayConfigError):
        compute_actr_retention(
            immune=False,
            last_timestamp="2026-01-01T00:00:00Z",
            now="2026-01-02T00:00:00Z",
            ltp_count=-1,
            params=params,
        )
