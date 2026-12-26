"""Unit tests for Phase 3 / Task 3.1 — Space Topology Engine (Core Self, Capsules, Entity Sandbox)."""

from __future__ import annotations

from pathlib import Path

import pytest

from synapse_core.config import SynapseConfig, VaultPathGuard
from synapse_core.doctor.health_check import run_health_check
from synapse_core.doctor.rebuilder import rebuild_index
from synapse_core.kernel.models import (
    BindingScope,
    CapsuleStatus,
    InitialStatus,
    MemoryNode,
    PrivacyLevel,
    Provenance,
    RelationRef,
    RelationType,
    RigorProfile,
    SpaceScope,
    TrustTier,
    Zone,
    generate_ulid,
)
from synapse_core.kernel.spaces import (
    FROZEN_HISTORICAL_TAG,
    CapsuleAlreadyExistsError,
    CapsuleNotFoundError,
    CapsuleReadOnlyError,
    CapsuleStateTransitionError,
    CoreSelfPromotionError,
    EntitySandboxBoundaryError,
    SpaceTopologyEngine,
    can_spread_edge,
)
from synapse_core.storage.transactional_store import (
    StartupRecoveryError,
    TransactionalStore,
)
from synapse_core.storage.vault_files import compute_sha256_file


def _make_engine(tmp_path: Path, name: str = "vault") -> tuple[SynapseConfig, TransactionalStore, SpaceTopologyEngine]:
    vault_root = tmp_path / name
    VaultPathGuard.assert_not_formal_vault(vault_root)
    VaultPathGuard.initialize_vault_skeleton(vault_root)
    (vault_root / "frozen_capsules").mkdir(exist_ok=True)
    cfg = SynapseConfig(vault_root=vault_root, code_root=tmp_path / f"code_{name}")
    store = TransactionalStore.open(config=cfg)
    engine = SpaceTopologyEngine(store)
    return cfg, store, engine


def _make_node(
    *,
    capsule_id: str,
    scope: SpaceScope = SpaceScope.CAPSULE,
    zone: Zone = Zone.FACTUAL,
    entity_ref: str | None = None,
    title: str = "Space test node",
    content: str = "Space test body content",
    binding_scope: BindingScope = BindingScope.STANDALONE,
    slot_key: str | None = None,
    initial_status: InitialStatus = InitialStatus.ACTIVE,
    trust_tier: TrustTier = TrustTier.VERIFIED,
    relations: tuple[RelationRef, ...] = (),
    provenance: Provenance | None = None,
) -> MemoryNode:
    return MemoryNode(
        id=generate_ulid(),
        capsule_id=capsule_id,
        zone=zone,
        scope=scope,
        entity_ref=entity_ref,
        title=title,
        content=content,
        binding_scope=binding_scope,
        slot_key=slot_key,
        initial_status=initial_status,
        trust_tier=trust_tier,
        relations=relations,
        provenance=provenance,
        created_at="2026-12-10T00:00:00Z",
        privacy_level=PrivacyLevel.PERSONAL,
    )


def test_capsule_registration_and_inplace_state_machine_d2(tmp_path: Path) -> None:
    cfg, _store, engine = _make_engine(tmp_path)

    cap = engine.register_capsule("cap_career_a", rigor_profile=RigorProfile.BALANCED)
    assert cap.capsule_id == "cap_career_a"
    assert cap.capsule_status == CapsuleStatus.ACTIVE
    assert cap.frozen_at is None

    # Duplicate registration blocked
    with pytest.raises(CapsuleAlreadyExistsError):
        engine.register_capsule("cap_career_a", rigor_profile=RigorProfile.BALANCED)

    # Save a node while ACTIVE and capture its exact disk path + SHA-256
    n1 = _make_node(capsule_id="cap_career_a", title="Career A Fact", content="Unique token ALPHA_99")
    engine.write_node(n1)
    node_file = cfg.capsules_dir / "cap_career_a" / "factual" / f"{n1.id}.md"
    assert node_file.exists()
    orig_sha = compute_sha256_file(node_file)

    # Illegal direct ACTIVE -> FROZEN blocked
    with pytest.raises(CapsuleStateTransitionError):
        engine.freeze_capsule("cap_career_a")

    # ACTIVE -> DISTILLING (read-only prep)
    dist = engine.begin_distillation("cap_career_a")
    assert dist.capsule_status == CapsuleStatus.DISTILLING
    assert dist.frozen_at is None

    # DISTILLING blocks new writes!
    n_blocked = _make_node(capsule_id="cap_career_a", title="Blocked in distilling", content="Must fail")
    with pytest.raises(CapsuleReadOnlyError):
        engine.write_node(n_blocked)
    assert not (cfg.capsules_dir / "cap_career_a" / "factual" / f"{n_blocked.id}.md").exists()

    # DISTILLING -> ACTIVE (cancel distillation rollback)
    cancelled = engine.cancel_distillation("cap_career_a")
    assert cancelled.capsule_status == CapsuleStatus.ACTIVE
    n2 = _make_node(capsule_id="cap_career_a", title="Allowed after cancel", content="Write works again")
    engine.write_node(n2)

    # ACTIVE -> DISTILLING -> FROZEN (in-place D-2 logical archival!)
    engine.begin_distillation("cap_career_a")
    frozen = engine.freeze_capsule("cap_career_a")
    assert frozen.capsule_status == CapsuleStatus.FROZEN
    assert frozen.frozen_at is not None

    # D-2 invariants: zero path movement, zero file hash change, frozen_capsules/ stays empty
    assert node_file.exists()
    assert compute_sha256_file(node_file) == orig_sha
    assert list((cfg.vault_root / "frozen_capsules").iterdir()) == []

    # FROZEN blocks new writes and illegal direct FROZEN -> DISTILLING
    with pytest.raises(CapsuleReadOnlyError):
        engine.write_node(_make_node(capsule_id="cap_career_a", title="Blocked in frozen", content="Nope"))
    with pytest.raises(CapsuleStateTransitionError):
        engine.begin_distillation("cap_career_a")

    # FROZEN -> ACTIVE (in-place unfreeze)
    unfrozen = engine.unfreeze_capsule("cap_career_a")
    assert unfrozen.capsule_status == CapsuleStatus.ACTIVE
    assert unfrozen.frozen_at is None
    n3 = _make_node(capsule_id="cap_career_a", title="Allowed after unfreeze", content="Resumed writes")
    engine.write_node(n3)

    # Illegal self-transition
    with pytest.raises(CapsuleStateTransitionError):
        engine.unfreeze_capsule("cap_career_a")

    assert run_health_check(cfg).error_count == 0


def test_core_self_promotion_gate_blocks_unconfirmed_activation_and_promotes_on_approve(
    tmp_path: Path,
) -> None:
    cfg, store, engine = _make_engine(tmp_path)

    # 1. Unconfirmed/AI write with initial_status='active' MUST be blocked (even if trust_tier='verified')
    direct_active = _make_node(
        capsule_id="core_self",
        scope=SpaceScope.CORE_SELF,
        zone=Zone.PREFERENCE,
        binding_scope=BindingScope.ENTITY_DEFAULT,
        slot_key="thinking.mode",
        title="Unauthorized Core Self active",
        content="AI tried to activate directly",
        initial_status=InitialStatus.ACTIVE,
        trust_tier=TrustTier.VERIFIED,
    )
    with pytest.raises(CoreSelfPromotionError):
        engine.write_node(direct_active, human_confirmed=False)
    assert store.get_node_record(direct_active.id) is None

    # 2. AI/unconfirmed write as (candidate, inferred) is allowed, remains inactive in normal search
    cand = _make_node(
        capsule_id="core_self",
        scope=SpaceScope.CORE_SELF,
        zone=Zone.PREFERENCE,
        binding_scope=BindingScope.ENTITY_DEFAULT,
        slot_key="thinking.mode",
        title="Core Self candidate preference",
        content="Prefer concise modular design token CORESELF_77",
        initial_status=InitialStatus.CANDIDATE,
        trust_tier=TrustTier.INFERRED,
    )
    engine.write_node(cand, human_confirmed=False)
    rec_before = store.get_node_record(cand.id)
    assert rec_before is not None
    assert rec_before["effective_status"] == "candidate"
    assert rec_before["ever_activated"] == 0
    assert rec_before["trust_tier"] == "inferred"
    assert engine.search_lexical("CORESELF_77") == []

    # 3. Non-human promotion attempt rejected
    with pytest.raises(CoreSelfPromotionError):
        engine.promote_core_self_candidate(cand.id, actor="ai_agent", human_confirmed=False)

    # 4. Human APPROVE promotes to (active, ever_activated=1, trust_tier='verified')
    ev = engine.promote_core_self_candidate(
        cand.id, actor="human_owner", human_confirmed=True, reason="Confirmed core principle"
    )
    assert ev.target_node_id == cand.id
    rec_after = store.get_node_record(cand.id)
    assert rec_after["effective_status"] == "active"
    assert rec_after["ever_activated"] == 1
    assert rec_after["trust_tier"] == "verified"

    hits = engine.search_lexical("CORESELF_77")
    assert [h.node_id for h in hits] == [cand.id]
    assert hits[0].trust_tier == "verified"
    assert hits[0].frozen_tag is None

    # 5. Promotion survives full rebuild-index deterministically
    rebuild_index(cfg, wipe_derived_dir=True)
    rebuilt_rec = store.get_node_record(cand.id)
    assert rebuilt_rec["effective_status"] == "active"
    assert rebuilt_rec["ever_activated"] == 1
    assert rebuilt_rec["trust_tier"] == "verified"

    # 6. Re-promoting already active Core Self node or promoting non-Core-Self node rejected
    with pytest.raises(CoreSelfPromotionError):
        engine.promote_core_self_candidate(cand.id, actor="human_owner", human_confirmed=True)
    engine.register_capsule("cap_other", rigor_profile=RigorProfile.BALANCED)
    non_cs = _make_node(
        capsule_id="cap_other",
        initial_status=InitialStatus.CANDIDATE,
        trust_tier=TrustTier.OBSERVED,
    )
    engine.write_node(non_cs)
    with pytest.raises(CoreSelfPromotionError):
        engine.promote_core_self_candidate(non_cs.id, actor="human_owner", human_confirmed=True)


def test_frozen_capsule_hard_retrieval_shield_and_triple_gate(tmp_path: Path) -> None:
    cfg, _store, engine = _make_engine(tmp_path)
    engine.register_capsule("cap_live", rigor_profile=RigorProfile.BALANCED)
    engine.register_capsule("cap_old", rigor_profile=RigorProfile.BALANCED)

    n_live = _make_node(
        capsule_id="cap_live",
        title="Live Architecture Note",
        content="Shared keyword QUANTUM_NEXUS in active capsule",
    )
    n_old = _make_node(
        capsule_id="cap_old",
        title="Frozen Legacy Note",
        content="Shared keyword QUANTUM_NEXUS and frozen-only LEGACY_ONLY_42",
    )
    engine.write_node(n_live)
    engine.write_node(n_old)

    old_file = cfg.capsules_dir / "cap_old" / "factual" / f"{n_old.id}.md"
    old_sha = compute_sha256_file(old_file)

    # Freeze cap_old in-place
    engine.begin_distillation("cap_old")
    engine.freeze_capsule("cap_old")

    # 1. Normal retrieval: 0 hits from frozen capsule!
    normal_shared = engine.search_lexical("QUANTUM_NEXUS")
    assert [h.node_id for h in normal_shared] == [n_live.id]
    assert engine.search_lexical("LEGACY_ONLY_42") == []
    assert [r["id"] for r in engine.list_active_nodes()] == [n_live.id]

    # 2. Incomplete penetration gates still yield 0 frozen hits
    assert engine.search_lexical("LEGACY_ONLY_42", include_frozen=True, allow_frozen_read=False) == []
    assert (
        engine.search_lexical(
            "LEGACY_ONLY_42",
            include_frozen=True,
            allow_frozen_read=True,
            allowed_capsules={"cap_live"},
        )
        == []
    )

    # 3. Full triple gate penetrates and tags [FROZEN_HISTORICAL]
    pen_hits = engine.search_lexical(
        "LEGACY_ONLY_42",
        include_frozen=True,
        allow_frozen_read=True,
        allowed_capsules={"cap_live", "cap_old"},
    )
    assert len(pen_hits) == 1
    assert pen_hits[0].node_id == n_old.id
    assert pen_hits[0].capsule_status == CapsuleStatus.FROZEN.value
    assert pen_hits[0].frozen_tag == FROZEN_HISTORICAL_TAG

    # Path and bytes 100% unchanged; legacy frozen_capsules/ still empty
    assert old_file.exists() and compute_sha256_file(old_file) == old_sha
    assert list((cfg.vault_root / "frozen_capsules").iterdir()) == []


def test_entity_sandbox_isolation_in_strict_vs_balanced_capsules(tmp_path: Path) -> None:
    cfg, _store, engine = _make_engine(tmp_path)
    engine.register_capsule("cap_strict", rigor_profile=RigorProfile.STRICT)
    engine.register_capsule("cap_balanced", rigor_profile=RigorProfile.BALANCED)

    doc = cfg.vault_root / "docs" / "evidence.md"
    doc.parent.mkdir(parents=True, exist_ok=True)
    doc.write_text("strict evidence", encoding="utf-8")
    prov = Provenance(
        source_type="document",
        source_id="docs/evidence.md",
        content_hash=compute_sha256_file(doc),
        captured_at="2026-12-10T00:00:00Z",
        verified_by="human",
    )

    ent_a1 = _make_node(
        capsule_id="cap_strict",
        scope=SpaceScope.ENTITY_SANDBOX,
        entity_ref="org:alpha",
        title="Alpha Base",
        content="Token SANDBOX_SHARED for alpha",
        provenance=prov,
    )
    ent_b1 = _make_node(
        capsule_id="cap_strict",
        scope=SpaceScope.ENTITY_SANDBOX,
        entity_ref="org:beta",
        title="Beta Base",
        content="Token SANDBOX_SHARED for beta",
        provenance=prov,
    )
    engine.write_node(ent_a1)
    engine.write_node(ent_b1)

    # 1. Cross-entity relation inside STRICT capsule MUST be rejected
    cross_strict = _make_node(
        capsule_id="cap_strict",
        scope=SpaceScope.ENTITY_SANDBOX,
        entity_ref="org:alpha",
        title="Illegal Cross Link",
        content="Trying to link alpha -> beta in strict capsule",
        relations=(RelationRef(type=RelationType.DERIVED_FROM, target_id=ent_b1.id, weight=0.9),),
        provenance=prov,
    )
    with pytest.raises(EntitySandboxBoundaryError):
        engine.write_node(cross_strict)

    # 2. Same-entity relation inside STRICT capsule is allowed
    same_strict = _make_node(
        capsule_id="cap_strict",
        scope=SpaceScope.ENTITY_SANDBOX,
        entity_ref="org:alpha",
        title="Legal Same-Entity Link",
        content="Linking alpha -> alpha",
        relations=(RelationRef(type=RelationType.DERIVED_FROM, target_id=ent_a1.id, weight=0.9),),
        provenance=prov,
    )
    engine.write_node(same_strict)

    # 3. Cross-entity relation in BALANCED capsule is allowed
    bal_a = _make_node(
        capsule_id="cap_balanced", scope=SpaceScope.ENTITY_SANDBOX, entity_ref="proj:x", title="Proj X"
    )
    bal_b = _make_node(
        capsule_id="cap_balanced",
        scope=SpaceScope.ENTITY_SANDBOX,
        entity_ref="proj:y",
        title="Proj Y",
        relations=(RelationRef(type=RelationType.BELONGS_TO, target_id=bal_a.id, weight=0.8),),
    )
    engine.write_node(bal_a)
    engine.write_node(bal_b)

    # 4. Spreading activation boundary predicate + entity-filtered search & listing
    assert can_spread_edge(
        {"capsule_id": "cap_strict", "entity_ref": "org:alpha"},
        {"capsule_id": "cap_strict", "entity_ref": "org:beta"},
        RigorProfile.STRICT,
    ) is False
    assert can_spread_edge(
        {"capsule_id": "cap_strict", "entity_ref": "org:alpha"},
        {"capsule_id": "cap_strict", "entity_ref": "org:alpha"},
        RigorProfile.STRICT,
    ) is True
    assert can_spread_edge(
        {"capsule_id": "cap_balanced", "entity_ref": "proj:x"},
        {"capsule_id": "cap_balanced", "entity_ref": "proj:y"},
        RigorProfile.BALANCED,
    ) is True

    alpha_hits = engine.search_lexical("SANDBOX_SHARED", capsule_ids={"cap_strict"}, entity_ref="org:alpha")
    assert [h.node_id for h in alpha_hits] == [ent_a1.id]
    assert engine.list_entities("cap_strict") == ["org:alpha", "org:beta"]


def test_unregistered_capsule_and_unopened_store_rejected(tmp_path: Path) -> None:
    cfg, _store, engine = _make_engine(tmp_path)
    orphan_node = _make_node(capsule_id="cap_missing", title="Missing cap")
    with pytest.raises(CapsuleNotFoundError):
        engine.write_node(orphan_node)

    # Unopened pure-constructed TransactionalStore rejected by Plan A guard
    unopened = TransactionalStore(config=cfg)
    with pytest.raises(StartupRecoveryError):
        SpaceTopologyEngine(unopened)
