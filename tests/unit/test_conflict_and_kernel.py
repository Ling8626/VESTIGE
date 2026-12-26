"""Unit tests for Phase 3 / Task 3.3 — Context Override Isolation, Conflict Review Flow, and MemoryKernel."""

from __future__ import annotations

from pathlib import Path

import pytest

from synapse_core.config import SynapseConfig, VaultPathGuard
from synapse_core.doctor.health_check import run_health_check
from synapse_core.doctor.rebuilder import rebuild_index
from synapse_core.kernel.conflict import (
    ConflictReviewError,
    ReviewDecision,
    ReviewNotFoundError,
)
from synapse_core.kernel.memory_kernel import (
    MemoryKernel,
    RetainAction,
)
from synapse_core.kernel.models import (
    BindingScope,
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
from synapse_core.kernel.rigor import RigorPolicyError, WriteSource
from synapse_core.storage.transactional_store import (
    StartupRecoveryError,
    TransactionalStore,
)
from synapse_core.storage.vault_files import compute_sha256_file


def _make_kernel(
    tmp_path: Path, name: str = "vault"
) -> tuple[SynapseConfig, TransactionalStore, MemoryKernel, Provenance]:
    vault_root = tmp_path / name
    VaultPathGuard.assert_not_formal_vault(vault_root)
    VaultPathGuard.initialize_vault_skeleton(vault_root)
    doc = vault_root / "docs" / "agreement.md"
    doc.parent.mkdir(parents=True, exist_ok=True)
    doc.write_text("Verified agreement reference", encoding="utf-8")
    prov = Provenance(
        source_type="document",
        source_id="docs/agreement.md",
        locator="L1-L2",
        content_hash=compute_sha256_file(doc),
        captured_at="2026-12-10T00:00:00Z",
        verified_by="human",
    )
    cfg = SynapseConfig(vault_root=vault_root, code_root=tmp_path / f"code_{name}")
    store = TransactionalStore.open(config=cfg)
    kernel = MemoryKernel(store)
    return cfg, store, kernel, prov


def _make_node(
    *,
    capsule_id: str,
    scope: SpaceScope = SpaceScope.ENTITY_SANDBOX,
    zone: Zone = Zone.FACTUAL,
    entity_ref: str | None = "org:acme",
    binding_scope: BindingScope = BindingScope.ENTITY_DEFAULT,
    slot_key: str | None = "payment_cycle",
    context_id: str | None = None,
    title: str = "Rule V1",
    content: str = "Net 30 default",
    initial_status: InitialStatus = InitialStatus.ACTIVE,
    supersedes: str | None = None,
    trust_tier: TrustTier = TrustTier.VERIFIED,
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
        context_id=context_id,
        initial_status=initial_status,
        supersedes=supersedes,
        trust_tier=trust_tier,
        provenance=provenance,
        created_at="2026-12-10T00:00:00Z",
        privacy_level=PrivacyLevel.PERSONAL,
    )


def test_context_override_zero_pollution_on_entity_default(tmp_path: Path) -> None:
    cfg, store, kernel, prov = _make_kernel(tmp_path)
    kernel.spaces.register_capsule("cap_strict", rigor_profile=RigorProfile.STRICT)

    v1 = _make_node(
        capsule_id="cap_strict",
        title="Default Net 30",
        content="Long-term default is Net 30.",
        provenance=prov,
    )
    res_v1 = kernel.retain(v1, source=WriteSource.HUMAN, human_confirmed=True)
    assert res_v1.action == RetainAction.SAVED
    v1_file = cfg.capsules_dir / "cap_strict" / "factual" / f"{v1.id}.md"
    v1_sha = compute_sha256_file(v1_file)

    # Write a one-time context_override for task:2026_099 (must NOT touch entity_default!)
    ov = _make_node(
        capsule_id="cap_strict",
        binding_scope=BindingScope.CONTEXT_OVERRIDE,
        slot_key="payment_cycle",
        context_id="task:2026_099",
        title="Task 099 Prepay Override",
        content="For task 099 only, require 100% prepay.",
        provenance=prov,
    )
    res_ov = kernel.retain(ov, source=WriteSource.HUMAN, human_confirmed=True)
    assert res_ov.action == RetainAction.SAVED

    # Default slot remains active & byte-identical
    assert store.get_node_record(v1.id)["effective_status"] == "active"
    assert store.get_node_record(v1.id)["superseded_by"] is None
    assert compute_sha256_file(v1_file) == v1_sha

    # Slot query without context_id returns only default; with context_id returns override + default
    slot_default = kernel.get_slot_state("cap_strict", "payment_cycle", entity_ref="org:acme")
    assert slot_default.entity_default["id"] == v1.id
    assert slot_default.context_override is None

    slot_ctx = kernel.get_slot_state(
        "cap_strict", "payment_cycle", entity_ref="org:acme", context_id="task:2026_099"
    )
    assert slot_ctx.context_override["id"] == ov.id
    assert slot_ctx.entity_default["id"] == v1.id
    assert run_health_check(cfg).error_count == 0


def test_strict_unconfirmed_default_routes_to_review_inbox_and_approve_supersedes(
    tmp_path: Path,
) -> None:
    cfg, store, kernel, prov = _make_kernel(tmp_path)
    kernel.spaces.register_capsule("cap_strict", rigor_profile=RigorProfile.STRICT)

    v1 = _make_node(
        capsule_id="cap_strict",
        title="Default DDP",
        content="Standard terms DDP.",
        provenance=prov,
    )
    kernel.retain(v1, source=WriteSource.HUMAN, human_confirmed=True)
    v1_file = cfg.capsules_dir / "cap_strict" / "factual" / f"{v1.id}.md"
    v1_sha = compute_sha256_file(v1_file)

    # AI proposes a change to the default slot -> intercepted into review_inbox as candidate!
    v2_proposal = _make_node(
        capsule_id="cap_strict",
        title="Proposed FOB",
        content="AI observed possible switch to FOB.",
        initial_status=InitialStatus.CANDIDATE,
        trust_tier=TrustTier.OBSERVED,
        provenance=prov,
    )
    res_prop = kernel.retain(
        v2_proposal,
        source=WriteSource.AI_CONVERSATION,
        human_confirmed=False,
        reason="Chat mentioned FOB",
    )
    assert res_prop.action == RetainAction.ROUTED_TO_REVIEW_INBOX
    assert res_prop.review_item is not None
    assert res_prop.existing_active_id == v1.id

    # Candidate MUST NOT prematurely supersede active V1!
    assert store.get_node_record(v1.id)["effective_status"] == "active"
    assert store.get_node_record(v1.id)["superseded_by"] is None
    assert store.get_node_record(v2_proposal.id)["effective_status"] == "candidate"
    assert store.get_node_record(v2_proposal.id)["ever_activated"] == 0

    pending = kernel.list_pending_reviews()
    assert len(pending) == 1
    assert pending[0].review_id == res_prop.review_item.review_id
    assert pending[0].node_id == v2_proposal.id

    # Human approves override -> V2 becomes active + ever_activated=1, V1 derived superseded (bidirectional!)
    adj = kernel.adjudicate_review(
        res_prop.review_item.review_id,
        decision=ReviewDecision.APPROVE_OVERRIDE,
        actor="human_owner",
        reason="Confirmed FOB terms",
    )
    assert adj.decision == ReviewDecision.APPROVE_OVERRIDE
    assert adj.activated_node_id == v2_proposal.id
    assert adj.superseded_node_id == v1.id
    assert kernel.list_pending_reviews() == []

    rec_v1 = store.get_node_record(v1.id)
    rec_v2 = store.get_node_record(v2_proposal.id)
    assert rec_v1["effective_status"] == "superseded"
    assert rec_v1["superseded_by"] == v2_proposal.id
    assert rec_v2["effective_status"] == "active"
    assert rec_v2["ever_activated"] == 1
    assert rec_v2["supersedes"] == v1.id
    # Immutable historical file untouched
    assert compute_sha256_file(v1_file) == v1_sha

    # Bidirectional version chain inspectable & survives full rebuild
    chain = kernel.get_version_chain(v2_proposal.id)
    assert [r["id"] for r in chain] == [v1.id, v2_proposal.id]
    rebuild_index(cfg, wipe_derived_dir=True)
    assert store.get_node_record(v1.id)["superseded_by"] == v2_proposal.id
    assert store.get_node_record(v2_proposal.id)["ever_activated"] == 1
    assert run_health_check(cfg).error_count == 0


def test_adjudicate_convert_to_override_and_reject_allows_future_candidates(tmp_path: Path) -> None:
    cfg, store, kernel, prov = _make_kernel(tmp_path)
    kernel.spaces.register_capsule("cap_strict", rigor_profile=RigorProfile.STRICT)

    v1 = _make_node(capsule_id="cap_strict", title="V1 Default", content="Base default", provenance=prov)
    kernel.retain(v1, source=WriteSource.HUMAN, human_confirmed=True)

    # 1. AI proposal V2 -> human converts to one-time context_override!
    v2 = _make_node(
        capsule_id="cap_strict",
        title="Special Exception",
        content="Only applies to batch 88.",
        initial_status=InitialStatus.CANDIDATE,
        trust_tier=TrustTier.OBSERVED,
        provenance=prov,
    )
    r2 = kernel.retain(v2, source=WriteSource.AI_CONVERSATION, human_confirmed=False)
    assert r2.review_item is not None

    # Missing context_id for CONVERT_TO_OVERRIDE rejected cleanly
    with pytest.raises(ConflictReviewError):
        kernel.adjudicate_review(
            r2.review_item.review_id,
            decision=ReviewDecision.CONVERT_TO_OVERRIDE,
            actor="human_owner",
        )

    adj_ov = kernel.adjudicate_review(
        r2.review_item.review_id,
        decision=ReviewDecision.CONVERT_TO_OVERRIDE,
        actor="human_owner",
        context_id="task:batch_88",
        reason="One-time exception only",
    )
    assert adj_ov.override_node_id is not None
    assert store.get_node_record(v1.id)["effective_status"] == "active"
    assert store.get_node_record(v2.id)["effective_status"] == "rejected"
    assert store.get_node_record(v2.id)["ever_activated"] == 0
    ov_rec = store.get_node_record(adj_ov.override_node_id)
    assert ov_rec["binding_scope"] == "context_override"
    assert ov_rec["context_id"] == "task:batch_88"
    assert ov_rec["effective_status"] == "active"

    # 2. Another AI proposal V3 -> human REJECTS -> does NOT block subsequent V4!
    v3 = _make_node(
        capsule_id="cap_strict",
        title="Wrong proposal V3",
        content="Mistaken inference.",
        initial_status=InitialStatus.CANDIDATE,
        trust_tier=TrustTier.OBSERVED,
        provenance=prov,
    )
    r3 = kernel.retain(v3, source=WriteSource.AI_CONVERSATION, human_confirmed=False)
    adj_rej = kernel.adjudicate_review(
        r3.review_item.review_id,
        decision=ReviewDecision.REJECT,
        actor="human_owner",
        reason="Incorrect",
    )
    assert adj_rej.rejected_node_id == v3.id
    assert store.get_node_record(v3.id)["effective_status"] == "rejected"
    assert store.get_node_record(v3.id)["ever_activated"] == 0
    assert store.get_node_record(v1.id)["effective_status"] == "active"

    # 3. Subsequent V4 candidate targeting same V1 succeeds and can be approved!
    v4 = _make_node(
        capsule_id="cap_strict",
        title="Valid proposal V4",
        content="Verified updated default.",
        initial_status=InitialStatus.CANDIDATE,
        trust_tier=TrustTier.OBSERVED,
        provenance=prov,
    )
    r4 = kernel.retain(v4, source=WriteSource.AI_CONVERSATION, human_confirmed=False)
    adj_ok = kernel.adjudicate_review(
        r4.review_item.review_id,
        decision=ReviewDecision.APPROVE_OVERRIDE,
        actor="human_owner",
        reason="Approved V4",
    )
    assert adj_ok.activated_node_id == v4.id
    assert store.get_node_record(v4.id)["effective_status"] == "active"
    assert store.get_node_record(v4.id)["ever_activated"] == 1
    assert store.get_node_record(v1.id)["effective_status"] == "superseded"
    assert store.get_node_record(v1.id)["superseded_by"] == v4.id
    assert run_health_check(cfg).error_count == 0


def test_fluid_auto_evolve_balanced_conflict_core_self_review_and_guards(tmp_path: Path) -> None:
    cfg, store, kernel, _prov = _make_kernel(tmp_path)
    kernel.spaces.register_capsule("cap_fluid", rigor_profile=RigorProfile.FLUID)
    kernel.spaces.register_capsule("cap_balanced", rigor_profile=RigorProfile.BALANCED)

    # 1. Fluid capsule automatically evolves entity_default (supersedes linked automatically)
    f1 = _make_node(
        capsule_id="cap_fluid",
        entity_ref="topic:reading",
        slot_key="current_book",
        title="Book 1",
        content="Reading book A",
        trust_tier=TrustTier.OBSERVED,
    )
    f2 = _make_node(
        capsule_id="cap_fluid",
        entity_ref="topic:reading",
        slot_key="current_book",
        title="Book 2",
        content="Switched to book B",
        trust_tier=TrustTier.OBSERVED,
    )
    kernel.retain(f1, source=WriteSource.AI_CONVERSATION)
    r_f2 = kernel.retain(f2, source=WriteSource.AI_CONVERSATION)
    assert r_f2.action == RetainAction.SUPERSEDED_EXISTING
    assert store.get_node_record(f1.id)["effective_status"] == "superseded"
    assert store.get_node_record(f2.id)["effective_status"] == "active"

    # 2. Balanced capsule: ambiguous conflict routes to review_inbox; high-confidence supersedes
    b1 = _make_node(
        capsule_id="cap_balanced",
        entity_ref="proj:alpha",
        slot_key="build_tool",
        title="Build tool V1",
        content="Using tool A",
        trust_tier=TrustTier.OBSERVED,
    )
    kernel.retain(b1, source=WriteSource.AI_CONVERSATION)
    b_ambig = _make_node(
        capsule_id="cap_balanced",
        entity_ref="proj:alpha",
        slot_key="build_tool",
        title="Build tool maybe B",
        content="Maybe switch to tool B",
        initial_status=InitialStatus.CANDIDATE,
        trust_tier=TrustTier.INFERRED,
    )
    r_ambig = kernel.retain(b_ambig, source=WriteSource.AI_CONVERSATION, ambiguous_conflict=True)
    assert r_ambig.action == RetainAction.ROUTED_TO_REVIEW_INBOX

    # 3. Core Self AI candidate creates review_inbox ticket and promotes to (active, verified)
    cs_cand = _make_node(
        capsule_id="core_self",
        scope=SpaceScope.CORE_SELF,
        zone=Zone.PREFERENCE,
        entity_ref=None,
        binding_scope=BindingScope.STANDALONE,
        slot_key=None,
        title="Core habit candidate",
        content="Prefer explicit linear pipelines over dynamic hooks.",
        initial_status=InitialStatus.CANDIDATE,
        trust_tier=TrustTier.INFERRED,
    )
    r_cs = kernel.retain(cs_cand, source=WriteSource.AI_CONVERSATION, human_confirmed=False)
    assert r_cs.action == RetainAction.ROUTED_TO_REVIEW_INBOX
    assert r_cs.review_item is not None
    kernel.adjudicate_review(
        r_cs.review_item.review_id,
        decision=ReviewDecision.APPROVE_OVERRIDE,
        actor="human_owner",
    )
    cs_rec = store.get_node_record(cs_cand.id)
    assert cs_rec["effective_status"] == "active"
    assert cs_rec["trust_tier"] == "verified"

    # 4. Unknown review_id, Table B violation, and unopened store rejected cleanly
    with pytest.raises(ReviewNotFoundError):
        kernel.adjudicate_review("nonexistent-review", decision=ReviewDecision.REJECT, actor="human")

    kernel.spaces.register_capsule("cap_strict2", rigor_profile=RigorProfile.STRICT)
    bad_strict = _make_node(
        capsule_id="cap_strict2",
        zone=Zone.FACTUAL,
        binding_scope=BindingScope.STANDALONE,
        entity_ref=None,
        slot_key=None,
        scope=SpaceScope.CAPSULE,
        provenance=None,
    )
    with pytest.raises(RigorPolicyError):
        kernel.retain(bad_strict, source=WriteSource.HUMAN, human_confirmed=True)

    with pytest.raises(StartupRecoveryError):
        MemoryKernel(TransactionalStore(config=cfg))


def test_strict_approve_promotes_trust_tier_verified_across_online_rebuild_and_reconcile(
    tmp_path: Path,
) -> None:
    from synapse_core.storage.repository import StorageRepository
    from synapse_core.storage.sync_reconciler import SyncReconciler

    cfg, store, kernel, prov = _make_kernel(tmp_path)
    kernel.spaces.register_capsule("cap_strict", rigor_profile=RigorProfile.STRICT)

    v1 = _make_node(
        capsule_id="cap_strict",
        title="Strict default V1",
        content="Initial DDP terms",
        provenance=prov,
    )
    kernel.retain(v1, source=WriteSource.HUMAN, human_confirmed=True)

    # 1. TransactionalStore / MemoryKernel online APPROVE_OVERRIDE -> trust_tier == 'verified'
    v2 = _make_node(
        capsule_id="cap_strict",
        title="Strict candidate V2",
        content="AI proposed FOB terms",
        initial_status=InitialStatus.CANDIDATE,
        trust_tier=TrustTier.OBSERVED,
        provenance=prov,
    )
    res_prop = kernel.retain(v2, source=WriteSource.AI_CONVERSATION, human_confirmed=False)
    assert res_prop.review_item is not None
    v2_path = cfg.capsules_dir / "cap_strict" / "factual" / f"{v2.id}.md"
    v2_sha_before = compute_sha256_file(v2_path)

    kernel.adjudicate_review(
        res_prop.review_item.review_id,
        decision=ReviewDecision.APPROVE_OVERRIDE,
        actor="human_owner",
        reason="Confirmed FOB terms",
    )
    rec_online = store.get_node_record(v2.id)
    assert rec_online is not None
    assert rec_online["effective_status"] == "active"
    assert rec_online["ever_activated"] == 1
    assert rec_online["trust_tier"] == "verified"
    # Immutable authoritative .md remains untouched
    assert compute_sha256_file(v2_path) == v2_sha_before

    # 2. rebuild-index + SyncReconciler + Doctor remain 100% consistent
    rebuild_index(cfg, wipe_derived_dir=True)
    rec_rebuilt = store.get_node_record(v2.id)
    assert rec_rebuilt is not None and rec_rebuilt["trust_tier"] == "verified"
    SyncReconciler(store).reconcile()
    rec_reconciled = store.get_node_record(v2.id)
    assert rec_reconciled is not None and rec_reconciled["trust_tier"] == "verified"
    assert run_health_check(cfg).error_count == 0

    # 3. Direct StorageRepository.approve_node online branch also promotes trust_tier == 'verified'
    repo = StorageRepository(cfg)
    v3 = _make_node(
        capsule_id="cap_strict",
        title="Strict repo candidate V3",
        content="Proposed CIF terms",
        initial_status=InitialStatus.CANDIDATE,
        trust_tier=TrustTier.OBSERVED,
        supersedes=v2.id,
        provenance=prov,
    )
    repo.save_node(v3)
    repo.approve_node(v3.id, actor="human_owner", reason="Repo direct approve")
    assert repo.get_node_record(v3.id)["trust_tier"] == "verified"
    rebuild_index(cfg, wipe_derived_dir=True)
    assert repo.get_node_record(v3.id)["trust_tier"] == "verified"
