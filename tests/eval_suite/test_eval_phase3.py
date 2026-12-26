"""Phase 3 Memory Evaluation (Eval-3/4/5) — Kernel Zero-Tolerance Deterministic Lock (Task 3.5).

Locks all 5 kernel-level zero-tolerance deterministic invariants specified in
``docs/ARCHITECTURE_v2.1.md`` (§5.1, §5.2) and ``DEVELOPMENT_ROADMAP.md`` Task 3.5 at **100.0%**:
1. Isolation & ACL = 100.0% (Gates 1, 2, 3 — 48 assertions)
2. Versioning / Candidate / Override = 100.0% (Gates 4, 5 — 32 assertions)
3. Trust Integrity & Selective Decay = 100.0% (Gates 6, 7 — 32 assertions)
4. Provenance = 100.0% (Gate 8 — 16 assertions)
5. Correction / Locked Rebuild / Recovery Drill = 100.0% (Gate 9 — 16 assertions)

Total: 128 validated synthetic nodes, 5 capsules + Core Self, 9 gates x 16 assertions = 144 assertions.
All tests run strictly inside isolated ``pytest tmp_path`` vaults; formal ``Memory-Vault`` is never touched.
"""

from __future__ import annotations

import base64
import json
import os
import sqlite3
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
import yaml
from cryptography.exceptions import InvalidTag
from pydantic import ValidationError

from synapse_core.config import SynapseConfig, VaultPathGuard
from synapse_core.doctor.health_check import run_health_check
from synapse_core.doctor.rebuilder import (
    RebuildError,
    rebuild_index,
    rebuild_unlocked_secret_context,
)
from synapse_core.kernel.conflict import ReviewDecision
from synapse_core.kernel.decay import (
    compute_actr_retention,
    get_default_decay_params,
    simulate_vault_decay,
)
from synapse_core.kernel.memory_kernel import MemoryKernel, RetainAction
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
    validate_node_rigor,
)
from synapse_core.kernel.security import (
    CallerAuthError,
    CallerGuard,
    CallerPermissionError,
    CallerProfile,
    CallerRegistry,
    CredentialFirewallError,
    VerifiedCaller,
    check_node_credentials,
)
from synapse_core.kernel.spaces import (
    FROZEN_HISTORICAL_TAG,
    CapsuleReadOnlyError,
    CapsuleStateTransitionError,
    EntitySandboxBoundaryError,
    can_spread_edge,
)
from synapse_core.storage.backup import create_vault_snapshot, restore_vault_snapshot
from synapse_core.storage.crypto import (
    PLAINTEXT_ENVELOPE_WHITELIST,
    EnvelopeDecryptionError,
    EnvelopeIntegrityError,
    InMemoryKeychainBackend,
    VaultCryptoSession,
    VaultInitResult,
    VaultKeyManager,
    decrypt_secret_envelope,
    derive_record_key,
    encrypt_secret_node,
    upgrade_plaintext_node_to_secret,
)
from synapse_core.storage.repository import StorageRepository
from synapse_core.storage.sync_reconciler import SyncReconciler
from synapse_core.storage.transactional_store import TransactionalStore
from synapse_core.storage.vault_files import compute_sha256_file

EVAL3_FIXTURE_PATH = Path(__file__).resolve().parents[1] / "fixtures" / "eval_phase3.json"


def _load_fixture() -> dict[str, Any]:
    return json.loads(EVAL3_FIXTURE_PATH.read_text(encoding="utf-8"))


@dataclass
class _EvalContext:
    fx: dict[str, Any]
    cfg: SynapseConfig
    store: TransactionalStore
    kernel: MemoryKernel
    registry: CallerRegistry
    owner: VerifiedCaller
    pub_caller: VerifiedCaller
    frozen_no_acl_caller: VerifiedCaller
    keychain: InMemoryKeychainBackend
    key_manager: VaultKeyManager
    init_keys: VaultInitResult
    crypto_session: VaultCryptoSession


def _make_prov(fx: dict[str, Any], doc_idx: int = 1) -> Provenance:
    rel = f"docs/ev_{doc_idx:02d}.md"
    raw_hash = compute_sha256_bytes_str(fx["local_docs"][rel])
    return Provenance(
        source_type="document",
        source_id=rel,
        locator=f"section-{doc_idx}",
        content_hash=raw_hash,
        captured_at=f"2026-12-01T{doc_idx:02d}:00:00Z",
        verified_by="human_owner",
    )


def compute_sha256_bytes_str(text: str) -> str:
    import hashlib

    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _materialize_eval_vault(
    tmp_path: Path,
    name: str,
    *,
    include_secrets: bool = True,
    freeze_archive: bool = True,
    dek_rotation_threshold: int = 1 << 24,
) -> _EvalContext:
    fx = _load_fixture()
    vault_root = tmp_path / name
    VaultPathGuard.assert_not_formal_vault(vault_root)
    VaultPathGuard.initialize_vault_skeleton(vault_root)
    (vault_root / "frozen_capsules").mkdir(exist_ok=True)

    for rel, text in fx["local_docs"].items():
        p = vault_root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    for rel, text in fx["local_assets"].items():
        p = vault_root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")

    cfg = SynapseConfig(vault_root=vault_root, code_root=tmp_path / f"code_{name}")
    store = TransactionalStore.open(config=cfg)
    kc = InMemoryKeychainBackend()
    km = VaultKeyManager(cfg, keychain=kc, dek_rotation_threshold=dek_rotation_threshold)
    init_keys = km.initialize_vault_keys()
    session = km.unlock_with_keychain()

    reg = CallerRegistry()
    owner_prof = CallerProfile(
        profile_id="eval_owner",
        allowed_capsules=frozenset({"*"}),
        max_privacy_level=PrivacyLevel.VAULT_SECRET,
        allow_write=True,
        allow_frozen_read=True,
        allow_secret_unlock=True,
        is_human=True,
    )
    pub_prof = CallerProfile(
        profile_id="eval_public_ro",
        allowed_capsules=frozenset({"cap_strict_trade", "cap_balanced_ops", "cap_0123456789abcdef"}),
        max_privacy_level=PrivacyLevel.PUBLIC,
        allow_write=False,
        allow_frozen_read=False,
        allow_secret_unlock=False,
    )
    frozen_no_acl_prof = CallerProfile(
        profile_id="eval_frozen_no_acl",
        allowed_capsules=frozenset({"cap_strict_trade"}),
        max_privacy_level=PrivacyLevel.PERSONAL,
        allow_write=False,
        allow_frozen_read=True,
        allow_secret_unlock=False,
    )
    reg.register_token("eval_owner_tok", owner_prof)
    reg.register_token("eval_pub_tok", pub_prof)
    reg.register_token("eval_frozen_no_acl_tok", frozen_no_acl_prof)
    owner = reg.authenticate("eval_owner_tok")
    pub_caller = reg.authenticate("eval_pub_tok")
    frozen_no_acl = reg.authenticate("eval_frozen_no_acl_tok")

    kernel = MemoryKernel(store, caller_guard=CallerGuard(), key_manager=km, require_caller=False)
    for cap_dict in fx["capsules"]:
        cap = CapsuleMetadata.model_validate(cap_dict)
        kernel.spaces.register_capsule(
            cap.capsule_id, rigor_profile=cap.rigor_profile, created_at=cap.created_at
        )

    for raw_node in fx["nodes"]:
        node = MemoryNode.model_validate(raw_node)
        if node.privacy_level == PrivacyLevel.VAULT_SECRET:
            if not include_secrets:
                continue
            kernel.retain(node, caller=owner, crypto_session=session, human_confirmed=True)
        elif node.initial_status == InitialStatus.CANDIDATE:
            # Core Self candidates are queued cleanly via retain(human_confirmed=False)
            kernel.retain(node, source=WriteSource.AI_CONVERSATION, human_confirmed=False, caller=owner)
        else:
            kernel.retain(node, source=WriteSource.HUMAN, human_confirmed=True, caller=owner)

    if freeze_archive:
        kernel.spaces.begin_distillation("cap_frozen_archive")
        kernel.spaces.freeze_capsule("cap_frozen_archive")

    return _EvalContext(
        fx=fx,
        cfg=cfg,
        store=store,
        kernel=kernel,
        registry=reg,
        owner=owner,
        pub_caller=pub_caller,
        frozen_no_acl_caller=frozen_no_acl,
        keychain=kc,
        key_manager=km,
        init_keys=init_keys,
        crypto_session=session,
    )


def _assert_gate_100pct(gate_name: str, expected_ids: list[str], passed_ids: list[str]) -> None:
    assert len(expected_ids) >= 15, f"{gate_name}: expected >=15 assertions, got {len(expected_ids)}"
    missing = set(expected_ids) - set(passed_ids)
    assert not missing, f"{gate_name}: failed/missing assertions: {sorted(missing)}"
    assert len(passed_ids) == len(expected_ids), f"{gate_name}: {len(passed_ids)}/{len(expected_ids)} != 100%"


# ---------------------------------------------------------------------------
# 0. Fixture Sample Contract & Structural Integrity
# ---------------------------------------------------------------------------


def test_eval_phase3_fixture_meets_v212_sample_contract() -> None:
    fx = _load_fixture()
    assert fx["dataset_version"] == "1.0.0"
    assert fx["schema_version"] == "2.1.2"
    assert fx["random_seed"] == 20261211
    assert fx["model_gen_id"] is None

    assert len(fx["nodes"]) >= 120
    assert len(fx["capsules"]) >= 4
    gates = fx["gates"]
    assert len(gates) == 9
    all_ids: list[str] = []
    invariants: set[str] = set()
    for gate_name, g in gates.items():
        assert len(g["assertions"]) >= 15, f"{gate_name} has <15 assertions"
        invariants.add(g["invariant"])
        all_ids.extend(a["id"] for a in g["assertions"])
    assert len(all_ids) >= 135
    assert len(all_ids) == len(set(all_ids))
    assert invariants == {
        "isolation_and_acl",
        "versioning_candidate_override",
        "trust_integrity",
        "provenance",
        "correction_locked_rebuild_recovery",
    }

    for cap in fx["capsules"]:
        CapsuleMetadata.model_validate(cap)
    for node in fx["nodes"]:
        MemoryNode.model_validate(node)


# ---------------------------------------------------------------------------
# Invariant 1 — Isolation & ACL = 100.0% (Gates 1, 2, 3 — 48 assertions)
# ---------------------------------------------------------------------------


def _run_gate_1(ctx: _EvalContext) -> list[str]:
    gate = ctx.fx["gates"]["gate_1_capsule_and_entity_sandbox_isolation"]
    passed: list[str] = []
    roles = ctx.fx["node_roles"]
    for a in gate["assertions"]:
        kind = a["kind"]
        if kind == "search_capsule_only":
            hits = ctx.kernel.search_lexical(a["query"], capsule_ids=[a["capsule_id"]], caller=ctx.owner)
            assert len(hits) == a["expect_count"]
            assert all(h.capsule_id == a["capsule_id"] for h in hits)
        elif kind == "search_entity_only":
            hits = ctx.kernel.search_lexical(
                a["query"], capsule_ids=[a["capsule_id"]], entity_ref=a["entity_ref"], caller=ctx.owner
            )
            assert len(hits) == a["expect_count"]
            assert all(h.entity_ref == a["entity_ref"] for h in hits)
        elif kind == "strict_cross_entity_link_blocked":
            bad_node = MemoryNode(
                id=generate_ulid(),
                capsule_id="cap_strict_trade",
                zone=Zone.FACTUAL,
                scope=SpaceScope.ENTITY_SANDBOX,
                entity_ref=a["source_entity"],
                title="Cross-entity violation",
                content="Should be blocked by strict sandbox",
                initial_status=InitialStatus.ACTIVE,
                trust_tier=TrustTier.VERIFIED,
                provenance=_make_prov(ctx.fx, 1),
                relations=(RelationRef(type=RelationType.DERIVED_FROM, target_id=roles[a["target_role"]]),),
                created_at="2026-12-14T10:00:00Z",
            )
            with pytest.raises(EntitySandboxBoundaryError):
                ctx.kernel.retain(bad_node, caller=ctx.owner, human_confirmed=True)
        elif kind == "can_spread_edge_check":
            allowed = can_spread_edge(
                {"entity_ref": a["src_entity"]},
                {"entity_ref": a["dst_entity"]},
                RigorProfile(a["capsule_rigor"]),
            )
            assert allowed is a["expect_allowed"]
        elif kind == "can_associate_capsules_check":
            allowed = can_associate_capsules(
                RigorProfile(a["a"]),
                RigorProfile(a["b"]),
                same_capsule=False,
                cross_capsule_authorized=True,
            )
            assert allowed is a["expect_allowed"]
        else:
            raise AssertionError(f"Unknown G1 assertion kind: {kind}")
        passed.append(a["id"])
    return passed


def _run_gate_2(tmp_path: Path) -> list[str]:
    ctx = _materialize_eval_vault(tmp_path, "eval3_g2", include_secrets=False, freeze_archive=False)
    gate = ctx.fx["gates"]["gate_2_frozen_triple_gate_and_in_place_freeze"]
    frozen_dir = ctx.cfg.capsules_dir / "cap_frozen_archive"
    before_shas = {
        p.relative_to(ctx.cfg.vault_root).as_posix(): compute_sha256_file(p)
        for p in sorted(frozen_dir.rglob("*.md"))
    }
    assert len(before_shas) == 20

    # Queue 1 pending review in cap_frozen_archive before distillation to test adjudicate block
    slot_base = MemoryNode(
        id=generate_ulid(), capsule_id="cap_frozen_archive", zone=Zone.FACTUAL,
        scope=SpaceScope.CAPSULE, binding_scope=BindingScope.ENTITY_DEFAULT, slot_key="arch_slot",
        title="Archive Slot V1", content="Base archive slot", initial_status=InitialStatus.ACTIVE,
        trust_tier=TrustTier.OBSERVED, created_at="2026-12-10T00:00:00Z",
    )
    ctx.kernel.retain(slot_base, caller=ctx.owner, human_confirmed=True)
    slot_cand = MemoryNode(
        id=generate_ulid(), capsule_id="cap_frozen_archive", zone=Zone.FACTUAL,
        scope=SpaceScope.CAPSULE, binding_scope=BindingScope.ENTITY_DEFAULT, slot_key="arch_slot",
        title="Archive Slot V2", content="Pending archive slot", initial_status=InitialStatus.CANDIDATE,
        trust_tier=TrustTier.OBSERVED, created_at="2026-12-10T01:00:00Z",
    )
    rev_res = ctx.kernel.retain(
        slot_cand, source=WriteSource.AI_CONVERSATION, ambiguous_conflict=True, caller=ctx.owner
    )
    assert rev_res.review_item is not None
    sample_node = MemoryNode(
        id=generate_ulid(), capsule_id="cap_frozen_archive", zone=Zone.FACTUAL,
        scope=SpaceScope.CAPSULE, title="Blocked write", content="Must fail when not active",
        created_at="2026-12-10T02:00:00Z",
    )

    passed: list[str] = []
    for a in gate["assertions"]:
        kind = a["kind"]
        if kind == "invalid_direct_active_to_frozen_blocked":
            with pytest.raises(CapsuleStateTransitionError):
                ctx.kernel.spaces.freeze_capsule("cap_frozen_archive")
        elif kind == "distilling_blocks_retain":
            ctx.kernel.spaces.begin_distillation("cap_frozen_archive")
            with pytest.raises(CapsuleReadOnlyError):
                ctx.kernel.retain(sample_node, caller=ctx.owner, human_confirmed=True)
        elif kind == "distilling_blocks_adjudicate":
            with pytest.raises(CapsuleReadOnlyError):
                ctx.kernel.adjudicate_review(
                    rev_res.review_item.review_id,
                    decision=ReviewDecision.APPROVE_OVERRIDE,
                    actor="human",
                    caller=ctx.owner,
                )
        elif kind == "in_place_freeze_preserves_all_20_sha256":
            ctx.kernel.spaces.freeze_capsule("cap_frozen_archive")
            for rel, sha in before_shas.items():
                assert compute_sha256_file(ctx.cfg.vault_root / rel) == sha
        elif kind == "legacy_frozen_capsules_dir_empty":
            assert list((ctx.cfg.vault_root / "frozen_capsules").iterdir()) == []
        elif kind == "frozen_blocks_retain":
            with pytest.raises(CapsuleReadOnlyError):
                ctx.kernel.retain(sample_node, caller=ctx.owner, human_confirmed=True)
        elif kind == "frozen_blocks_rollback":
            with pytest.raises(CapsuleReadOnlyError):
                ctx.kernel.rollback(
                    current_head_id=slot_base.id,
                    target_historical_id=slot_base.id,
                    caller=ctx.owner,
                )
        elif kind == "default_search_zero_frozen_hits":
            assert ctx.kernel.search_lexical(a["query"], include_frozen=False, caller=ctx.owner) == []
        elif kind == "frozen_zero_topk_crowding":
            hits = ctx.kernel.search_lexical(a["query"], limit=5, include_frozen=False, caller=ctx.owner)
            assert len(hits) == 4
            assert all(h.capsule_id != "cap_frozen_archive" for h in hits)
        elif kind == "triple_gate_missing_allow_frozen_read":
            assert ctx.kernel.search_lexical(a["query"], include_frozen=True, caller=ctx.pub_caller) == []
        elif kind == "triple_gate_missing_include_frozen":
            assert ctx.kernel.search_lexical(a["query"], include_frozen=False, caller=ctx.owner) == []
        elif kind == "triple_gate_missing_capsule_acl":
            assert ctx.kernel.search_lexical(a["query"], include_frozen=True, caller=ctx.frozen_no_acl_caller) == []
        elif kind == "triple_gate_full_penetration_with_badge":
            hits = ctx.kernel.search_lexical(a["query"], include_frozen=True, caller=ctx.owner)
            assert len(hits) == 1 and hits[0].frozen_tag == FROZEN_HISTORICAL_TAG
        elif kind == "unfreeze_restores_writable_and_refreeze_ok":
            ctx.kernel.spaces.unfreeze_capsule("cap_frozen_archive")
            ctx.kernel.retain(sample_node, caller=ctx.owner, human_confirmed=True)
            ctx.kernel.spaces.begin_distillation("cap_frozen_archive")
            ctx.kernel.spaces.freeze_capsule("cap_frozen_archive")
        else:
            raise AssertionError(f"Unknown G2 assertion kind: {kind}")
        passed.append(a["id"])
    return passed


def _run_gate_3(ctx: _EvalContext) -> list[str]:
    gate = ctx.fx["gates"]["gate_3_caller_guard_and_credential_firewall"]
    strict_kernel = MemoryKernel(ctx.store, require_caller=True)
    roles = ctx.fx["node_roles"]
    sample_plain = MemoryNode(
        id=generate_ulid(), capsule_id="cap_balanced_ops", zone=Zone.FACTUAL,
        scope=SpaceScope.CAPSULE, title="ReqCaller Test", content="Plain write test",
        created_at="2026-12-14T10:00:00Z", privacy_level=PrivacyLevel.PERSONAL,
    )
    passed: list[str] = []
    for a in gate["assertions"]:
        kind = a["kind"]
        if kind == "forged_verified_caller_rejected":
            with pytest.raises(CallerAuthError):
                VerifiedCaller(profile=ctx.owner.profile)
        elif kind == "invalid_token_rejected":
            with pytest.raises(CallerAuthError):
                ctx.registry.authenticate("completely_wrong_token")
        elif kind == "require_caller_blocks_retain":
            with pytest.raises(CallerAuthError):
                strict_kernel.retain(sample_plain, caller=None)
        elif kind == "require_caller_blocks_search_lexical":
            with pytest.raises(CallerAuthError):
                strict_kernel.search_lexical("STRICT_NORDIC_MARKER_01", caller=None)
        elif kind == "require_caller_blocks_list_pending_reviews":
            with pytest.raises(CallerAuthError):
                strict_kernel.list_pending_reviews(caller=None)
        elif kind == "require_caller_blocks_adjudicate_review":
            with pytest.raises(CallerAuthError):
                strict_kernel.adjudicate_review("nonexistent", decision=ReviewDecision.REJECT, actor="x", caller=None)
        elif kind == "require_caller_blocks_rollback":
            with pytest.raises(CallerAuthError):
                strict_kernel.rollback(current_head_id=roles["strict_nordic_01"], target_historical_id=roles["strict_nordic_01"], caller=None)
        elif kind == "require_caller_blocks_get_slot_state":
            with pytest.raises(CallerAuthError):
                strict_kernel.get_slot_state("cap_strict_trade", "incoterms", entity_ref="org:nordic", caller=None)
        elif kind == "require_caller_blocks_get_version_chain":
            with pytest.raises(CallerAuthError):
                strict_kernel.get_version_chain(roles["strict_nordic_01"], caller=None)
        elif kind == "public_caller_privacy_ceiling_blocks_personal":
            # strict_nordic_03 has privacy_level='personal'
            assert strict_kernel.search_lexical("STRICT_NORDIC_MARKER_03", caller=ctx.pub_caller) == []
            assert len(strict_kernel.search_lexical("STRICT_NORDIC_MARKER_01", caller=ctx.pub_caller)) == 1
        elif kind == "public_caller_blocked_from_read_secret_node":
            with pytest.raises(CallerPermissionError):
                ctx.kernel.read_secret_node(
                    roles["secret_node_01"], caller=ctx.pub_caller, crypto_session=ctx.crypto_session
                )
        elif kind == "readonly_caller_blocked_on_mutations":
            with pytest.raises(CallerPermissionError):
                strict_kernel.retain(sample_plain, caller=ctx.pub_caller)
            with pytest.raises(CallerPermissionError):
                strict_kernel.adjudicate_review("nonexistent", decision=ReviewDecision.REJECT, actor="x", caller=ctx.pub_caller)
            with pytest.raises(CallerPermissionError):
                strict_kernel.rollback(current_head_id=roles["strict_nordic_01"], target_historical_id=roles["strict_nordic_01"], caller=ctx.pub_caller)
        elif kind == "cred_firewall_blocks_no_echo":
            leaked = a["secret"]
            bad = MemoryNode(
                id=generate_ulid(), capsule_id="cap_balanced_ops", zone=Zone.FACTUAL,
                scope=SpaceScope.CAPSULE, title="Cred leak", content=f"Token: {leaked}",
                created_at="2026-12-14T10:00:00Z", privacy_level=PrivacyLevel.PERSONAL,
            )
            with pytest.raises(CredentialFirewallError) as exc_info:
                ctx.kernel.retain(bad, caller=ctx.owner, human_confirmed=True)
            assert leaked not in str(exc_info.value)
        elif kind == "cred_firewall_allows_born_secret":
            born = MemoryNode(
                id=generate_ulid(), capsule_id="cap_0123456789abcdef", zone=Zone.FACTUAL,
                scope=SpaceScope.CAPSULE, title="Born Secret",
                content="Born secret token sk-proj-bornallowed1234567890abcd",
                created_at="2026-12-14T10:00:00Z", privacy_level=PrivacyLevel.VAULT_SECRET,
            )
            check_node_credentials(born)
        else:
            raise AssertionError(f"Unknown G3 assertion kind: {kind}")
        passed.append(a["id"])
    return passed


def test_eval3_invariant1_isolation_and_acl_100pct(tmp_path: Path) -> None:
    ctx = _materialize_eval_vault(tmp_path, "eval3_inv1", include_secrets=True, freeze_archive=True)
    g1_exp = [a["id"] for a in ctx.fx["gates"]["gate_1_capsule_and_entity_sandbox_isolation"]["assertions"]]
    g2_exp = [a["id"] for a in ctx.fx["gates"]["gate_2_frozen_triple_gate_and_in_place_freeze"]["assertions"]]
    g3_exp = [a["id"] for a in ctx.fx["gates"]["gate_3_caller_guard_and_credential_firewall"]["assertions"]]

    g1_pass = _run_gate_1(ctx)
    g2_pass = _run_gate_2(tmp_path)
    g3_pass = _run_gate_3(ctx)

    _assert_gate_100pct("Gate 1", g1_exp, g1_pass)
    _assert_gate_100pct("Gate 2", g2_exp, g2_pass)
    _assert_gate_100pct("Gate 3", g3_exp, g3_pass)
    assert len(g1_pass) + len(g2_pass) + len(g3_pass) == 48


# ---------------------------------------------------------------------------
# Invariant 2 — Versioning / Candidate / Override = 100.0% (Gates 4, 5 — 32 assertions)
# ---------------------------------------------------------------------------


def _run_gate_4(ctx: _EvalContext) -> list[str]:
    gate = ctx.fx["gates"]["gate_4_versioning_candidate_and_review_adjudication"]
    roles = ctx.fx["node_roles"]
    prov = _make_prov(ctx.fx, 1)
    v1_nordic_id = roles["strict_nordic_01"]
    v1_nordic_path = ctx.cfg.vault_root / str(ctx.store.get_node_record(v1_nordic_id)["file_relpath"])
    v1_nordic_sha = compute_sha256_file(v1_nordic_path)
    state: dict[str, Any] = {}
    passed: list[str] = []

    for a in gate["assertions"]:
        kind = a["kind"]
        if kind == "strict_ai_proposal_routes_to_inbox":
            v2 = MemoryNode(
                id=generate_ulid(), capsule_id="cap_strict_trade", zone=Zone.FACTUAL,
                scope=SpaceScope.ENTITY_SANDBOX, entity_ref=a["entity_ref"],
                binding_scope=BindingScope.ENTITY_DEFAULT, slot_key=a["slot_key"],
                title="Nordic Incoterms V2", content="Proposed FOB terms",
                initial_status=InitialStatus.CANDIDATE, trust_tier=TrustTier.OBSERVED,
                provenance=prov, created_at="2026-12-14T11:00:00Z",
            )
            r = ctx.kernel.retain(v2, source=WriteSource.AI_CONVERSATION, idempotency_key="g4-idem-1", caller=ctx.owner)
            assert r.action == RetainAction.ROUTED_TO_REVIEW_INBOX and r.review_item is not None
            state["v2_nordic"] = v2
            state["rev_nordic"] = r.review_item
        elif kind == "candidate_does_not_supersede_active":
            assert ctx.store.get_node_record(v1_nordic_id)["effective_status"] == "active"
            assert ctx.store.get_node_record(v1_nordic_id)["superseded_by"] is None
            assert ctx.store.get_node_record(state["v2_nordic"].id)["effective_status"] == "candidate"
            assert ctx.store.get_node_record(state["v2_nordic"].id)["ever_activated"] == 0
        elif kind == "idempotent_retain_replay_single_review_card":
            r_dup = ctx.kernel.retain(
                state["v2_nordic"], source=WriteSource.AI_CONVERSATION, idempotency_key="g4-idem-1", caller=ctx.owner
            )
            assert r_dup.review_item is not None and r_dup.review_item.review_id == state["rev_nordic"].review_id
            matching = [it for it in ctx.kernel.list_pending_reviews() if it.node_id == state["v2_nordic"].id]
            assert len(matching) == 1
        elif kind == "approve_override_activates_and_verifies":
            ctx.kernel.adjudicate_review(
                state["rev_nordic"].review_id, decision=ReviewDecision.APPROVE_OVERRIDE, actor="owner", caller=ctx.owner
            )
            rec = ctx.store.get_node_record(state["v2_nordic"].id)
            assert rec["effective_status"] == "active" and rec["ever_activated"] == 1 and rec["trust_tier"] == "verified"
        elif kind == "approve_override_demotes_pred_bidirectionally":
            rec_v1 = ctx.store.get_node_record(v1_nordic_id)
            assert rec_v1["effective_status"] == "superseded" and rec_v1["superseded_by"] == state["v2_nordic"].id
        elif kind == "approve_override_keeps_pred_file_immutable":
            assert compute_sha256_file(v1_nordic_path) == v1_nordic_sha
        elif kind == "approve_override_version_chain_ordered":
            chain = ctx.kernel.get_version_chain(state["v2_nordic"].id, caller=ctx.owner)
            assert [r["id"] for r in chain] == [v1_nordic_id, state["v2_nordic"].id]
        elif kind == "approve_override_survives_rebuild_with_verified_tier":
            rebuild_index(ctx.cfg, wipe_derived_dir=True)
            rec = ctx.store.get_node_record(state["v2_nordic"].id)
            assert rec["effective_status"] == "active" and rec["trust_tier"] == "verified"
        elif kind == "reject_candidate_sets_rejected_ever_activated_zero":
            v2a = MemoryNode(
                id=generate_ulid(), capsule_id="cap_strict_trade", zone=Zone.FACTUAL,
                scope=SpaceScope.ENTITY_SANDBOX, entity_ref=a["entity_ref"],
                binding_scope=BindingScope.ENTITY_DEFAULT, slot_key=a["slot_key"],
                title="Alpine Rejected V2", content="Bad alpine proposal",
                initial_status=InitialStatus.CANDIDATE, trust_tier=TrustTier.OBSERVED,
                provenance=prov, created_at="2026-12-14T11:05:00Z",
            )
            r = ctx.kernel.retain(v2a, source=WriteSource.AI_CONVERSATION, caller=ctx.owner)
            ctx.kernel.adjudicate_review(r.review_item.review_id, decision=ReviewDecision.REJECT, actor="owner", caller=ctx.owner)
            rec = ctx.store.get_node_record(v2a.id)
            assert rec["effective_status"] == "rejected" and rec["ever_activated"] == 0
            state["alpine_rejected"] = v2a
        elif kind == "reject_preserves_active_v1":
            v1_alp = roles[a["base_role"]]
            assert ctx.store.get_node_record(v1_alp)["effective_status"] == "active"
            assert ctx.store.get_node_record(v1_alp)["superseded_by"] is None
        elif kind == "post_reject_new_candidate_can_supersede_v1":
            v3a = MemoryNode(
                id=generate_ulid(), capsule_id="cap_strict_trade", zone=Zone.FACTUAL,
                scope=SpaceScope.ENTITY_SANDBOX, entity_ref="org:alpine",
                binding_scope=BindingScope.ENTITY_DEFAULT, slot_key="incoterms",
                title="Alpine Approved V3", content="Approved CIF terms",
                initial_status=InitialStatus.CANDIDATE, trust_tier=TrustTier.OBSERVED,
                provenance=prov, created_at="2026-12-14T11:10:00Z",
            )
            r = ctx.kernel.retain(v3a, source=WriteSource.AI_CONVERSATION, caller=ctx.owner)
            ctx.kernel.adjudicate_review(r.review_item.review_id, decision=ReviewDecision.APPROVE_OVERRIDE, actor="owner", caller=ctx.owner)
            assert ctx.store.get_node_record(v3a.id)["effective_status"] == "active"
            assert ctx.store.get_node_record(v3a.id)["trust_tier"] == "verified"
            state["alpine_v3"] = v3a
        elif kind == "post_reject_rebuild_parity":
            rebuild_index(ctx.cfg, wipe_derived_dir=True)
            v1_alp = roles[a["base_role"]]
            assert ctx.store.get_node_record(v1_alp)["superseded_by"] == state["alpine_v3"].id
            assert ctx.store.get_node_record(state["alpine_v3"].id)["trust_tier"] == "verified"
        elif kind == "balanced_ambiguous_conflict_routes_to_inbox":
            b_amb = MemoryNode(
                id=generate_ulid(), capsule_id="cap_balanced_ops", zone=Zone.FACTUAL,
                scope=SpaceScope.ENTITY_SANDBOX, entity_ref="proj:apollo",
                binding_scope=BindingScope.ENTITY_DEFAULT, slot_key="build_tool",
                title="Ambiguous build tool", content="Maybe switch to Bazel",
                initial_status=InitialStatus.CANDIDATE, trust_tier=TrustTier.INFERRED,
                created_at="2026-12-14T11:15:00Z",
            )
            r = ctx.kernel.retain(b_amb, source=WriteSource.AI_CONVERSATION, ambiguous_conflict=True, caller=ctx.owner)
            assert r.action == RetainAction.ROUTED_TO_REVIEW_INBOX
        elif kind == "fluid_auto_supersedes_without_inbox":
            fl_new = MemoryNode(
                id=generate_ulid(), capsule_id="cap_fluid_daily", zone=Zone.PREFERENCE,
                scope=SpaceScope.ENTITY_SANDBOX, entity_ref="topic:reading",
                binding_scope=BindingScope.ENTITY_DEFAULT, slot_key="habit_1",
                title="Reading Habit V2", content="Switched to morning reading",
                trust_tier=TrustTier.OBSERVED, created_at="2026-12-14T11:20:00Z",
            )
            r = ctx.kernel.retain(fl_new, source=WriteSource.AI_CONVERSATION, caller=ctx.owner)
            assert r.action == RetainAction.SUPERSEDED_EXISTING
        elif kind == "rejected_node_cannot_be_resurrected":
            with pytest.raises(Exception):
                ctx.store.approve_node(state["alpine_rejected"].id, actor="owner", reason="illegal")
        elif kind == "direct_repo_approve_and_reconciler_verified_parity":
            repo = StorageRepository(ctx.cfg)
            v4 = MemoryNode(
                id=generate_ulid(), capsule_id="cap_strict_trade", zone=Zone.FACTUAL,
                scope=SpaceScope.ENTITY_SANDBOX, entity_ref="org:pacific",
                binding_scope=BindingScope.ENTITY_DEFAULT, slot_key="incoterms",
                title="Pacific Repo Approved", content="Approved DAP",
                initial_status=InitialStatus.CANDIDATE, trust_tier=TrustTier.OBSERVED,
                supersedes=roles["strict_pacific_01"], provenance=prov,
                created_at="2026-12-14T11:25:00Z",
            )
            repo.save_node(v4)
            repo.approve_node(v4.id, actor="owner", reason="repo parity")
            assert repo.get_node_record(v4.id)["trust_tier"] == "verified"
            SyncReconciler(ctx.store).reconcile()
            assert repo.get_node_record(v4.id)["trust_tier"] == "verified"
        else:
            raise AssertionError(f"Unknown G4 assertion kind: {kind}")
        passed.append(a["id"])
    return passed


def _run_gate_5(ctx: _EvalContext) -> list[str]:
    gate = ctx.fx["gates"]["gate_5_slot_uniqueness_and_override_isolation"]
    roles = ctx.fx["node_roles"]
    prov = _make_prov(ctx.fx, 2)
    def_id = roles["strict_nordic_02"]  # payment_terms entity_default
    def_path = ctx.cfg.vault_root / str(ctx.store.get_node_record(def_id)["file_relpath"])
    def_sha = compute_sha256_file(def_path)
    state: dict[str, Any] = {}
    passed: list[str] = []

    def _dup_sql_insert(node: MemoryNode, ever_act: int = 1) -> None:
        ctx.store.repository.sqlite.upsert_node(
            node, effective_status=InitialStatus.ACTIVE, ever_activated=ever_act,  # type: ignore[arg-type]
            file_relpath=f"capsules/{node.capsule_id}/factual/{node.id}.md",
            file_sha256="a" * 64,
        )

    for a in gate["assertions"]:
        kind = a["kind"]
        if kind == "unique_idx_entity_default_with_entity":
            dup = MemoryNode(
                id=generate_ulid(), capsule_id="cap_strict_trade", zone=Zone.FACTUAL,
                scope=SpaceScope.ENTITY_SANDBOX, entity_ref="org:nordic",
                binding_scope=BindingScope.ENTITY_DEFAULT, slot_key="payment_terms",
                title="Dup", content="Dup", trust_tier=TrustTier.VERIFIED,
                provenance=prov, created_at="2026-12-14T12:00:00Z",
            )
            with pytest.raises(sqlite3.IntegrityError):
                _dup_sql_insert(dup)
        elif kind == "unique_idx_entity_default_capsule_scope":
            dup = MemoryNode(
                id=generate_ulid(), capsule_id="cap_strict_trade", zone=Zone.FACTUAL,
                scope=SpaceScope.CAPSULE, binding_scope=BindingScope.ENTITY_DEFAULT,
                slot_key="default_currency", title="Dup", content="Dup",
                trust_tier=TrustTier.VERIFIED, provenance=prov, created_at="2026-12-14T12:00:00Z",
            )
            with pytest.raises(sqlite3.IntegrityError):
                _dup_sql_insert(dup)
        elif kind == "unique_idx_context_override_with_entity":
            dup = MemoryNode(
                id=generate_ulid(), capsule_id="cap_strict_trade", zone=Zone.FACTUAL,
                scope=SpaceScope.ENTITY_SANDBOX, entity_ref="org:nordic",
                binding_scope=BindingScope.CONTEXT_OVERRIDE, slot_key="incoterms",
                context_id="order_2026_01", title="Dup", content="Dup",
                trust_tier=TrustTier.VERIFIED, provenance=prov, created_at="2026-12-14T12:00:00Z",
            )
            with pytest.raises(sqlite3.IntegrityError):
                _dup_sql_insert(dup)
        elif kind == "unique_idx_context_override_capsule_scope":
            ov1 = MemoryNode(
                id=generate_ulid(), capsule_id="cap_balanced_ops", zone=Zone.FACTUAL,
                scope=SpaceScope.CAPSULE, binding_scope=BindingScope.CONTEXT_OVERRIDE,
                slot_key="ci_runner", context_id="release_q4", title="Cap Ov 1", content="Ov1",
                created_at="2026-12-14T12:00:00Z",
            )
            ctx.kernel.retain(ov1, caller=ctx.owner, human_confirmed=True)
            dup = ov1.model_copy(update={"id": generate_ulid(), "title": "Cap Ov Dup"})
            with pytest.raises(sqlite3.IntegrityError):
                _dup_sql_insert(dup)
        elif kind == "unique_idx_ever_activated_formal_successor":
            s1 = MemoryNode(
                id=generate_ulid(), capsule_id="cap_balanced_ops", zone=Zone.FACTUAL,
                scope=SpaceScope.CAPSULE, title="Succ 1", content="S1",
                supersedes=roles["bal_cap_02"], created_at="2026-12-14T12:01:00Z",
            )
            ctx.kernel.retain(s1, caller=ctx.owner, human_confirmed=True)
            s2 = s1.model_copy(update={"id": generate_ulid(), "title": "Succ 2"})
            with pytest.raises(sqlite3.IntegrityError):
                _dup_sql_insert(s2)
        elif kind == "context_override_zero_pollution_on_default_status":
            ov = MemoryNode(
                id=generate_ulid(), capsule_id="cap_strict_trade", zone=Zone.FACTUAL,
                scope=SpaceScope.ENTITY_SANDBOX, entity_ref="org:nordic",
                binding_scope=BindingScope.CONTEXT_OVERRIDE, slot_key="payment_terms",
                context_id="order_2026_99", title="One-off NET15", content="Only for order 99",
                trust_tier=TrustTier.VERIFIED, provenance=prov, created_at="2026-12-14T12:02:00Z",
            )
            ctx.kernel.retain(ov, caller=ctx.owner, human_confirmed=True)
            assert ctx.store.get_node_record(def_id)["effective_status"] == "active"
            state["ov_99"] = ov
        elif kind == "context_override_zero_pollution_on_default_sha256":
            assert compute_sha256_file(def_path) == def_sha
        elif kind == "multiple_context_overrides_coexist_isolated":
            v_o1 = ctx.kernel.get_slot_state("cap_strict_trade", "incoterms", entity_ref="org:nordic", context_id="order_2026_01", caller=ctx.owner)
            v_o2 = ctx.kernel.get_slot_state("cap_strict_trade", "incoterms", entity_ref="org:nordic", context_id="order_2026_02", caller=ctx.owner)
            assert v_o1.context_override is not None and v_o2.context_override is not None
            assert v_o1.context_override["id"] != v_o2.context_override["id"]
        elif kind == "get_slot_state_separates_default_and_override":
            sv = ctx.kernel.get_slot_state(
                "cap_strict_trade", "payment_terms", entity_ref="org:nordic", context_id="order_2026_99", caller=ctx.owner
            )
            assert sv.entity_default is not None and sv.entity_default["id"] == def_id
            assert sv.context_override is not None and sv.context_override["id"] == state["ov_99"].id
        elif kind == "convert_to_override_creates_active_override":
            cand = MemoryNode(
                id=generate_ulid(), capsule_id="cap_strict_trade", zone=Zone.FACTUAL,
                scope=SpaceScope.ENTITY_SANDBOX, entity_ref="org:nordic",
                binding_scope=BindingScope.ENTITY_DEFAULT, slot_key="payment_terms",
                title="AI proposed prepayment", content="Prepay batch 77",
                initial_status=InitialStatus.CANDIDATE, trust_tier=TrustTier.OBSERVED,
                provenance=prov, created_at="2026-12-14T12:05:00Z",
            )
            r = ctx.kernel.retain(cand, source=WriteSource.AI_CONVERSATION, caller=ctx.owner)
            adj = ctx.kernel.adjudicate_review(
                r.review_item.review_id, decision=ReviewDecision.CONVERT_TO_OVERRIDE,
                actor="owner", context_id="batch_77", caller=ctx.owner,
            )
            assert adj.override_node_id is not None
            assert ctx.store.get_node_record(adj.override_node_id)["effective_status"] == "active"
            state["conv_cand"] = cand
        elif kind == "convert_to_override_rejects_default_candidate":
            rec = ctx.store.get_node_record(state["conv_cand"].id)
            assert rec["effective_status"] == "rejected" and rec["ever_activated"] == 0
        elif kind == "convert_to_override_keeps_entity_default_active":
            assert ctx.store.get_node_record(def_id)["effective_status"] == "active"
        elif kind == "rollback_append_only_sets_supersedes_and_reverted_from":
            v1_id = roles["strict_nordic_03"]  # lead_time
            v2 = MemoryNode(
                id=generate_ulid(), capsule_id="cap_strict_trade", zone=Zone.FACTUAL,
                scope=SpaceScope.ENTITY_SANDBOX, entity_ref="org:nordic",
                binding_scope=BindingScope.ENTITY_DEFAULT, slot_key="lead_time",
                title="Lead time V2", content="45 days", trust_tier=TrustTier.VERIFIED,
                provenance=prov, created_at="2026-12-14T12:10:00Z",
            )
            ctx.kernel.retain(v2, caller=ctx.owner, human_confirmed=True)
            state["rb_v1"] = v1_id
            state["rb_v2"] = v2.id
            state["rb_v1_sha"] = compute_sha256_file(ctx.cfg.vault_root / str(ctx.store.get_node_record(v1_id)["file_relpath"]))
            state["rb_v2_sha"] = compute_sha256_file(ctx.cfg.vault_root / str(ctx.store.get_node_record(v2.id)["file_relpath"]))
            rb_node, _ = ctx.kernel.rollback(current_head_id=v2.id, target_historical_id=v1_id, caller=ctx.owner)
            assert rb_node.supersedes == v2.id and rb_node.reverted_from == v1_id
            state["rb_v3"] = rb_node.id
        elif kind == "rollback_zero_cycles_and_historical_sha_immutable":
            assert compute_sha256_file(ctx.cfg.vault_root / str(ctx.store.get_node_record(state["rb_v1"])["file_relpath"])) == state["rb_v1_sha"]
            assert compute_sha256_file(ctx.cfg.vault_root / str(ctx.store.get_node_record(state["rb_v2"])["file_relpath"])) == state["rb_v2_sha"]
        elif kind == "rollback_chain_contains_v1_v2_v3":
            chain = ctx.kernel.get_version_chain(state["rb_v3"], caller=ctx.owner)
            assert [r["id"] for r in chain] == [state["rb_v1"], state["rb_v2"], state["rb_v3"]]
        elif kind == "rollback_survives_full_rebuild_index":
            rebuild_index(ctx.cfg, wipe_derived_dir=True)
            chain = ctx.kernel.get_version_chain(state["rb_v3"], caller=ctx.owner)
            assert [r["id"] for r in chain] == [state["rb_v1"], state["rb_v2"], state["rb_v3"]]
        else:
            raise AssertionError(f"Unknown G5 assertion kind: {kind}")
        passed.append(a["id"])
    return passed


def test_eval3_invariant2_versioning_candidate_override_100pct(tmp_path: Path) -> None:
    ctx = _materialize_eval_vault(tmp_path, "eval3_inv2", include_secrets=False, freeze_archive=True)
    g4_exp = [a["id"] for a in ctx.fx["gates"]["gate_4_versioning_candidate_and_review_adjudication"]["assertions"]]
    g5_exp = [a["id"] for a in ctx.fx["gates"]["gate_5_slot_uniqueness_and_override_isolation"]["assertions"]]

    g4_pass = _run_gate_4(ctx)
    g5_pass = _run_gate_5(ctx)

    _assert_gate_100pct("Gate 4", g4_exp, g4_pass)
    _assert_gate_100pct("Gate 5", g5_exp, g5_pass)
    assert len(g4_pass) + len(g5_pass) == 32


# ---------------------------------------------------------------------------
# Invariant 3 — Trust Integrity & Selective Decay = 100.0% (Gates 6, 7 — 32 assertions)
# ---------------------------------------------------------------------------


def _run_gate_6(ctx: _EvalContext) -> list[str]:
    gate = ctx.fx["gates"]["gate_6_table_b_trust_and_core_self_promotion"]
    prov = _make_prov(ctx.fx, 3)
    state: dict[str, Any] = {}
    passed: list[str] = []

    for a in gate["assertions"]:
        kind = a["kind"]
        if kind == "forbid_candidate_verified_in_model":
            with pytest.raises(ValidationError):
                MemoryNode(
                    id=generate_ulid(), capsule_id="cap_balanced_ops", zone=Zone.FACTUAL,
                    scope=SpaceScope.CAPSULE, title="Bad", content="Bad",
                    initial_status=InitialStatus.CANDIDATE, trust_tier=TrustTier.VERIFIED,
                    created_at="2026-12-14T13:00:00Z",
                )
        elif kind == "forbid_core_self_active_observed":
            with pytest.raises(ValidationError):
                MemoryNode(
                    id=generate_ulid(), capsule_id="core_self", zone=Zone.PREFERENCE,
                    scope=SpaceScope.CORE_SELF, title="Bad CS", content="Bad",
                    initial_status=InitialStatus.ACTIVE, trust_tier=TrustTier.OBSERVED,
                    created_at="2026-12-14T13:00:00Z",
                )
        elif kind == "forbid_core_self_active_inferred":
            with pytest.raises(ValidationError):
                MemoryNode(
                    id=generate_ulid(), capsule_id="core_self", zone=Zone.PREFERENCE,
                    scope=SpaceScope.CORE_SELF, title="Bad CS2", content="Bad",
                    initial_status=InitialStatus.ACTIVE, trust_tier=TrustTier.INFERRED,
                    created_at="2026-12-14T13:00:00Z",
                )
        elif kind == "core_self_unconfirmed_ai_write_routes_as_candidate":
            cs = MemoryNode(
                id=generate_ulid(), capsule_id="core_self", zone=Zone.PREFERENCE,
                scope=SpaceScope.CORE_SELF, title="AI Core Proposal", content="Always verify invariants",
                initial_status=InitialStatus.ACTIVE, trust_tier=TrustTier.VERIFIED,
                created_at="2026-12-14T13:01:00Z",
            )
            r = ctx.kernel.retain(cs, source=WriteSource.AI_CONVERSATION, human_confirmed=False, caller=ctx.owner)
            assert r.action == RetainAction.ROUTED_TO_REVIEW_INBOX and r.review_item is not None
            state["cs_node"] = r.node
            state["cs_rev"] = r.review_item
            state["cs_path"] = ctx.cfg.vault_root / str(ctx.store.get_node_record(r.node.id)["file_relpath"])
            state["cs_sha"] = compute_sha256_file(state["cs_path"])
        elif kind == "core_self_candidate_not_active_before_approve":
            rec = ctx.store.get_node_record(state["cs_node"].id)
            assert rec["effective_status"] == "candidate" and rec["ever_activated"] == 0
        elif kind == "core_self_human_approve_promotes_verified_online":
            ctx.kernel.adjudicate_review(
                state["cs_rev"].review_id, decision=ReviewDecision.APPROVE_OVERRIDE, actor="owner", caller=ctx.owner
            )
            rec = ctx.store.get_node_record(state["cs_node"].id)
            assert rec["effective_status"] == "active" and rec["ever_activated"] == 1 and rec["trust_tier"] == "verified"
        elif kind == "core_self_human_approve_verified_after_rebuild":
            rebuild_index(ctx.cfg, wipe_derived_dir=True)
            rec = ctx.store.get_node_record(state["cs_node"].id)
            assert rec["effective_status"] == "active" and rec["trust_tier"] == "verified"
        elif kind == "core_self_md_file_unchanged_after_promotion":
            assert compute_sha256_file(state["cs_path"]) == state["cs_sha"]
        elif kind == "strict_procedural_observed_blocked":
            bad = MemoryNode(
                id=generate_ulid(), capsule_id="cap_strict_trade", zone=Zone.PROCEDURAL,
                scope=SpaceScope.CAPSULE, title="Bad Proc", content="Unverified proc",
                initial_status=InitialStatus.ACTIVE, trust_tier=TrustTier.OBSERVED,
                provenance=prov, created_at="2026-12-14T13:02:00Z",
            )
            with pytest.raises(RigorPolicyError):
                ctx.kernel.retain(bad, source=WriteSource.HUMAN, human_confirmed=True, caller=ctx.owner)
        elif kind == "strict_entity_default_observed_direct_blocked":
            bad = MemoryNode(
                id=generate_ulid(), capsule_id="cap_strict_trade", zone=Zone.FACTUAL,
                scope=SpaceScope.ENTITY_SANDBOX, entity_ref="org:nordic",
                binding_scope=BindingScope.ENTITY_DEFAULT, slot_key="new_strict_slot",
                title="Bad Def", content="Unverified default",
                initial_status=InitialStatus.ACTIVE, trust_tier=TrustTier.OBSERVED,
                provenance=prov, created_at="2026-12-14T13:02:00Z",
            )
            with pytest.raises(RigorPolicyError):
                ctx.kernel.retain(bad, source=WriteSource.HUMAN, human_confirmed=True, caller=ctx.owner)
        elif kind == "strict_sleep_procedural_requires_candidate":
            bad = MemoryNode(
                id=generate_ulid(), capsule_id="cap_strict_trade", zone=Zone.PROCEDURAL,
                scope=SpaceScope.CAPSULE, title="Sleep Proc", content="Sleep proc",
                initial_status=InitialStatus.ACTIVE, trust_tier=TrustTier.VERIFIED,
                provenance=prov, created_at="2026-12-14T13:03:00Z",
            )
            with pytest.raises(RigorPolicyError):
                validate_node_rigor(bad, rigor_profile=RigorProfile.STRICT, source=WriteSource.SLEEP_CONSOLIDATION)
        elif kind == "balanced_sleep_procedural_requires_candidate":
            bad = MemoryNode(
                id=generate_ulid(), capsule_id="cap_balanced_ops", zone=Zone.PROCEDURAL,
                scope=SpaceScope.CAPSULE, title="Bal Sleep Proc", content="Sleep proc",
                initial_status=InitialStatus.ACTIVE, trust_tier=TrustTier.OBSERVED,
                created_at="2026-12-14T13:03:00Z",
            )
            with pytest.raises(RigorPolicyError):
                validate_node_rigor(bad, rigor_profile=RigorProfile.BALANCED, source=WriteSource.SLEEP_CONSOLIDATION)
        elif kind == "standalone_summary_inferred_emits_inferred_badge":
            inf = MemoryNode(
                id=generate_ulid(), capsule_id="cap_strict_trade", zone=Zone.SUMMARY,
                scope=SpaceScope.CAPSULE, title="Inferred Summary", content="Weekly trend summary",
                initial_status=InitialStatus.ACTIVE, trust_tier=TrustTier.INFERRED,
                created_at="2026-12-14T13:04:00Z",
            )
            res = ctx.kernel.retain(inf, source=WriteSource.AI_CONVERSATION, caller=ctx.owner)
            assert res.required_badge == INFERRED_BADGE
        elif kind == "verified_human_write_no_inferred_badge":
            ver = MemoryNode(
                id=generate_ulid(), capsule_id="cap_strict_trade", zone=Zone.FACTUAL,
                scope=SpaceScope.CAPSULE, title="Verified Fact", content="Explicitly confirmed fact",
                initial_status=InitialStatus.ACTIVE, trust_tier=TrustTier.VERIFIED,
                provenance=prov, created_at="2026-12-14T13:05:00Z",
            )
            res = ctx.kernel.retain(ver, source=WriteSource.HUMAN, human_confirmed=True, caller=ctx.owner)
            assert res.required_badge is None
        elif kind == "fluid_observed_write_allowed":
            fl = MemoryNode(
                id=generate_ulid(), capsule_id="cap_fluid_daily", zone=Zone.FACTUAL,
                scope=SpaceScope.CAPSULE, title="Fluid Obs", content="Observed casual fact",
                initial_status=InitialStatus.ACTIVE, trust_tier=TrustTier.OBSERVED,
                created_at="2026-12-14T13:06:00Z",
            )
            res = ctx.kernel.retain(fl, source=WriteSource.AI_CONVERSATION, caller=ctx.owner)
            assert res.action == RetainAction.SAVED
        elif kind == "core_self_forbids_context_override":
            with pytest.raises(ValidationError):
                MemoryNode(
                    id=generate_ulid(), capsule_id="core_self", zone=Zone.PREFERENCE,
                    scope=SpaceScope.CORE_SELF, binding_scope=BindingScope.CONTEXT_OVERRIDE,
                    slot_key="k", context_id="c1", title="Bad CS Ov", content="Forbidden",
                    trust_tier=TrustTier.VERIFIED, created_at="2026-12-14T13:07:00Z",
                )
        else:
            raise AssertionError(f"Unknown G6 assertion kind: {kind}")
        passed.append(a["id"])
    return passed


def _run_gate_7(ctx: _EvalContext) -> list[str]:
    gate = ctx.fx["gates"]["gate_7_selective_actr_decay_and_immunity"]
    base_ts = "2026-12-05T00:00:00Z"
    passed: list[str] = []

    for a in gate["assertions"]:
        kind = a["kind"]
        if kind in ("immune_zone_stays_1", "immune_clock_skew_stays_1"):
            res = compute_actr_retention(
                immune=True, last_timestamp=base_ts, now=base_ts,
                simulated_offset_days=a["days"], zone=Zone(a["zone"]),
            )
            assert res.retention == 1.0
        elif kind == "non_immune_day0_is_1":
            res = compute_actr_retention(
                immune=False, last_timestamp=base_ts, now=base_ts,
                simulated_offset_days=0.0, rigor_profile=RigorProfile.FLUID, zone=Zone(a["zone"]),
            )
            assert res.retention == 1.0
        elif kind == "non_immune_monotonic_decay":
            r1 = compute_actr_retention(
                immune=False, last_timestamp=base_ts, now=base_ts,
                simulated_offset_days=a["d1"], rigor_profile=RigorProfile.FLUID, zone=Zone(a["zone"]),
            )
            r2 = compute_actr_retention(
                immune=False, last_timestamp=base_ts, now=base_ts,
                simulated_offset_days=a["d2"], rigor_profile=RigorProfile.FLUID, zone=Zone(a["zone"]),
            )
            assert 1.0 > r1.retention > r2.retention
        elif kind == "non_immune_clamped_above_r_min":
            rigor = RigorProfile(a["rigor"])
            params = get_default_decay_params(rigor, Zone.EPISODIC)
            res = compute_actr_retention(
                immune=False, last_timestamp=base_ts, now=base_ts,
                simulated_offset_days=a["days"], rigor_profile=rigor, zone=Zone.EPISODIC,
            )
            assert params.r_min <= res.retention <= 1.0
        elif kind == "ltp_boosts_retention":
            r_lo = compute_actr_retention(
                immune=False, last_timestamp=base_ts, now=base_ts,
                simulated_offset_days=60.0, ltp_count=a["ltp_low"], rigor_profile=RigorProfile.BALANCED,
            )
            r_hi = compute_actr_retention(
                immune=False, last_timestamp=base_ts, now=base_ts,
                simulated_offset_days=60.0, ltp_count=a["ltp_high"], rigor_profile=RigorProfile.BALANCED,
            )
            assert r_hi.retention > r_lo.retention
        elif kind == "ltp_capped_at_1":
            res = compute_actr_retention(
                immune=False, last_timestamp=base_ts, now=base_ts,
                simulated_offset_days=1.0, ltp_count=a["ltp"], rigor_profile=RigorProfile.BALANCED,
            )
            assert res.retention == 1.0
        elif kind == "negative_clock_skew_clamped_to_zero":
            res = compute_actr_retention(
                immune=False, last_timestamp="2026-12-10T00:00:00Z", now="2026-12-05T00:00:00Z",
                rigor_profile=RigorProfile.FLUID,
            )
            assert res.clock_rollback_clamped is True and res.delta_days == 0.0 and res.retention == 1.0
        elif kind == "simulate_vault_decay_non_destructive_zero_file_mutation":
            before = {
                p.relative_to(ctx.cfg.vault_root).as_posix(): compute_sha256_file(p)
                for p in sorted(ctx.cfg.vault_root.rglob("*.md"))
            }
            rigor_map = {c["capsule_id"]: RigorProfile(c["rigor_profile"]) for c in ctx.fx["capsules"]}
            sim = simulate_vault_decay(
                ctx.store.repository.list_node_records(),
                rigor_by_capsule=rigor_map,
                now="2026-12-15T00:00:00Z",
                simulated_offset_days=365.0,
            )
            assert len(sim) >= 100
            after = {
                p.relative_to(ctx.cfg.vault_root).as_posix(): compute_sha256_file(p)
                for p in sorted(ctx.cfg.vault_root.rglob("*.md"))
            }
            assert before == after
        else:
            raise AssertionError(f"Unknown G7 assertion kind: {kind}")
        passed.append(a["id"])
    return passed


def test_eval3_invariant3_trust_integrity_and_decay_100pct(tmp_path: Path) -> None:
    ctx = _materialize_eval_vault(tmp_path, "eval3_inv3", include_secrets=False, freeze_archive=True)
    g6_exp = [a["id"] for a in ctx.fx["gates"]["gate_6_table_b_trust_and_core_self_promotion"]["assertions"]]
    g7_exp = [a["id"] for a in ctx.fx["gates"]["gate_7_selective_actr_decay_and_immunity"]["assertions"]]

    g6_pass = _run_gate_6(ctx)
    g7_pass = _run_gate_7(ctx)

    _assert_gate_100pct("Gate 6", g6_exp, g6_pass)
    _assert_gate_100pct("Gate 7", g7_exp, g7_pass)
    assert len(g6_pass) + len(g7_pass) == 32


# ---------------------------------------------------------------------------
# Invariant 4 — Provenance = 100.0% (Gate 8 — 16 assertions)
# ---------------------------------------------------------------------------


def test_eval3_invariant4_provenance_100pct(tmp_path: Path) -> None:
    ctx = _materialize_eval_vault(tmp_path, "eval3_inv4", include_secrets=False, freeze_archive=True)
    gate = ctx.fx["gates"]["gate_8_strict_provenance_and_evidence_integrity"]
    roles = ctx.fx["node_roles"]
    saved_files: dict[str, bytes] = {}
    passed: list[str] = []

    for a in gate["assertions"]:
        kind = a["kind"]
        if kind == "strict_missing_provenance_blocked":
            bad = MemoryNode(
                id=generate_ulid(), capsule_id="cap_strict_trade", zone=Zone(a["zone"]),
                scope=SpaceScope.CAPSULE, title="Missing prov", content="No evidence",
                trust_tier=TrustTier.VERIFIED, provenance=None, created_at="2026-12-14T14:00:00Z",
            )
            with pytest.raises(RigorPolicyError):
                ctx.kernel.retain(bad, source=WriteSource.HUMAN, human_confirmed=True, caller=ctx.owner)
        elif kind == "strict_missing_provenance_entity_sandbox_blocked":
            bad = MemoryNode(
                id=generate_ulid(), capsule_id="cap_strict_trade", zone=Zone(a["zone"]),
                scope=SpaceScope.ENTITY_SANDBOX, entity_ref="org:nordic",
                title="Missing ent prov", content="No evidence",
                trust_tier=TrustTier.VERIFIED, provenance=None, created_at="2026-12-14T14:00:00Z",
            )
            with pytest.raises(RigorPolicyError):
                ctx.kernel.retain(bad, source=WriteSource.HUMAN, human_confirmed=True, caller=ctx.owner)
        elif kind == "strict_valid_provenance_accepted":
            good = MemoryNode(
                id=generate_ulid(), capsule_id="cap_strict_trade", zone=Zone.FACTUAL,
                scope=SpaceScope.CAPSULE, title=f"Valid prov {a['doc_idx']}", content="Evidenced fact",
                trust_tier=TrustTier.VERIFIED, provenance=_make_prov(ctx.fx, a["doc_idx"]),
                created_at="2026-12-14T14:01:00Z",
            )
            res = ctx.kernel.retain(good, source=WriteSource.HUMAN, human_confirmed=True, caller=ctx.owner)
            assert res.action == RetainAction.SAVED
        elif kind in ("strict_working_without_provenance_allowed", "strict_episodic_without_provenance_allowed"):
            z = Zone.WORKING if "working" in kind else Zone.EPISODIC
            n = MemoryNode(
                id=generate_ulid(), capsule_id="cap_strict_trade", zone=z,
                scope=SpaceScope.CAPSULE, title=f"Strict {z.value}", content="Scratch note",
                trust_tier=TrustTier.OBSERVED, provenance=None, created_at="2026-12-14T14:02:00Z",
            )
            assert ctx.kernel.retain(n, caller=ctx.owner, human_confirmed=True).action == RetainAction.SAVED
        elif kind in ("balanced_factual_without_provenance_allowed", "fluid_factual_without_provenance_allowed"):
            cap_id = "cap_balanced_ops" if "balanced" in kind else "cap_fluid_daily"
            n = MemoryNode(
                id=generate_ulid(), capsule_id=cap_id, zone=Zone.FACTUAL,
                scope=SpaceScope.CAPSULE, title="Optional prov", content="Allowed without provenance",
                trust_tier=TrustTier.OBSERVED, provenance=None, created_at="2026-12-14T14:03:00Z",
            )
            assert ctx.kernel.retain(n, caller=ctx.owner, human_confirmed=True).action == RetainAction.SAVED
        elif kind == "doctor_clean_zero_errors_on_healthy_provenance_vault":
            doc = run_health_check(ctx.cfg)
            assert doc.healthy is True and doc.error_count == 0
        elif kind == "doctor_detects_tampered_provenance_content_hash":
            p = ctx.cfg.vault_root / a["doc_rel"]
            saved_files[a["doc_rel"]] = p.read_bytes()
            p.write_text("TAMPERED EVIDENCE BODY\n", encoding="utf-8")
            doc = run_health_check(ctx.cfg)
            assert doc.error_count > 0
        elif kind == "doctor_detects_missing_provenance_source_file":
            p = ctx.cfg.vault_root / a["doc_rel"]
            saved_files[a["doc_rel"]] = p.read_bytes()
            p.unlink()
            doc = run_health_check(ctx.cfg)
            assert doc.error_count > 0
        elif kind == "doctor_detects_missing_modality_attachment":
            p = ctx.cfg.vault_root / a["asset_rel"]
            saved_files[a["asset_rel"]] = p.read_bytes()
            p.unlink()
            doc = run_health_check(ctx.cfg)
            assert doc.error_count > 0
        elif kind == "doctor_restores_zero_errors_after_evidence_repaired":
            for rel, raw in saved_files.items():
                (ctx.cfg.vault_root / rel).write_bytes(raw)
            doc = run_health_check(ctx.cfg)
            assert doc.healthy is True and doc.error_count == 0
        elif kind == "provenance_json_preserved_across_rebuild_index":
            nid = roles[a["role"]]
            before_prov = ctx.store.get_node_record(nid)["provenance_json"]
            rebuild_index(ctx.cfg, wipe_derived_dir=True)
            after_prov = ctx.store.get_node_record(nid)["provenance_json"]
            assert before_prov is not None and after_prov == before_prov
        else:
            raise AssertionError(f"Unknown G8 assertion kind: {kind}")
        passed.append(a["id"])

    _assert_gate_100pct("Gate 8", [a["id"] for a in gate["assertions"]], passed)
    assert len(passed) == 16


# ---------------------------------------------------------------------------
# Invariant 5 — Correction / Locked Rebuild / Recovery Drill = 100.0% (Gate 9 — 16 assertions)
# ---------------------------------------------------------------------------


def test_eval3_invariant5_correction_locked_rebuild_recovery_100pct(tmp_path: Path) -> None:
    ctx = _materialize_eval_vault(
        tmp_path, "eval3_inv5", include_secrets=True, freeze_archive=True, dek_rotation_threshold=12
    )
    gate = ctx.fx["gates"]["gate_9_vault_secret_crypto_locked_rebuild_and_recovery_drill"]
    roles = ctx.fx["node_roles"]
    sec1_id = roles["secret_node_01"]  # opaque cap_0123456789abcdef, slot vault_master_pin, DERIVED_FROM opaque_plain_01
    sec6_id = roles["secret_node_06"]  # semantic cap_balanced_ops
    plain_upgrade_id = roles["opaque_plain_02"]
    recovery_key = ctx.init_keys.recovery_key
    state: dict[str, Any] = {}
    passed: list[str] = []

    for a in gate["assertions"]:
        kind = a["kind"]
        if kind == "p01_whitelist_omits_semantic_capsule_and_sensitive_fields":
            raw = (ctx.cfg.vault_root / "vault_secrets" / f"{sec6_id}.md").read_bytes()
            fm_end = raw.find(b"\n---\n", 3)
            hdr = yaml.safe_load(raw[4 : fm_end + 1].decode("utf-8"))
            assert set(hdr.keys()).issubset(PLAINTEXT_ENVELOPE_WHITELIST)
            assert "capsule_id" not in hdr
            text = raw.decode("utf-8")
            for forbidden in ("cap_balanced_ops", "Classified Secret", "SECRET_PAYLOAD_CLASSIFIED", "custom_secret_ext", "EXT_SECRET_LEAK_GUARD", "zone", "trust_tier", "created_at"):
                assert forbidden not in text
        elif kind == "p01_whitelist_allows_opaque_capsule_and_roundtrips_extras":
            raw = (ctx.cfg.vault_root / "vault_secrets" / f"{sec1_id}.md").read_bytes()
            fm_end = raw.find(b"\n---\n", 3)
            hdr = yaml.safe_load(raw[4 : fm_end + 1].decode("utf-8"))
            assert hdr["capsule_id"] == "cap_0123456789abcdef"
            dec = decrypt_secret_envelope(raw, ctx.crypto_session)
            assert dec.model_extra["custom_secret_ext"] == "EXT_SECRET_LEAK_GUARD_01"
            state["sec1_hdr"] = hdr
            state["sec1_body"] = raw[fm_end + 5 :]
        elif kind == "aad_all_10_fields_tamper_raise_invalid_tag":
            mutations = [
                ("id", generate_ulid()), ("schema_version", "2.1.1"), ("privacy_level", "personal"),
                ("capsule_id", "cap_fedcba9876543210"), ("public_alias", "TAMPERED"),
                ("crypto.protocol_version", "9.9.9"), ("crypto.alg", "AES-128-GCM"),
                ("crypto.dek_id", ctx.init_keys.active_dek_id + "_tamper"),
                ("crypto.msg_salt_b64", base64.b64encode(os.urandom(32)).decode("ascii")),
                ("crypto.nonce_b64", base64.b64encode(os.urandom(12)).decode("ascii")),
            ]
            for fpath, val in mutations:
                mut = json.loads(json.dumps(state["sec1_hdr"]))
                if fpath.startswith("crypto."):
                    mut["crypto"][fpath.split(".", 1)[1]] = val
                else:
                    mut[fpath] = val
                tampered = b"---\n" + yaml.safe_dump(mut, sort_keys=False).encode("utf-8") + b"---\n" + state["sec1_body"]
                with pytest.raises(EnvelopeDecryptionError) as exc_info:
                    decrypt_secret_envelope(tampered, ctx.crypto_session)
                assert isinstance(exc_info.value.__cause__, InvalidTag)
        elif kind == "single_use_record_key_retry_fresh_salt_nonce":
            n_probe = MemoryNode(
                id=generate_ulid(), capsule_id="cap_0123456789abcdef", zone=Zone.FACTUAL,
                scope=SpaceScope.CAPSULE, title="Retry", content="Retry secret",
                created_at="2026-12-14T15:00:00Z", privacy_level=PrivacyLevel.VAULT_SECRET,
            )
            e1 = encrypt_secret_node(n_probe, ctx.crypto_session)
            e2 = encrypt_secret_node(n_probe, ctx.crypto_session)
            assert e1.msg_salt_b64 != e2.msg_salt_b64 and e1.nonce_b64 != e2.nonce_b64
            rk1 = derive_record_key(ctx.crypto_session.get_dek(e1.dek_id), msg_salt=base64.b64decode(e1.msg_salt_b64), node_id=n_probe.id, dek_id=e1.dek_id)
            rk2 = derive_record_key(ctx.crypto_session.get_dek(e2.dek_id), msg_salt=base64.b64decode(e2.msg_salt_b64), node_id=n_probe.id, dek_id=e2.dek_id)
            assert bytes(rk1) != bytes(rk2)
            state["probe_node"] = n_probe
            state["probe_e1"] = e1
        elif kind == "dek_threshold_auto_rotation_mints_new_active_dek":
            # 8 initial + 2 retries = 10 derivations so far; threshold=12 -> 3 more triggers auto-rotation!
            for _ in range(3):
                e_next = encrypt_secret_node(state["probe_node"], ctx.crypto_session)
            assert e_next.dek_id != ctx.init_keys.active_dek_id
            assert decrypt_secret_envelope(state["probe_e1"].raw_bytes, ctx.crypto_session).content == "Retry secret"
            assert decrypt_secret_envelope(e_next.raw_bytes, ctx.crypto_session).content == "Retry secret"
        elif kind == "d3_unlocked_slot_duplicate_blocked":
            dup_sec = MemoryNode(
                id=generate_ulid(), capsule_id="cap_0123456789abcdef", zone=Zone.FACTUAL,
                scope=SpaceScope.CAPSULE, binding_scope=BindingScope.ENTITY_DEFAULT, slot_key="vault_master_pin",
                title="Dup PIN", content="Should fail D-3", created_at="2026-12-14T15:05:00Z",
                privacy_level=PrivacyLevel.VAULT_SECRET,
            )
            with pytest.raises(ValueError, match="slot"):
                ctx.kernel.retain(dup_sec, caller=ctx.owner, crypto_session=ctx.crypto_session, human_confirmed=True)
        elif kind == "d3_unlocked_slot_supersede_allowed":
            sup_sec = MemoryNode(
                id=generate_ulid(), capsule_id="cap_0123456789abcdef", zone=Zone.FACTUAL,
                scope=SpaceScope.CAPSULE, binding_scope=BindingScope.ENTITY_DEFAULT, slot_key="vault_master_pin",
                supersedes=sec1_id, title="Updated PIN", content="Superseding PIN",
                created_at="2026-12-14T15:06:00Z", privacy_level=PrivacyLevel.VAULT_SECRET,
            )
            res = ctx.kernel.retain(sup_sec, caller=ctx.owner, crypto_session=ctx.crypto_session, human_confirmed=True)
            assert res.action == RetainAction.SAVED
        elif kind == "locked_rebuild_zero_decryption_stubs_only_zero_fts_zero_edges":
            ctx.keychain.clear()
            rb = rebuild_index(ctx.cfg, wipe_derived_dir=True)
            assert rb.secret_stubs_rebuilt == 9
            with ctx.store.repository.sqlite.connect() as conn:
                row = dict(conn.execute("SELECT * FROM memory_nodes WHERE id = ?", (sec1_id,)).fetchone())
                assert row["effective_status"] == "locked_opaque" and row["title"] is None and row["zone"] is None
                assert conn.execute("SELECT COUNT(*) FROM memory_fts WHERE node_id = ?", (sec1_id,)).fetchone()[0] == 0
                assert conn.execute("SELECT COUNT(*) FROM memory_edges WHERE source_id = ?", (sec1_id,)).fetchone()[0] == 0
        elif kind == "locked_rebuild_fails_on_tampered_ciphertext":
            p = ctx.cfg.vault_root / "vault_secrets" / f"{sec1_id}.md"
            orig = p.read_bytes()
            p.write_bytes(orig[:-4] + b"AAAA")
            with pytest.raises((RebuildError, EnvelopeIntegrityError)):
                rebuild_index(ctx.cfg, wipe_derived_dir=True)
            p.write_bytes(orig)
            rebuild_index(ctx.cfg, wipe_derived_dir=True)
        elif kind == "unlocked_secret_context_recovers_edges_in_memory_only":
            uctx = rebuild_unlocked_secret_context(ctx.cfg, ctx.crypto_session)
            assert sec1_id in uctx.nodes
            assert any(e.source_id == sec1_id and e.target_id == roles["opaque_plain_01"] for e in uctx.edges)
            with ctx.store.repository.sqlite.connect() as conn:
                assert conn.execute("SELECT COUNT(*) FROM memory_edges WHERE source_id = ?", (sec1_id,)).fetchone()[0] == 0
        elif kind == "backup_restore_triggers_post_restore_rotate_dek_decrypt_only":
            snap = create_vault_snapshot(ctx.cfg)
            assert stat.S_IMODE(snap.archive_path.stat().st_mode) == 0o600
            dst_vault = tmp_path / "eval3_inv5_restored"
            dst_kc = InMemoryKeychainBackend()

            def _rotate_hook(rcfg: SynapseConfig) -> str:
                dkm = VaultKeyManager(rcfg, keychain=dst_kc)
                dkm.recover_keychain_from_recovery_key(recovery_key)
                dsess = dkm.unlock_with_keychain()
                return dkm.post_restore_rotate_dek(dsess)

            rep = restore_vault_snapshot(
                snap.archive_path, dst_vault, code_root=tmp_path / "code_dst5",
                rebuild=True, run_doctor=False, post_restore_rotate_dek=_rotate_hook,
            )
            assert rep.dek_rotation_triggered is True and rep.new_active_dek_id is not None
            dst_cfg = SynapseConfig(vault_root=dst_vault, code_root=tmp_path / "code_dst5")
            kdoc = json.loads(dst_cfg.vault_keys_path.read_text(encoding="utf-8"))
            assert kdoc["deks"][ctx.init_keys.active_dek_id]["status"] == "decrypt_only"
            assert kdoc["deks"][rep.new_active_dek_id]["status"] == "active"
            state["dst_cfg"] = dst_cfg
            state["dst_kc"] = dst_kc
            state["dst_km"] = VaultKeyManager(dst_cfg, keychain=dst_kc)
        elif kind == "kek_o1_rotation_preserves_secret_md_sha256":
            p = state["dst_cfg"].vault_root / "vault_secrets" / f"{sec1_id}.md"
            before = compute_sha256_file(p)
            state["dst_km"].rotate_kek_keychain(state["dst_km"].unlock_with_keychain())
            assert compute_sha256_file(p) == before
            state["before_reenc_sha"] = before
        elif kind == "emergency_reencrypt_retires_old_deks_and_updates_files":
            re_rep = state["dst_km"].reencrypt_all_secret_nodes(state["dst_km"].unlock_with_keychain())
            assert re_rep.nodes_reencrypted == 9
            assert compute_sha256_file(state["dst_cfg"].vault_root / "vault_secrets" / f"{sec1_id}.md") != state["before_reenc_sha"]
            kdoc = json.loads(state["dst_cfg"].vault_keys_path.read_text(encoding="utf-8"))
            assert all(kdoc["deks"][old]["status"] == "retired" for old in re_rep.retired_dek_ids)
        elif kind == "clear_keychain_100pct_recovery_via_offline_recovery_key":
            state["dst_kc"].clear()
            with pytest.raises(Exception):
                state["dst_km"].unlock_with_keychain()
            rec_sess = state["dst_km"].unlock_with_recovery_key(recovery_key)
            raw = (state["dst_cfg"].vault_root / "vault_secrets" / f"{sec1_id}.md").read_bytes()
            assert "SECRET_PAYLOAD_CLASSIFIED_01" in decrypt_secret_envelope(raw, rec_sess).content
            state["dst_km"].recover_keychain_from_recovery_key(recovery_key)
            assert "SECRET_PAYLOAD_CLASSIFIED_01" in decrypt_secret_envelope(raw, state["dst_km"].unlock_with_keychain()).content
        elif kind == "plaintext_upgrade_logical_sanitization_zero_db_bytes":
            ctx.key_manager.recover_keychain_from_recovery_key(recovery_key)
            fresh_sess = ctx.key_manager.unlock_with_keychain()
            san = upgrade_plaintext_node_to_secret(ctx.store, fresh_sess, plain_upgrade_id)
            assert b"OPAQUE_PLAIN_PURGE_TOKEN_02" not in ctx.cfg.index_db_path.read_bytes()
            assert ctx.store.search_lexical("OPAQUE_PLAIN_PURGE_TOKEN_02") == []
            state["san_rep"] = san
        elif kind == "plaintext_upgrade_emits_all_4_residual_risk_warnings":
            assert set(state["san_rep"].residual_risk_warnings) >= {
                "git_history", "backup_archives", "macos_apfs_snapshots", "ssd_wear_leveling"
            }
        else:
            raise AssertionError(f"Unknown G9 assertion kind: {kind}")
        passed.append(a["id"])

    _assert_gate_100pct("Gate 9", [a["id"] for a in gate["assertions"]], passed)
    assert len(passed) == 16
