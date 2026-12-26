"""Unit tests for Phase 4 / Task 4.3 — Context Digest (Token Budget & Passive Triggers)
and Feedback Closed-Loop (LTP Reinforcement & Immediate ``wrong`` Stop-Loss).
"""

from __future__ import annotations

from pathlib import Path

import pytest

from synapse_core.config import SynapseConfig, VaultPathGuard
from synapse_core.consolidation.embed_worker import AsyncEmbeddingWorker
from synapse_core.doctor.rebuilder import rebuild_index
from synapse_core.kernel.decay import compute_actr_retention
from synapse_core.kernel.feedback import (
    FeedbackError,
    FeedbackProcessor,
    memory_feedback,
)
from synapse_core.kernel.models import (
    BindingScope,
    CapsuleMetadata,
    ContextTrigger,
    EffectiveStatus,
    FeedbackType,
    InitialStatus,
    MemoryNode,
    PrivacyLevel,
    RigorProfile,
    SpaceScope,
    TrustTier,
    Zone,
    generate_ulid,
)
from synapse_core.kernel.security import (
    CallerAuthError,
    CallerGuard,
    CallerPermissionError,
    CallerProfile,
    CallerRegistry,
    VerifiedCaller,
)
from synapse_core.kernel.spaces import (
    FROZEN_HISTORICAL_TAG,
    CapsuleReadOnlyError,
    SpaceTopologyEngine,
)
from synapse_core.retrieval.digest_builder import (
    TRIGGER_MATCHED_BADGE,
    ContextDigestBuilder,
    estimate_tokens,
    memory_digest,
)
from synapse_core.retrieval.evidence_formatter import (
    ACTIVE_CONTEXT_OVERRIDE_BADGE,
    ENTITY_DEFAULT_BADGE,
    TRUST_BADGES,
)
from synapse_core.retrieval.hybrid_search import HybridSearchEngine, ScoringConfig
from synapse_core.storage.crypto import (
    InMemoryKeychainBackend,
    VaultKeyManager,
    encrypt_secret_node,
    verify_locked_secret_envelope,
    write_secret_envelope_file,
)
from synapse_core.storage.embedder import (
    MODEL_SPECS,
    HashEmbeddingProvider,
    HotSwappableEmbedder,
    ModelProfile,
    SqliteVecStore,
)
from synapse_core.storage.journal import IdempotencyConflictError
from synapse_core.storage.repository import InvalidStateTransitionError
from synapse_core.storage.transactional_store import TransactionalStore
from synapse_core.storage.vault_files import compute_sha256_file


def _make_vault(tmp_path: Path, name: str) -> tuple[SynapseConfig, TransactionalStore]:
    vault_root = tmp_path / name
    VaultPathGuard.assert_not_formal_vault(vault_root)
    VaultPathGuard.initialize_vault_skeleton(vault_root)
    cfg = SynapseConfig(vault_root=vault_root, code_root=tmp_path / f"code_{name}")
    store = TransactionalStore.open(config=cfg)
    return cfg, store


def _make_callers() -> dict[str, VerifiedCaller]:
    reg = CallerRegistry()
    profiles = {
        "owner": CallerProfile(
            profile_id="owner",
            allowed_capsules=frozenset({"*"}),
            max_privacy_level=PrivacyLevel.VAULT_SECRET,
            allow_write=True,
            allow_frozen_read=True,
            allow_secret_unlock=True,
            is_human=True,
        ),
        "owner_ro": CallerProfile(
            profile_id="owner_ro",
            allowed_capsules=frozenset({"*"}),
            max_privacy_level=PrivacyLevel.PERSONAL,
            allow_write=False,
            allow_frozen_read=False,
        ),
        "pub_a": CallerProfile(
            profile_id="pub_a",
            allowed_capsules=frozenset({"cap_a"}),
            max_privacy_level=PrivacyLevel.PUBLIC,
            allow_write=True,
            allow_frozen_read=False,
        ),
        "cap_a_rw": CallerProfile(
            profile_id="cap_a_rw",
            allowed_capsules=frozenset({"cap_a"}),
            max_privacy_level=PrivacyLevel.PERSONAL,
            allow_write=True,
            allow_frozen_read=False,
        ),
    }
    out: dict[str, VerifiedCaller] = {}
    for key, prof in profiles.items():
        reg.register_token(f"tok_{key}", prof)
        out[key] = reg.authenticate(f"tok_{key}")
    return out


def _embed_all_active(cfg: SynapseConfig) -> tuple[HotSwappableEmbedder, SqliteVecStore]:
    embedder = HotSwappableEmbedder(
        HashEmbeddingProvider(MODEL_SPECS[ModelProfile.LIGHTWEIGHT_MULTILINGUAL])
    )
    vec_store = SqliteVecStore(cfg)
    worker = AsyncEmbeddingWorker(cfg, embedder=embedder, vec_store=vec_store, batch_size=32)
    worker.enqueue_missing_nodes()
    while worker.process_batch().claimed > 0:
        pass
    return embedder, vec_store


# ---------------------------------------------------------------------------
# 1. Strict Token Budget Enforcement & Mandatory Epistemic Badges
# ---------------------------------------------------------------------------


def test_memory_digest_strict_token_budget_and_cognitive_badges(tmp_path: Path) -> None:
    _cfg, store = _make_vault(tmp_path, "digest_budget")
    callers = _make_callers()
    store.save_capsule(
        CapsuleMetadata(capsule_id="cap_a", rigor_profile=RigorProfile.BALANCED, created_at="2026-12-15T00:00:00Z")
    )
    store.save_node(
        MemoryNode(
            id=generate_ulid(), capsule_id="core_self", zone=Zone.PREFERENCE, scope=SpaceScope.CORE_SELF,
            binding_scope=BindingScope.ENTITY_DEFAULT, slot_key="reply_style",
            title="沟通偏好", content="回复保持简洁、直接列出关键结论并附带可执行下一步建议。",
            trust_tier=TrustTier.VERIFIED, created_at="2026-12-15T00:00:00Z",
        )
    )
    for idx in range(6):
        store.save_node(
            MemoryNode(
                id=generate_ulid(), capsule_id="cap_a", zone=Zone.FACTUAL, scope=SpaceScope.CAPSULE,
                title=f"项目长期规范条目编号{idx}",
                content=(
                    f"第{idx}条详细说明：所有跨区域硬件交付前必须复核装箱清单、报关编码、"
                    "电池运输认证以及客户收货联系人，确保单据一致无误。"
                ),
                trust_tier=TrustTier.OBSERVED if idx % 2 == 0 else TrustTier.INFERRED,
                created_at=f"2026-12-15T00:0{idx + 1}:00Z",
            )
        )

    builder = ContextDigestBuilder(store)
    for bad_budget in (0, -10, True):
        with pytest.raises(ValueError):
            builder.build_digest(max_tokens=bad_budget, caller=callers["owner"])  # type: ignore[arg-type]

    for budget in (500, 120, 45, 20, 1):
        digest = builder.build_digest(
            max_tokens=budget, caller=callers["owner"], now="2026-12-15T01:00:00Z"
        )
        assert digest.max_tokens == budget
        assert digest.used_tokens == estimate_tokens(digest.rendered_text)
        assert digest.used_tokens <= budget
        for item in digest.items:
            assert TRUST_BADGES[item.trust_tier] in item.badges
            assert TRUST_BADGES[item.trust_tier] in digest.rendered_text
        if budget <= 45:
            assert digest.truncated is True
        if budget == 1:
            assert digest.items == ()
            assert digest.rendered_text == ""
            assert digest.used_tokens == 0

    # Top-level convenience wrapper matches builder behavior
    via_fn = memory_digest(store, max_tokens=120, caller=callers["owner"], now="2026-12-15T01:00:00Z")
    assert via_fn.used_tokens <= 120
    assert len(via_fn.items) >= 1


# ---------------------------------------------------------------------------
# 2. Phase 4.3 Passive Opening context_triggers Matching & Boundary Safety
# ---------------------------------------------------------------------------


def test_memory_digest_passive_context_triggers_matching_and_priority(tmp_path: Path) -> None:
    _cfg, store = _make_vault(tmp_path, "digest_triggers")
    spaces = SpaceTopologyEngine(store)
    spaces.register_capsule("cap_a", rigor_profile=RigorProfile.BALANCED)
    spaces.register_capsule("cap_frozen", rigor_profile=RigorProfile.BALANCED)
    callers = _make_callers()

    n_low = MemoryNode(
        id=generate_ulid(), capsule_id="cap_a", zone=Zone.PROCEDURAL, scope=SpaceScope.CAPSULE,
        title="常规报价检查", content="发报价单前确认有效期限。",
        context_triggers=(ContextTrigger(intents=("quote",), keywords=("报价",), priority=30),),
        created_at="2026-12-15T00:00:00Z", privacy_level=PrivacyLevel.PUBLIC,
    )
    n_high = MemoryNode(
        id=generate_ulid(), capsule_id="cap_a", zone=Zone.PROCEDURAL, scope=SpaceScope.CAPSULE,
        title="高优型号 T3-Pro 清关核对", content="T3-Pro 出口欧洲需随附 CE 声明。",
        context_triggers=(ContextTrigger(intents=("customs",), keywords=("T3-Pro",), priority=95),),
        created_at="2026-12-15T00:01:00Z", privacy_level=PrivacyLevel.PUBLIC,
    )
    n_cand = MemoryNode(
        id=generate_ulid(), capsule_id="cap_a", zone=Zone.FACTUAL, scope=SpaceScope.CAPSULE,
        title="未批准候选触发项", content="候选草稿不该触发。",
        initial_status=InitialStatus.CANDIDATE, trust_tier=TrustTier.INFERRED,
        context_triggers=(ContextTrigger(intents=("quote",), keywords=("T3-Pro",), priority=100),),
        created_at="2026-12-15T00:02:00Z", privacy_level=PrivacyLevel.PUBLIC,
    )
    n_personal = MemoryNode(
        id=generate_ulid(), capsule_id="cap_a", zone=Zone.PREFERENCE, scope=SpaceScope.CAPSULE,
        title="私人底价触发项", content="私人毛利底线不可对公暴露。",
        context_triggers=(ContextTrigger(intents=("quote",), keywords=("报价",), priority=99),),
        created_at="2026-12-15T00:03:00Z", privacy_level=PrivacyLevel.PERSONAL,
    )
    n_frozen = MemoryNode(
        id=generate_ulid(), capsule_id="cap_frozen", zone=Zone.FACTUAL, scope=SpaceScope.CAPSULE,
        title="已封存旧触发项", content="历史封存项目触发规则。",
        context_triggers=(ContextTrigger(intents=("quote",), keywords=("T3-Pro",), priority=100),),
        created_at="2026-12-15T00:04:00Z", privacy_level=PrivacyLevel.PUBLIC,
    )
    for node in (n_low, n_high, n_cand, n_personal, n_frozen):
        store.save_node(node)
    spaces.begin_distillation("cap_frozen")
    spaces.freeze_capsule("cap_frozen")

    builder = ContextDigestBuilder(store)

    # Matching both n_high (priority 95) and n_low (priority 30) as public caller:
    # - n_high MUST outrank n_low and carry [TRIGGER_MATCHED]
    # - n_cand, n_personal, and n_frozen MUST NEVER fire or leak!
    res = builder.build_digest(
        max_tokens=400,
        caller=callers["pub_a"],
        opening_text="准备给客户发 T3-Pro 报价单",
        intents=("quote",),
        now="2026-12-15T01:00:00Z",
    )
    ids = [it.node_id for it in res.items]
    assert ids[:2] == [n_high.id, n_low.id]
    assert n_cand.id not in ids
    assert n_personal.id not in ids
    assert n_frozen.id not in ids
    assert res.triggered_node_ids == (n_high.id, n_low.id)
    assert TRIGGER_MATCHED_BADGE in res.items[0].badges
    assert res.items[0].trigger_match is not None and res.items[0].trigger_match.max_priority == 95

    # ASCII model boundary safety: "T3-Pro-Max" MUST NOT falsely trigger "T3-Pro"!
    res_near = builder.build_digest(
        max_tokens=400,
        caller=callers["pub_a"],
        opening_text="讨论 T3-Pro-Max 新品计划",
        now="2026-12-15T01:00:00Z",
    )
    assert n_high.id not in res_near.triggered_node_ids


# ---------------------------------------------------------------------------
# 3. CallerGuard Hard Filtering, Frozen Gate, Secret Zero-Leak & Override Fold
# ---------------------------------------------------------------------------


def test_memory_digest_caller_guard_frozen_privacy_secret_and_override_folding(
    tmp_path: Path,
) -> None:
    cfg, store = _make_vault(tmp_path, "digest_security")
    spaces = SpaceTopologyEngine(store)
    spaces.register_capsule("cap_a", rigor_profile=RigorProfile.BALANCED)
    spaces.register_capsule("cap_b", rigor_profile=RigorProfile.BALANCED)
    spaces.register_capsule("cap_frozen", rigor_profile=RigorProfile.BALANCED)
    callers = _make_callers()

    n_core = MemoryNode(
        id=generate_ulid(), capsule_id="core_self", zone=Zone.PREFERENCE, scope=SpaceScope.CORE_SELF,
        title="核心原则", content="重要决策必须保留书面依据。",
        trust_tier=TrustTier.VERIFIED, created_at="2026-12-15T00:00:00Z",
        privacy_level=PrivacyLevel.PUBLIC,
    )
    n_def = MemoryNode(
        id=generate_ulid(), capsule_id="cap_a", zone=Zone.FACTUAL, scope=SpaceScope.ENTITY_SANDBOX,
        entity_ref="org:nordic", binding_scope=BindingScope.ENTITY_DEFAULT, slot_key="incoterms",
        title="Nordic 默认条款", content="长期默认采用 DDP 交付。",
        trust_tier=TrustTier.VERIFIED, created_at="2026-12-15T00:01:00Z",
        privacy_level=PrivacyLevel.PUBLIC,
    )
    n_ovr = MemoryNode(
        id=generate_ulid(), capsule_id="cap_a", zone=Zone.FACTUAL, scope=SpaceScope.ENTITY_SANDBOX,
        entity_ref="org:nordic", binding_scope=BindingScope.CONTEXT_OVERRIDE, slot_key="incoterms",
        context_id="order_99", title="订单 order_99 临时特例", content="仅本次 order_99 改为 FOB。",
        trust_tier=TrustTier.VERIFIED, created_at="2026-12-15T00:02:00Z",
        privacy_level=PrivacyLevel.PUBLIC,
    )
    n_priv = MemoryNode(
        id=generate_ulid(), capsule_id="cap_a", zone=Zone.FACTUAL, scope=SpaceScope.CAPSULE,
        title="私人备忘", content="仅 PERSONAL 可见。",
        created_at="2026-12-15T00:03:00Z", privacy_level=PrivacyLevel.PERSONAL,
    )
    n_other = MemoryNode(
        id=generate_ulid(), capsule_id="cap_b", zone=Zone.FACTUAL, scope=SpaceScope.CAPSULE,
        title="他舱数据", content="cap_b 机密内容。",
        created_at="2026-12-15T00:04:00Z", privacy_level=PrivacyLevel.PUBLIC,
    )
    n_frozen = MemoryNode(
        id=generate_ulid(), capsule_id="cap_frozen", zone=Zone.FACTUAL, scope=SpaceScope.CAPSULE,
        title="封存档案", content="历史项目封存记录。",
        created_at="2026-12-15T00:05:00Z", privacy_level=PrivacyLevel.PUBLIC,
    )
    for node in (n_core, n_def, n_ovr, n_priv, n_other, n_frozen):
        store.save_node(node)
    spaces.begin_distillation("cap_frozen")
    spaces.freeze_capsule("cap_frozen")

    # Add locked vault_secret stub (MUST NEVER leak in digest even for owner!)
    km = VaultKeyManager(cfg, keychain=InMemoryKeychainBackend())
    km.initialize_vault_keys()
    sess = km.unlock_with_keychain()
    sec = MemoryNode(
        id=generate_ulid(), capsule_id="cap_a", zone=Zone.FACTUAL, scope=SpaceScope.CAPSULE,
        title="绝密口令", content="SUPER_SECRET_PASSWORD_XYZ",
        created_at="2026-12-15T00:06:00Z", privacy_level=PrivacyLevel.VAULT_SECRET,
    )
    env = encrypt_secret_node(sec, sess)
    write_secret_envelope_file(cfg, env)
    store.repository.sqlite.upsert_secret_stub(
        verify_locked_secret_envelope(env.raw_bytes, f"vault_secrets/{sec.id}.md")
    )

    builder = ContextDigestBuilder(store)  # require_caller=True by default!

    # Anonymous & forged callers MUST fail-closed
    with pytest.raises(CallerAuthError):
        builder.build_digest(max_tokens=300, caller=None)
    with pytest.raises(CallerAuthError):
        builder.build_digest(max_tokens=300, caller="forged_token")  # type: ignore[arg-type]

    # Public cap_a caller: cannot see core_self, cap_b, personal, frozen (even with allow_frozen_read=True!), or secret
    res_pub = builder.build_digest(
        max_tokens=500,
        caller=callers["pub_a"],
        include_frozen=True,
        allow_frozen_read=True,  # MUST be ignored when caller lacks allow_frozen_read!
        now="2026-12-15T01:00:00Z",
    )
    pub_ids = {it.node_id for it in res_pub.items}
    assert pub_ids == {n_def.id}
    assert ENTITY_DEFAULT_BADGE in res_pub.items[0].badges
    assert "SUPER_SECRET_PASSWORD_XYZ" not in res_pub.rendered_text

    # Context override folding with context_id="order_99"
    res_ctx = builder.build_digest(
        max_tokens=500,
        caller=callers["pub_a"],
        entity_ref="org:nordic",
        context_id="order_99",
        now="2026-12-15T01:00:00Z",
    )
    assert [it.node_id for it in res_ctx.items] == [n_ovr.id]
    assert ACTIVE_CONTEXT_OVERRIDE_BADGE in res_ctx.items[0].badges
    assert res_ctx.items[0].folded_entity_default is not None
    assert res_ctx.items[0].folded_entity_default.node_id == n_def.id
    assert ENTITY_DEFAULT_BADGE in res_ctx.items[0].folded_entity_default.badges

    # Owner frozen triple gate + zero vault_secret leak
    res_owner_no_frz = builder.build_digest(
        max_tokens=800, caller=callers["owner"], include_frozen=False, now="2026-12-15T01:00:00Z"
    )
    assert n_frozen.id not in {it.node_id for it in res_owner_no_frz.items}
    assert sec.id not in {it.node_id for it in res_owner_no_frz.items}

    res_owner_frz = builder.build_digest(
        max_tokens=800, caller=callers["owner"], include_frozen=True, now="2026-12-15T01:00:00Z"
    )
    frz_item = next(it for it in res_owner_frz.items if it.node_id == n_frozen.id)
    assert FROZEN_HISTORICAL_TAG in frz_item.badges
    assert sec.id not in {it.node_id for it in res_owner_frz.items}
    assert "SUPER_SECRET_PASSWORD_XYZ" not in res_owner_frz.rendered_text


# ---------------------------------------------------------------------------
# 4. Feedback Adopt/Access -> audit/feedback.jsonl LTP + ACT-R + rebuild-index
# ---------------------------------------------------------------------------


def test_memory_feedback_adopt_and_access_ltp_actr_and_rebuild_persistence(tmp_path: Path) -> None:
    cfg, store = _make_vault(tmp_path, "fb_ltp")
    store.save_capsule(
        CapsuleMetadata(capsule_id="cap_a", rigor_profile=RigorProfile.FLUID, created_at="2026-12-01T00:00:00Z")
    )
    callers = _make_callers()

    n_boosted = MemoryNode(
        id=generate_ulid(), capsule_id="cap_a", zone=Zone.EPISODIC, scope=SpaceScope.CAPSULE,
        title="高频复用经验", content="复盘后被多次采纳的排错步骤。",
        immune=False, created_at="2026-12-01T00:00:00Z",
    )
    n_cold = MemoryNode(
        id=generate_ulid(), capsule_id="cap_a", zone=Zone.EPISODIC, scope=SpaceScope.CAPSULE,
        title="未复用旧记录", content="同日写入但从未再被采纳。",
        immune=False, created_at="2026-12-01T00:00:00Z",
    )
    store.save_node(n_boosted)
    store.save_node(n_cold)

    md_path = cfg.vault_root / str(store.get_node_record(n_boosted.id)["file_relpath"])
    sha_before = compute_sha256_file(md_path)

    proc = FeedbackProcessor(store)
    r1 = proc.record_feedback(
        n_boosted.id, FeedbackType.ADOPT, caller=callers["owner"],
        query_ref="排错", idempotency_key="adopt-1",
    )
    assert r1.ltp_count == 1
    assert r1.stopped_from_recall is False
    assert r1.state_event is None

    # Idempotent retry without explicit created_at MUST NOT double-count LTP or duplicate JSONL!
    r1_dup = proc.record_feedback(
        n_boosted.id, FeedbackType.ADOPT, caller=callers["owner"],
        query_ref="排错", idempotency_key="adopt-1",
    )
    assert r1_dup.ltp_count == 1
    assert r1_dup.feedback_write.idempotent_replay is True

    # Conflicting intent on same idempotency_key MUST fail!
    with pytest.raises(IdempotencyConflictError):
        proc.record_feedback(
            n_cold.id, FeedbackType.ADOPT, caller=callers["owner"], idempotency_key="adopt-1"
        )

    # Additional access via top-level convenience helper increments LTP to 2
    r2 = memory_feedback(
        store, n_boosted.id, "access", caller=callers["owner"],
        created_at="2027-01-01T00:00:00Z", idempotency_key="access-2",
    )
    assert r2.ltp_count == 2
    assert len(store.repository.files.read_feedback_events()) == 2
    # Authoritative .md file MUST NOT be rewritten (zero Git pollution!)
    assert compute_sha256_file(md_path) == sha_before

    # LTP reinforcement measurably boosts ACT-R retention over cold twin
    rec_boosted = store.get_node_record(n_boosted.id)
    rec_cold = store.get_node_record(n_cold.id)
    assert rec_boosted is not None and rec_cold is not None
    ret_boosted = compute_actr_retention(
        immune=False, last_timestamp=rec_boosted["last_accessed_at"],
        now="2027-01-01T00:00:00Z", simulated_offset_days=90.0,
        ltp_count=rec_boosted["ltp_count"], rigor_profile=RigorProfile.FLUID,
    ).retention
    ret_cold = compute_actr_retention(
        immune=False, last_timestamp=rec_cold["created_at"],
        now="2027-01-01T00:00:00Z", simulated_offset_days=90.0,
        ltp_count=rec_cold["ltp_count"], rigor_profile=RigorProfile.FLUID,
    ).retention
    assert ret_boosted > ret_cold

    # Wipe index.db & rebuild-index: LTP & last_accessed_at MUST persist 100%!
    rebuild_index(cfg)
    reopened = TransactionalStore.open(config=cfg)
    rebuilt_rec = reopened.get_node_record(n_boosted.id)
    assert rebuilt_rec is not None
    assert rebuilt_rec["ltp_count"] == 2
    assert rebuilt_rec["last_accessed_at"] == "2027-01-01T00:00:00Z"


# ---------------------------------------------------------------------------
# 5. Feedback ``wrong`` -> Immediate Stop-Loss Across Search, Digest & Rebuild
# ---------------------------------------------------------------------------


def test_memory_feedback_wrong_immediate_stoploss_across_search_digest_and_rebuild(
    tmp_path: Path,
) -> None:
    cfg, store = _make_vault(tmp_path, "fb_wrong")
    store.save_capsule(
        CapsuleMetadata(capsule_id="cap_a", rigor_profile=RigorProfile.BALANCED, created_at="2026-12-15T00:00:00Z")
    )
    callers = _make_callers()

    n_bad = MemoryNode(
        id=generate_ulid(), capsule_id="cap_a", zone=Zone.FACTUAL, scope=SpaceScope.CAPSULE,
        title="STOPLOSS_TOKEN_404 错误税率", content="STOPLOSS_TOKEN_404 误记出口税率为百分之五十。",
        context_triggers=(ContextTrigger(keywords=("STOPLOSS_TOKEN_404",), priority=90),),
        created_at="2026-12-15T00:00:00Z",
    )
    n_good = MemoryNode(
        id=generate_ulid(), capsule_id="cap_a", zone=Zone.FACTUAL, scope=SpaceScope.CAPSULE,
        title="STOPLOSS_TOKEN_404 核实说明", content="STOPLOSS_TOKEN_404 正式税率以海关最新公告为准。",
        created_at="2026-12-15T00:01:00Z",
    )
    store.save_node(n_bad)
    store.save_node(n_good)

    bad_md_path = cfg.vault_root / str(store.get_node_record(n_bad.id)["file_relpath"])
    bad_sha_before = compute_sha256_file(bad_md_path)

    embedder, vec_store = _embed_all_active(cfg)
    sc = ScoringConfig(
        scoring_config_version="test-fb-v1", dataset_version="1.0.0",
        model_gen_id=embedder.model_gen_id, theta_hybrid=0.05,
    )
    search_engine = HybridSearchEngine(
        store, embedder=embedder, vec_store=vec_store,
        scoring_config=sc, caller_guard=CallerGuard(), require_caller=True,
    )
    digest_builder = ContextDigestBuilder(store)

    # Before wrong feedback: n_bad appears in BOTH hybrid search and context digest
    assert n_bad.id in {
        h.node_id for h in search_engine.search("STOPLOSS_TOKEN_404", caller=callers["owner"]).results
    }
    assert n_bad.id in {
        it.node_id
        for it in digest_builder.build_digest(
            max_tokens=400, caller=callers["owner"], opening_text="STOPLOSS_TOKEN_404"
        ).items
    }

    # Record ``wrong`` feedback -> writes REJECT to state_events.jsonl + WRONG to feedback.jsonl
    proc = FeedbackProcessor(store)
    fb_res = proc.record_feedback(
        n_bad.id, FeedbackType.WRONG, caller=callers["owner"],
        reason="confirmed factual error", idempotency_key="wrong-404",
    )
    assert fb_res.stopped_from_recall is True
    assert fb_res.effective_status == EffectiveStatus.REJECTED.value
    assert fb_res.state_event is not None
    assert fb_res.ltp_count == 0
    assert compute_sha256_file(bad_md_path) == bad_sha_before

    # Idempotent replay succeeds without duplicating events
    fb_replay = proc.record_feedback(
        n_bad.id, FeedbackType.WRONG, caller=callers["owner"],
        reason="confirmed factual error", idempotency_key="wrong-404",
    )
    assert fb_replay.effective_status == EffectiveStatus.REJECTED.value
    assert len(store.repository.files.read_state_events()) == 1
    assert len(store.repository.files.read_feedback_events()) == 1

    # New wrong or adopt on already-rejected node MUST fail cleanly without stray feedback lines!
    with pytest.raises(InvalidStateTransitionError):
        proc.record_feedback(n_bad.id, FeedbackType.WRONG, caller=callers["owner"], idempotency_key="wrong-new")
    with pytest.raises(FeedbackError):
        proc.record_feedback(n_bad.id, FeedbackType.ADOPT, caller=callers["owner"])
    assert len(store.repository.files.read_feedback_events()) == 1

    # IMMEDIATE stop-loss: n_bad vanishes from BOTH hybrid search and context digest!
    assert n_bad.id not in {
        h.node_id for h in search_engine.search("STOPLOSS_TOKEN_404", caller=callers["owner"]).results
    }
    dig_after = digest_builder.build_digest(
        max_tokens=400, caller=callers["owner"], opening_text="STOPLOSS_TOKEN_404"
    )
    assert n_bad.id not in {it.node_id for it in dig_after.items}
    assert n_bad.id not in dig_after.triggered_node_ids

    # Delete index.db -> rebuild-index -> re-embed -> reopen: stop-loss MUST persist 100%!
    rebuild_index(cfg)
    reopened = TransactionalStore.open(config=cfg)
    rec_rebuilt = reopened.get_node_record(n_bad.id)
    assert rec_rebuilt is not None
    assert rec_rebuilt["effective_status"] == EffectiveStatus.REJECTED.value
    assert rec_rebuilt["ever_activated"] == 1

    embedder2, vec_store2 = _embed_all_active(cfg)
    search_engine2 = HybridSearchEngine(
        reopened, embedder=embedder2, vec_store=vec_store2,
        scoring_config=sc, caller_guard=CallerGuard(), require_caller=True,
    )
    digest_builder2 = ContextDigestBuilder(reopened)
    assert n_bad.id not in {
        h.node_id for h in search_engine2.search("STOPLOSS_TOKEN_404", caller=callers["owner"]).results
    }
    assert n_bad.id not in {
        it.node_id
        for it in digest_builder2.build_digest(
            max_tokens=400, caller=callers["owner"], opening_text="STOPLOSS_TOKEN_404"
        ).items
    }


# ---------------------------------------------------------------------------
# 6. Feedback CallerGuard ACL, Secret & Read-Only Capsule Boundaries
# ---------------------------------------------------------------------------


def test_memory_feedback_caller_guard_acl_secret_and_readonly_capsule_boundaries(
    tmp_path: Path,
) -> None:
    cfg, store = _make_vault(tmp_path, "fb_acl")
    spaces = SpaceTopologyEngine(store)
    spaces.register_capsule("cap_a", rigor_profile=RigorProfile.BALANCED)
    spaces.register_capsule("cap_b", rigor_profile=RigorProfile.BALANCED)
    spaces.register_capsule("cap_frozen", rigor_profile=RigorProfile.BALANCED)
    callers = _make_callers()

    n_core = MemoryNode(
        id=generate_ulid(), capsule_id="core_self", zone=Zone.PREFERENCE, scope=SpaceScope.CORE_SELF,
        title="核心原则", content="重要变更须二次核对。",
        trust_tier=TrustTier.VERIFIED, created_at="2026-12-15T00:00:00Z",
    )
    n_priv = MemoryNode(
        id=generate_ulid(), capsule_id="cap_a", zone=Zone.FACTUAL, scope=SpaceScope.CAPSULE,
        title="私人事实", content="仅个人隐私级可操作。",
        created_at="2026-12-15T00:01:00Z", privacy_level=PrivacyLevel.PERSONAL,
    )
    n_other = MemoryNode(
        id=generate_ulid(), capsule_id="cap_b", zone=Zone.FACTUAL, scope=SpaceScope.CAPSULE,
        title="他舱事实", content="属于 cap_b。",
        created_at="2026-12-15T00:02:00Z", privacy_level=PrivacyLevel.PUBLIC,
    )
    n_frz = MemoryNode(
        id=generate_ulid(), capsule_id="cap_frozen", zone=Zone.FACTUAL, scope=SpaceScope.CAPSULE,
        title="封存事实", content="将转入封存态。",
        created_at="2026-12-15T00:03:00Z", privacy_level=PrivacyLevel.PUBLIC,
    )
    for node in (n_core, n_priv, n_other, n_frz):
        store.save_node(node)
    spaces.begin_distillation("cap_frozen")
    spaces.freeze_capsule("cap_frozen")

    km = VaultKeyManager(cfg, keychain=InMemoryKeychainBackend())
    km.initialize_vault_keys()
    sess = km.unlock_with_keychain()
    sec = MemoryNode(
        id=generate_ulid(), capsule_id="cap_a", zone=Zone.FACTUAL, scope=SpaceScope.CAPSULE,
        title="秘密节点", content="LOCKED_SECRET_VALUE",
        created_at="2026-12-15T00:04:00Z", privacy_level=PrivacyLevel.VAULT_SECRET,
    )
    env = encrypt_secret_node(sec, sess)
    write_secret_envelope_file(cfg, env)
    store.repository.sqlite.upsert_secret_stub(
        verify_locked_secret_envelope(env.raw_bytes, f"vault_secrets/{sec.id}.md")
    )

    proc = FeedbackProcessor(store)  # require_caller=True by default!

    # Anonymous & forged callers rejected
    with pytest.raises(CallerAuthError):
        proc.record_feedback(n_priv.id, FeedbackType.ADOPT, caller=None)
    with pytest.raises(CallerAuthError):
        proc.record_feedback(n_priv.id, FeedbackType.WRONG, caller="fake")  # type: ignore[arg-type]

    # Read-only caller blocked on access, adopt, and wrong
    for ftype in (FeedbackType.ACCESS, FeedbackType.ADOPT, FeedbackType.WRONG):
        with pytest.raises(CallerPermissionError):
            proc.record_feedback(n_priv.id, ftype, caller=callers["owner_ro"])

    # Cross-capsule & Core Self ACL violations blocked
    with pytest.raises(CallerPermissionError):
        proc.record_feedback(n_other.id, FeedbackType.WRONG, caller=callers["cap_a_rw"])
    with pytest.raises(CallerPermissionError):
        proc.record_feedback(n_core.id, FeedbackType.WRONG, caller=callers["cap_a_rw"])

    # Privacy ceiling violation blocked (PUBLIC caller vs PERSONAL node)
    with pytest.raises(CallerPermissionError):
        proc.record_feedback(n_priv.id, FeedbackType.ADOPT, caller=callers["pub_a"])

    # Locked vault_secret blocked for both limited caller (PermissionError) and owner (FeedbackError)
    with pytest.raises(CallerPermissionError):
        proc.record_feedback(sec.id, FeedbackType.ADOPT, caller=callers["cap_a_rw"])
    with pytest.raises(FeedbackError):
        proc.record_feedback(sec.id, FeedbackType.WRONG, caller=callers["owner"])

    # Frozen capsule: blocked by CallerGuard without include_frozen, and read-only even with gate!
    with pytest.raises(CallerPermissionError):
        proc.record_feedback(n_frz.id, FeedbackType.WRONG, caller=callers["owner"], include_frozen=False)
    with pytest.raises(CapsuleReadOnlyError):
        proc.record_feedback(n_frz.id, FeedbackType.WRONG, caller=callers["owner"], include_frozen=True)

    # Confirm zero unauthorized mutations leaked into audit logs
    assert not cfg.state_events_path.exists()
    assert not cfg.feedback_log_path.exists()
