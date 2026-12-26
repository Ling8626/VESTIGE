"""Unit tests for Phase 4 / Task 4.2 — Four-Stage Hybrid Retrieval, Controlled Graph Diffusion,
Epistemic Evidence Formatting, and Independent ``theta_hybrid`` Calibration.
"""

from __future__ import annotations

import json
import math
from pathlib import Path
from typing import Any

import pytest

from synapse_core.config import SynapseConfig, VaultPathGuard
from synapse_core.consolidation.embed_worker import AsyncEmbeddingWorker
from synapse_core.kernel.models import (
    BindingScope,
    CapsuleMetadata,
    CapsuleStatus,
    EdgeType,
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
from synapse_core.kernel.security import (
    CallerAuthError,
    CallerGuard,
    CallerProfile,
    CallerRegistry,
)
from synapse_core.kernel.spaces import FROZEN_HISTORICAL_TAG, SpaceTopologyEngine
from synapse_core.retrieval.evidence_formatter import (
    ACTIVE_CONTEXT_OVERRIDE_BADGE,
    ENTITY_DEFAULT_BADGE,
    TRUST_BADGES,
    EvidenceCandidate,
    format_and_rank_results,
)
from synapse_core.retrieval.hybrid_search import (
    HybridSearchEngine,
    ScoringConfig,
    calibrate_theta_hybrid,
)
from synapse_core.retrieval.spreading_activation import (
    STRONG_EDGE_TYPES,
    compute_graph_diffusion,
)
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
from synapse_core.storage.transactional_store import TransactionalStore
from synapse_core.storage.vault_files import compute_sha256_file

CALIBRATION_FIXTURE_PATH = Path(__file__).resolve().parents[1] / "fixtures" / "theta_calibration.json"


def _make_vault(tmp_path: Path, name: str = "hyb_vault") -> tuple[SynapseConfig, TransactionalStore]:
    vault_root = tmp_path / name
    VaultPathGuard.assert_not_formal_vault(vault_root)
    VaultPathGuard.initialize_vault_skeleton(vault_root)
    cfg = SynapseConfig(vault_root=vault_root, code_root=tmp_path / f"code_{name}")
    store = TransactionalStore.open(config=cfg)
    return cfg, store


def _embed_all_active(
    cfg: SynapseConfig,
    *,
    profile: ModelProfile = ModelProfile.LIGHTWEIGHT_MULTILINGUAL,
) -> tuple[HotSwappableEmbedder, SqliteVecStore]:
    embedder = HotSwappableEmbedder(HashEmbeddingProvider(MODEL_SPECS[profile]))
    vec_store = SqliteVecStore(cfg)
    worker = AsyncEmbeddingWorker(cfg, embedder=embedder, vec_store=vec_store, batch_size=32)
    worker.enqueue_missing_nodes()
    while worker.process_batch().claimed > 0:
        pass
    return embedder, vec_store


# ---------------------------------------------------------------------------
# 1. Exact §5.2 Formula Verification & Zero Dynamic Min-Max Normalization
# ---------------------------------------------------------------------------


def test_exact_rrf_graph_actr_hybrid_formula_and_no_dynamic_minmax(tmp_path: Path) -> None:
    # A. Direct pure-math check on 1-hop & 2-hop controlled graph diffusion (§5.2 item 3)
    eligible_nodes: dict[str, dict[str, Any]] = {
        "N_SEED": {"id": "N_SEED", "capsule_id": "cap_bal", "scope": "capsule", "entity_ref": None},
        "N_HOP1": {"id": "N_HOP1", "capsule_id": "cap_bal", "scope": "capsule", "entity_ref": None},
        "N_HOP2": {"id": "N_HOP2", "capsule_id": "cap_bal", "scope": "capsule", "entity_ref": None},
        "N_FAN2": {"id": "N_FAN2", "capsule_id": "cap_bal", "scope": "capsule", "entity_ref": None},
    }
    rigor_map = {"cap_bal": RigorProfile.BALANCED}
    edges = [
        {"source_id": "N_SEED", "target_id": "N_HOP1", "edge_type": "CAUSED_BY", "weight": 0.8},
        {"source_id": "N_SEED", "target_id": "N_FAN2", "edge_type": "BELONGS_TO", "weight": 0.5},
        {"source_id": "N_HOP1", "target_id": "N_HOP2", "edge_type": "DERIVED_FROM", "weight": 0.6},
    ]
    seed_rrf = {"N_SEED": 0.80}
    diff = compute_graph_diffusion(
        seed_rrf=seed_rrf,
        eligible_nodes=eligible_nodes,
        edges=edges,
        rigor_by_capsule=rigor_map,
        gamma=0.5,
        g_max=0.25,
        max_hops=2,
    )
    # deg(N_SEED) == 2 -> fanout penalty = 1 / sqrt(2)
    exp_hop1 = min(0.25, 0.80 * 0.5 * (0.8 / math.sqrt(2.0)))
    exp_hop2 = min(0.25, 0.80 * (0.5 ** 2) * ((0.8 * 0.6) / math.sqrt(2.0)))
    assert abs(diff["N_HOP1"].boost - exp_hop1) < 1e-9
    assert abs(diff["N_HOP2"].boost - exp_hop2) < 1e-9
    assert 0.0 <= diff["N_HOP1"].boost <= 0.25
    assert 0.0 <= diff["N_HOP2"].boost <= 0.25
    assert "N_SEED" not in diff  # self-loops never self-boost

    # B. End-to-end exact score invariant: adding an unrelated distractor MUST NOT change target s_lex/s_vec!
    cfg, store = _make_vault(tmp_path, "no_minmax")
    store.save_capsule(
        CapsuleMetadata(
            capsule_id="cap_bal",
            rigor_profile=RigorProfile.BALANCED,
            created_at="2026-12-15T00:00:00Z",
        )
    )
    n_target = MemoryNode(
        id=generate_ulid(), capsule_id="cap_bal", zone=Zone.FACTUAL, scope=SpaceScope.CAPSULE,
        title="碳纤维车架质检", content="碳纤维车架出厂必须执行X光探伤与扭矩复检。",
        created_at="2026-12-15T00:00:00Z",
    )
    store.save_node(n_target)
    embedder, vec_store = _embed_all_active(cfg)
    sc = ScoringConfig(
        scoring_config_version="test-v1",
        dataset_version="1.0.0",
        model_gen_id=embedder.model_gen_id,
        theta_hybrid=0.0,
    )
    engine = HybridSearchEngine(store, embedder=embedder, vec_store=vec_store, scoring_config=sc)
    r_before = engine.search("碳纤维车架质检", limit=5, now="2026-12-15T00:00:00Z")
    assert len(r_before.results) == 1
    hit_before = r_before.results[0]
    assert hit_before.node_id == n_target.id
    # Verify exact s_hyb == clip((s_rrf + g_graph) * r_actr, 0, 1)
    expected_hyb = min(1.0, max(0.0, (hit_before.s_rrf + hit_before.g_graph) * hit_before.r_actr))
    assert abs(hit_before.s_hyb - expected_hyb) < 1e-9

    # Add a completely unrelated distractor node; target's raw vector score MUST NOT dynamically rescale!
    n_other = MemoryNode(
        id=generate_ulid(), capsule_id="cap_bal", zone=Zone.FACTUAL, scope=SpaceScope.CAPSULE,
        title="园艺绿植笔记", content="琴叶榕冬季减少浇水频次。",
        created_at="2026-12-15T00:05:00Z",
    )
    store.save_node(n_other)
    worker = AsyncEmbeddingWorker(cfg, embedder=embedder, vec_store=vec_store)
    worker.enqueue_missing_nodes()
    worker.process_batch()
    r_after = engine.search("碳纤维车架质检", limit=5, now="2026-12-15T00:00:00Z")
    hit_after = next(h for h in r_after.results if h.node_id == n_target.id)
    assert abs(hit_after.s_vec - hit_before.s_vec) < 1e-5


# ---------------------------------------------------------------------------
# 2. Stage 1 Hard Filtering, Strict Sandbox & 2-Hop Strong-Edge Diffusion
# ---------------------------------------------------------------------------


def test_stage1_hard_filtering_caller_guard_frozen_secret_and_strict_sandbox_diffusion(
    tmp_path: Path,
) -> None:
    cfg, store = _make_vault(tmp_path, "stage1_graph")
    spaces = SpaceTopologyEngine(store)
    spaces.register_capsule("cap_strict", rigor_profile=RigorProfile.STRICT)
    spaces.register_capsule("cap_bal", rigor_profile=RigorProfile.BALANCED)
    spaces.register_capsule("cap_frozen", rigor_profile=RigorProfile.BALANCED)

    doc = cfg.vault_root / "docs" / "proof.md"
    doc.parent.mkdir(parents=True, exist_ok=True)
    doc.write_text("evidence", encoding="utf-8")
    prov = Provenance(
        source_type="document", source_id="docs/proof.md",
        content_hash=compute_sha256_file(doc), captured_at="2026-12-15T00:00:00Z",
        verified_by="human",
    )

    # 2-hop chain inside cap_bal: seed -> mid -> deep (deep has ZERO lexical overlap with query!)
    n_deep = MemoryNode(
        id=generate_ulid(), capsule_id="cap_bal", zone=Zone.FACTUAL, scope=SpaceScope.CAPSULE,
        title="供应商散热垫片参数", content="硅胶导热系数要求不低于五瓦每米开尔文。",
        created_at="2026-12-15T00:00:00Z", privacy_level=PrivacyLevel.PUBLIC,
    )
    n_mid = MemoryNode(
        id=generate_ulid(), capsule_id="cap_bal", zone=Zone.FACTUAL, scope=SpaceScope.CAPSULE,
        title="电源模块热失控复盘", content="主控板过温停机根因定位完成。",
        relations=(RelationRef(type=RelationType.DERIVED_FROM, target_id=n_deep.id, weight=0.9),),
        created_at="2026-12-15T00:01:00Z", privacy_level=PrivacyLevel.PUBLIC,
    )
    n_seed = MemoryNode(
        id=generate_ulid(), capsule_id="cap_bal", zone=Zone.FACTUAL, scope=SpaceScope.CAPSULE,
        title="ALPHA_INCIDENT_909 告警", content="ALPHA_INCIDENT_909 触发保护断电。",
        relations=(RelationRef(type=RelationType.CAUSED_BY, target_id=n_mid.id, weight=0.95),),
        created_at="2026-12-15T00:02:00Z", privacy_level=PrivacyLevel.PUBLIC,
    )
    n_personal = MemoryNode(
        id=generate_ulid(), capsule_id="cap_bal", zone=Zone.FACTUAL, scope=SpaceScope.CAPSULE,
        title="ALPHA_INCIDENT_909 私人备注", content="ALPHA_INCIDENT_909 仅私人可见日志。",
        created_at="2026-12-15T00:03:00Z", privacy_level=PrivacyLevel.PERSONAL,
    )
    n_frozen = MemoryNode(
        id=generate_ulid(), capsule_id="cap_frozen", zone=Zone.FACTUAL, scope=SpaceScope.CAPSULE,
        title="ALPHA_INCIDENT_909 历史封存", content="ALPHA_INCIDENT_909 已封存历史记录。",
        created_at="2026-12-15T00:04:00Z", privacy_level=PrivacyLevel.PUBLIC,
    )
    # Strict entity sandbox nodes with distinct entities
    n_s_b = MemoryNode(
        id=generate_ulid(), capsule_id="cap_strict", zone=Zone.FACTUAL, scope=SpaceScope.ENTITY_SANDBOX,
        entity_ref="org:beta", title="Beta 机密条款", content="Beta 客户特殊回款条款。",
        trust_tier=TrustTier.VERIFIED, provenance=prov, created_at="2026-12-15T00:05:00Z",
    )
    n_s_a = MemoryNode(
        id=generate_ulid(), capsule_id="cap_strict", zone=Zone.FACTUAL, scope=SpaceScope.ENTITY_SANDBOX,
        entity_ref="org:alpha", title="STRICT_ALPHA_777 合同", content="STRICT_ALPHA_777 交付约定。",
        trust_tier=TrustTier.VERIFIED, provenance=prov,
        relations=(RelationRef(type=RelationType.DERIVED_FROM, target_id=n_s_b.id, weight=1.0),),
        created_at="2026-12-15T00:06:00Z",
    )
    for n in (n_deep, n_mid, n_seed, n_personal, n_frozen, n_s_b, n_s_a):
        store.save_node(n)

    # Freeze cap_frozen in-place (D-2)
    spaces.begin_distillation("cap_frozen")
    spaces.freeze_capsule("cap_frozen")

    # Add 1 locked vault_secret stub (MUST NEVER appear in hybrid search!)
    km = VaultKeyManager(cfg, keychain=InMemoryKeychainBackend())
    km.initialize_vault_keys()
    sess = km.unlock_with_keychain()
    sec = MemoryNode(
        id=generate_ulid(), capsule_id="cap_bal", zone=Zone.FACTUAL, scope=SpaceScope.CAPSULE,
        title="ALPHA_INCIDENT_909 绝密", content="ALPHA_INCIDENT_909 SECRET_TOKEN",
        created_at="2026-12-15T00:07:00Z", privacy_level=PrivacyLevel.VAULT_SECRET,
    )
    env = encrypt_secret_node(sec, sess)
    write_secret_envelope_file(cfg, env)
    store.repository.sqlite.upsert_secret_stub(
        verify_locked_secret_envelope(env.raw_bytes, f"vault_secrets/{sec.id}.md")
    )

    embedder, vec_store = _embed_all_active(cfg)
    sc = ScoringConfig(
        scoring_config_version="test-graph-v1",
        dataset_version="1.0.0",
        model_gen_id=embedder.model_gen_id,
        theta_hybrid=0.01,
    )
    reg = CallerRegistry()
    pub_prof = CallerProfile(
        profile_id="pub_bal", allowed_capsules=frozenset({"cap_bal"}),
        max_privacy_level=PrivacyLevel.PUBLIC, allow_frozen_read=False,
    )
    owner_prof = CallerProfile(
        profile_id="owner", allowed_capsules=frozenset({"*"}),
        max_privacy_level=PrivacyLevel.VAULT_SECRET, allow_frozen_read=True,
    )
    reg.register_token("tok_pub", pub_prof)
    reg.register_token("tok_owner", owner_prof)
    pub_caller = reg.authenticate("tok_pub")
    owner = reg.authenticate("tok_owner")

    engine = HybridSearchEngine(
        store, embedder=embedder, vec_store=vec_store,
        scoring_config=sc, caller_guard=CallerGuard(), require_caller=True,
    )

    # Anonymous caller rejected when require_caller=True
    with pytest.raises(CallerAuthError):
        engine.search("ALPHA_INCIDENT_909", caller=None)

    # Public caller in cap_bal: gets seed + 1-hop mid + 2-hop deep; ZERO personal, ZERO frozen, ZERO secret!
    res_pub = engine.search("ALPHA_INCIDENT_909", limit=10, caller=pub_caller, now="2026-12-15T00:10:00Z")
    pub_ids = {h.node_id for h in res_pub.results}
    assert n_seed.id in pub_ids
    assert n_mid.id in pub_ids
    assert n_deep.id in pub_ids
    assert n_personal.id not in pub_ids
    assert n_frozen.id not in pub_ids
    assert sec.id not in pub_ids
    deep_hit = next(h for h in res_pub.results if h.node_id == n_deep.id)
    assert deep_hit.g_graph > 0.0

    # Frozen triple gate: owner without include_frozen sees 0 frozen; with include_frozen=True sees [FROZEN_HISTORICAL]!
    res_no_frz = engine.search("ALPHA_INCIDENT_909", limit=10, caller=owner, include_frozen=False, now="2026-12-15T00:10:00Z")
    assert n_frozen.id not in {h.node_id for h in res_no_frz.results}
    res_frz = engine.search("ALPHA_INCIDENT_909", limit=10, caller=owner, include_frozen=True, now="2026-12-15T00:10:00Z")
    frz_hit = next(h for h in res_frz.results if h.node_id == n_frozen.id)
    assert FROZEN_HISTORICAL_TAG in frz_hit.badges

    # Strict cross-entity diffusion MUST NOT spread from org:alpha -> org:beta!
    res_strict = engine.search(
        "STRICT_ALPHA_777", limit=10, capsule_ids=["cap_strict"], caller=owner, now="2026-12-15T00:10:00Z"
    )
    beta_hits = [h for h in res_strict.results if h.node_id == n_s_b.id]
    assert all(h.g_graph == 0.0 for h in beta_hits)


# ---------------------------------------------------------------------------
# 3. Stage 4: Gentle <0.05 Tie-Break, Override Folding & Mandatory Badges
# ---------------------------------------------------------------------------


def test_stage4_gentle_trust_tiebreak_override_folding_and_mandatory_badges(tmp_path: Path) -> None:
    # A. High-relevance inferred MUST NOT be crushed by low-relevance verified; <0.05 band prefers verified!
    c_inf_high = EvidenceCandidate(
        node_id="N_INF_HIGH", capsule_id="cap_b", capsule_status="active", scope="capsule",
        entity_ref=None, binding_scope="standalone", slot_key=None, context_id=None,
        title="High Rel Inferred", content="Exact match", trust_tier="inferred",
        s_lex=0.9, s_vec=0.9, s_rrf=0.90, g_graph=0.0, r_actr=1.0, s_hyb=0.90,
    )
    c_ver_low = EvidenceCandidate(
        node_id="N_VER_LOW", capsule_id="cap_b", capsule_status="active", scope="capsule",
        entity_ref=None, binding_scope="standalone", slot_key=None, context_id=None,
        title="Low Rel Verified", content="Weak match", trust_tier="verified",
        s_lex=0.6, s_vec=0.6, s_rrf=0.60, g_graph=0.0, r_actr=1.0, s_hyb=0.60,
    )
    c_inf_band = EvidenceCandidate(
        node_id="N_INF_BAND", capsule_id="cap_b", capsule_status="active", scope="capsule",
        entity_ref=None, binding_scope="standalone", slot_key=None, context_id=None,
        title="Band Inferred", content="Near tie", trust_tier="inferred",
        s_lex=0.63, s_vec=0.63, s_rrf=0.63, g_graph=0.0, r_actr=1.0, s_hyb=0.63,
    )
    ranked = format_and_rank_results(
        [c_ver_low, c_inf_high, c_inf_band],
        eligible_nodes={},
        theta_hybrid=0.10,
        limit=5,
        trust_tie_band=0.05,
    )
    # N_INF_HIGH (0.90) stays #1 (gap 0.27 >= 0.05); within 0.63 vs 0.60 (<0.05), verified beats inferred!
    assert [h.node_id for h in ranked] == ["N_INF_HIGH", "N_VER_LOW", "N_INF_BAND"]
    assert TRUST_BADGES["inferred"] in ranked[0].badges
    assert TRUST_BADGES["verified"] in ranked[1].badges

    # B. End-to-end context_override top placement + folded entity_default presentation!
    cfg, store = _make_vault(tmp_path, "override_fold")
    store.save_capsule(
        CapsuleMetadata(capsule_id="cap_trade", rigor_profile=RigorProfile.BALANCED, created_at="2026-12-15T00:00:00Z")
    )
    n_def = MemoryNode(
        id=generate_ulid(), capsule_id="cap_trade", zone=Zone.FACTUAL, scope=SpaceScope.ENTITY_SANDBOX,
        entity_ref="org:nordic", binding_scope=BindingScope.ENTITY_DEFAULT, slot_key="incoterms",
        title="Nordic 默认贸易条款", content="Nordic 长期默认采用 DDP 交付条款。",
        trust_tier=TrustTier.VERIFIED, created_at="2026-12-15T00:00:00Z",
    )
    n_ovr = MemoryNode(
        id=generate_ulid(), capsule_id="cap_trade", zone=Zone.FACTUAL, scope=SpaceScope.ENTITY_SANDBOX,
        entity_ref="org:nordic", binding_scope=BindingScope.CONTEXT_OVERRIDE, slot_key="incoterms",
        context_id="order_2026_01", title="订单 order_2026_01 特例条款",
        content="仅本次 order_2026_01 临时改为 FOB 交付。",
        trust_tier=TrustTier.VERIFIED, created_at="2026-12-15T00:05:00Z",
    )
    store.save_node(n_def)
    store.save_node(n_ovr)

    embedder, vec_store = _embed_all_active(cfg)
    sc = ScoringConfig(
        scoring_config_version="test-ovr-v1", dataset_version="1.0.0",
        model_gen_id=embedder.model_gen_id, theta_hybrid=0.05,
    )
    engine = HybridSearchEngine(store, embedder=embedder, vec_store=vec_store, scoring_config=sc)

    # With context_id="order_2026_01": override pinned at top with [ACTIVE_CONTEXT_OVERRIDE] + folded [ENTITY_DEFAULT]!
    res_ctx = engine.search(
        "Nordic 贸易条款", context_id="order_2026_01", entity_ref="org:nordic",
        limit=5, now="2026-12-15T00:10:00Z",
    )
    assert len(res_ctx.results) == 1  # folded cleanly, NOT duplicated as 2 conflicting rows!
    top = res_ctx.results[0]
    assert top.node_id == n_ovr.id
    assert ACTIVE_CONTEXT_OVERRIDE_BADGE in top.badges
    assert TRUST_BADGES["verified"] in top.badges
    assert top.folded_entity_default is not None
    assert top.folded_entity_default.node_id == n_def.id
    assert ENTITY_DEFAULT_BADGE in top.folded_entity_default.badges

    # Without context_id: returns ONLY long-term default with [ENTITY_DEFAULT] (zero exception pollution!)
    res_def = engine.search(
        "Nordic 贸易条款", entity_ref="org:nordic", limit=5, now="2026-12-15T00:10:00Z"
    )
    assert [h.node_id for h in res_def.results] == [n_def.id]
    assert ENTITY_DEFAULT_BADGE in res_def.results[0].badges
    assert ACTIVE_CONTEXT_OVERRIDE_BADGE not in res_def.results[0].badges


# ---------------------------------------------------------------------------
# 4. Independent theta_calibration.json Calibration & Version-Locked Config
# ---------------------------------------------------------------------------


def test_independent_theta_calibration_locks_versioned_config_and_filters_negatives(
    tmp_path: Path,
) -> None:
    cal_data = json.loads(CALIBRATION_FIXTURE_PATH.read_text(encoding="utf-8"))
    assert cal_data["split"] == "calibration_only"

    # Guardrail: calibration refuses non-calibration datasets!
    bad_dataset = dict(cal_data, split="test_only")
    with pytest.raises(ValueError, match="calibration_only"):
        calibrate_theta_hybrid(
            bad_dataset,
            work_dir=tmp_path / "cal_bad",
            provider=HashEmbeddingProvider(MODEL_SPECS[ModelProfile.LIGHTWEIGHT_MULTILINGUAL]),
        )

    provider = HashEmbeddingProvider(MODEL_SPECS[ModelProfile.LIGHTWEIGHT_MULTILINGUAL])
    report = calibrate_theta_hybrid(
        cal_data,
        work_dir=tmp_path / "cal_run",
        provider=provider,
        scoring_config_version="hybrid-v2.1.2-cal1",
    )
    cfg_locked = report.locked_config
    assert cfg_locked.scoring_config_version == "hybrid-v2.1.2-cal1"
    assert cfg_locked.model_gen_id == provider.model_gen_id
    assert cfg_locked.dataset_version == cal_data["dataset_version"]
    assert cfg_locked.rrf_k == 60
    assert abs((cfg_locked.w_lex + cfg_locked.w_vec) - 1.0) < 1e-9
    assert 0.0 < cfg_locked.theta_hybrid < 1.0
    # Round-trip JSON serialization of locked ScoringConfig
    assert ScoringConfig.from_dict(cfg_locked.to_dict()) == cfg_locked

    # Calibration MUST achieve 0% false positive rate on Q_neg and high Recall@5 on Q_pos!
    assert report.fpr_neg == 0.0
    assert report.recall_at_5 >= 0.90
    assert report.mrr >= 0.85
    assert report.precision_at_5 >= 0.80


# ---------------------------------------------------------------------------
# 5. Selective ACT-R Decay Reweighting (Immune=1.0 vs Non-Immune Decay)
# ---------------------------------------------------------------------------


def test_actr_decay_reweights_non_immune_while_immune_stays_stable(tmp_path: Path) -> None:
    cfg, store = _make_vault(tmp_path, "actr_hyb")
    store.save_capsule(
        CapsuleMetadata(capsule_id="cap_fl", rigor_profile=RigorProfile.FLUID, created_at="2026-12-01T00:00:00Z")
    )
    n_imm = MemoryNode(
        id=generate_ulid(), capsule_id="cap_fl", zone=Zone.FACTUAL, scope=SpaceScope.CAPSULE,
        title="DECAY_TOPIC 长期原则", content="DECAY_TOPIC 免疫事实记录。",
        immune=True, created_at="2026-12-01T00:00:00Z",
    )
    n_dec = MemoryNode(
        id=generate_ulid(), capsule_id="cap_fl", zone=Zone.WORKING, scope=SpaceScope.CAPSULE,
        title="DECAY_TOPIC 临时草稿", content="DECAY_TOPIC 短期草稿记录。",
        immune=False, created_at="2026-12-01T00:00:00Z",
    )
    store.save_node(n_imm)
    store.save_node(n_dec)
    imm_path = cfg.vault_root / str(store.get_node_record(n_imm.id)["file_relpath"])
    dec_path = cfg.vault_root / str(store.get_node_record(n_dec.id)["file_relpath"])
    shas_before = (compute_sha256_file(imm_path), compute_sha256_file(dec_path))

    embedder, vec_store = _embed_all_active(cfg)
    sc = ScoringConfig(
        scoring_config_version="test-decay-v1", dataset_version="1.0.0",
        model_gen_id=embedder.model_gen_id, theta_hybrid=0.01,
    )
    engine = HybridSearchEngine(store, embedder=embedder, vec_store=vec_store, scoring_config=sc)

    r_day0 = engine.search("DECAY_TOPIC", limit=5, now="2026-12-01T00:00:00Z", simulated_offset_days=0.0)
    r_day365 = engine.search("DECAY_TOPIC", limit=5, now="2026-12-01T00:00:00Z", simulated_offset_days=365.0)
    d0 = {h.node_id: h for h in r_day0.results}
    d365 = {h.node_id: h for h in r_day365.results}

    assert d0[n_imm.id].r_actr == 1.0 and d365[n_imm.id].r_actr == 1.0
    assert d0[n_dec.id].r_actr == 1.0 and d365[n_dec.id].r_actr < 0.5
    assert d365[n_imm.id].s_hyb > d365[n_dec.id].s_hyb
    assert (compute_sha256_file(imm_path), compute_sha256_file(dec_path)) == shas_before


# ---------------------------------------------------------------------------
# 6. Task 4.2 P1 Regressions: Strict 2-Hop Sandbox Isolation & 4 Strong Edges
# ---------------------------------------------------------------------------


def test_strict_two_hop_sandbox_isolation_and_all_four_strong_edges(tmp_path: Path) -> None:
    # P1-2: All 4 strong edge types (including SUPERSEDED_BY) must be supported; weak edges ignored.
    expected_four = {e.value for e in EdgeType}
    assert expected_four == {"BELONGS_TO", "DERIVED_FROM", "CAUSED_BY", "SUPERSEDED_BY"}
    assert STRONG_EDGE_TYPES == expected_four

    nodes_4 = {
        "S": {"id": "S", "capsule_id": "cap_b", "scope": "capsule", "entity_ref": None},
        "T_BEL": {"id": "T_BEL", "capsule_id": "cap_b", "scope": "capsule", "entity_ref": None},
        "T_DER": {"id": "T_DER", "capsule_id": "cap_b", "scope": "capsule", "entity_ref": None},
        "T_CAU": {"id": "T_CAU", "capsule_id": "cap_b", "scope": "capsule", "entity_ref": None},
        "T_SUP": {"id": "T_SUP", "capsule_id": "cap_b", "scope": "capsule", "entity_ref": None},
        "T_WEAK": {"id": "T_WEAK", "capsule_id": "cap_b", "scope": "capsule", "entity_ref": None},
    }
    edges_4 = [
        {"source_id": "S", "target_id": "T_BEL", "edge_type": "BELONGS_TO", "weight": 0.9},
        {"source_id": "S", "target_id": "T_DER", "edge_type": "DERIVED_FROM", "weight": 0.9},
        {"source_id": "S", "target_id": "T_CAU", "edge_type": "CAUSED_BY", "weight": 0.9},
        {"source_id": "S", "target_id": "T_SUP", "edge_type": "SUPERSEDED_BY", "weight": 0.9},
        {"source_id": "S", "target_id": "T_WEAK", "edge_type": "MENTIONS", "weight": 0.9},
    ]
    diff_4 = compute_graph_diffusion(
        seed_rrf={"S": 0.80},
        eligible_nodes=nodes_4,
        edges=edges_4,
        rigor_by_capsule={"cap_b": RigorProfile.BALANCED},
    )
    for target_id in ("T_BEL", "T_DER", "T_CAU", "T_SUP"):
        assert target_id in diff_4 and diff_4[target_id].boost > 0.0
    assert "SUPERSEDED_BY" in diff_4["T_SUP"].edge_types
    assert "T_WEAK" not in diff_4

    # P1-1: Strict capsule 2-hop relay u(org:alpha) -> v(entity_ref=None) -> w(org:beta) MUST NOT leak!
    # While same-entity 2-hop u(org:alpha) -> v(entity_ref=None) -> z(org:alpha) remains allowed.
    cfg, store = _make_vault(tmp_path, "strict_2hop_relay")
    spaces = SpaceTopologyEngine(store)
    spaces.register_capsule("cap_strict", rigor_profile=RigorProfile.STRICT)

    doc = cfg.vault_root / "docs" / "proof_2hop.md"
    doc.parent.mkdir(parents=True, exist_ok=True)
    doc.write_text("strict proof", encoding="utf-8")
    prov = Provenance(
        source_type="document", source_id="docs/proof_2hop.md",
        content_hash=compute_sha256_file(doc), captured_at="2026-12-15T00:00:00Z",
        verified_by="human",
    )

    n_beta = MemoryNode(
        id=generate_ulid(), capsule_id="cap_strict", zone=Zone.FACTUAL, scope=SpaceScope.ENTITY_SANDBOX,
        entity_ref="org:beta", title="Beta 客户机密报价", content="Beta 客户专属结算账期九十天。",
        trust_tier=TrustTier.VERIFIED, provenance=prov, created_at="2026-12-15T00:00:00Z",
    )
    n_alpha_2 = MemoryNode(
        id=generate_ulid(), capsule_id="cap_strict", zone=Zone.FACTUAL, scope=SpaceScope.ENTITY_SANDBOX,
        entity_ref="org:alpha", title="Alpha 历史附加备忘", content="Alpha 物流清关补充指引。",
        trust_tier=TrustTier.VERIFIED, provenance=prov, created_at="2026-12-15T00:01:00Z",
    )
    n_relay = MemoryNode(
        id=generate_ulid(), capsule_id="cap_strict", zone=Zone.FACTUAL, scope=SpaceScope.CAPSULE,
        entity_ref=None, title="共享台账索引", content="舱级总目录登记记录。",
        trust_tier=TrustTier.VERIFIED, provenance=prov,
        relations=(
            RelationRef(type=RelationType.DERIVED_FROM, target_id=n_beta.id, weight=1.0),
            RelationRef(type=RelationType.DERIVED_FROM, target_id=n_alpha_2.id, weight=1.0),
        ),
        created_at="2026-12-15T00:02:00Z",
    )
    n_alpha = MemoryNode(
        id=generate_ulid(), capsule_id="cap_strict", zone=Zone.FACTUAL, scope=SpaceScope.ENTITY_SANDBOX,
        entity_ref="org:alpha", title="STRICT_RELAY_888 合同", content="STRICT_RELAY_888 交付条款正文。",
        trust_tier=TrustTier.VERIFIED, provenance=prov,
        relations=(RelationRef(type=RelationType.BELONGS_TO, target_id=n_relay.id, weight=1.0),),
        created_at="2026-12-15T00:03:00Z",
    )
    for node in (n_beta, n_alpha_2, n_relay, n_alpha):
        spaces.write_node(node, human_confirmed=True)

    embedder, vec_store = _embed_all_active(cfg)
    sc = ScoringConfig(
        scoring_config_version="test-p1-v1", dataset_version="1.0.0",
        model_gen_id=embedder.model_gen_id, theta_hybrid=0.05,
    )
    engine = HybridSearchEngine(store, embedder=embedder, vec_store=vec_store, scoring_config=sc)
    res = engine.search(
        "STRICT_RELAY_888", limit=10, capsule_ids=["cap_strict"], now="2026-12-15T00:10:00Z"
    )
    hits_by_id = {h.node_id: h for h in res.results}

    assert n_alpha.id in hits_by_id
    assert n_relay.id in hits_by_id and hits_by_id[n_relay.id].g_graph > 0.0
    assert n_alpha_2.id in hits_by_id and hits_by_id[n_alpha_2.id].g_graph > 0.0
    # Cross-entity org:beta MUST NOT receive any 2-hop graph boost through entity_ref=None relay!
    assert n_beta.id not in hits_by_id or hits_by_id[n_beta.id].g_graph == 0.0
    assert n_beta.id not in hits_by_id
