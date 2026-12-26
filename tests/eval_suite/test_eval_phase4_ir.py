"""Eval-6 Memory Evaluation (Phase 4 / Task 4.6) — Retrieval Quality Baseline &
Dual-Model Local ONNX Benchmark (Quantized BGE-M3 vs Lightweight Multilingual).

Implements ``docs/ARCHITECTURE_v2.1.md`` (§1.1 D-4, §5.2) and
``DEVELOPMENT_ROADMAP.md`` Task 4.6:
- Enforces strict sample & split contracts on ``tests/fixtures/eval_phase4.json``
  (``dataset_version="1.0.0"``, ``schema_version="2.1.2"``, ``random_seed=20261211``,
  ``split="eval_only"``, ``N >= 240``, ``Q_pos >= 80`` across 4 required categories,
  ``Q_neg >= 40``, separate ``Q_near_model`` pool, ZERO overlap with
  ``tests/fixtures/theta_calibration.json``).
- Locks ``theta_hybrid`` strictly on ``theta_calibration.json`` bound to
  ``(scoring_config_version, model_gen_id, dataset_version)`` — NEVER tunes on
  ``eval_phase4.json``.
- Evaluates unified §5.2 metrics (Recall@5, Hit@5, Precision@5, Precision@5_fixed,
  MRR, FPR_neg, separate near-model pool, cold-start latency, and P95 latency after
  10 warmups over >= 100 measured queries with FTS5 / Embed / Vec / Graph breakdown).
- Guarantees honest no-weight safeguards: missing ONNX weights raise
  ``EmbeddingModelNotFoundError`` and are NEVER silently faked as real ONNX runs.
"""

from __future__ import annotations

import json
import math
import os
import platform
import subprocess
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

import pytest

from synapse_core.config import SynapseConfig, VaultPathGuard
from synapse_core.consolidation.embed_worker import AsyncEmbeddingWorker
from synapse_core.kernel.models import CapsuleMetadata, MemoryNode
from synapse_core.retrieval.hybrid_search import (
    CalibrationReport,
    HybridSearchEngine,
    ScoringConfig,
    calibrate_theta_hybrid,
)
from synapse_core.storage.embedder import (
    MODEL_SPECS,
    EmbeddingModelNotFoundError,
    EmbeddingProvider,
    HashEmbeddingProvider,
    HotSwappableEmbedder,
    ModelProfile,
    OnnxEmbeddingProvider,
    SqliteVecStore,
)
from synapse_core.storage.transactional_store import TransactionalStore

FIXTURES_DIR = Path(__file__).resolve().parents[1] / "fixtures"
EVAL4_FIXTURE_PATH = FIXTURES_DIR / "eval_phase4.json"
CALIBRATION_FIXTURE_PATH = FIXTURES_DIR / "theta_calibration.json"
DEFAULT_ONNX_CACHE_DIR = Path.home() / ".cache" / "synapse_models"
EVAL4_NOW_UTC = "2026-12-15T00:00:00Z"


@dataclass(frozen=True, slots=True)
class LatencyBreakdownP95:
    """P95 latency metrics (ms) after 10 warmup queries over >= 100 measured queries."""

    warmup_count: int
    measured_count: int
    cold_start_ms: float
    index_build_ms: float
    total_p95_ms: float
    fts5_p95_ms: float
    embed_p95_ms: float
    vec_p95_ms: float
    graph_p95_ms: float


@dataclass(frozen=True, slots=True)
class Eval6ModelReport:
    """Complete §5.2 Eval-6 metrics report for one locked ``(model, ScoringConfig)``."""

    provider_kind: str
    model_profile: str
    model_gen_id: str
    dimension: int
    execution_provider: str
    calibration: CalibrationReport
    recall_at_5: float
    hit_at_5: float
    precision_at_5: float
    precision_at_5_fixed: float
    mrr: float
    fpr_neg: float
    near_model_exact_fpr: float
    near_model_hybrid_fpr: float
    category_recall_at_5: dict[str, float]
    raw_recall_at_5: float
    raw_mrr: float
    raw_category_recall_at_5: dict[str, float]
    eval_neg_top1_p95: float
    eval_neg_top1_max: float
    latency: LatencyBreakdownP95

    def to_summary_dict(self) -> dict[str, Any]:
        cfg = self.calibration.locked_config
        return {
            "provider_kind": self.provider_kind,
            "model_profile": self.model_profile,
            "model_gen_id": self.model_gen_id,
            "dimension": self.dimension,
            "execution_provider": self.execution_provider,
            "scoring_config_version": cfg.scoring_config_version,
            "dataset_version": cfg.dataset_version,
            "locked_theta_hybrid": cfg.theta_hybrid,
            "cal_recall_at_5": round(self.calibration.recall_at_5, 4),
            "cal_fpr_neg": round(self.calibration.fpr_neg, 4),
            "eval_recall_at_5": round(self.recall_at_5, 4),
            "eval_hit_at_5": round(self.hit_at_5, 4),
            "eval_precision_at_5": round(self.precision_at_5, 4),
            "eval_precision_at_5_fixed": round(self.precision_at_5_fixed, 4),
            "eval_mrr": round(self.mrr, 4),
            "eval_fpr_neg": round(self.fpr_neg, 4),
            "near_model_exact_fpr": round(self.near_model_exact_fpr, 4),
            "near_model_hybrid_fpr": round(self.near_model_hybrid_fpr, 4),
            "category_recall_at_5": {k: round(v, 4) for k, v in self.category_recall_at_5.items()},
            "diagnostic_raw_theta0_recall_at_5": round(self.raw_recall_at_5, 4),
            "diagnostic_raw_theta0_mrr": round(self.raw_mrr, 4),
            "diagnostic_raw_theta0_category_recall_at_5": {
                k: round(v, 4) for k, v in self.raw_category_recall_at_5.items()
            },
            "diagnostic_eval_neg_top1_p95": round(self.eval_neg_top1_p95, 4),
            "diagnostic_eval_neg_top1_max": round(self.eval_neg_top1_max, 4),
            "cold_start_ms": round(self.latency.cold_start_ms, 2),
            "index_build_ms": round(self.latency.index_build_ms, 2),
            "warmup_count": self.latency.warmup_count,
            "measured_count": self.latency.measured_count,
            "p95_total_ms": round(self.latency.total_p95_ms, 2),
            "p95_fts5_ms": round(self.latency.fts5_p95_ms, 2),
            "p95_embed_ms": round(self.latency.embed_p95_ms, 2),
            "p95_vec_ms": round(self.latency.vec_p95_ms, 2),
            "p95_graph_ms": round(self.latency.graph_p95_ms, 2),
        }


def _percentile(values: Sequence[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    rank = max(0, min(len(ordered) - 1, math.ceil((pct / 100.0) * len(ordered)) - 1))
    return float(ordered[rank])


def collect_hardware_profile() -> dict[str, Any]:
    """Collect factual local hardware & runtime details for §5.2 reporting."""
    info: dict[str, Any] = {
        "platform": platform.platform(),
        "machine": platform.machine(),
        "python": platform.python_version(),
    }
    for key, sysctl_name in (("cpu", "machdep.cpu.brand_string"), ("ncpu", "hw.ncpu"), ("mem_bytes", "hw.memsize")):
        try:
            res = subprocess.run(
                ["sysctl", "-n", sysctl_name],
                capture_output=True,
                text=True,
                check=False,
                timeout=3,
            )
            if res.returncode == 0 and res.stdout.strip():
                info[key] = res.stdout.strip()
        except OSError:
            pass
    if "mem_bytes" in info and str(info["mem_bytes"]).isdigit():
        info["ram_gib"] = round(int(info["mem_bytes"]) / (1024**3), 1)
    return info


def _compute_eval6_metrics(
    pos_queries: Sequence[Mapping[str, Any]],
    pos_returned: Mapping[str, list[str]],
    neg_returned: Mapping[str, list[str]],
    *,
    k: int = 5,
) -> tuple[float, float, float, float, float, float, dict[str, float]]:
    rec_sum = 0.0
    hit_sum = 0.0
    prec_sum = 0.0
    prec_fixed_sum = 0.0
    mrr_sum = 0.0
    cat_rec: dict[str, list[float]] = {}

    for q in pos_queries:
        qid = str(q["id"])
        cat = str(q["category"])
        truth = {str(x) for x in q["relevant_ids"]}
        top_k = pos_returned.get(qid, [])[:k]
        hits = [doc_id for doc_id in top_k if doc_id in truth]
        r_val = len(hits) / len(truth) if truth else 0.0
        rec_sum += r_val
        cat_rec.setdefault(cat, []).append(r_val)
        if hits:
            hit_sum += 1.0
        prec_sum += (len(hits) / len(top_k)) if top_k else 0.0
        prec_fixed_sum += len(hits) / float(k)
        rr = 0.0
        for rank_idx, doc_id in enumerate(top_k, start=1):
            if doc_id in truth:
                rr = 1.0 / rank_idx
                break
        mrr_sum += rr

    n_pos = max(1, len(pos_queries))
    n_neg = max(1, len(neg_returned))
    fpr_neg = sum(1.0 for docs in neg_returned.values() if len(docs) > 0) / n_neg
    cat_means = {c: (sum(vals) / len(vals)) for c, vals in sorted(cat_rec.items())}
    return (
        rec_sum / n_pos,
        hit_sum / n_pos,
        prec_sum / n_pos,
        prec_fixed_sum / n_pos,
        mrr_sum / n_pos,
        fpr_neg,
        cat_means,
    )


def _materialize_eval_vault(
    eval_fx: Mapping[str, Any],
    *,
    work_dir: Path,
    provider: EmbeddingProvider,
) -> tuple[TransactionalStore, HotSwappableEmbedder, SqliteVecStore, float]:
    vault_root = work_dir / "eval_vault"
    VaultPathGuard.assert_not_formal_vault(vault_root)
    VaultPathGuard.initialize_vault_skeleton(vault_root)
    cfg = SynapseConfig(vault_root=vault_root, code_root=work_dir / "eval_code")
    store = TransactionalStore.open(config=cfg, prefer_fullfsync=False)

    for cap_raw in eval_fx["capsules"]:
        store.save_capsule(CapsuleMetadata.model_validate(cap_raw))
    for node_raw in eval_fx["nodes"]:
        store.save_node(MemoryNode.model_validate(node_raw))

    embedder = HotSwappableEmbedder(provider)
    vec_store = SqliteVecStore(cfg)
    t_idx0 = time.perf_counter()
    worker = AsyncEmbeddingWorker(cfg, embedder=embedder, vec_store=vec_store, batch_size=32)
    worker.enqueue_missing_nodes()
    while worker.process_batch().claimed > 0:
        pass
    index_build_ms = (time.perf_counter() - t_idx0) * 1000.0
    return store, embedder, vec_store, index_build_ms


def run_eval6_for_provider(
    *,
    eval_fx: Mapping[str, Any],
    cal_fx: Mapping[str, Any],
    provider: EmbeddingProvider,
    provider_kind: str,
    execution_provider: str,
    work_dir: Path,
    scoring_config_version: str,
) -> Eval6ModelReport:
    """Run strict calibration-locked Eval-6 quality & P95 latency evaluation for one model."""
    # 1. Measure cold start (model load + first query embed) BEFORE calibration warms the model
    t_cold0 = time.perf_counter()
    if isinstance(provider, OnnxEmbeddingProvider):
        provider.load()
    _ = provider.embed_queries(["cold start probe query"])
    cold_start_ms = (time.perf_counter() - t_cold0) * 1000.0

    # 2. Calibrate and lock theta_hybrid STRICTLY on isolated theta_calibration.json
    cal_report = calibrate_theta_hybrid(
        cal_fx,
        work_dir=work_dir / "cal",
        provider=provider,
        scoring_config_version=scoring_config_version,
    )
    locked_cfg = cal_report.locked_config
    assert locked_cfg.model_gen_id == provider.model_gen_id
    assert locked_cfg.dataset_version == str(cal_fx["dataset_version"])

    # 3. Materialize eval_phase4.json in isolated tmp Vault & evaluate with locked_cfg
    store, embedder, vec_store, index_build_ms = _materialize_eval_vault(
        eval_fx, work_dir=work_dir / "eval", provider=provider
    )
    engine = HybridSearchEngine(
        store,
        embedder=embedder,
        vec_store=vec_store,
        scoring_config=locked_cfg,
    )

    q_pos: list[Mapping[str, Any]] = list(eval_fx["q_pos"])
    q_neg: list[Mapping[str, Any]] = list(eval_fx["q_neg"])
    q_near: list[Mapping[str, Any]] = list(eval_fx["q_near_model"])

    # Warmup 10 queries (excluded from latency distribution)
    warmup_queries = [str(q["query"]) for q in q_pos[:10]]
    for qtext in warmup_queries:
        engine.search(qtext, limit=5, now=EVAL4_NOW_UTC)

    # Measured pass across all Q_pos (88) + Q_neg (44) = 132 >= 100 consecutive queries
    pos_returned: dict[str, list[str]] = {}
    neg_returned: dict[str, list[str]] = {}
    total_ms: list[float] = []
    fts5_ms: list[float] = []
    embed_ms: list[float] = []
    vec_ms: list[float] = []
    graph_ms: list[float] = []

    for q in q_pos:
        resp = engine.search(str(q["query"]), limit=5, now=EVAL4_NOW_UTC)
        pos_returned[str(q["id"])] = [h.node_id for h in resp.results]
        st = resp.stage_timings_ms
        total_ms.append(st.total_ms)
        fts5_ms.append(st.fts5_ms)
        embed_ms.append(st.embed_ms)
        vec_ms.append(st.vec_ms)
        graph_ms.append(st.graph_ms)

    for q in q_neg:
        resp = engine.search(str(q["query"]), limit=5, now=EVAL4_NOW_UTC)
        neg_returned[str(q["id"])] = [h.node_id for h in resp.results]
        st = resp.stage_timings_ms
        total_ms.append(st.total_ms)
        fts5_ms.append(st.fts5_ms)
        embed_ms.append(st.embed_ms)
        vec_ms.append(st.vec_ms)
        graph_ms.append(st.graph_ms)

    # Separate near-model adversarial pool (NEVER mixed into Q_neg!)
    near_exact_hits = 0
    near_hybrid_hits = 0
    for q in q_near:
        r_exact = engine.search(str(q["query"]), limit=5, now=EVAL4_NOW_UTC, exact_model_only=True)
        if r_exact.results:
            near_exact_hits += 1
        r_hyb = engine.search(str(q["query"]), limit=5, now=EVAL4_NOW_UTC, exact_model_only=False)
        if r_hyb.results:
            near_hybrid_hits += 1

    # Read-only diagnostic unthresholded ranking (theta=0.0) to separate encoder
    # ranking quality from Phase-1 lexical-only theta_calibration.json bias.
    raw_engine = HybridSearchEngine(
        store,
        embedder=embedder,
        vec_store=vec_store,
        scoring_config=replace(locked_cfg, theta_hybrid=0.0),
    )
    raw_pos_ret: dict[str, list[str]] = {}
    for q in q_pos:
        raw_pos_ret[str(q["id"])] = [
            h.node_id for h in raw_engine.search(str(q["query"]), limit=5, now=EVAL4_NOW_UTC).results
        ]
    raw_neg_top1: list[float] = []
    for q in q_neg:
        r_neg = raw_engine.search(str(q["query"]), limit=1, now=EVAL4_NOW_UTC)
        raw_neg_top1.append(r_neg.results[0].s_hyb if r_neg.results else 0.0)
    raw_rec, _rh, _rp, _rpf, raw_mrr, _rfpr, raw_cat_rec = _compute_eval6_metrics(
        q_pos, raw_pos_ret, neg_returned, k=5
    )

    rec, hit, prec, prec_fixed, mrr, fpr_neg, cat_rec = _compute_eval6_metrics(
        q_pos, pos_returned, neg_returned, k=5
    )
    n_near = max(1, len(q_near))
    latency = LatencyBreakdownP95(
        warmup_count=len(warmup_queries),
        measured_count=len(total_ms),
        cold_start_ms=cold_start_ms,
        index_build_ms=index_build_ms,
        total_p95_ms=_percentile(total_ms, 95.0),
        fts5_p95_ms=_percentile(fts5_ms, 95.0),
        embed_p95_ms=_percentile(embed_ms, 95.0),
        vec_p95_ms=_percentile(vec_ms, 95.0),
        graph_p95_ms=_percentile(graph_ms, 95.0),
    )
    return Eval6ModelReport(
        provider_kind=provider_kind,
        model_profile=provider.spec.profile.value,
        model_gen_id=provider.model_gen_id,
        dimension=provider.dimension,
        execution_provider=execution_provider,
        calibration=cal_report,
        recall_at_5=rec,
        hit_at_5=hit,
        precision_at_5=prec,
        precision_at_5_fixed=prec_fixed,
        mrr=mrr,
        fpr_neg=fpr_neg,
        near_model_exact_fpr=near_exact_hits / n_near,
        near_model_hybrid_fpr=near_hybrid_hits / n_near,
        category_recall_at_5=cat_rec,
        raw_recall_at_5=raw_rec,
        raw_mrr=raw_mrr,
        raw_category_recall_at_5=raw_cat_rec,
        eval_neg_top1_p95=_percentile(raw_neg_top1, 95.0),
        eval_neg_top1_max=max(raw_neg_top1, default=0.0),
        latency=latency,
    )


def _resolve_onnx_cache_root() -> Path:
    env_dir = os.environ.get("SYNAPSE_ONNX_MODELS_DIR", "").strip()
    return Path(env_dir) if env_dir else DEFAULT_ONNX_CACHE_DIR


def _has_local_onnx_weights(cache_root: Path) -> bool:
    for profile in (ModelProfile.LIGHTWEIGHT_MULTILINGUAL, ModelProfile.BGE_M3_QUANTIZED):
        spec = MODEL_SPECS[profile]
        mdir = cache_root / spec.model_gen_id
        if not (mdir / spec.model_filename).is_file() or not (mdir / spec.tokenizer_filename).is_file():
            return False
    return True


# ---------------------------------------------------------------------------
# 1. Eval-6 Fixture Sample Contract & Calibration Physical Isolation Lock
# ---------------------------------------------------------------------------


def test_eval6_fixture_contract_and_calibration_isolation(tmp_path: Path) -> None:
    eval_fx = json.loads(EVAL4_FIXTURE_PATH.read_text(encoding="utf-8"))
    cal_fx = json.loads(CALIBRATION_FIXTURE_PATH.read_text(encoding="utf-8"))

    # Strict §5.2 header declarations
    assert eval_fx["dataset_version"] == "1.0.0"
    assert eval_fx["schema_version"] == "2.1.2"
    assert eval_fx["random_seed"] == 20261211
    assert eval_fx["split"] == "eval_only"
    assert eval_fx["model_gen_id"] is None

    # Strict §5.2 minimum sample contracts
    nodes = eval_fx["nodes"]
    q_pos = eval_fx["q_pos"]
    q_neg = eval_fx["q_neg"]
    q_near = eval_fx["q_near_model"]
    assert len(nodes) >= 240
    assert len(q_pos) >= 80
    assert len(q_neg) >= 40
    assert len(q_near) >= 15

    cats: dict[str, int] = {}
    for q in q_pos:
        cats[str(q["category"])] = cats.get(str(q["category"]), 0) + 1
    assert cats.get("single_hop_semantic", 0) >= 30
    assert cats.get("exact_term_model", 0) >= 20
    assert cats.get("two_hop_strong_edge", 0) >= 15
    assert cats.get("zh_en_cross_lingual", 0) >= 15

    # Separate Q_near_model pool never overlaps Q_neg
    neg_q_set = {str(q["query"]).strip().lower() for q in q_neg}
    near_q_set = {str(q["query"]).strip().lower() for q in q_near}
    assert not (neg_q_set & near_q_set)

    # Zero overlap between eval_phase4.json and theta_calibration.json
    cal_queries = {str(q["query"]).strip().lower() for q in cal_fx["q_pos"] + cal_fx["q_neg"]}
    eval_queries = {str(q["query"]).strip().lower() for q in q_pos + q_neg + q_near}
    cal_titles = {str(c["title"]).strip().lower() for c in cal_fx["corpus"]}
    eval_titles = {str(n["title"]).strip().lower() for n in nodes}
    cal_contents = {str(c["content"]).strip().lower() for c in cal_fx["corpus"]}
    eval_contents = {str(n["content"]).strip().lower() for n in nodes}
    assert not (cal_queries & eval_queries)
    assert not (cal_titles & eval_titles)
    assert not (cal_contents & eval_contents)

    # Every node validates cleanly under Pydantic v2 MemoryNode contract
    node_ids = {MemoryNode.model_validate(n).id for n in nodes}
    assert len(node_ids) == len(nodes)
    for q in q_pos:
        assert all(rid in node_ids for rid in q["relevant_ids"])

    # Calibration engine strictly refuses eval_only split (zero post-hoc test-set tuning!)
    with pytest.raises(ValueError, match="calibration_only"):
        calibrate_theta_hybrid(
            eval_fx,
            work_dir=tmp_path / "forbid_cal_on_eval",
            provider=HashEmbeddingProvider(MODEL_SPECS[ModelProfile.LIGHTWEIGHT_MULTILINGUAL]),
        )


# ---------------------------------------------------------------------------
# 2. Deterministic Offline Pipeline & Missing-Weight Honest Safeguard
# ---------------------------------------------------------------------------


def test_eval6_deterministic_offline_dual_profile_pipeline_and_no_weight_guard(tmp_path: Path) -> None:
    # Honest no-weight safeguard: missing ONNX model directory MUST fail-closed, never fake!
    missing_provider = OnnxEmbeddingProvider(
        MODEL_SPECS[ModelProfile.BGE_M3_QUANTIZED],
        model_dir=tmp_path / "missing_onnx_dir",
    )
    with pytest.raises(EmbeddingModelNotFoundError):
        missing_provider.embed_queries(["test missing weights"])

    eval_fx = json.loads(EVAL4_FIXTURE_PATH.read_text(encoding="utf-8"))
    cal_fx = json.loads(CALIBRATION_FIXTURE_PATH.read_text(encoding="utf-8"))

    for profile in (ModelProfile.LIGHTWEIGHT_MULTILINGUAL, ModelProfile.BGE_M3_QUANTIZED):
        spec = MODEL_SPECS[profile]
        rep = run_eval6_for_provider(
            eval_fx=eval_fx,
            cal_fx=cal_fx,
            provider=HashEmbeddingProvider(spec),
            provider_kind="deterministic_hash_offline",
            execution_provider="HashDeterministic",
            work_dir=tmp_path / f"hash_{profile.value}",
            scoring_config_version=f"eval6-hash-{profile.value}-v1",
        )
        assert rep.latency.warmup_count == 10
        assert rep.latency.measured_count >= 100
        assert 0.0 <= rep.recall_at_5 <= 1.0
        assert 0.0 <= rep.hit_at_5 <= 1.0
        assert 0.0 <= rep.precision_at_5 <= 1.0
        assert 0.0 <= rep.precision_at_5_fixed <= 1.0
        assert 0.0 <= rep.mrr <= 1.0
        assert 0.0 <= rep.fpr_neg <= 1.0
        assert rep.near_model_exact_fpr == 0.0
        # Exact model queries must achieve strong recall even without neural weights
        assert rep.category_recall_at_5["exact_term_model"] >= 0.90
        assert rep.latency.total_p95_ms > 0.0


# ---------------------------------------------------------------------------
# 3. Real Local ONNX Dual-Model Benchmark (BGE-M3 int8 vs Multilingual-E5-Small int8)
# ---------------------------------------------------------------------------


def test_eval6_real_onnx_dual_model_comparison_on_local_cache(tmp_path: Path) -> None:
    cache_root = _resolve_onnx_cache_root()
    if not _has_local_onnx_weights(cache_root):
        pytest.skip(
            f"Real offline ONNX weights not found under {cache_root}; "
            "skipping real ONNX benchmark (never reports fake ONNX results)."
        )

    eval_fx = json.loads(EVAL4_FIXTURE_PATH.read_text(encoding="utf-8"))
    cal_fx = json.loads(CALIBRATION_FIXTURE_PATH.read_text(encoding="utf-8"))
    hw = collect_hardware_profile()

    reports: dict[ModelProfile, Eval6ModelReport] = {}
    for profile in (ModelProfile.LIGHTWEIGHT_MULTILINGUAL, ModelProfile.BGE_M3_QUANTIZED):
        spec = MODEL_SPECS[profile]
        provider = OnnxEmbeddingProvider(
            spec,
            model_dir=cache_root / spec.model_gen_id,
            providers=("CPUExecutionProvider",),
        )
        try:
            reports[profile] = run_eval6_for_provider(
                eval_fx=eval_fx,
                cal_fx=cal_fx,
                provider=provider,
                provider_kind="real_onnx_local",
                execution_provider="CPUExecutionProvider",
                work_dir=tmp_path / f"onnx_{profile.value}",
                scoring_config_version=f"eval6-onnx-{profile.value}-v1",
            )
        finally:
            provider.close()

    light = reports[ModelProfile.LIGHTWEIGHT_MULTILINGUAL]
    bge = reports[ModelProfile.BGE_M3_QUANTIZED]

    for rep in (light, bge):
        assert rep.latency.warmup_count == 10
        assert rep.latency.measured_count >= 100
        assert rep.near_model_exact_fpr == 0.0
        assert rep.category_recall_at_5["exact_term_model"] >= 0.90
        assert rep.category_recall_at_5["two_hop_strong_edge"] >= 0.80
        assert rep.latency.cold_start_ms > 0.0
        assert rep.latency.embed_p95_ms > 0.0
        assert rep.latency.total_p95_ms > 0.0

    # Real neural semantic discrimination sanity checks (unthresholded ranking + BGE-M3 zero FPR)
    assert bge.fpr_neg == 0.0
    assert bge.near_model_hybrid_fpr == 0.0
    assert bge.raw_recall_at_5 >= 0.85
    assert bge.raw_category_recall_at_5["zh_en_cross_lingual"] >= 0.85
    assert bge.raw_recall_at_5 > light.raw_recall_at_5

    # Emit structured real-hardware comparison summary for audit & D-4 decision
    print(
        "\n=== EVAL-6 REAL LOCAL ONNX BENCHMARK SUMMARY ===\n"
        + json.dumps(
            {
                "hardware": hw,
                "multilingual_light": light.to_summary_dict(),
                "bge_m3_int8": bge.to_summary_dict(),
            },
            ensure_ascii=False,
            indent=2,
        )
    )
