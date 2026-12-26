"""Task 1.4B tests: FTS5 Chinese pre-tokenizer, model normalization, and 7-category benchmark.

Implements and verifies ``docs/ARCHITECTURE_v2.1.md`` (§4.3, §5.2, M-03, M-04, P-03, P-04):
- Strict fixture contract & physical calibration/test split isolation.
- All 5 mandatory P-03 adversarial model normalization pairs + fragment/number blocking.
- Fixed global lexical score formula ``s_lex(d) = max(0, -bm25(d)) / (1 + max(0, -bm25(d)))``
  (zero per-query Min-Max normalization).
- Fair side-by-side benchmark on real SQLite 3.50.4 comparing custom 3-column 2-gram
  pre-tokenizer vs native FTS5 ``trigram`` across all 7 required metrics + companion
  §5.2 formulas (Hit@5, Precision@5_fixed, MRR, Cross-Boundary FPR).
"""

from __future__ import annotations

import json
import math
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

from synapse_core.storage.fts_tokenizer import (
    CUSTOM_BM25_WEIGHTS,
    SCORING_CONFIG_VERSION,
    SEGMENT_BOUNDARY_TOKEN,
    TRIGRAM_BM25_WEIGHTS,
    bm25_to_lexical_score,
    build_custom_fts5_query,
    build_trigram_fts5_query,
    extract_normalized_models,
    is_model_token,
    normalize_model_token,
    tokenize_document,
)

FIXTURES_DIR = Path(__file__).resolve().parents[1] / "fixtures"
CAL_PATH = FIXTURES_DIR / "theta_calibration.json"
MATRIX_PATH = FIXTURES_DIR / "fts_matrix.json"


@dataclass(frozen=True, slots=True)
class EngineMetrics:
    engine_name: str
    scoring_config_version: str
    dataset_version: str
    model_gen_id: str | None
    theta_lexical: float
    recall_at_5: float
    hit_at_5: float
    precision_at_5: float
    precision_at_5_fixed: float
    mrr: float
    fpr_neg: float
    model_exact_match_rate: float
    near_model_mismatch_rate: float
    cross_boundary_mismatch_rate: float
    p95_latency_ms: float
    index_size_kb: float
    expansion_ratio: float
    category_recall: dict[str, float]


def _build_custom_db(db_path: Path, corpus: list[dict[str, str]]) -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_path))
    conn.execute("PRAGMA journal_mode = WAL")
    conn.execute(
        """
        CREATE VIRTUAL TABLE memory_fts USING fts5(
            node_id UNINDEXED,
            fts_model_exact,
            fts_title_tokens,
            fts_body_tokens,
            tokenize = "unicode61 tokenchars '_'"
        )
        """
    )
    rows = []
    for doc in corpus:
        toks = tokenize_document(doc["title"], doc["content"])
        rows.append((doc["id"], toks.fts_model_exact, toks.fts_title_tokens, toks.fts_body_tokens))
    conn.executemany(
        "INSERT INTO memory_fts (node_id, fts_model_exact, fts_title_tokens, fts_body_tokens) VALUES (?, ?, ?, ?)",
        rows,
    )
    conn.commit()
    return conn


def _build_trigram_db(db_path: Path, corpus: list[dict[str, str]]) -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_path))
    conn.execute("PRAGMA journal_mode = WAL")
    conn.execute(
        """
        CREATE VIRTUAL TABLE trigram_fts USING fts5(
            node_id UNINDEXED,
            title,
            body,
            tokenize = 'trigram'
        )
        """
    )
    rows = [(doc["id"], doc["title"], doc["content"]) for doc in corpus]
    conn.executemany(
        "INSERT INTO trigram_fts (node_id, title, body) VALUES (?, ?, ?)",
        rows,
    )
    conn.commit()
    return conn


def _search_custom(
    conn: sqlite3.Connection,
    query: str,
    *,
    theta_lexical: float,
    k: int = 5,
    exact_model_only: bool = False,
) -> list[tuple[str, float]]:
    expr = build_custom_fts5_query(query, exact_model_only=exact_model_only)
    if expr is None:
        return []
    w0, w1, w2, w3 = CUSTOM_BM25_WEIGHTS
    rows = conn.execute(
        """
        SELECT node_id, bm25(memory_fts, ?, ?, ?, ?) AS raw_bm25
        FROM memory_fts
        WHERE memory_fts MATCH ?
        ORDER BY raw_bm25 ASC, node_id ASC
        """,
        (w0, w1, w2, w3, expr),
    ).fetchall()
    out: list[tuple[str, float]] = []
    for node_id, raw_bm25 in rows:
        score = bm25_to_lexical_score(float(raw_bm25))
        # §5.2: filter AFTER scoring/ranking, BEFORE Top-K truncation.
        if score >= theta_lexical:
            out.append((str(node_id), score))
            if len(out) >= k:
                break
    return out


def _search_trigram(
    conn: sqlite3.Connection,
    query: str,
    *,
    theta_lexical: float,
    k: int = 5,
) -> list[tuple[str, float]]:
    expr = build_trigram_fts5_query(query)
    if expr is None:
        return []
    w0, w1, w2 = TRIGRAM_BM25_WEIGHTS
    rows = conn.execute(
        """
        SELECT node_id, bm25(trigram_fts, ?, ?, ?) AS raw_bm25
        FROM trigram_fts
        WHERE trigram_fts MATCH ?
        ORDER BY raw_bm25 ASC, node_id ASC
        """,
        (w0, w1, w2, expr),
    ).fetchall()
    out: list[tuple[str, float]] = []
    for node_id, raw_bm25 in rows:
        score = bm25_to_lexical_score(float(raw_bm25))
        if score >= theta_lexical:
            out.append((str(node_id), score))
            if len(out) >= k:
                break
    return out


def _calibrate_theta_on_isolated_split(
    cal_data: dict[str, Any],
    *,
    engine: str,
    tmp_path: Path,
) -> float:
    """Calibrate and lock ``theta_lexical`` strictly on ``theta_calibration.json`` (never test set)."""
    cal_db = tmp_path / f"cal_{engine}.db"
    conn = (
        _build_custom_db(cal_db, cal_data["corpus"])
        if engine == "custom_2gram"
        else _build_trigram_db(cal_db, cal_data["corpus"])
    )
    try:
        candidates = (0.0, 0.05, 0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7)
        best_theta = 0.0
        best_key: tuple[float, float, float] = (-1.0, -1.0, -1.0)
        for theta in candidates:
            recalls: list[float] = []
            for q in cal_data["q_pos"]:
                hits = (
                    _search_custom(conn, q["query"], theta_lexical=theta, k=5)
                    if engine == "custom_2gram"
                    else _search_trigram(conn, q["query"], theta_lexical=theta, k=5)
                )
                ret = {doc_id for doc_id, _ in hits}
                gold = set(q["relevant_ids"])
                recalls.append(len(ret & gold) / len(gold))
            neg_fp = 0
            for q in cal_data["q_neg"]:
                hits = (
                    _search_custom(conn, q["query"], theta_lexical=theta, k=5)
                    if engine == "custom_2gram"
                    else _search_trigram(conn, q["query"], theta_lexical=theta, k=5)
                )
                if hits:
                    neg_fp += 1
            mean_recall = sum(recalls) / len(recalls)
            specificity = 1.0 - (neg_fp / len(cal_data["q_neg"]))
            # Maximize specificity first (low FPR_neg), then Recall@5, then prefer gentle theta.
            key = (round(specificity, 6), round(mean_recall, 6), -theta)
            if key > best_key:
                best_key = key
                best_theta = theta
        return best_theta
    finally:
        conn.close()


def _measure_db_size_kb(conn: sqlite3.Connection, db_path: Path) -> float:
    conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    conn.execute("VACUUM")
    conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    return db_path.stat().st_size / 1024.0


def evaluate_engine(
    matrix_data: dict[str, Any],
    *,
    engine: str,
    theta_lexical: float,
    tmp_path: Path,
) -> EngineMetrics:
    db_path = tmp_path / f"eval_{engine}.db"
    conn = (
        _build_custom_db(db_path, matrix_data["corpus"])
        if engine == "custom_2gram"
        else _build_trigram_db(db_path, matrix_data["corpus"])
    )
    try:
        raw_corpus_bytes = sum(
            len((d["title"] + "\n" + d["content"]).encode("utf-8")) for d in matrix_data["corpus"]
        )
        size_kb = _measure_db_size_kb(conn, db_path)
        expansion_ratio = (size_kb * 1024.0) / raw_corpus_bytes

        def _run_query(q_str: str) -> list[tuple[str, float]]:
            if engine == "custom_2gram":
                return _search_custom(conn, q_str, theta_lexical=theta_lexical, k=5)
            return _search_trigram(conn, q_str, theta_lexical=theta_lexical, k=5)

        recalls: list[float] = []
        hits_at_5: list[float] = []
        precisions: list[float] = []
        precisions_fixed: list[float] = []
        mrrs: list[float] = []
        cat_recalls: dict[str, list[float]] = {}

        for q in matrix_data["q_pos"]:
            res = _run_query(q["query"])
            ret_ids = [doc_id for doc_id, _ in res]
            gold = set(q["relevant_ids"])
            matched = len(set(ret_ids) & gold)

            rec = matched / len(gold)
            recalls.append(rec)
            hits_at_5.append(1.0 if matched > 0 else 0.0)
            precisions.append(0.0 if not ret_ids else matched / len(ret_ids))
            precisions_fixed.append(matched / 5.0)
            cat_recalls.setdefault(q["category"], []).append(rec)

            rr = 0.0
            for rank_1based, doc_id in enumerate(ret_ids, start=1):
                if doc_id in gold:
                    rr = 1.0 / rank_1based
                    break
            mrrs.append(rr)

        # Out-of-corpus negative pool ONLY (strictly separated from Q_near_model)
        neg_fp = sum(1 for q in matrix_data["q_neg"] if len(_run_query(q["query"])) > 0)
        fpr_neg = neg_fp / len(matrix_data["q_neg"])

        # Model exact match rate on model_exact category (Recall@5 across model_exact queries)
        model_exact_scores = cat_recalls["model_exact"]
        model_exact_match_rate = sum(model_exact_scores) / len(model_exact_scores)

        # Near-model adversarial mismatch rate on Q_near_model pool
        near_leaks = 0
        for q in matrix_data["q_near_model"]:
            ret_ids = {doc_id for doc_id, _ in _run_query(q["query"])}
            if ret_ids & set(q["forbidden_decoy_ids"]):
                near_leaks += 1
        near_model_mismatch_rate = near_leaks / len(matrix_data["q_near_model"])

        # Cross-boundary negative mismatch rate
        cross_leaks = 0
        for q in matrix_data["cross_boundary_neg"]:
            ret_ids = {doc_id for doc_id, _ in _run_query(q["query"])}
            if q["decoy_doc_id"] in ret_ids or len(ret_ids) > 0:
                cross_leaks += 1
        cross_boundary_mismatch_rate = cross_leaks / len(matrix_data["cross_boundary_neg"])

        # P95 Latency (§5.2): 10 warmups + >=100 consecutive timed queries
        lat_queries = matrix_data["latency_queries"]
        for q_str in lat_queries[:10]:
            _run_query(q_str)
        timings_ms: list[float] = []
        for q_str in lat_queries:
            t0 = time.perf_counter()
            _run_query(q_str)
            timings_ms.append((time.perf_counter() - t0) * 1000.0)
        timings_ms.sort()
        p95_idx = max(0, math.ceil(0.95 * len(timings_ms)) - 1)
        p95_ms = timings_ms[p95_idx]

        return EngineMetrics(
            engine_name=engine,
            scoring_config_version=SCORING_CONFIG_VERSION,
            dataset_version=matrix_data["dataset_version"],
            model_gen_id=matrix_data["model_gen_id"],
            theta_lexical=theta_lexical,
            recall_at_5=sum(recalls) / len(recalls),
            hit_at_5=sum(hits_at_5) / len(hits_at_5),
            precision_at_5=sum(precisions) / len(precisions),
            precision_at_5_fixed=sum(precisions_fixed) / len(precisions_fixed),
            mrr=sum(mrrs) / len(mrrs),
            fpr_neg=fpr_neg,
            model_exact_match_rate=model_exact_match_rate,
            near_model_mismatch_rate=near_model_mismatch_rate,
            cross_boundary_mismatch_rate=cross_boundary_mismatch_rate,
            p95_latency_ms=p95_ms,
            index_size_kb=size_kb,
            expansion_ratio=expansion_ratio,
            category_recall={cat: sum(vals) / len(vals) for cat, vals in sorted(cat_recalls.items())},
        )
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# 1. Fixture Contract & Calibration/Test Physical Isolation
# ---------------------------------------------------------------------------


def test_fixtures_satisfy_v212_sample_contracts_and_split_isolation() -> None:
    cal = json.loads(CAL_PATH.read_text(encoding="utf-8"))
    mat = json.loads(MATRIX_PATH.read_text(encoding="utf-8"))

    for ds, expected_split in ((cal, "calibration_only"), (mat, "evaluation_test")):
        assert ds["dataset_version"] == "1.0.0"
        assert ds["schema_version"] == "2.1.2"
        assert ds["random_seed"] == 20261211
        assert ds["split"] == expected_split
        assert ds["model_gen_id"] is None

    # Physical isolation: zero shared IDs, zero shared docs, zero shared queries
    cal_ids = {d["id"] for d in cal["corpus"]}
    mat_ids = {d["id"] for d in mat["corpus"]}
    assert cal_ids.isdisjoint(mat_ids)

    cal_texts = {(d["title"], d["content"]) for d in cal["corpus"]}
    mat_texts = {(d["title"], d["content"]) for d in mat["corpus"]}
    assert cal_texts.isdisjoint(mat_texts)

    cal_queries = {q["query"] for q in cal["q_pos"]} | {q["query"] for q in cal["q_neg"]}
    mat_queries = (
        {q["query"] for q in mat["q_pos"]}
        | {q["query"] for q in mat["q_neg"]}
        | {q["query"] for q in mat["q_near_model"]}
        | {q["query"] for q in mat["cross_boundary_neg"]}
    )
    assert cal_queries.isdisjoint(mat_queries)

    # Minimum acceptance thresholds (§5.2 & Roadmap Task 1.4)
    assert len(mat["corpus"]) >= 120
    assert len(mat["q_pos"]) >= 105
    assert len(mat["q_neg"]) >= 30
    assert len(mat["q_near_model"]) >= 20
    assert len(mat["cross_boundary_neg"]) >= 15
    assert len(mat["latency_queries"]) >= 100

    # Verify every positive category has >= 15 distinct queries
    cat_counts: dict[str, int] = {}
    for q in mat["q_pos"]:
        cat_counts[q["category"]] = cat_counts.get(q["category"], 0) + 1
    for cat in ("zh_2char", "zh_3plus", "en_short", "model_exact", "zh_en_mixed"):
        assert cat_counts[cat] >= 15, f"Category {cat} below 15: {cat_counts[cat]}"


# ---------------------------------------------------------------------------
# 2. Five Mandatory P-03 Adversarial Pairs + Fragment / Isolated Number Guards
# ---------------------------------------------------------------------------


def test_five_mandatory_p03_adversarial_model_pairs_and_fragment_blocking(tmp_path: Path) -> None:
    # Pair 1: M3_H_10 vs M3-10 (literal underscore escaped to __, never collides with - -> _h_)
    assert normalize_model_token("M3_H_10") == "m3__h__10"
    assert normalize_model_token("M3-10") == "m3_h_10"
    assert normalize_model_token("M3_H_10") != normalize_model_token("M3-10")

    # Pair 2: 2x12S vs 2*12S vs 2×12S unified to identical token
    assert normalize_model_token("2x12S") == "2_x_12s"
    assert normalize_model_token("2*12S") == "2_x_12s"
    assert normalize_model_token("2×12S") == "2_x_12s"
    assert normalize_model_token("700x30C") == normalize_model_token("700*30C") == "700_x_30c"

    # Pair 3: X7, EXW NOT corrupted
    assert normalize_model_token("X7") == "x7"
    assert normalize_model_token("EXW") == "exw"
    assert normalize_model_token("Max2") == "max2"
    assert normalize_model_token("Box200") == "box200"

    # Pair 4: v2.1 vs v2.10 distinct atomic tokens (no prefix collision)
    assert normalize_model_token("v2.1") == "v2_d_1"
    assert normalize_model_token("v2.10") == "v2_d_10"
    assert normalize_model_token("v2.1") != normalize_model_token("v2.10")

    # Pair 5: T3-Pro vs T3-Pro-Max distinct atomic tokens (no partial collision)
    assert normalize_model_token("T3-Pro") == "t3_h_pro"
    assert normalize_model_token("T3-Pro-Max") == "t3_h_pro_h_max"
    assert normalize_model_token("T3-Pro") != normalize_model_token("T3-Pro-Max")

    # Isolated numbers, single letters, plain dates, plain words MUST NOT enter fts_model_exact
    for non_model in ("120", "3.50", "2026-12-11", "X", "7", "EXW", "DDP", "Pro", "Max"):
        assert is_model_token(non_model) is False

    # Literal __seg__ in user text is escaped and cannot collide with internal boundary sentinel
    assert normalize_model_token("__seg__") == "____seg____"
    assert normalize_model_token("__seg__") != SEGMENT_BOUNDARY_TOKEN

    # End-to-end FTS5 SQLite 3.50.4 isolation check on all 5 pairs + fragments
    mini_corpus = [
        {"id": "d_m3_u", "title": "螺栓 M3_H_10", "content": "仅含 M3_H_10。"},
        {"id": "d_m3_h", "title": "螺栓 M3-10", "content": "仅含 M3-10。"},
        {"id": "d_2x", "title": "套件 2*12S", "content": "兼容 700*30C 与 12/142。"},
        {"id": "d_x7_exw", "title": "设备 X7", "content": "支持 EXW 提货方式。"},
        {"id": "d_v21", "title": "固件 v2.1", "content": "版本 v2.1。"},
        {"id": "d_v210", "title": "固件 v2.10", "content": "版本 v2.10。"},
        {"id": "d_t3p", "title": "机型 T3-Pro", "content": "标准版 T3-Pro。"},
        {"id": "d_t3pm", "title": "机型 T3-Pro-Max", "content": "旗舰版 T3-Pro-Max。"},
        {"id": "d_frag", "title": "碎片对照", "content": "这里有孤立数字 120、单字母 X，以及分开的 T3 和 Pro。"},
    ]
    conn = _build_custom_db(tmp_path / "p03_adv.db", mini_corpus)
    try:
        assert [d for d, _ in _search_custom(conn, "M3_H_10", theta_lexical=0.0)] == ["d_m3_u"]
        assert [d for d, _ in _search_custom(conn, "M3-10", theta_lexical=0.0)] == ["d_m3_h"]
        assert [d for d, _ in _search_custom(conn, "2x12S", theta_lexical=0.0)] == ["d_2x"]
        assert [d for d, _ in _search_custom(conn, "700x30C", theta_lexical=0.0)] == ["d_2x"]
        assert [d for d, _ in _search_custom(conn, "X7", theta_lexical=0.0)] == ["d_x7_exw"]
        assert [d for d, _ in _search_custom(conn, "EXW", theta_lexical=0.0)] == ["d_x7_exw"]
        assert [d for d, _ in _search_custom(conn, "v2.1", theta_lexical=0.0)] == ["d_v21"]
        assert [d for d, _ in _search_custom(conn, "v2.10", theta_lexical=0.0)] == ["d_v210"]
        assert [d for d, _ in _search_custom(conn, "T3-Pro", theta_lexical=0.0)] == ["d_t3p"]
        assert [d for d, _ in _search_custom(conn, "T3-Pro-Max", theta_lexical=0.0)] == ["d_t3pm"]
        # Exact model column MUST reject isolated numbers and plain prose words
        assert _search_custom(conn, "120", theta_lexical=0.0, exact_model_only=True) == []
        assert _search_custom(conn, "EXW", theta_lexical=0.0, exact_model_only=True) == []
        assert extract_normalized_models("共 120 套，单价 3.50，日期 2026-12-11，支持 EXW") == []
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# 3. Fixed Global s_lex Formula Verification (No Dynamic Min-Max)
# ---------------------------------------------------------------------------


def test_fixed_global_lexical_score_formula_and_no_dynamic_minmax(tmp_path: Path) -> None:
    assert bm25_to_lexical_score(0.0) == 0.0
    assert bm25_to_lexical_score(2.5) == 0.0  # non-negative clamp max(0, -bm25)
    assert math.isclose(bm25_to_lexical_score(-1.0), 0.5, rel_tol=1e-12)
    assert math.isclose(bm25_to_lexical_score(-3.0), 0.75, rel_tol=1e-12)
    assert bm25_to_lexical_score(-10.0) > bm25_to_lexical_score(-3.0) > bm25_to_lexical_score(-0.5)
    assert bm25_to_lexical_score(-1e9) < 1.0

    # Verify a matching document's score is identical across different theta cutoffs (no re-normalization)
    mat = json.loads(MATRIX_PATH.read_text(encoding="utf-8"))
    conn = _build_custom_db(tmp_path / "score_invariance.db", mat["corpus"])
    try:
        res_t0 = dict(_search_custom(conn, "深圳", theta_lexical=0.0, k=5))
        res_t05 = dict(_search_custom(conn, "深圳", theta_lexical=0.5, k=5))
        assert res_t05, "Expected at least one hit above theta=0.5"
        for doc_id, score in res_t05.items():
            assert math.isclose(score, res_t0[doc_id], rel_tol=1e-12)
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# 4. Fair 7-Category Benchmark: custom_2gram vs native_trigram
# ---------------------------------------------------------------------------


def test_fair_seven_category_benchmark_custom_vs_trigram(tmp_path: Path) -> None:
    cal = json.loads(CAL_PATH.read_text(encoding="utf-8"))
    mat = json.loads(MATRIX_PATH.read_text(encoding="utf-8"))

    # Calibrate each engine strictly on isolated theta_calibration.json (never test set!)
    theta_custom = _calibrate_theta_on_isolated_split(cal, engine="custom_2gram", tmp_path=tmp_path)
    theta_trigram = _calibrate_theta_on_isolated_split(cal, engine="native_trigram", tmp_path=tmp_path)

    m_custom = evaluate_engine(mat, engine="custom_2gram", theta_lexical=theta_custom, tmp_path=tmp_path)
    m_trigram = evaluate_engine(mat, engine="native_trigram", theta_lexical=theta_trigram, tmp_path=tmp_path)

    # Objective correctness & sanity invariants for both engines
    for m in (m_custom, m_trigram):
        assert m.dataset_version == "1.0.0"
        assert m.model_gen_id is None
        assert 0.0 <= m.recall_at_5 <= 1.0
        assert 0.0 <= m.precision_at_5 <= 1.0
        assert 0.0 <= m.precision_at_5_fixed <= 1.0
        assert 0.0 <= m.mrr <= 1.0
        assert 0.0 <= m.fpr_neg <= 1.0
        assert 0.0 <= m.model_exact_match_rate <= 1.0
        assert 0.0 <= m.near_model_mismatch_rate <= 1.0
        assert m.p95_latency_ms > 0.0
        assert m.index_size_kb > 0.0
        assert m.expansion_ratio > 0.0

    # Strict architectural correctness gates for our custom pre-tokenizer
    assert m_custom.fpr_neg == 0.0
    assert m_custom.near_model_mismatch_rate == 0.0
    assert m_custom.cross_boundary_mismatch_rate == 0.0
    assert m_custom.model_exact_match_rate == 1.0
    assert m_custom.recall_at_5 >= 0.95
    assert m_custom.precision_at_5 >= 0.95
    assert m_custom.mrr >= 0.95


# ---------------------------------------------------------------------------
# 5. Round-2 Red-Team Adversarial Self-Audit Tests
# ---------------------------------------------------------------------------


def test_round2_adversarial_mixed_nospace_cross_paragraph_and_double_underscore(
    tmp_path: Path,
) -> None:
    # Attack 1: Contiguous no-space mixed query ("采用DDP条款" / "车型T3-Pro配置") MUST NOT match
    # a decoy doc where the tokens appear scattered across title and separate paragraphs!
    corpus = [
        {
            "id": "real_mixed",
            "title": "正式合同",
            "content": "默认采用DDP条款发货，车型T3-Pro配置完整。",
        },
        {
            "id": "real_spaced",
            "title": "空格混排",
            "content": "默认采用 DDP 条款发货。",
        },
        {
            "id": "decoy_scattered_ddp",
            "title": "本方案采用极简结构",
            "content": "第一段介绍 DDP 模式。\n第二段补充售后条款。",
        },
        {
            "id": "decoy_scattered_model",
            "title": "热门车型盘点",
            "content": "标准型号 T3-Pro。\n后续配置另行通知。",
        },
        {
            "id": "doc_mod_double_u",
            "title": "编码 MOD__01",
            "content": "双下划线型号 MOD__01 专用。",
        },
        {
            "id": "doc_mod_single_u",
            "title": "编码 MOD_01",
            "content": "单下划线型号 MOD_01 专用。",
        },
        {
            "id": "doc_mod_hyphen",
            "title": "编码 MOD-01",
            "content": "连字符型号 MOD-01 专用。",
        },
    ]
    conn = _build_custom_db(tmp_path / "r2_adv.db", corpus)
    try:
        ddp_hits = [d for d, _ in _search_custom(conn, "采用DDP条款", theta_lexical=0.0)]
        assert "real_mixed" in ddp_hits
        assert "real_spaced" in ddp_hits
        assert "decoy_scattered_ddp" not in ddp_hits

        model_mixed_hits = [d for d, _ in _search_custom(conn, "车型T3-Pro配置", theta_lexical=0.0)]
        assert model_mixed_hits == ["real_mixed"]

        # Attack 2: Double-underscore model code MOD__01 vs MOD_01 vs MOD-01 stay 100% distinct
        assert [d for d, _ in _search_custom(conn, "MOD__01", theta_lexical=0.0)] == ["doc_mod_double_u"]
        assert [d for d, _ in _search_custom(conn, "MOD_01", theta_lexical=0.0)] == ["doc_mod_single_u"]
        assert [d for d, _ in _search_custom(conn, "MOD-01", theta_lexical=0.0)] == ["doc_mod_hyphen"]
    finally:
        conn.close()
