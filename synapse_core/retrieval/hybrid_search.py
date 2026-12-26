"""Four-stage hybrid retrieval engine and independent ``theta_hybrid`` calibration (Task 4.2).

Implements ``docs/ARCHITECTURE_v2.1.md`` (§4.2, §4.3, §5.2) and
``DEVELOPMENT_ROADMAP.md`` Task 4.2:
- Stage 1: ``CallerGuard`` + active/frozen triple gate + privacy ceiling + capsule/entity
  + context_override isolation hard filtering (``vault_secret`` strictly excluded).
- Stage 2: Fixed global lexical score ``s_lex(d)`` + offline vector cosine ``s_vec(d)``
  fused via exact 1-based dual-channel weighted RRF ``s_rrf(d) = (k+1) * RRF(d)`` in ``[0, 1]``
  with ZERO per-query dynamic Min-Max normalization.
- Stage 3: Controlled 1-2 hop strong-edge graph diffusion ``g_graph(d) in [0, G_max]``
  and selective ACT-R retention ``R_actr(d) in [R_min, 1.0]``, combined as
  ``s_hyb(d) = clip((s_rrf(d) + g_graph(d)) * R_actr(d), 0.0, 1.0)``.
- Stage 4: ``s_hyb >= theta_hybrid`` filtering AFTER scoring and BEFORE Top-K truncation,
  same-slot ``[ACTIVE_CONTEXT_OVERRIDE]`` top placement + folded ``[ENTITY_DEFAULT]``,
  gentle ``< 0.05`` trust tie-breaking, and mandatory cognitive badges.
- Independent ``theta_hybrid`` calibration strictly restricted to ``split == "calibration_only"``
  datasets and locked to ``(scoring_config_version, model_gen_id, dataset_version)``.
"""

from __future__ import annotations

import math
import time
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from synapse_core.config import SynapseConfig, VaultPathGuard
from synapse_core.consolidation.embed_worker import AsyncEmbeddingWorker
from synapse_core.kernel.decay import compute_actr_retention
from synapse_core.kernel.models import (
    CapsuleMetadata,
    MemoryNode,
    PrivacyLevel,
    RigorProfile,
    SpaceScope,
    Zone,
    generate_ulid,
)
from synapse_core.kernel.security import CallerAuthError, CallerGuard, VerifiedCaller
from synapse_core.retrieval.evidence_formatter import (
    EvidenceCandidate,
    FormattedSearchHit,
    format_and_rank_results,
)
from synapse_core.retrieval.spreading_activation import compute_graph_diffusion
from synapse_core.storage.embedder import (
    EmbeddingProvider,
    HotSwappableEmbedder,
    SqliteVecStore,
)
from synapse_core.storage.fts_tokenizer import (
    CUSTOM_BM25_WEIGHTS,
    bm25_to_lexical_score,
    build_custom_fts5_query,
)
from synapse_core.storage.transactional_store import TransactionalStore

_CALIBRATION_TIMESTAMP = "2026-12-15T00:00:00Z"


@dataclass(frozen=True, slots=True)
class ScoringConfig:
    """Version-locked hybrid scoring parameters bound to ``(version, model_gen_id, dataset)``."""

    scoring_config_version: str
    dataset_version: str
    model_gen_id: str | None
    rrf_k: int = 60
    w_lex: float = 0.5
    w_vec: float = 0.5
    graph_gamma: float = 0.5
    graph_max_boost: float = 0.25
    theta_hybrid: float = 0.15
    trust_tie_band: float = 0.05
    max_hops: int = 2
    lexical_pool_size: int = 50
    vector_pool_size: int = 50

    def __post_init__(self) -> None:
        if not isinstance(self.scoring_config_version, str) or not self.scoring_config_version.strip():
            raise ValueError("scoring_config_version must be a non-empty string")
        if not isinstance(self.dataset_version, str) or not self.dataset_version.strip():
            raise ValueError("dataset_version must be a non-empty string")
        if isinstance(self.rrf_k, bool) or self.rrf_k < 1:
            raise ValueError(f"rrf_k must be an integer >= 1 (got {self.rrf_k!r})")
        if (
            not math.isfinite(self.w_lex)
            or not math.isfinite(self.w_vec)
            or self.w_lex < 0.0
            or self.w_vec < 0.0
            or abs((self.w_lex + self.w_vec) - 1.0) > 1e-6
        ):
            raise ValueError(f"w_lex + w_vec must equal 1.0 with non-negative weights (got {self.w_lex}, {self.w_vec})")
        if not math.isfinite(self.graph_gamma) or not (0.0 < self.graph_gamma < 1.0):
            raise ValueError(f"graph_gamma must be in (0, 1) (got {self.graph_gamma!r})")
        if not math.isfinite(self.graph_max_boost) or not (0.0 <= self.graph_max_boost <= 0.30):
            raise ValueError(f"graph_max_boost must be in [0, 0.30] (got {self.graph_max_boost!r})")
        if not math.isfinite(self.theta_hybrid) or not (0.0 <= self.theta_hybrid <= 1.0):
            raise ValueError(f"theta_hybrid must be in [0, 1] (got {self.theta_hybrid!r})")
        if not math.isfinite(self.trust_tie_band) or not (0.0 <= self.trust_tie_band <= 0.20):
            raise ValueError(f"trust_tie_band must be in [0, 0.20] (got {self.trust_tie_band!r})")
        if isinstance(self.max_hops, bool) or self.max_hops not in (1, 2):
            raise ValueError(f"max_hops must be 1 or 2 (got {self.max_hops!r})")
        if self.lexical_pool_size < 1 or self.vector_pool_size < 1:
            raise ValueError("lexical_pool_size and vector_pool_size must be >= 1")

    def to_dict(self) -> dict[str, Any]:
        return {
            "scoring_config_version": self.scoring_config_version,
            "dataset_version": self.dataset_version,
            "model_gen_id": self.model_gen_id,
            "rrf_k": self.rrf_k,
            "w_lex": self.w_lex,
            "w_vec": self.w_vec,
            "graph_gamma": self.graph_gamma,
            "graph_max_boost": self.graph_max_boost,
            "theta_hybrid": self.theta_hybrid,
            "trust_tie_band": self.trust_tie_band,
            "max_hops": self.max_hops,
            "lexical_pool_size": self.lexical_pool_size,
            "vector_pool_size": self.vector_pool_size,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ScoringConfig:
        return cls(
            scoring_config_version=str(data["scoring_config_version"]),
            dataset_version=str(data["dataset_version"]),
            model_gen_id=None if data.get("model_gen_id") is None else str(data["model_gen_id"]),
            rrf_k=int(data.get("rrf_k", 60)),
            w_lex=float(data.get("w_lex", 0.5)),
            w_vec=float(data.get("w_vec", 0.5)),
            graph_gamma=float(data.get("graph_gamma", 0.5)),
            graph_max_boost=float(data.get("graph_max_boost", 0.25)),
            theta_hybrid=float(data.get("theta_hybrid", 0.15)),
            trust_tie_band=float(data.get("trust_tie_band", 0.05)),
            max_hops=int(data.get("max_hops", 2)),
            lexical_pool_size=int(data.get("lexical_pool_size", 50)),
            vector_pool_size=int(data.get("vector_pool_size", 50)),
        )


@dataclass(frozen=True, slots=True)
class StageTimings:
    """Per-stage latency breakdown in milliseconds (§5.2)."""

    stage1_ms: float
    fts5_ms: float
    embed_ms: float
    vec_ms: float
    graph_ms: float
    stage4_ms: float
    total_ms: float


@dataclass(frozen=True, slots=True)
class HybridSearchResponse:
    """Complete output of a four-stage hybrid retrieval query."""

    results: list[FormattedSearchHit]
    scoring_config: ScoringConfig
    stage_timings_ms: StageTimings
    total_eligible: int
    filtered_below_theta: int


@dataclass(frozen=True, slots=True)
class CalibrationReport:
    """Independent ``theta_hybrid`` calibration metrics under one locked ``ScoringConfig``."""

    locked_config: ScoringConfig
    recall_at_5: float
    hit_at_5: float
    precision_at_5: float
    precision_at_5_fixed: float
    mrr: float
    fpr_neg: float
    q_pos_count: int
    q_neg_count: int


class HybridSearchEngine:
    """Four-stage hybrid retrieval engine enforcing Stage 1-4 architecture contracts."""

    def __init__(
        self,
        store: TransactionalStore,
        *,
        embedder: HotSwappableEmbedder | EmbeddingProvider | None = None,
        vec_store: SqliteVecStore | None = None,
        scoring_config: ScoringConfig | None = None,
        caller_guard: CallerGuard | None = None,
        require_caller: bool = False,
    ) -> None:
        store.assert_ready_for_service()
        self._store = store
        self._embedder = embedder
        self._vec_store = vec_store
        self._caller_guard = caller_guard or CallerGuard()
        self._require_caller = bool(require_caller)
        self._scoring_config = scoring_config or ScoringConfig(
            scoring_config_version="hybrid-v2.1.2-default",
            dataset_version="1.0.0",
            model_gen_id=embedder.model_gen_id if embedder is not None else None,
        )

    @property
    def scoring_config(self) -> ScoringConfig:
        return self._scoring_config

    def _resolve_access(
        self,
        *,
        caller: VerifiedCaller | None,
        capsule_ids: Collection[str] | None,
        include_frozen: bool,
        allow_frozen_read: bool,
        allowed_capsules: Collection[str] | None,
    ) -> tuple[bool, set[str] | None, tuple[str, ...]]:
        if self._require_caller and caller is None:
            raise CallerAuthError("HybridSearchEngine requires an authenticated VerifiedCaller.")

        if caller is not None:
            verified = self._caller_guard.assert_verified_caller(caller)
            eff_allow_frozen = self._caller_guard.can_penetrate_frozen(
                verified, include_frozen=include_frozen
            )
            eff_caps = self._caller_guard.effective_allowed_capsules(verified, requested=capsule_ids)
            if allowed_capsules is not None:
                req_set = set(allowed_capsules)
                eff_caps = req_set if eff_caps is None else (eff_caps & req_set)
            if verified.profile.max_privacy_level == PrivacyLevel.PUBLIC:
                allowed_priv: tuple[str, ...] = (PrivacyLevel.PUBLIC.value,)
            else:
                allowed_priv = (PrivacyLevel.PUBLIC.value, PrivacyLevel.PERSONAL.value)
            return eff_allow_frozen, eff_caps, allowed_priv

        eff_allow_frozen = bool(include_frozen and allow_frozen_read)
        eff_caps = set(capsule_ids) if capsule_ids is not None else None
        if allowed_capsules is not None:
            allowed_set = set(allowed_capsules)
            eff_caps = allowed_set if eff_caps is None else (eff_caps & allowed_set)
        return eff_allow_frozen, eff_caps, (PrivacyLevel.PUBLIC.value, PrivacyLevel.PERSONAL.value)

    @staticmethod
    def _build_stage1_where(
        *,
        eff_allow_frozen: bool,
        eff_allowed_caps: set[str] | None,
        allowed_privacy: tuple[str, ...],
        entity_ref: str | None,
        context_id: str | None,
    ) -> tuple[str, list[Any]]:
        priv_holders = ", ".join("?" for _ in allowed_privacy)
        clauses: list[str] = [
            "m.effective_status = 'active'",
            f"m.privacy_level IN ({priv_holders})",
        ]
        params: list[Any] = list(allowed_privacy)

        if eff_allow_frozen:
            clauses.append("(m.scope = 'core_self' OR c.capsule_status IN ('active', 'distilling', 'frozen'))")
        else:
            clauses.append("(m.scope = 'core_self' OR c.capsule_status IN ('active', 'distilling'))")

        if eff_allowed_caps is not None:
            if not eff_allowed_caps:
                clauses.append("1 = 0")
            else:
                sorted_caps = sorted(eff_allowed_caps)
                cap_holders = ", ".join("?" for _ in sorted_caps)
                clauses.append(f"m.capsule_id IN ({cap_holders})")
                params.extend(sorted_caps)

        if entity_ref is not None:
            clauses.append("m.entity_ref = ?")
            params.append(entity_ref)

        if context_id is None:
            clauses.append("m.binding_scope != 'context_override'")
        else:
            clauses.append("(m.binding_scope != 'context_override' OR m.context_id = ?)")
            params.append(context_id)

        return " AND ".join(clauses), params

    def _load_stage1_eligible(
        self, where_sql: str, params: Sequence[Any]
    ) -> tuple[dict[str, dict[str, Any]], dict[str, RigorProfile]]:
        sql = (
            "SELECT m.*, COALESCE(c.capsule_status, 'active') AS capsule_status, "
            "c.rigor_profile AS rigor_profile "
            "FROM memory_nodes m "
            "LEFT JOIN capsules c ON c.capsule_id = m.capsule_id "
            f"WHERE {where_sql} ORDER BY m.id ASC"
        )
        eligible: dict[str, dict[str, Any]] = {}
        rigor_map: dict[str, RigorProfile] = {}
        with self._store.repository.sqlite.connect() as conn:
            for row in conn.execute(sql, list(params)):
                rec = dict(row)
                eligible[str(rec["id"])] = rec
                cid = str(rec["capsule_id"])
                if cid != "core_self" and rec.get("rigor_profile"):
                    rigor_map[cid] = RigorProfile(str(rec["rigor_profile"]))
        return eligible, rigor_map

    def _recall_lexical(
        self,
        query: str,
        *,
        where_sql: str,
        where_params: Sequence[Any],
        exact_model_only: bool,
    ) -> tuple[dict[str, float], dict[str, int]]:
        fts_query = build_custom_fts5_query(query, exact_model_only=exact_model_only)
        if not fts_query:
            return {}, {}
        w_id, w_model, w_title, w_body = CUSTOM_BM25_WEIGHTS
        sql = (
            "SELECT m.id, bm25(memory_fts, ?, ?, ?, ?) AS raw_bm25 "
            "FROM memory_fts "
            "JOIN memory_nodes m ON m.id = memory_fts.node_id "
            "LEFT JOIN capsules c ON c.capsule_id = m.capsule_id "
            f"WHERE memory_fts MATCH ? AND {where_sql} "
            "ORDER BY raw_bm25 ASC, m.id ASC LIMIT ?"
        )
        params: list[Any] = [
            w_id,
            w_model,
            w_title,
            w_body,
            fts_query,
            *where_params,
            self._scoring_config.lexical_pool_size,
        ]
        scored: list[tuple[str, float]] = []
        with self._store.repository.sqlite.connect() as conn:
            for row in conn.execute(sql, params):
                s_lex = bm25_to_lexical_score(float(row["raw_bm25"]))
                if s_lex > 0.0:
                    scored.append((str(row["id"]), s_lex))
        scored.sort(key=lambda item: (-item[1], item[0]))
        scores = {nid: score for nid, score in scored}
        ranks = {nid: idx for idx, (nid, _score) in enumerate(scored, start=1)}
        return scores, ranks

    def _recall_vector(
        self,
        query: str,
        *,
        eligible_ids: Collection[str],
    ) -> tuple[dict[str, float], dict[str, int], float, float]:
        if self._embedder is None or self._vec_store is None or not eligible_ids:
            return {}, {}, 0.0, 0.0
        cfg_gen = self._scoring_config.model_gen_id
        if cfg_gen is not None and self._embedder.model_gen_id != cfg_gen:
            raise ValueError(
                f"ScoringConfig model_gen_id {cfg_gen!r} != active embedder {self._embedder.model_gen_id!r}"
            )
        t_emb = time.perf_counter()
        q_vec = self._embedder.embed_queries([query])[0]
        embed_ms = (time.perf_counter() - t_emb) * 1000.0

        t_vec = time.perf_counter()
        hits = self._vec_store.search_knn(
            q_vec,
            limit=self._scoring_config.vector_pool_size,
            model_gen_id=self._embedder.model_gen_id,
            candidate_node_ids=eligible_ids,
        )
        vec_ms = (time.perf_counter() - t_vec) * 1000.0

        positive = [(h.node_id, h.score) for h in hits if h.score > 0.0]
        positive.sort(key=lambda item: (-item[1], item[0]))
        scores = {nid: score for nid, score in positive}
        ranks = {nid: idx for idx, (nid, _score) in enumerate(positive, start=1)}
        return scores, ranks, embed_ms, vec_ms

    def _fuse_rrf(
        self,
        lex_scores: Mapping[str, float],
        lex_ranks: Mapping[str, int],
        vec_scores: Mapping[str, float],
        vec_ranks: Mapping[str, int],
    ) -> dict[str, float]:
        cfg = self._scoring_config
        k = float(cfg.rrf_k)
        norm_factor = k + 1.0
        fused: dict[str, float] = {}
        for nid in set(lex_scores) | set(vec_scores):
            rrf = 0.0
            if nid in lex_ranks:
                rrf += (cfg.w_lex * lex_scores[nid]) / (k + float(lex_ranks[nid]))
            if nid in vec_ranks:
                rrf += (cfg.w_vec * vec_scores[nid]) / (k + float(vec_ranks[nid]))
            s_rrf = min(1.0, max(0.0, norm_factor * rrf))
            if s_rrf > 0.0:
                fused[nid] = s_rrf
        return fused

    def _score_stage3_candidates(
        self,
        *,
        eligible_nodes: Mapping[str, Mapping[str, Any]],
        rigor_by_capsule: Mapping[str, RigorProfile],
        lex_scores: Mapping[str, float],
        vec_scores: Mapping[str, float],
        rrf_scores: Mapping[str, float],
        cross_capsule_authorized: bool,
        now: datetime | str | None,
        simulated_offset_days: float,
    ) -> tuple[list[EvidenceCandidate], float]:
        t_graph = time.perf_counter()
        with self._store.repository.sqlite.connect() as conn:
            edge_rows = [
                dict(r)
                for r in conn.execute(
                    "SELECT source_id, target_id, edge_type, weight FROM memory_edges"
                ).fetchall()
            ]
        diffusion = compute_graph_diffusion(
            seed_rrf=rrf_scores,
            eligible_nodes=eligible_nodes,
            edges=edge_rows,
            rigor_by_capsule=rigor_by_capsule,
            gamma=self._scoring_config.graph_gamma,
            g_max=self._scoring_config.graph_max_boost,
            max_hops=self._scoring_config.max_hops,
            cross_capsule_authorized=cross_capsule_authorized,
        )
        graph_ms = (time.perf_counter() - t_graph) * 1000.0

        candidates: list[EvidenceCandidate] = []
        for nid in sorted(set(rrf_scores) | set(diffusion)):
            row = eligible_nodes.get(nid)
            if row is None:
                continue
            s_rrf = rrf_scores.get(nid, 0.0)
            g_graph = diffusion[nid].boost if nid in diffusion else 0.0
            ts = row.get("last_accessed_at") or row.get("created_at")
            rigor = (
                None
                if row["scope"] == SpaceScope.CORE_SELF.value
                else rigor_by_capsule.get(str(row["capsule_id"]), RigorProfile.BALANCED)
            )
            zone = Zone(str(row["zone"])) if row.get("zone") else None
            r_actr = compute_actr_retention(
                immune=bool(row["immune"]),
                last_timestamp=ts,
                now=now,
                simulated_offset_days=simulated_offset_days,
                ltp_count=int(row.get("ltp_count") or 0),
                rigor_profile=rigor,
                zone=zone,
                node_id=nid,
            ).retention
            s_hyb = min(1.0, max(0.0, (s_rrf + g_graph) * r_actr))
            candidates.append(
                EvidenceCandidate(
                    node_id=nid,
                    capsule_id=str(row["capsule_id"]),
                    capsule_status=str(row["capsule_status"]),
                    scope=str(row["scope"]),
                    entity_ref=row["entity_ref"],
                    binding_scope=str(row["binding_scope"]),
                    slot_key=row["slot_key"],
                    context_id=row["context_id"],
                    title=str(row["title"]),
                    content=str(row["content"]),
                    trust_tier=str(row["trust_tier"]),
                    s_lex=lex_scores.get(nid, 0.0),
                    s_vec=vec_scores.get(nid, 0.0),
                    s_rrf=s_rrf,
                    g_graph=g_graph,
                    r_actr=r_actr,
                    s_hyb=s_hyb,
                )
            )
        return candidates, graph_ms

    def _empty_response(self, t0: float, *, stage1_ms: float = 0.0) -> HybridSearchResponse:
        total_ms = (time.perf_counter() - t0) * 1000.0
        return HybridSearchResponse(
            results=[],
            scoring_config=self._scoring_config,
            stage_timings_ms=StageTimings(stage1_ms, 0.0, 0.0, 0.0, 0.0, 0.0, total_ms),
            total_eligible=0,
            filtered_below_theta=0,
        )

    def search(
        self,
        query: str,
        *,
        limit: int = 5,
        capsule_ids: Collection[str] | None = None,
        entity_ref: str | None = None,
        context_id: str | None = None,
        include_frozen: bool = False,
        allow_frozen_read: bool = False,
        allowed_capsules: Collection[str] | None = None,
        caller: VerifiedCaller | None = None,
        cross_capsule_authorized: bool = False,
        now: datetime | str | None = None,
        simulated_offset_days: float = 0.0,
        exact_model_only: bool = False,
    ) -> HybridSearchResponse:
        """Execute Stage 1-4 hybrid retrieval and return hits with per-stage timing."""
        t0 = time.perf_counter()
        eff_allow_frozen, eff_allowed_caps, allowed_priv = self._resolve_access(
            caller=caller,
            capsule_ids=capsule_ids,
            include_frozen=include_frozen,
            allow_frozen_read=allow_frozen_read,
            allowed_capsules=allowed_capsules,
        )
        if not query or not query.strip() or limit <= 0:
            return self._empty_response(t0)

        t_s1 = time.perf_counter()
        where_sql, where_params = self._build_stage1_where(
            eff_allow_frozen=eff_allow_frozen,
            eff_allowed_caps=eff_allowed_caps,
            allowed_privacy=allowed_priv,
            entity_ref=entity_ref,
            context_id=context_id,
        )
        eligible_nodes, rigor_by_capsule = self._load_stage1_eligible(where_sql, where_params)
        stage1_ms = (time.perf_counter() - t_s1) * 1000.0
        if not eligible_nodes:
            return self._empty_response(t0, stage1_ms=stage1_ms)

        t_fts = time.perf_counter()
        lex_scores, lex_ranks = self._recall_lexical(
            query, where_sql=where_sql, where_params=where_params, exact_model_only=exact_model_only
        )
        fts5_ms = (time.perf_counter() - t_fts) * 1000.0

        vec_scope = lex_scores.keys() if exact_model_only else eligible_nodes.keys()
        vec_scores, vec_ranks, embed_ms, vec_ms = self._recall_vector(
            query, eligible_ids=vec_scope
        )
        rrf_scores = self._fuse_rrf(lex_scores, lex_ranks, vec_scores, vec_ranks)
        candidates, graph_ms = self._score_stage3_candidates(
            eligible_nodes=eligible_nodes,
            rigor_by_capsule=rigor_by_capsule,
            lex_scores=lex_scores,
            vec_scores=vec_scores,
            rrf_scores=rrf_scores,
            cross_capsule_authorized=cross_capsule_authorized,
            now=now,
            simulated_offset_days=simulated_offset_days,
        )

        t_s4 = time.perf_counter()
        filtered_below = sum(1 for c in candidates if c.s_hyb < self._scoring_config.theta_hybrid)
        hits = format_and_rank_results(
            candidates,
            eligible_nodes=eligible_nodes,
            theta_hybrid=self._scoring_config.theta_hybrid,
            limit=limit,
            query_context_id=context_id,
            trust_tie_band=self._scoring_config.trust_tie_band,
        )
        stage4_ms = (time.perf_counter() - t_s4) * 1000.0
        total_ms = (time.perf_counter() - t0) * 1000.0
        return HybridSearchResponse(
            results=hits,
            scoring_config=self._scoring_config,
            stage_timings_ms=StageTimings(
                stage1_ms, fts5_ms, embed_ms, vec_ms, graph_ms, stage4_ms, total_ms
            ),
            total_eligible=len(eligible_nodes),
            filtered_below_theta=filtered_below,
        )


def _evaluate_metrics_at_theta(
    pos_scored: Mapping[str, Sequence[tuple[str, float]]],
    pos_truth: Mapping[str, set[str]],
    neg_scored: Mapping[str, Sequence[tuple[str, float]]],
    *,
    theta: float,
    k: int = 5,
) -> tuple[float, float, float, float, float, float]:
    """Compute exact §5.2 ``(recall@5, hit@5, precision@5, precision@5_fixed, mrr, fpr_neg)``."""
    recall_sum = 0.0
    hit_sum = 0.0
    prec_sum = 0.0
    prec_fixed_sum = 0.0
    mrr_sum = 0.0

    for qid, truth in pos_truth.items():
        top_ids = [doc_id for doc_id, score in pos_scored[qid] if score >= theta][:k]
        hits = [doc_id for doc_id in top_ids if doc_id in truth]
        if truth:
            recall_sum += len(hits) / float(len(truth))
        if hits:
            hit_sum += 1.0
        if top_ids:
            prec_sum += len(hits) / float(len(top_ids))
        prec_fixed_sum += len(hits) / float(k)
        for rank, doc_id in enumerate(top_ids, start=1):
            if doc_id in truth:
                mrr_sum += 1.0 / float(rank)
                break

    neg_fp = sum(
        1 for scored in neg_scored.values() if any(score >= theta for _doc_id, score in scored[:k])
    )
    n_pos = max(1, len(pos_truth))
    n_neg = max(1, len(neg_scored))
    return (
        recall_sum / n_pos,
        hit_sum / n_pos,
        prec_sum / n_pos,
        prec_fixed_sum / n_pos,
        mrr_sum / n_pos,
        neg_fp / n_neg,
    )


def _select_optimal_theta(
    pos_scored: Mapping[str, Sequence[tuple[str, float]]],
    pos_truth: Mapping[str, set[str]],
    neg_scored: Mapping[str, Sequence[tuple[str, float]]],
) -> float:
    """Select locked ``theta_hybrid`` minimizing ``FPR_neg`` then maximizing ``(Recall@5, MRR, P@5)``."""
    neg_max = max(
        (score for scored in neg_scored.values() for _doc_id, score in scored),
        default=0.0,
    )
    pos_rel_scores = sorted(
        {
            score
            for qid, scored in pos_scored.items()
            for doc_id, score in scored
            if doc_id in pos_truth[qid] and score > 0.0
        }
    )

    grid: set[float] = {round(i / 100.0, 4) for i in range(1, 95)}
    if neg_max > 0.0:
        grid.add(min(0.99, neg_max + 1e-4))
        higher_pos = [s for s in pos_rel_scores if s > neg_max]
        if higher_pos:
            grid.add(round((neg_max + higher_pos[0]) / 2.0, 6))
    for s in pos_rel_scores:
        grid.add(max(1e-4, s - 1e-4))

    best_theta = 0.15
    best_key: tuple[float, float, float, float, float] | None = None
    for cand in sorted(t for t in grid if 0.0 < t < 1.0):
        rec, _hit, prec, _pf, mrr, fpr = _evaluate_metrics_at_theta(
            pos_scored, pos_truth, neg_scored, theta=cand
        )
        kept_pos = [s for s in pos_rel_scores if s >= cand]
        upper_gap = (min(kept_pos) - cand) if kept_pos else 0.0
        lower_gap = max(0.0, cand - neg_max)
        sym_margin = min(lower_gap, upper_gap) if fpr == 0.0 else lower_gap
        key = (-fpr, rec, mrr, prec, sym_margin)
        if best_key is None or key > best_key:
            best_key = key
            best_theta = cand
    return round(best_theta, 6)


def _prepare_calibration_vault(
    calibration_dataset: Mapping[str, Any],
    *,
    work_dir: Path,
    provider: EmbeddingProvider,
) -> tuple[TransactionalStore, HotSwappableEmbedder, SqliteVecStore, dict[str, str]]:
    vault_root = Path(work_dir) / "calibration_vault"
    VaultPathGuard.assert_not_formal_vault(vault_root)
    VaultPathGuard.initialize_vault_skeleton(vault_root)
    cfg = SynapseConfig(vault_root=vault_root, code_root=Path(work_dir) / "cal_code")
    store = TransactionalStore.open(config=cfg)
    store.save_capsule(
        CapsuleMetadata(
            capsule_id="cap_cal",
            rigor_profile=RigorProfile.BALANCED,
            created_at=_CALIBRATION_TIMESTAMP,
        )
    )
    ulid_to_ext: dict[str, str] = {}
    for item in calibration_dataset["corpus"]:
        ulid = generate_ulid()
        ulid_to_ext[ulid] = str(item["id"])
        store.save_node(
            MemoryNode(
                id=ulid,
                capsule_id="cap_cal",
                zone=Zone.FACTUAL,
                scope=SpaceScope.CAPSULE,
                title=str(item["title"]),
                content=str(item["content"]),
                created_at=_CALIBRATION_TIMESTAMP,
            )
        )
    embedder = HotSwappableEmbedder(provider)
    vec_store = SqliteVecStore(cfg)
    worker = AsyncEmbeddingWorker(cfg, embedder=embedder, vec_store=vec_store, batch_size=64)
    worker.enqueue_missing_nodes()
    while worker.process_batch().claimed > 0:
        pass
    return store, embedder, vec_store, ulid_to_ext


def _score_query_batch(
    engine: HybridSearchEngine,
    queries: Sequence[Mapping[str, Any]],
    ulid_to_ext: Mapping[str, str],
    *,
    limit: int,
) -> dict[str, list[tuple[str, float]]]:
    scored: dict[str, list[tuple[str, float]]] = {}
    for q in queries:
        resp = engine.search(str(q["query"]), limit=limit, now=_CALIBRATION_TIMESTAMP)
        scored[str(q["id"])] = [(ulid_to_ext[h.node_id], h.s_hyb) for h in resp.results]
    return scored


def calibrate_theta_hybrid(
    calibration_dataset: Mapping[str, Any],
    *,
    work_dir: Path,
    provider: EmbeddingProvider,
    scoring_config_version: str = "hybrid-v2.1.2-1",
    rrf_k: int = 60,
    w_lex: float = 0.5,
    w_vec: float = 0.5,
    graph_gamma: float = 0.5,
    graph_max_boost: float = 0.25,
    trust_tie_band: float = 0.05,
) -> CalibrationReport:
    """Calibrate and lock ``theta_hybrid`` strictly on an isolated ``calibration_only`` dataset."""
    if calibration_dataset.get("split") != "calibration_only":
        raise ValueError(
            "calibrate_theta_hybrid strictly requires dataset split == 'calibration_only' "
            "(never calibrate on test sets)."
        )
    dataset_version = str(calibration_dataset.get("dataset_version") or "").strip()
    if not dataset_version:
        raise ValueError("calibration_dataset must specify non-empty dataset_version")

    store, embedder, vec_store, ulid_to_ext = _prepare_calibration_vault(
        calibration_dataset, work_dir=work_dir, provider=provider
    )
    base_kwargs: dict[str, Any] = {
        "scoring_config_version": scoring_config_version,
        "dataset_version": dataset_version,
        "model_gen_id": embedder.model_gen_id,
        "rrf_k": rrf_k,
        "w_lex": w_lex,
        "w_vec": w_vec,
        "graph_gamma": graph_gamma,
        "graph_max_boost": graph_max_boost,
        "trust_tie_band": trust_tie_band,
    }
    probe_engine = HybridSearchEngine(
        store, embedder=embedder, vec_store=vec_store,
        scoring_config=ScoringConfig(**base_kwargs, theta_hybrid=0.0),
    )
    corpus_len = max(10, len(ulid_to_ext))
    pos_truth = {str(q["id"]): {str(r) for r in q["relevant_ids"]} for q in calibration_dataset["q_pos"]}
    pos_scored = _score_query_batch(probe_engine, calibration_dataset["q_pos"], ulid_to_ext, limit=corpus_len)
    neg_scored = _score_query_batch(probe_engine, calibration_dataset["q_neg"], ulid_to_ext, limit=corpus_len)

    locked_theta = _select_optimal_theta(pos_scored, pos_truth, neg_scored)
    locked_cfg = ScoringConfig(**base_kwargs, theta_hybrid=locked_theta)
    locked_engine = HybridSearchEngine(
        store, embedder=embedder, vec_store=vec_store, scoring_config=locked_cfg
    )
    final_pos = _score_query_batch(locked_engine, calibration_dataset["q_pos"], ulid_to_ext, limit=5)
    final_neg = _score_query_batch(locked_engine, calibration_dataset["q_neg"], ulid_to_ext, limit=5)
    rec, hit, prec, prec_fixed, mrr, fpr = _evaluate_metrics_at_theta(
        final_pos, pos_truth, final_neg, theta=locked_theta, k=5
    )
    return CalibrationReport(
        locked_config=locked_cfg,
        recall_at_5=rec,
        hit_at_5=hit,
        precision_at_5=prec,
        precision_at_5_fixed=prec_fixed,
        mrr=mrr,
        fpr_neg=fpr,
        q_pos_count=len(pos_truth),
        q_neg_count=len(neg_scored),
    )


__all__ = [
    "CalibrationReport",
    "HybridSearchEngine",
    "HybridSearchResponse",
    "ScoringConfig",
    "StageTimings",
    "calibrate_theta_hybrid",
]
