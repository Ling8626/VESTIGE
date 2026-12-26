"""Asynchronous micro-batch ``embedding_jobs`` queue worker (Phase 4 / Task 4.1).

Implements ``docs/ARCHITECTURE_v2.1.md`` (§1.2, §1.3, §4.2) and
``DEVELOPMENT_ROADMAP.md`` Task 4.1:
- Strictly non-blocking enqueue on the main write path (never waits for ONNX inference).
- Unconditionally skips ``vault_secret`` / ``locked_opaque`` nodes at BOTH enqueue time
  and batch execution time (defense-in-depth; zero secret rows in ``embedding_jobs`` or
  ``memory_vectors``).
- Micro-batch inference executed OUTSIDE SQLite write transactions to keep writer latency low.
- Seamless ``model_gen_id`` hot-swap triggering vector table recreation and full re-queueing
  of active non-secret nodes.
- Bounded retries with sanitized ``last_error`` (never leaks raw node content or secrets).
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone

from synapse_core.config import SynapseConfig
from synapse_core.kernel.models import PrivacyLevel, generate_ulid
from synapse_core.storage.embedder import (
    EmbeddingProvider,
    HotSwappableEmbedder,
    SqliteVecStore,
)
from synapse_core.storage.sqlite_store import SqliteDerivedStore


def _utc_now_z() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


@dataclass(frozen=True, slots=True)
class BatchProcessReport:
    """Deterministic accounting for one micro-batch execution pass."""

    claimed: int
    succeeded: int
    skipped_secret: int
    skipped_missing: int
    retried: int
    failed: int
    model_gen_id: str


class AsyncEmbeddingWorker:
    """Background micro-batch worker draining SQLite ``embedding_jobs`` into ``sqlite-vec``."""

    def __init__(
        self,
        config: SynapseConfig,
        *,
        embedder: HotSwappableEmbedder,
        vec_store: SqliteVecStore | None = None,
        batch_size: int = 16,
        max_attempts: int = 3,
        poll_interval_sec: float = 0.05,
    ) -> None:
        if batch_size < 1:
            raise ValueError("batch_size must be >= 1")
        if max_attempts < 1:
            raise ValueError("max_attempts must be >= 1")
        self._config = config
        self._sqlite = SqliteDerivedStore(config)
        self._embedder = embedder
        self._vec_store = vec_store or SqliteVecStore(config)
        self._batch_size = batch_size
        self._max_attempts = max_attempts
        self._poll_interval_sec = poll_interval_sec

        self._swap_lock = threading.RLock()
        self._wake_event = threading.Event()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

    @property
    def embedder(self) -> HotSwappableEmbedder:
        return self._embedder

    @property
    def vec_store(self) -> SqliteVecStore:
        return self._vec_store

    def enqueue_node(self, node_id: str, *, model_gen_id: str | None = None) -> str | None:
        """Enqueue a non-secret node asynchronously (returns immediately; skips ``vault_secret``)."""
        gen_id = model_gen_id or self._embedder.model_gen_id
        now = _utc_now_z()
        with self._sqlite.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            node_row = conn.execute(
                "SELECT privacy_level, effective_status FROM memory_nodes WHERE id = ?",
                (node_id,),
            ).fetchone()
            if node_row is None:
                conn.rollback()
                return None
            if (
                str(node_row["privacy_level"]) == PrivacyLevel.VAULT_SECRET.value
                or str(node_row["effective_status"]) == "locked_opaque"
            ):
                conn.rollback()
                return None

            existing = conn.execute(
                "SELECT job_id FROM embedding_jobs "
                "WHERE node_id = ? AND model_gen_id = ? AND status IN ('pending', 'running') LIMIT 1",
                (node_id, gen_id),
            ).fetchone()
            if existing is not None:
                conn.commit()
                return str(existing["job_id"])

            job_id = f"emb_{generate_ulid()}"
            conn.execute(
                """
                INSERT INTO embedding_jobs (
                    job_id, node_id, model_gen_id, status, attempts, last_error, created_at, updated_at
                ) VALUES (?, ?, ?, 'pending', 0, NULL, ?, ?)
                """,
                (job_id, node_id, gen_id, now, now),
            )
            conn.commit()
        self._wake_event.set()
        return job_id

    def enqueue_missing_nodes(
        self,
        *,
        model_gen_id: str | None = None,
        include_non_active: bool = False,
    ) -> int:
        """Enqueue all eligible non-secret nodes missing up-to-date vectors for ``model_gen_id``."""
        gen_id = model_gen_id or self._embedder.model_gen_id
        self._vec_store.ensure_schema(model_gen_id=gen_id, dimension=self._embedder.dimension)
        embedded_meta = self._vec_store.get_embedded_meta_map()
        now = _utc_now_z()
        status_clause = (
            "m.effective_status != 'locked_opaque'"
            if include_non_active
            else "m.effective_status = 'active'"
        )
        enqueued = 0
        with self._sqlite.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            rows = conn.execute(
                f"""
                SELECT m.id, m.file_sha256
                FROM memory_nodes m
                WHERE m.privacy_level != 'vault_secret'
                  AND {status_clause}
                  AND NOT EXISTS (
                      SELECT 1 FROM embedding_jobs j
                      WHERE j.node_id = m.id
                        AND j.model_gen_id = ?
                        AND j.status IN ('pending', 'running')
                  )
                ORDER BY m.id ASC
                """,
                (gen_id,),
            ).fetchall()
            for row in rows:
                nid = str(row["id"])
                sha = str(row["file_sha256"])
                if embedded_meta.get(nid) == (gen_id, sha):
                    continue
                conn.execute(
                    """
                    INSERT INTO embedding_jobs (
                        job_id, node_id, model_gen_id, status, attempts, last_error, created_at, updated_at
                    ) VALUES (?, ?, ?, 'pending', 0, NULL, ?, ?)
                    """,
                    (f"emb_{generate_ulid()}", nid, gen_id, now, now),
                )
                enqueued += 1
            conn.commit()
        if enqueued > 0:
            self._wake_event.set()
        return enqueued

    def switch_model_and_requeue(self, new_provider: EmbeddingProvider) -> int:
        """Hot-swap ``model_gen_id``, recreate ``vec0`` for new dimension, and requeue active nodes."""
        with self._swap_lock:
            spec = self._embedder.swap_provider(new_provider)
            self._vec_store.switch_model_generation(
                new_model_gen_id=spec.model_gen_id,
                new_dimension=spec.dimension,
            )
            with self._sqlite.connect() as conn:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    "DELETE FROM embedding_jobs WHERE model_gen_id != ?",
                    (spec.model_gen_id,),
                )
                conn.commit()
            return self.enqueue_missing_nodes(model_gen_id=spec.model_gen_id)

    def _claim_pending_jobs(self, gen_id: str, limit: int) -> list[tuple[str, str, int]]:
        now = _utc_now_z()
        with self._sqlite.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            rows = conn.execute(
                """
                SELECT job_id, node_id, attempts
                FROM embedding_jobs
                WHERE model_gen_id = ? AND status = 'pending'
                ORDER BY created_at ASC, job_id ASC
                LIMIT ?
                """,
                (gen_id, limit),
            ).fetchall()
            claimed: list[tuple[str, str, int]] = []
            for row in rows:
                jid = str(row["job_id"])
                nid = str(row["node_id"])
                new_attempts = int(row["attempts"]) + 1
                conn.execute(
                    "UPDATE embedding_jobs SET status = 'running', attempts = ?, updated_at = ? WHERE job_id = ?",
                    (new_attempts, now, jid),
                )
                claimed.append((jid, nid, new_attempts))
            conn.commit()
        return claimed

    def _finalize_batch_failure(
        self,
        ready: list[tuple[str, str, int, str, str, str]],
        exc: Exception,
    ) -> tuple[int, int]:
        sanitized_err = f"{type(exc).__name__}: embedding inference failed"
        now = _utc_now_z()
        retried = 0
        failed = 0
        with self._sqlite.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            for jid, _nid, attempts, _sha, _pl, _text in ready:
                if attempts < self._max_attempts:
                    conn.execute(
                        "UPDATE embedding_jobs SET status = 'pending', last_error = ?, updated_at = ? WHERE job_id = ?",
                        (sanitized_err, now, jid),
                    )
                    retried += 1
                else:
                    conn.execute(
                        "UPDATE embedding_jobs SET status = 'failed', last_error = ?, updated_at = ? WHERE job_id = ?",
                        (sanitized_err, now, jid),
                    )
                    failed += 1
            conn.commit()
        return retried, failed

    def process_batch(self, *, batch_size: int | None = None) -> BatchProcessReport:
        """Claim and process up to ``batch_size`` pending jobs in a single inference micro-batch."""
        eff_batch = batch_size or self._batch_size
        with self._swap_lock:
            gen_id = self._embedder.model_gen_id
            dim = self._embedder.dimension
            self._vec_store.ensure_schema(model_gen_id=gen_id, dimension=dim)
            claimed = self._claim_pending_jobs(gen_id, eff_batch)
            if not claimed:
                return BatchProcessReport(0, 0, 0, 0, 0, 0, gen_id)

            ready: list[tuple[str, str, int, str, str, str]] = []
            skipped_secret = 0
            skipped_missing = 0
            drop_job_ids: list[str] = []

            with self._sqlite.connect() as conn:
                for jid, nid, attempts in claimed:
                    row = conn.execute(
                        "SELECT privacy_level, effective_status, title, content, file_sha256 "
                        "FROM memory_nodes WHERE id = ?",
                        (nid,),
                    ).fetchone()
                    if row is None:
                        skipped_missing += 1
                        drop_job_ids.append(jid)
                        continue
                    pl = str(row["privacy_level"])
                    if pl == PrivacyLevel.VAULT_SECRET.value or str(row["effective_status"]) == "locked_opaque":
                        skipped_secret += 1
                        drop_job_ids.append(jid)
                        self._vec_store.delete_vector(nid)
                        continue
                    text = f"{row['title'] or ''}\n{row['content'] or ''}".strip()
                    ready.append((jid, nid, attempts, str(row["file_sha256"]), pl, text))
                if drop_job_ids:
                    conn.execute("BEGIN IMMEDIATE")
                    conn.executemany(
                        "DELETE FROM embedding_jobs WHERE job_id = ?",
                        [(jid,) for jid in drop_job_ids],
                    )
                    conn.commit()

            if not ready:
                return BatchProcessReport(len(claimed), 0, skipped_secret, skipped_missing, 0, 0, gen_id)

            # Run ONNX/vector inference strictly OUTSIDE any SQLite write transaction!
            try:
                vectors = self._embedder.embed_passages([item[5] for item in ready])
                if len(vectors) != len(ready):
                    raise RuntimeError("Embedding provider returned mismatched batch length")
                now = _utc_now_z()
                for (jid, nid, _attempts, sha, pl, _text), vec in zip(ready, vectors, strict=True):
                    self._vec_store.upsert_vector(
                        nid, vec, model_gen_id=gen_id, content_sha256=sha, privacy_level=pl
                    )
                    with self._sqlite.connect() as conn:
                        conn.execute("BEGIN IMMEDIATE")
                        conn.execute(
                            "UPDATE embedding_jobs SET status = 'done', last_error = NULL, updated_at = ? WHERE job_id = ?",
                            (now, jid),
                        )
                        conn.commit()
            except Exception as exc:
                retried, failed = self._finalize_batch_failure(ready, exc)
                return BatchProcessReport(len(claimed), 0, skipped_secret, skipped_missing, retried, failed, gen_id)

            return BatchProcessReport(
                claimed=len(claimed),
                succeeded=len(ready),
                skipped_secret=skipped_secret,
                skipped_missing=skipped_missing,
                retried=0,
                failed=0,
                model_gen_id=gen_id,
            )

    def get_queue_stats(self, *, model_gen_id: str | None = None) -> dict[str, int]:
        gen_id = model_gen_id or self._embedder.model_gen_id
        stats = {"pending": 0, "running": 0, "done": 0, "failed": 0}
        with self._sqlite.connect() as conn:
            rows = conn.execute(
                "SELECT status, COUNT(*) AS cnt FROM embedding_jobs WHERE model_gen_id = ? GROUP BY status",
                (gen_id,),
            ).fetchall()
        for row in rows:
            stats[str(row["status"])] = int(row["cnt"])
        return stats

    def _run_loop(self) -> None:
        while not self._stop_event.is_set():
            report = self.process_batch()
            if report.claimed == 0:
                self._wake_event.wait(timeout=self._poll_interval_sec)
                self._wake_event.clear()

    def recover_stale_running_jobs(self, *, model_gen_id: str | None = None) -> int:
        """Reset orphaned ``running`` jobs left by a crashed process back to ``pending``/``failed``."""
        gen_id = model_gen_id or self._embedder.model_gen_id
        now = _utc_now_z()
        with self._sqlite.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            cur1 = conn.execute(
                "UPDATE embedding_jobs SET status = 'pending', updated_at = ? "
                "WHERE model_gen_id = ? AND status = 'running' AND attempts < ?",
                (now, gen_id, self._max_attempts),
            )
            cur2 = conn.execute(
                "UPDATE embedding_jobs SET status = 'failed', last_error = 'Recovered stale running job', updated_at = ? "
                "WHERE model_gen_id = ? AND status = 'running' AND attempts >= ?",
                (now, gen_id, self._max_attempts),
            )
            conn.commit()
            return int(cur1.rowcount + cur2.rowcount)

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self.recover_stale_running_jobs()
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._run_loop, name="synapse-embed-worker", daemon=True
        )
        self._thread.start()

    def stop(self, *, timeout: float = 5.0) -> None:
        self._stop_event.set()
        self._wake_event.set()
        if self._thread is not None:
            self._thread.join(timeout=timeout)
            self._thread = None

    def drain(self, *, timeout: float = 10.0) -> bool:
        """Wait until all ``pending`` and ``running`` jobs for active ``model_gen_id`` finish."""
        deadline = time.monotonic() + timeout
        self._wake_event.set()
        while time.monotonic() < deadline:
            stats = self.get_queue_stats()
            if stats["pending"] == 0 and stats["running"] == 0:
                return True
            if self._thread is None or not self._thread.is_alive():
                self.process_batch()
            else:
                time.sleep(0.02)
        stats = self.get_queue_stats()
        return stats["pending"] == 0 and stats["running"] == 0

    def __enter__(self) -> AsyncEmbeddingWorker:
        self.start()
        return self

    def __exit__(self, *args: object) -> None:
        self.stop()


__all__ = [
    "AsyncEmbeddingWorker",
    "BatchProcessReport",
]
