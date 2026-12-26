"""Lossless cross-generation vector index migrator for Synapse-Core v2.1.2 (Task 6.3).

Implements ``DEVELOPMENT_ROADMAP.md`` Task 6.3 and ``docs/ARCHITECTURE_v2.1.md``
(§1.1 D-4, §1.3, §4.1, §4.2):
- Coordinates existing ``HotSwappableEmbedder``, ``SqliteVecStore`` (physically isolated
  in disposable ``.synapse/vectors.db``), and ``AsyncEmbeddingWorker`` to perform one-click
  bidirectional cross-dimension vector re-indexing (e.g. 384d
  ``multilingual-e5-small-onnx-int8-v1`` <-> 1024d ``bge-m3-onnx-int8-v1``).
- Enforces the global lock order ``VaultFileLock (.synapse/vault.lock) -> SQLite BEGIN IMMEDIATE``
  ONLY for the fast generation-switch and queue-rebuild step, releasing ``vault.lock``
  immediately before draining micro-batch inference so vector inference NEVER holds
  ``vault.lock`` or SQLite write locks.
- Authoritative layer 100% lossless: never opens or mutates any authoritative file in
  ``core_self/``, ``capsules/``, ``vault_secrets/``, ``audit/``, ``review_inbox/``,
  ``vault.yaml``, or ``vault_keys.json``.
- Zero secret leakage: skips all ``vault_secret`` / ``locked_opaque`` stubs and verifies
  post-migration that zero secret IDs exist in ``vectors.db`` or ``embedding_jobs``.
- Mandatory ``CallerGuard`` enforcement: requires an unforgeable ``VerifiedCaller`` with
  full-vault ACL (``"*"``) and ``allow_write=True``.
- Zero heavy ML/vector top-level imports so CLI short commands stay zero-cold-load.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from synapse_core.config import SynapseConfig
from synapse_core.consolidation.embed_worker import AsyncEmbeddingWorker
from synapse_core.kernel.models import PrivacyLevel, SecretExposureError
from synapse_core.kernel.security import (
    CallerGuard,
    CallerPermissionError,
    VerifiedCaller,
)
from synapse_core.storage.embedder import (
    MODEL_SPECS,
    EmbeddingModelSpec,
    EmbeddingProvider,
    HashEmbeddingProvider,
    HotSwappableEmbedder,
    ModelProfile,
    OnnxEmbeddingProvider,
    SqliteVecStore,
)
from synapse_core.storage.locks import VaultLockManager
from synapse_core.storage.sqlite_store import SqliteDerivedStore


class ModelMigrationError(RuntimeError):
    """Raised when vector model migration inputs, wiring, or post-conditions fail."""


@dataclass(frozen=True, slots=True)
class ModelMigrationReport:
    """Structured accounting report for one cross-generation vector migration run."""

    previous_model_gen_id: str | None
    previous_dimension: int | None
    new_model_gen_id: str
    new_dimension: int
    enqueued_count: int
    reembedded_count: int
    skipped_secret_count: int
    failed_count: int
    active_vector_count: int
    drained: bool
    elapsed_ms: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "previous_model_gen_id": self.previous_model_gen_id,
            "previous_dimension": self.previous_dimension,
            "new_model_gen_id": self.new_model_gen_id,
            "new_dimension": self.new_dimension,
            "enqueued_count": self.enqueued_count,
            "reembedded_count": self.reembedded_count,
            "skipped_secret_count": self.skipped_secret_count,
            "failed_count": self.failed_count,
            "active_vector_count": self.active_vector_count,
            "drained": self.drained,
            "elapsed_ms": round(self.elapsed_ms, 3),
        }


def _validate_provider(provider: Any) -> tuple[str, int]:
    """Validate that ``provider`` conforms to the ``EmbeddingProvider`` contract."""
    gen_id = getattr(provider, "model_gen_id", None)
    dim = getattr(provider, "dimension", None)
    if not isinstance(gen_id, str) or not gen_id.strip():
        raise ModelMigrationError("Target embedding provider must declare a non-empty model_gen_id.")
    if not isinstance(dim, int) or isinstance(dim, bool) or not (1 <= dim <= 4096):
        raise ModelMigrationError(f"Target embedding provider has invalid dimension: {dim!r}")
    if not callable(getattr(provider, "embed_passages", None)) or not callable(
        getattr(provider, "embed_queries", None)
    ):
        raise ModelMigrationError(
            "Target embedding provider must implement callable embed_passages() and embed_queries()."
        )
    return gen_id.strip(), dim


def _fetch_secret_node_ids(sqlite: SqliteDerivedStore) -> set[str]:
    """Read-only lookup of all ``vault_secret`` / ``locked_opaque`` node IDs in ``index.db``."""
    if not sqlite.db_path.exists():
        return set()
    with sqlite.connect() as conn:
        rows = conn.execute(
            "SELECT id FROM memory_nodes WHERE privacy_level = ? OR effective_status = 'locked_opaque'",
            (PrivacyLevel.VAULT_SECRET.value,),
        ).fetchall()
    return {str(r["id"]) for r in rows}


def _verify_zero_secret_vectors(
    sqlite: SqliteDerivedStore,
    vec_store: SqliteVecStore,
    secret_ids: set[str],
) -> None:
    """Defense-in-depth check guaranteeing zero ``vault_secret`` rows in vector index or queue."""
    if not secret_ids:
        return
    embedded = vec_store.get_embedded_meta_map()
    leaked_vec = secret_ids.intersection(embedded.keys())
    if leaked_vec:
        raise SecretExposureError(
            f"Secret exposure invariant violated: {len(leaked_vec)} vault_secret node(s) found in vectors.db."
        )
    if not sqlite.db_path.exists():
        return
    secret_list = sorted(secret_ids)
    with sqlite.connect() as conn:
        for start in range(0, len(secret_list), 400):
            chunk = secret_list[start : start + 400]
            placeholders = ", ".join("?" for _ in chunk)
            row = conn.execute(
                f"SELECT COUNT(*) FROM embedding_jobs WHERE node_id IN ({placeholders})",
                chunk,
            ).fetchone()
            if row is not None and int(row[0]) > 0:
                raise SecretExposureError(
                    "Secret exposure invariant violated: vault_secret node(s) found in embedding_jobs."
                )


class VectorModelMigrator:
    """Atomic cross-generation vector index migrator protected by ``CallerGuard`` and ``vault.lock``."""

    def __init__(
        self,
        config: SynapseConfig,
        *,
        embedder: HotSwappableEmbedder,
        vec_store: SqliteVecStore | None = None,
        worker: AsyncEmbeddingWorker | None = None,
        caller_guard: CallerGuard | None = None,
        batch_size: int = 16,
        lock_timeout_sec: float = 10.0,
    ) -> None:
        if not isinstance(batch_size, int) or isinstance(batch_size, bool) or batch_size < 1:
            raise ValueError("batch_size must be an integer >= 1")
        if lock_timeout_sec <= 0.0:
            raise ValueError("lock_timeout_sec must be > 0")

        resolved_vec = (
            vec_store
            if vec_store is not None
            else (worker.vec_store if worker is not None else SqliteVecStore(config))
        )
        if worker is not None and (
            worker.embedder is not embedder or worker.vec_store is not resolved_vec
        ):
            raise ModelMigrationError(
                "Provided AsyncEmbeddingWorker must share the exact same embedder and vec_store."
            )

        self._config = config
        self._embedder = embedder
        self._vec_store = resolved_vec
        self._sqlite = SqliteDerivedStore(config)
        self._worker = (
            worker
            if worker is not None
            else AsyncEmbeddingWorker(
                config,
                embedder=embedder,
                vec_store=resolved_vec,
                batch_size=batch_size,
            )
        )
        self._lock = VaultLockManager(config, lock_timeout_sec=lock_timeout_sec)
        self._guard = caller_guard or CallerGuard()
        self._batch_size = batch_size

    @property
    def config(self) -> SynapseConfig:
        return self._config

    @property
    def embedder(self) -> HotSwappableEmbedder:
        return self._embedder

    @property
    def vec_store(self) -> SqliteVecStore:
        return self._vec_store

    @property
    def worker(self) -> AsyncEmbeddingWorker:
        return self._worker

    def _authorize_caller(self, caller: Any) -> VerifiedCaller:
        """Require an unforgeable ``VerifiedCaller`` with full-vault ``*`` ACL and ``allow_write``."""
        verified = self._guard.assert_verified_caller(caller)
        prof = verified.profile
        if not prof.allow_write:
            raise CallerPermissionError(
                f"Caller {prof.profile_id!r} is read-only (allow_write=False); "
                "cross-generation vector migration requires allow_write=True."
            )
        if "*" not in prof.allowed_capsules:
            raise CallerPermissionError(
                f"Caller {prof.profile_id!r} lacks full-vault ('*') capsule ACL "
                "required for cross-generation vector migration."
            )
        return verified

    def _switch_generation_under_lock(
        self,
        new_provider: EmbeddingProvider,
        *,
        new_model_gen_id: str,
        include_non_active: bool,
    ) -> int:
        """Serialize generation metadata switch and re-queue under ``vault.lock`` (zero inference)."""
        with self._lock.acquire():
            self._sqlite.initialize()
            with self._sqlite.connect() as conn:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    "DELETE FROM embedding_jobs WHERE model_gen_id = ? AND status IN ('done', 'failed')",
                    (new_model_gen_id,),
                )
                conn.commit()
            enqueued = self._worker.switch_model_and_requeue(new_provider)
            if include_non_active:
                enqueued += self._worker.enqueue_missing_nodes(
                    model_gen_id=new_model_gen_id,
                    include_non_active=True,
                )
            return enqueued

    def _drain_migration_queue(
        self,
        *,
        model_gen_id: str,
        timeout_sec: float,
    ) -> tuple[int, int, int, bool]:
        """Drain queued embedding jobs OUTSIDE ``vault.lock`` and SQLite write transactions."""
        bg_thread = getattr(self._worker, "_thread", None)
        if bg_thread is not None and bg_thread.is_alive():
            drained = self._worker.drain(timeout=timeout_sec)
            stats = self._worker.get_queue_stats(model_gen_id=model_gen_id)
            return stats["done"], 0, stats["failed"], drained

        self._worker.recover_stale_running_jobs(model_gen_id=model_gen_id)
        deadline = time.monotonic() + timeout_sec
        reembedded = 0
        batch_skipped_secret = 0
        batch_failed = 0

        while time.monotonic() < deadline:
            batch = self._worker.process_batch(batch_size=self._batch_size)
            reembedded += batch.succeeded
            batch_skipped_secret += batch.skipped_secret
            batch_failed += batch.failed
            if batch.claimed == 0:
                stats = self._worker.get_queue_stats(model_gen_id=model_gen_id)
                if stats["pending"] == 0 and stats["running"] == 0:
                    return (
                        reembedded,
                        batch_skipped_secret,
                        max(batch_failed, stats["failed"]),
                        True,
                    )
                time.sleep(0.01)

        final_stats = self._worker.get_queue_stats(model_gen_id=model_gen_id)
        drained = final_stats["pending"] == 0 and final_stats["running"] == 0
        return (
            reembedded,
            batch_skipped_secret,
            max(batch_failed, final_stats["failed"]),
            drained,
        )

    def migrate(
        self,
        new_provider: EmbeddingProvider,
        *,
        caller: VerifiedCaller,
        include_non_active: bool = False,
        drain_timeout_sec: float = 60.0,
    ) -> ModelMigrationReport:
        """Atomically switch ``model_gen_id`` and losslessly re-embed all eligible non-secret nodes."""
        self._authorize_caller(caller)
        new_gen_id, new_dim = _validate_provider(new_provider)
        if drain_timeout_sec <= 0.0:
            raise ValueError("drain_timeout_sec must be > 0")

        t0 = time.perf_counter()
        prev_meta = self._vec_store.get_active_model_meta()
        prev_gen = prev_meta.model_gen_id if prev_meta is not None else None
        prev_dim = prev_meta.dimension if prev_meta is not None else None

        enqueued = self._switch_generation_under_lock(
            new_provider,
            new_model_gen_id=new_gen_id,
            include_non_active=include_non_active,
        )
        reembedded, batch_skipped_secret, failed_count, drained = self._drain_migration_queue(
            model_gen_id=new_gen_id,
            timeout_sec=drain_timeout_sec,
        )

        active_meta = self._vec_store.get_active_model_meta()
        if (
            active_meta is None
            or active_meta.model_gen_id != new_gen_id
            or active_meta.dimension != new_dim
        ):
            raise ModelMigrationError(
                f"Post-migration vector_index_meta mismatch: expected ({new_gen_id!r}, {new_dim}), "
                f"observed {active_meta!r}."
            )

        secret_ids = _fetch_secret_node_ids(self._sqlite)
        _verify_zero_secret_vectors(self._sqlite, self._vec_store, secret_ids)
        active_vector_count = self._vec_store.count_vectors()
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        return ModelMigrationReport(
            previous_model_gen_id=prev_gen,
            previous_dimension=prev_dim,
            new_model_gen_id=new_gen_id,
            new_dimension=new_dim,
            enqueued_count=enqueued,
            reembedded_count=reembedded,
            skipped_secret_count=max(len(secret_ids), batch_skipped_secret),
            failed_count=failed_count,
            active_vector_count=active_vector_count,
            drained=drained,
            elapsed_ms=elapsed_ms,
        )

    def migrate_to_profile(
        self,
        profile: ModelProfile,
        *,
        caller: VerifiedCaller,
        model_dir: Path | None = None,
        use_hash_provider: bool = False,
        include_non_active: bool = False,
        drain_timeout_sec: float = 60.0,
    ) -> ModelMigrationReport:
        """Convenience wrapper resolving a registered ``ModelProfile`` spec before migrating."""
        self._authorize_caller(caller)
        if not isinstance(profile, ModelProfile) or profile not in MODEL_SPECS:
            raise ModelMigrationError(f"Unsupported embedding model profile: {profile!r}")
        spec: EmbeddingModelSpec = MODEL_SPECS[profile]
        provider: EmbeddingProvider
        if use_hash_provider:
            provider = HashEmbeddingProvider(spec)
        else:
            if model_dir is None:
                raise ModelMigrationError(
                    "model_dir must be provided when migrating to an offline OnnxEmbeddingProvider."
                )
            provider = OnnxEmbeddingProvider(spec, model_dir=Path(model_dir))
        return self.migrate(
            provider,
            caller=caller,
            include_non_active=include_non_active,
            drain_timeout_sec=drain_timeout_sec,
        )


__all__ = [
    "ModelMigrationError",
    "ModelMigrationReport",
    "VectorModelMigrator",
]
