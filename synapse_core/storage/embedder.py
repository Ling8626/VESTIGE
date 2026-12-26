"""Pluggable offline ONNX multilingual embedding & native sqlite-vec vector store (Phase 4 / Task 4.1).

Implements ``docs/ARCHITECTURE_v2.1.md`` (§1.1, §1.3, §4.2, §4.3) and
``DEVELOPMENT_ROADMAP.md`` Task 4.1:
- Dual-model registry supporting hot-swap between quantized ``BGE-M3`` (~550MB, 1024-dim)
  and lightweight multilingual (~120MB, 384-dim) with explicit ``model_gen_id`` tracking;
  default model selection is finalized as ``bge-m3-onnx-int8-v1`` (with
  ``multilingual-e5-small-onnx-int8-v1`` retained as a low-memory hot-swap alternative; D-4).
- Strictly offline ``OnnxEmbeddingProvider`` using lazy imports (``onnxruntime``,
  ``tokenizers``, ``numpy``) so CLI short commands (``doctor``, ``rebuild-index``) NEVER
  cold-load ML or vector stacks.
- Native ``sqlite-vec`` (``vec0``) cosine KNN storage physically isolated inside
  disposable ``.synapse/vectors.db`` via ``apsw`` (avoiding same-process dual-SQLite-library
  WAL ``-shm`` hazards with stdlib ``sqlite3`` on ``.synapse/index.db``), remaining 100%
  interoperable with stdlib ``sqlite3`` tables, ``rebuild-index``, and ``Memory Doctor``.
- Hard P0 security boundary: ``vault_secret`` nodes are unconditionally rejected with
  ``SecretExposureError`` and can NEVER enter ``memory_vectors`` or ``memory_vectors_meta``.
"""

from __future__ import annotations

import hashlib
import math
import re
import threading
from collections.abc import Collection, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import StrEnum
from pathlib import Path
from typing import Any, Protocol

from synapse_core.config import SynapseConfig, VaultPathGuard
from synapse_core.kernel.models import PrivacyLevel, SecretExposureError
from synapse_core.storage.sqlite_store import SqliteDerivedStore

DEFAULT_EMBEDDING_MODEL_DECISION = "bge-m3-onnx-int8-v1"
_TOKEN_RE = re.compile(r"[A-Za-z0-9_]+|[\u4e00-\u9fff]+")


class EmbedderError(RuntimeError):
    """Base error for offline embedding and vector storage operations."""


class EmbeddingModelNotFoundError(EmbedderError):
    """Raised when local offline ONNX model or tokenizer files are missing."""


class VectorStoreError(EmbedderError):
    """Raised on vector schema, dimension mismatch, or sqlite-vec I/O failures."""


class ModelProfile(StrEnum):
    """Supported offline multilingual embedding model profiles for D-4 hot-swap."""

    BGE_M3_QUANTIZED = "bge_m3_int8"
    LIGHTWEIGHT_MULTILINGUAL = "multilingual_light"


@dataclass(frozen=True, slots=True)
class EmbeddingModelSpec:
    """Immutable metadata contract for a local offline ONNX embedding model generation."""

    profile: ModelProfile
    model_gen_id: str
    dimension: int
    max_length: int
    approx_size_mb: int
    model_filename: str = "model_quantized.onnx"
    tokenizer_filename: str = "tokenizer.json"
    pooling: str = "cls"  # "cls" | "mean"
    normalize: bool = True
    query_prefix: str = ""
    passage_prefix: str = ""


MODEL_SPECS: dict[ModelProfile, EmbeddingModelSpec] = {
    ModelProfile.BGE_M3_QUANTIZED: EmbeddingModelSpec(
        profile=ModelProfile.BGE_M3_QUANTIZED,
        model_gen_id="bge-m3-onnx-int8-v1",
        dimension=1024,
        max_length=512,
        approx_size_mb=550,
        pooling="cls",
        normalize=True,
    ),
    ModelProfile.LIGHTWEIGHT_MULTILINGUAL: EmbeddingModelSpec(
        profile=ModelProfile.LIGHTWEIGHT_MULTILINGUAL,
        model_gen_id="multilingual-e5-small-onnx-int8-v1",
        dimension=384,
        max_length=512,
        approx_size_mb=120,
        pooling="mean",
        normalize=True,
        query_prefix="query: ",
        passage_prefix="passage: ",
    ),
}


@dataclass(frozen=True, slots=True)
class VectorIndexMeta:
    """Active vector generation metadata persisted in ``vector_index_meta``."""

    model_gen_id: str
    dimension: int
    updated_at: str


@dataclass(frozen=True, slots=True)
class VectorSearchHit:
    """Single cosine KNN hit with clamped score ``s_vec = max(0, cos(q, d))`` in ``[0, 1]``."""

    node_id: str
    distance: float
    score: float


class EmbeddingProvider(Protocol):
    """Pluggable offline embedding provider contract."""

    @property
    def spec(self) -> EmbeddingModelSpec: ...
    @property
    def model_gen_id(self) -> str: ...
    @property
    def dimension(self) -> int: ...
    def embed_passages(self, texts: Sequence[str]) -> list[list[float]]: ...
    def embed_queries(self, texts: Sequence[str]) -> list[list[float]]: ...
    def close(self) -> None: ...


def _utc_now_z() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _l2_normalize_list(vec: Sequence[float]) -> list[float]:
    norm = math.sqrt(sum(v * v for v in vec))
    if norm <= 1e-12:
        return [0.0 for _ in vec]
    inv = 1.0 / norm
    return [float(v * inv) for v in vec]


def _extract_multilingual_features(text: str) -> list[str]:
    """Extract deterministic multilingual lexical/subword features for hash projection."""
    feats: list[str] = []
    for match in _TOKEN_RE.finditer(text.lower()):
        tok = match.group(0)
        if "\u4e00" <= tok[0] <= "\u9fff":
            if len(tok) == 1:
                feats.append(f"c1:{tok}")
            else:
                for i in range(len(tok) - 1):
                    feats.append(f"c2:{tok[i : i + 2]}")
                for ch in tok:
                    feats.append(f"c1:{ch}")
        else:
            feats.append(f"w:{tok}")
            if len(tok) >= 3:
                for i in range(len(tok) - 2):
                    feats.append(f"g3:{tok[i : i + 3]}")
    return feats or ["empty"]


class HashEmbeddingProvider:
    """Deterministic zero-weight multilingual embedding provider for offline unit tests."""

    def __init__(self, spec: EmbeddingModelSpec) -> None:
        self._spec = spec

    @property
    def spec(self) -> EmbeddingModelSpec:
        return self._spec

    @property
    def model_gen_id(self) -> str:
        return self._spec.model_gen_id

    @property
    def dimension(self) -> int:
        return self._spec.dimension

    def _embed_batch(self, texts: Sequence[str], prefix: str) -> list[list[float]]:
        dim = self._spec.dimension
        salt = self._spec.model_gen_id.encode("utf-8")
        out: list[list[float]] = []
        for text in texts:
            vec = [0.0] * dim
            for feat in _extract_multilingual_features(f"{prefix}{text}"):
                digest = hashlib.blake2b(feat.encode("utf-8"), key=salt[:16], digest_size=8).digest()
                bucket = int.from_bytes(digest[:4], "little") % dim
                sign = 1.0 if (digest[4] & 1) == 0 else -1.0
                vec[bucket] += sign
            out.append(_l2_normalize_list(vec) if self._spec.normalize else vec)
        return out

    def embed_passages(self, texts: Sequence[str]) -> list[list[float]]:
        return self._embed_batch(texts, self._spec.passage_prefix)

    def embed_queries(self, texts: Sequence[str]) -> list[list[float]]:
        return self._embed_batch(texts, self._spec.query_prefix)

    def close(self) -> None:
        return None


class OnnxEmbeddingProvider:
    """Strictly offline lazy-loading ONNX Runtime + HF Tokenizers embedding provider."""

    def __init__(
        self,
        spec: EmbeddingModelSpec,
        *,
        model_dir: Path,
        providers: Sequence[str] = ("CPUExecutionProvider",),
    ) -> None:
        self._spec = spec
        self._model_dir = Path(model_dir)
        self._providers = tuple(providers)
        self._lock = threading.Lock()
        self._session: Any = None
        self._tokenizer: Any = None
        self._input_names: frozenset[str] = frozenset()

    @property
    def spec(self) -> EmbeddingModelSpec:
        return self._spec

    @property
    def model_gen_id(self) -> str:
        return self._spec.model_gen_id

    @property
    def dimension(self) -> int:
        return self._spec.dimension

    @property
    def is_loaded(self) -> bool:
        return self._session is not None and self._tokenizer is not None

    def load(self) -> None:
        """Lazily load local ONNX session and tokenizer strictly from disk (zero network)."""
        with self._lock:
            if self.is_loaded:
                return
            model_path = self._model_dir / self._spec.model_filename
            tok_path = self._model_dir / self._spec.tokenizer_filename
            if model_path.is_symlink() or not model_path.is_file():
                raise EmbeddingModelNotFoundError(
                    f"Offline ONNX model file missing or unsafe: {model_path}"
                )
            if tok_path.is_symlink() or not tok_path.is_file():
                raise EmbeddingModelNotFoundError(
                    f"Offline tokenizer file missing or unsafe: {tok_path}"
                )

            import onnxruntime as ort
            from tokenizers import Tokenizer

            tok = Tokenizer.from_file(str(tok_path))
            tok.enable_truncation(max_length=self._spec.max_length)
            pad_id = tok.token_to_id("[PAD]")
            if pad_id is None:
                pad_id = tok.token_to_id("<pad>") or 0
            tok.enable_padding(pad_id=pad_id)

            sess = ort.InferenceSession(str(model_path), providers=list(self._providers))
            self._input_names = frozenset(inp.name for inp in sess.get_inputs())
            self._tokenizer = tok
            self._session = sess

    def _run_batch(self, texts: Sequence[str], prefix: str) -> list[list[float]]:
        if not texts:
            return []
        self.load()
        import numpy as np

        prefixed = [f"{prefix}{t}" for t in texts]
        encodings = self._tokenizer.encode_batch(prefixed)
        input_ids = np.asarray([enc.ids for enc in encodings], dtype=np.int64)
        attention_mask = np.asarray([enc.attention_mask for enc in encodings], dtype=np.int64)

        feeds: dict[str, Any] = {}
        if "input_ids" in self._input_names:
            feeds["input_ids"] = input_ids
        if "attention_mask" in self._input_names:
            feeds["attention_mask"] = attention_mask
        if "token_type_ids" in self._input_names:
            feeds["token_type_ids"] = np.asarray([enc.type_ids for enc in encodings], dtype=np.int64)

        raw_out = self._session.run(None, feeds)[0]
        arr = np.asarray(raw_out, dtype=np.float32)
        if arr.ndim == 3:
            if self._spec.pooling == "cls":
                pooled = arr[:, 0, :]
            else:
                mask = attention_mask[:, :, None].astype(np.float32)
                denom = np.clip(mask.sum(axis=1), 1e-9, None)
                pooled = (arr * mask).sum(axis=1) / denom
        elif arr.ndim == 2:
            pooled = arr
        else:
            raise EmbedderError(f"Unexpected ONNX output tensor rank: {arr.ndim}")

        if pooled.shape[1] != self._spec.dimension:
            raise EmbedderError(
                f"ONNX output dim {pooled.shape[1]} != spec dimension {self._spec.dimension}"
            )
        if self._spec.normalize:
            norms = np.linalg.norm(pooled, axis=1, keepdims=True)
            pooled = pooled / np.clip(norms, 1e-12, None)
        return [[float(x) for x in row] for row in pooled]

    def embed_passages(self, texts: Sequence[str]) -> list[list[float]]:
        return self._run_batch(texts, self._spec.passage_prefix)

    def embed_queries(self, texts: Sequence[str]) -> list[list[float]]:
        return self._run_batch(texts, self._spec.query_prefix)

    def close(self) -> None:
        with self._lock:
            self._session = None
            self._tokenizer = None
            self._input_names = frozenset()


class HotSwappableEmbedder:
    """Thread-safe hot-swappable wrapper around the active ``EmbeddingProvider``."""

    def __init__(self, provider: EmbeddingProvider) -> None:
        self._lock = threading.RLock()
        self._provider = provider

    @property
    def spec(self) -> EmbeddingModelSpec:
        with self._lock:
            return self._provider.spec

    @property
    def model_gen_id(self) -> str:
        with self._lock:
            return self._provider.model_gen_id

    @property
    def dimension(self) -> int:
        with self._lock:
            return self._provider.dimension

    def swap_provider(self, new_provider: EmbeddingProvider) -> EmbeddingModelSpec:
        with self._lock:
            old = self._provider
            self._provider = new_provider
            if old is not new_provider:
                old.close()
            return new_provider.spec

    def embed_passages(self, texts: Sequence[str]) -> list[list[float]]:
        with self._lock:
            return self._provider.embed_passages(texts)

    def embed_queries(self, texts: Sequence[str]) -> list[list[float]]:
        with self._lock:
            return self._provider.embed_queries(texts)

    def close(self) -> None:
        with self._lock:
            self._provider.close()


class SqliteVecStore:
    """Native ``sqlite-vec`` (``vec0``) cosine vector store isolated in ``.synapse/vectors.db``.

    Physical isolation from ``.synapse/index.db`` prevents same-process dual-SQLite-library
    (stdlib ``sqlite3`` vs ``apsw``) POSIX lock / WAL ``-shm`` SIGBUS hazards.
    """

    def __init__(self, config: SynapseConfig) -> None:
        self._config = config
        self._sqlite = SqliteDerivedStore(config)
        self._db_path = VaultPathGuard.assert_safe_write_path(
            config.vault_root, config.derived_dir / "vectors.db"
        )

    @property
    def db_path(self) -> Path:
        return self._db_path

    @property
    def backend_name(self) -> str:
        return "sqlite-vec"

    def _connect(self) -> tuple[Any, Any]:
        import apsw
        import sqlite_vec

        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = apsw.Connection(str(self._db_path))
        conn.setbusytimeout(5000)
        conn.enable_load_extension(True)
        try:
            conn.load_extension(sqlite_vec.loadable_path())
        finally:
            conn.enable_load_extension(False)
        conn.execute("PRAGMA journal_mode = WAL")
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA secure_delete = ON")
        return conn, sqlite_vec

    @staticmethod
    def _validate_dimension(dimension: int) -> int:
        if not isinstance(dimension, int) or isinstance(dimension, bool) or not (1 <= dimension <= 4096):
            raise VectorStoreError(f"Invalid embedding dimension: {dimension!r}")
        return dimension

    def ensure_schema(self, *, model_gen_id: str, dimension: int) -> None:
        """Create ``vector_index_meta``, ``memory_vectors_meta``, and native ``vec0`` table."""
        dim = self._validate_dimension(dimension)
        conn, _sv = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS vector_index_meta (
                    singleton_id INTEGER PRIMARY KEY CHECK (singleton_id = 1),
                    active_model_gen_id TEXT NOT NULL,
                    embedding_dim INTEGER NOT NULL CHECK (embedding_dim > 0),
                    updated_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS memory_vectors_meta (
                    node_id TEXT PRIMARY KEY,
                    model_gen_id TEXT NOT NULL,
                    content_sha256 TEXT NOT NULL,
                    embedded_at TEXT NOT NULL
                )
                """
            )
            row = conn.execute(
                "SELECT active_model_gen_id, embedding_dim FROM vector_index_meta WHERE singleton_id = 1"
            ).fetchone()
            if row is None:
                conn.execute(
                    "INSERT INTO vector_index_meta (singleton_id, active_model_gen_id, embedding_dim, updated_at) "
                    "VALUES (1, ?, ?, ?)",
                    (model_gen_id, dim, _utc_now_z()),
                )
                conn.execute(
                    f"CREATE VIRTUAL TABLE IF NOT EXISTS memory_vectors "
                    f"USING vec0(node_id TEXT PRIMARY KEY, embedding float[{dim}] distance_metric=cosine)"
                )
            else:
                existing_dim = int(row[1])
                conn.execute(
                    f"CREATE VIRTUAL TABLE IF NOT EXISTS memory_vectors "
                    f"USING vec0(node_id TEXT PRIMARY KEY, embedding float[{existing_dim}] distance_metric=cosine)"
                )
            conn.execute("COMMIT")
        except Exception:
            if not conn.get_autocommit():
                conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    def get_active_model_meta(self) -> VectorIndexMeta | None:
        if not self._db_path.exists():
            return None
        conn, _sv = self._connect()
        try:
            exists = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'vector_index_meta'"
            ).fetchone()
            if exists is None:
                return None
            row = conn.execute(
                "SELECT active_model_gen_id, embedding_dim, updated_at FROM vector_index_meta WHERE singleton_id = 1"
            ).fetchone()
            if row is None:
                return None
            return VectorIndexMeta(model_gen_id=str(row[0]), dimension=int(row[1]), updated_at=str(row[2]))
        finally:
            conn.close()

    def switch_model_generation(self, *, new_model_gen_id: str, new_dimension: int) -> None:
        """Atomically rebuild ``memory_vectors`` virtual table for a new ``model_gen_id`` & dim."""
        dim = self._validate_dimension(new_dimension)
        conn, _sv = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS vector_index_meta (
                    singleton_id INTEGER PRIMARY KEY CHECK (singleton_id = 1),
                    active_model_gen_id TEXT NOT NULL,
                    embedding_dim INTEGER NOT NULL CHECK (embedding_dim > 0),
                    updated_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS memory_vectors_meta (
                    node_id TEXT PRIMARY KEY,
                    model_gen_id TEXT NOT NULL,
                    content_sha256 TEXT NOT NULL,
                    embedded_at TEXT NOT NULL
                )
                """
            )
            conn.execute("DROP TABLE IF EXISTS memory_vectors")
            conn.execute("DELETE FROM memory_vectors_meta")
            conn.execute(
                f"CREATE VIRTUAL TABLE memory_vectors "
                f"USING vec0(node_id TEXT PRIMARY KEY, embedding float[{dim}] distance_metric=cosine)"
            )
            conn.execute(
                """
                INSERT INTO vector_index_meta (singleton_id, active_model_gen_id, embedding_dim, updated_at)
                VALUES (1, ?, ?, ?)
                ON CONFLICT(singleton_id) DO UPDATE SET
                    active_model_gen_id = excluded.active_model_gen_id,
                    embedding_dim = excluded.embedding_dim,
                    updated_at = excluded.updated_at
                """,
                (new_model_gen_id, dim, _utc_now_z()),
            )
            conn.execute("COMMIT")
        except Exception:
            if not conn.get_autocommit():
                conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    def _assert_index_node_eligible(self, node_id: str) -> None:
        """Read-only check on ``index.db`` via stdlib ``sqlite3`` (never opens ``index.db`` via ``apsw``)."""
        if not self._sqlite.db_path.exists():
            raise VectorStoreError("Derived index.db does not exist; cannot verify node before vector upsert.")
        with self._sqlite.connect() as sconn:
            node_row = sconn.execute(
                "SELECT privacy_level, effective_status FROM memory_nodes WHERE id = ?",
                (node_id,),
            ).fetchone()
        if node_row is None:
            raise VectorStoreError(f"Refusing to upsert vector for unknown node {node_id!r}.")
        if (
            str(node_row["privacy_level"]) == PrivacyLevel.VAULT_SECRET.value
            or str(node_row["effective_status"]) == "locked_opaque"
        ):
            raise SecretExposureError(
                f"Refusing to vectorize vault_secret / locked_opaque node {node_id!r}."
            )

    def _filter_non_secret_existing_ids(self, node_ids: Sequence[str]) -> set[str]:
        """Batch-verify candidate node IDs exist in ``index.db`` and are not ``vault_secret``."""
        if not node_ids or not self._sqlite.db_path.exists():
            return set()
        unique_ids = list(dict.fromkeys(node_ids))
        valid: set[str] = set()
        with self._sqlite.connect() as sconn:
            for start in range(0, len(unique_ids), 400):
                chunk = unique_ids[start : start + 400]
                placeholders = ", ".join("?" for _ in chunk)
                rows = sconn.execute(
                    f"SELECT id FROM memory_nodes WHERE id IN ({placeholders}) "
                    "AND privacy_level != 'vault_secret' AND effective_status != 'locked_opaque'",
                    chunk,
                ).fetchall()
                valid.update(str(r["id"]) for r in rows)
        return valid

    def get_embedded_meta_map(self) -> dict[str, tuple[str, str]]:
        """Return read-only ``{node_id: (model_gen_id, content_sha256)}`` from ``vectors.db``."""
        if not self._db_path.exists():
            return {}
        conn, _sv = self._connect()
        try:
            exists = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'memory_vectors_meta'"
            ).fetchone()
            if exists is None:
                return {}
            return {
                str(nid): (str(gen), str(sha))
                for nid, gen, sha in conn.execute(
                    "SELECT node_id, model_gen_id, content_sha256 FROM memory_vectors_meta"
                )
            }
        finally:
            conn.close()

    def upsert_vector(
        self,
        node_id: str,
        vector: Sequence[float],
        *,
        model_gen_id: str,
        content_sha256: str,
        privacy_level: PrivacyLevel | str = PrivacyLevel.PERSONAL,
    ) -> None:
        """Persist one non-secret vector into ``vec0``; unconditionally blocks ``vault_secret``."""
        if privacy_level == PrivacyLevel.VAULT_SECRET or str(privacy_level) == PrivacyLevel.VAULT_SECRET.value:
            raise SecretExposureError("Refusing to store vector embedding for vault_secret node.")
        if not vector or not all(math.isfinite(float(x)) for x in vector):
            raise VectorStoreError("Embedding vector must be non-empty and finite.")

        self._assert_index_node_eligible(node_id)

        conn, sv = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            meta_row = conn.execute(
                "SELECT active_model_gen_id, embedding_dim FROM vector_index_meta WHERE singleton_id = 1"
            ).fetchone()
            if meta_row is None:
                raise VectorStoreError("vector_index_meta not initialized; call ensure_schema() first.")
            active_gen, active_dim = str(meta_row[0]), int(meta_row[1])
            if model_gen_id != active_gen:
                raise VectorStoreError(
                    f"Stale model_gen_id {model_gen_id!r} != active {active_gen!r}; re-queue required."
                )
            if len(vector) != active_dim:
                raise VectorStoreError(f"Vector dim {len(vector)} != active dim {active_dim}.")

            blob = sv.serialize_float32([float(x) for x in vector])
            conn.execute("DELETE FROM memory_vectors WHERE node_id = ?", (node_id,))
            conn.execute(
                "INSERT INTO memory_vectors (node_id, embedding) VALUES (?, ?)",
                (node_id, blob),
            )
            conn.execute(
                """
                INSERT INTO memory_vectors_meta (node_id, model_gen_id, content_sha256, embedded_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(node_id) DO UPDATE SET
                    model_gen_id = excluded.model_gen_id,
                    content_sha256 = excluded.content_sha256,
                    embedded_at = excluded.embedded_at
                """,
                (node_id, model_gen_id, content_sha256, _utc_now_z()),
            )
            conn.execute("COMMIT")
        except Exception:
            if not conn.get_autocommit():
                conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    def delete_vector(self, node_id: str) -> None:
        if not self._db_path.exists():
            return
        conn, _sv = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            exists = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'memory_vectors'"
            ).fetchone()
            if exists is not None:
                conn.execute("DELETE FROM memory_vectors WHERE node_id = ?", (node_id,))
                conn.execute("DELETE FROM memory_vectors_meta WHERE node_id = ?", (node_id,))
            conn.execute("COMMIT")
        except Exception:
            if not conn.get_autocommit():
                conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    def has_vector(self, node_id: str) -> bool:
        if not self._db_path.exists():
            return False
        conn, _sv = self._connect()
        try:
            exists = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'memory_vectors_meta'"
            ).fetchone()
            if exists is None:
                return False
            row = conn.execute(
                "SELECT 1 FROM memory_vectors_meta WHERE node_id = ?", (node_id,)
            ).fetchone()
            return row is not None
        finally:
            conn.close()

    def count_vectors(self) -> int:
        if not self._db_path.exists():
            return 0
        conn, _sv = self._connect()
        try:
            exists = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'memory_vectors'"
            ).fetchone()
            if exists is None:
                return 0
            row = conn.execute("SELECT COUNT(*) FROM memory_vectors").fetchone()
            return int(row[0]) if row is not None else 0
        finally:
            conn.close()

    def search_knn(
        self,
        query_vector: Sequence[float],
        *,
        limit: int = 10,
        model_gen_id: str | None = None,
        candidate_node_ids: Collection[str] | None = None,
    ) -> list[VectorSearchHit]:
        """Run native ``sqlite-vec`` cosine KNN and return clamped ``s_vec`` hits in ``[0, 1]``."""
        if limit <= 0 or not self._db_path.exists():
            return []
        meta = self.get_active_model_meta()
        if meta is None:
            return []
        if model_gen_id is not None and model_gen_id != meta.model_gen_id:
            return []
        if len(query_vector) != meta.dimension:
            raise VectorStoreError(f"Query vector dim {len(query_vector)} != active dim {meta.dimension}.")

        cand_set = set(candidate_node_ids) if candidate_node_ids is not None else None
        if cand_set is not None and not cand_set:
            return []

        conn, sv = self._connect()
        try:
            total = int(conn.execute("SELECT COUNT(*) FROM memory_vectors").fetchone()[0])
            if total == 0:
                return []
            fetch_k = total if cand_set is not None else min(total, max(limit * 2, limit))
            q_blob = sv.serialize_float32([float(x) for x in query_vector])
            raw_rows = list(
                conn.execute(
                    "SELECT node_id, distance FROM memory_vectors WHERE embedding MATCH ? AND k = ? ORDER BY distance ASC",
                    (q_blob, fetch_k),
                )
            )
        finally:
            conn.close()

        filtered_rows = [
            (str(nid_raw), float(dist_raw))
            for nid_raw, dist_raw in raw_rows
            if cand_set is None or str(nid_raw) in cand_set
        ]
        valid_ids = self._filter_non_secret_existing_ids([nid for nid, _dist in filtered_rows])
        hits: list[VectorSearchHit] = []
        for nid, dist in filtered_rows:
            if nid not in valid_ids:
                continue
            score = max(0.0, min(1.0, 1.0 - dist))
            hits.append(VectorSearchHit(node_id=nid, distance=dist, score=score))
            if len(hits) >= limit:
                break
        hits.sort(key=lambda h: (-h.score, h.node_id))
        return hits


__all__ = [
    "DEFAULT_EMBEDDING_MODEL_DECISION",
    "MODEL_SPECS",
    "EmbedderError",
    "EmbeddingModelNotFoundError",
    "EmbeddingModelSpec",
    "EmbeddingProvider",
    "HashEmbeddingProvider",
    "HotSwappableEmbedder",
    "ModelProfile",
    "OnnxEmbeddingProvider",
    "SqliteVecStore",
    "VectorIndexMeta",
    "VectorSearchHit",
    "VectorStoreError",
]
