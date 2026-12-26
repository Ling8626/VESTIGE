"""Unit tests for Phase 4 / Task 4.1 — Pluggable Offline ONNX Embedder, sqlite-vec, and Async Queue."""

from __future__ import annotations

import struct
import subprocess
import sys
import time
from collections.abc import Sequence
from pathlib import Path

import pytest

from synapse_core.config import SynapseConfig, VaultPathGuard
from synapse_core.consolidation.embed_worker import (
    AsyncEmbeddingWorker,
    BatchProcessReport,
)
from synapse_core.doctor.health_check import run_health_check
from synapse_core.doctor.rebuilder import rebuild_index
from synapse_core.kernel.models import (
    CapsuleMetadata,
    CapsuleStatus,
    InitialStatus,
    MemoryNode,
    PrivacyLevel,
    RigorProfile,
    SecretExposureError,
    SpaceScope,
    TrustTier,
    Zone,
    generate_ulid,
)
from synapse_core.storage.crypto import (
    InMemoryKeychainBackend,
    VaultKeyManager,
    encrypt_secret_node,
    verify_locked_secret_envelope,
    write_secret_envelope_file,
)
from synapse_core.storage.embedder import (
    DEFAULT_EMBEDDING_MODEL_DECISION,
    MODEL_SPECS,
    EmbeddingModelNotFoundError,
    EmbeddingModelSpec,
    HashEmbeddingProvider,
    HotSwappableEmbedder,
    ModelProfile,
    OnnxEmbeddingProvider,
    SqliteVecStore,
)
from synapse_core.storage.transactional_store import TransactionalStore


def _make_vault(tmp_path: Path, name: str = "vec_vault") -> tuple[SynapseConfig, TransactionalStore]:
    vault_root = tmp_path / name
    VaultPathGuard.assert_not_formal_vault(vault_root)
    VaultPathGuard.initialize_vault_skeleton(vault_root)
    cfg = SynapseConfig(vault_root=vault_root, code_root=tmp_path / f"code_{name}")
    store = TransactionalStore.open(config=cfg)
    store.save_capsule(
        CapsuleMetadata(
            capsule_id="cap_vec",
            rigor_profile=RigorProfile.BALANCED,
            capsule_status=CapsuleStatus.ACTIVE,
            created_at="2026-12-15T00:00:00Z",
        )
    )
    return cfg, store


def _make_node(
    title: str,
    content: str,
    *,
    privacy_level: PrivacyLevel = PrivacyLevel.PERSONAL,
    initial_status: InitialStatus = InitialStatus.ACTIVE,
) -> MemoryNode:
    return MemoryNode(
        id=generate_ulid(),
        capsule_id="cap_vec",
        zone=Zone.FACTUAL,
        scope=SpaceScope.CAPSULE,
        title=title,
        content=content,
        initial_status=initial_status,
        trust_tier=TrustTier.OBSERVED,
        created_at="2026-12-15T00:01:00Z",
        privacy_level=privacy_level,
    )


def _write_synthetic_onnx_model(model_dir: Path, dim: int = 8) -> tuple[Path, Path]:
    """Create a real minimal ONNX opset-13 model + real HF tokenizers JSON for offline ORT tests."""
    from tokenizers import Tokenizer
    from tokenizers.models import WordLevel
    from tokenizers.pre_tokenizers import Whitespace

    model_dir.mkdir(parents=True, exist_ok=True)
    vocab = {
        "[PAD]": 0,
        "[UNK]": 1,
        "ddp": 2,
        "shipping": 3,
        "battery": 4,
        "carbon": 5,
        "frame": 6,
        "query:": 7,
        "passage:": 8,
    }
    tok = Tokenizer(WordLevel(vocab=vocab, unk_token="[UNK]"))
    tok.pre_tokenizer = Whitespace()
    tok_path = model_dir / "tokenizer.json"
    tok.save(str(tok_path))

    def _varint(n: int) -> bytes:
        out = bytearray()
        while n > 0x7F:
            out.append((n & 0x7F) | 0x80)
            n >>= 7
        out.append(n)
        return bytes(out)

    def _tag(field: int, wire: int) -> bytes:
        return _varint((field << 3) | wire)

    def _bytes(field: int, b: bytes) -> bytes:
        return _tag(field, 2) + _varint(len(b)) + b

    def _int(field: int, v: int) -> bytes:
        return _tag(field, 0) + _varint(v)

    def _str(field: int, s: str) -> bytes:
        return _bytes(field, s.encode("utf-8"))

    def _tensor_type(elem_type: int, dims: list[int | str]) -> bytes:
        shape = b"".join(_bytes(1, _int(1, d) if isinstance(d, int) else _str(2, d)) for d in dims)
        return _bytes(1, _int(1, elem_type) + _bytes(2, shape))

    def _value_info(name: str, elem_type: int, dims: list[int | str]) -> bytes:
        return _str(1, name) + _bytes(2, _tensor_type(elem_type, dims))

    weights = struct.pack(f"<{dim}f", *[float(i + 1) / float(dim) for i in range(dim)])
    w_tensor = _int(1, 1) + _int(1, dim) + _int(2, 1) + _str(8, "W") + _bytes(9, weights)
    axes_tensor = _int(1, 1) + _int(2, 7) + _str(8, "AXES") + _bytes(9, struct.pack("<q", 2))
    attr_to = _str(1, "to") + _int(3, 1) + _int(20, 2)

    n_cast = _str(1, "input_ids") + _str(2, "f_ids") + _str(4, "Cast") + _bytes(5, attr_to)
    n_unsq = _str(1, "f_ids") + _str(1, "AXES") + _str(2, "u_ids") + _str(4, "Unsqueeze")
    n_mm = _str(1, "u_ids") + _str(1, "W") + _str(2, "last_hidden_state") + _str(4, "MatMul")
    n_id = _str(1, "attention_mask") + _str(2, "mask_out") + _str(4, "Identity")

    graph = (
        _bytes(1, n_cast)
        + _bytes(1, n_unsq)
        + _bytes(1, n_mm)
        + _bytes(1, n_id)
        + _str(2, "synapse_test_onnx_embedder")
        + _bytes(5, w_tensor)
        + _bytes(5, axes_tensor)
        + _bytes(11, _value_info("input_ids", 7, ["batch", "seq"]))
        + _bytes(11, _value_info("attention_mask", 7, ["batch", "seq"]))
        + _bytes(12, _value_info("last_hidden_state", 1, ["batch", "seq", dim]))
    )
    model_bytes = _int(1, 7) + _bytes(7, graph) + _bytes(8, _str(1, "") + _int(2, 13))
    onnx_path = model_dir / "model_quantized.onnx"
    onnx_path.write_bytes(model_bytes)
    return onnx_path, tok_path


class _SlowDelayProvider(HashEmbeddingProvider):
    """Test double simulating slow ONNX inference to verify non-blocking enqueue & micro-batching."""

    def __init__(self, spec: EmbeddingModelSpec, *, delay_sec: float = 0.08) -> None:
        super().__init__(spec)
        self.delay_sec = delay_sec
        self.batch_sizes: list[int] = []

    def embed_passages(self, texts: Sequence[str]) -> list[list[float]]:
        self.batch_sizes.append(len(texts))
        time.sleep(self.delay_sec)
        return super().embed_passages(texts)


class _FlakyProvider(HashEmbeddingProvider):
    """Test double failing the first ``fail_times`` calls to test retry/failure handling."""

    def __init__(self, spec: EmbeddingModelSpec, *, fail_times: int = 2) -> None:
        super().__init__(spec)
        self.fail_times = fail_times
        self.calls = 0

    def embed_passages(self, texts: Sequence[str]) -> list[list[float]]:
        self.calls += 1
        if self.calls <= self.fail_times:
            raise RuntimeError("Simulated ONNX runtime transient error with SECRET_DO_NOT_LEAK")
        return super().embed_passages(texts)


# ---------------------------------------------------------------------------
# 1. Dual-Model Registry & Real Offline ONNX Runtime Inference
# ---------------------------------------------------------------------------


def test_dual_model_registry_and_real_offline_onnx_provider_inference(tmp_path: Path) -> None:
    assert DEFAULT_EMBEDDING_MODEL_DECISION == "bge-m3-onnx-int8-v1"
    bge = MODEL_SPECS[ModelProfile.BGE_M3_QUANTIZED]
    light = MODEL_SPECS[ModelProfile.LIGHTWEIGHT_MULTILINGUAL]
    assert bge.dimension == 1024 and bge.approx_size_mb >= 500
    assert light.dimension == 384 and light.approx_size_mb <= 150
    assert bge.model_gen_id != light.model_gen_id

    # Strictly offline: missing model files raise EmbeddingModelNotFoundError (zero network download)
    missing_provider = OnnxEmbeddingProvider(bge, model_dir=tmp_path / "missing_models")
    with pytest.raises(EmbeddingModelNotFoundError):
        missing_provider.embed_passages(["hello"])

    # Real offline ONNX Runtime + real HF tokenizers execution on synthetic 8-dim model
    test_spec = EmbeddingModelSpec(
        profile=ModelProfile.LIGHTWEIGHT_MULTILINGUAL,
        model_gen_id="test-onnx-8d-v1",
        dimension=8,
        max_length=32,
        approx_size_mb=1,
        model_filename="model_quantized.onnx",
        tokenizer_filename="tokenizer.json",
        pooling="mean",
        normalize=True,
        query_prefix="query: ",
        passage_prefix="passage: ",
    )
    model_dir = tmp_path / "local_onnx" / test_spec.model_gen_id
    _write_synthetic_onnx_model(model_dir, dim=8)

    provider = OnnxEmbeddingProvider(test_spec, model_dir=model_dir)
    assert provider.is_loaded is False  # Lazy load guaranteed!
    vecs = provider.embed_passages(["ddp shipping battery", "carbon frame"])
    q_vecs = provider.embed_queries(["ddp shipping"])
    assert provider.is_loaded is True
    assert len(vecs) == 2 and len(vecs[0]) == 8 and len(q_vecs[0]) == 8
    norm = sum(x * x for x in vecs[0]) ** 0.5
    assert abs(norm - 1.0) < 1e-4
    provider.close()
    assert provider.is_loaded is False


# ---------------------------------------------------------------------------
# 2. Native sqlite-vec (vec0) Storage & Hard vault_secret Blocking
# ---------------------------------------------------------------------------


def test_sqlite_vec_store_native_vec0_and_hard_vault_secret_blocking(tmp_path: Path) -> None:
    cfg, store = _make_vault(tmp_path, "vec0_store")
    spec = MODEL_SPECS[ModelProfile.LIGHTWEIGHT_MULTILINGUAL]
    embedder = HashEmbeddingProvider(spec)

    n1 = _make_node("DDP Shipping Terms", "Standard European DDP shipping policy for carbon frames.")
    n2 = _make_node("Coffee Grinder Maintenance", "Clean ceramic burrs every two weeks.")
    store.save_node(n1)
    store.save_node(n2)

    # Also persist 1 locked vault_secret stub in memory_nodes
    km = VaultKeyManager(cfg, keychain=InMemoryKeychainBackend())
    km.initialize_vault_keys()
    sess = km.unlock_with_keychain()
    sec_node = _make_node(
        "Classified Tax Pin",
        "SECRET_TAX_PIN_998877",
        privacy_level=PrivacyLevel.VAULT_SECRET,
    )
    env = encrypt_secret_node(sec_node, sess)
    write_secret_envelope_file(cfg, env)
    stub = verify_locked_secret_envelope(env.raw_bytes, f"vault_secrets/{sec_node.id}.md")
    store.repository.sqlite.upsert_secret_stub(stub)

    vec_store = SqliteVecStore(cfg)
    vec_store.ensure_schema(model_gen_id=spec.model_gen_id, dimension=spec.dimension)
    assert vec_store.backend_name == "sqlite-vec"

    p_vecs = embedder.embed_passages([f"{n1.title}\n{n1.content}", f"{n2.title}\n{n2.content}"])
    vec_store.upsert_vector(
        n1.id, p_vecs[0], model_gen_id=spec.model_gen_id, content_sha256="a" * 64, privacy_level=PrivacyLevel.PERSONAL
    )
    vec_store.upsert_vector(
        n2.id, p_vecs[1], model_gen_id=spec.model_gen_id, content_sha256="b" * 64, privacy_level=PrivacyLevel.PERSONAL
    )

    # Hard P0 security guard: vault_secret vectorization MUST be refused both explicitly and via DB lookup!
    with pytest.raises(SecretExposureError):
        vec_store.upsert_vector(
            sec_node.id,
            p_vecs[0],
            model_gen_id=spec.model_gen_id,
            content_sha256="c" * 64,
            privacy_level=PrivacyLevel.VAULT_SECRET,
        )
    with pytest.raises(SecretExposureError):
        vec_store.upsert_vector(
            sec_node.id,
            p_vecs[0],
            model_gen_id=spec.model_gen_id,
            content_sha256="c" * 64,
            privacy_level=PrivacyLevel.PERSONAL,  # lying caller caught via memory_nodes DB check!
        )
    assert vec_store.has_vector(sec_node.id) is False
    assert vec_store.count_vectors() == 2

    q_vec = embedder.embed_queries(["European DDP shipping carbon frames"])[0]
    hits = vec_store.search_knn(q_vec, limit=5)
    assert len(hits) == 2
    assert hits[0].node_id == n1.id
    assert 0.0 <= hits[0].score <= 1.0
    assert hits[0].score >= hits[1].score

    # Interop check: stdlib sqlite3 reads & health_check work alongside native vec0 table!
    assert store.get_node_record(n1.id) is not None


# ---------------------------------------------------------------------------
# 3. Non-Blocking Write Path + Async Micro-Batch Worker + Secret Skip
# ---------------------------------------------------------------------------


def test_nonblocking_main_write_and_async_microbatch_worker_skips_secrets(tmp_path: Path) -> None:
    cfg, store = _make_vault(tmp_path, "async_queue")
    spec = MODEL_SPECS[ModelProfile.LIGHTWEIGHT_MULTILINGUAL]
    slow_provider = _SlowDelayProvider(spec, delay_sec=0.25)
    embedder = HotSwappableEmbedder(slow_provider)
    vec_store = SqliteVecStore(cfg)
    worker = AsyncEmbeddingWorker(cfg, embedder=embedder, vec_store=vec_store, batch_size=4)

    # Create 10 plaintext nodes + 2 vault_secret locked stubs
    km = VaultKeyManager(cfg, keychain=InMemoryKeychainBackend())
    km.initialize_vault_keys()
    sess = km.unlock_with_keychain()

    plain_ids: list[str] = []
    secret_ids: list[str] = []
    for i in range(10):
        node = _make_node(f"Project Note {i}", f"Async embedding test payload number {i}.")
        store.save_node(node)
        plain_ids.append(node.id)
    for i in range(2):
        sec = _make_node(f"Secret {i}", f"TOP_SECRET_{i}", privacy_level=PrivacyLevel.VAULT_SECRET)
        env = encrypt_secret_node(sec, sess)
        write_secret_envelope_file(cfg, env)
        store.repository.sqlite.upsert_secret_stub(
            verify_locked_secret_envelope(env.raw_bytes, f"vault_secrets/{sec.id}.md")
        )
        secret_ids.append(sec.id)

    # Measure enqueue_node() ONLY — must return immediately without blocking on 0.25s/batch inference!
    t0 = time.perf_counter()
    for nid in plain_ids:
        job_id = worker.enqueue_node(nid)
        assert job_id is not None
        assert worker.enqueue_node(nid) == job_id  # idempotent dedup
    for sid in secret_ids:
        assert worker.enqueue_node(sid) is None  # strictly skipped!
    enqueue_elapsed = time.perf_counter() - t0
    assert enqueue_elapsed < 0.15
    assert slow_provider.batch_sizes == []

    # Defense-in-depth: even if a rogue embedding_job row targets a vault_secret node, worker skips it!
    with store.repository.sqlite.connect() as conn:
        conn.execute(
            "INSERT INTO embedding_jobs (job_id, node_id, model_gen_id, status, attempts, created_at, updated_at) "
            "VALUES (?, ?, ?, 'pending', 0, '2026-12-15T00:00:00Z', '2026-12-15T00:00:00Z')",
            (f"rogue_{generate_ulid()}", secret_ids[0], spec.model_gen_id),
        )
        conn.commit()

    # Background async worker drains queue in micro-batches of 4 (4, 4, 2)
    with worker:
        assert worker.drain(timeout=5.0) is True

    assert vec_store.count_vectors() == 10
    assert all(vec_store.has_vector(nid) for nid in plain_ids)
    assert all(not vec_store.has_vector(sid) for sid in secret_ids)
    assert sum(slow_provider.batch_sizes) == 10
    assert max(slow_provider.batch_sizes) <= 4
    assert worker.get_queue_stats()["pending"] == 0
    assert worker.get_queue_stats()["done"] == 10


# ---------------------------------------------------------------------------
# 4. Hot-Swap model_gen_id (384-dim <-> 1024-dim) Requeue & Re-Embedding
# ---------------------------------------------------------------------------


def test_model_gen_id_hot_swap_requeues_and_reindexes_cleanly(tmp_path: Path) -> None:
    cfg, store = _make_vault(tmp_path, "hotswap_vault")
    light_spec = MODEL_SPECS[ModelProfile.LIGHTWEIGHT_MULTILINGUAL]
    bge_spec = MODEL_SPECS[ModelProfile.BGE_M3_QUANTIZED]

    embedder = HotSwappableEmbedder(HashEmbeddingProvider(light_spec))
    vec_store = SqliteVecStore(cfg)
    worker = AsyncEmbeddingWorker(cfg, embedder=embedder, vec_store=vec_store, batch_size=8)

    km = VaultKeyManager(cfg, keychain=InMemoryKeychainBackend())
    km.initialize_vault_keys()
    sess = km.unlock_with_keychain()

    active_ids: list[str] = []
    for i in range(6):
        n = _make_node(f"Multilingual Node {i}", f"外贸条款 DDP 发货标准 {i} carbon road bike")
        store.save_node(n)
        active_ids.append(n.id)
    cand = _make_node("Pending Candidate", "Unapproved candidate", initial_status=InitialStatus.CANDIDATE)
    store.save_node(cand)
    sec = _make_node("Secret Vault Key", "SUPER_SECRET_KEY", privacy_level=PrivacyLevel.VAULT_SECRET)
    env = encrypt_secret_node(sec, sess)
    write_secret_envelope_file(cfg, env)
    store.repository.sqlite.upsert_secret_stub(
        verify_locked_secret_envelope(env.raw_bytes, f"vault_secrets/{sec.id}.md")
    )

    queued_1 = worker.enqueue_missing_nodes()
    assert queued_1 == 6  # Only active non-secret nodes; skips candidate and vault_secret!
    rep1: BatchProcessReport = worker.process_batch()
    assert rep1.succeeded == 6
    meta1 = vec_store.get_active_model_meta()
    assert meta1 is not None and meta1.model_gen_id == light_spec.model_gen_id and meta1.dimension == 384
    assert vec_store.count_vectors() == 6

    # Hot-swap to BGE-M3 quantized (1024-dim) -> drops old vec0 table, recreates at 1024-dim, requeues!
    requeued = worker.switch_model_and_requeue(HashEmbeddingProvider(bge_spec))
    assert requeued == 6
    assert vec_store.count_vectors() == 0
    meta2 = vec_store.get_active_model_meta()
    assert meta2 is not None and meta2.model_gen_id == bge_spec.model_gen_id and meta2.dimension == 1024

    rep2 = worker.process_batch()
    assert rep2.succeeded == 6
    assert vec_store.count_vectors() == 6
    assert not vec_store.has_vector(sec.id)
    assert not vec_store.has_vector(cand.id)

    q_1024 = embedder.embed_queries(["外贸条款 DDP carbon road bike"])[0]
    assert len(q_1024) == 1024
    hits = vec_store.search_knn(q_1024, limit=3)
    assert len(hits) == 3
    assert all(h.node_id in active_ids for h in hits)


# ---------------------------------------------------------------------------
# 5. Retry/Failure Isolation & CLI Short-Command Zero Cold-Load Guard
# ---------------------------------------------------------------------------


def test_worker_retry_sanitization_and_cli_short_commands_zero_cold_load(tmp_path: Path) -> None:
    cfg, store = _make_vault(tmp_path, "retry_cli")
    spec = MODEL_SPECS[ModelProfile.LIGHTWEIGHT_MULTILINGUAL]
    n1 = _make_node("Retry Node", "Sensitive body content BODY_NEVER_IN_ERR")
    store.save_node(n1)

    # Case A: transient failure (fails 2x, succeeds on 3rd attempt)
    flaky = _FlakyProvider(spec, fail_times=2)
    worker = AsyncEmbeddingWorker(
        cfg, embedder=HotSwappableEmbedder(flaky), vec_store=SqliteVecStore(cfg), max_attempts=3
    )
    worker.enqueue_node(n1.id)
    r1 = worker.process_batch()
    assert r1.retried == 1 and r1.failed == 0
    r2 = worker.process_batch()
    assert r2.retried == 1 and r2.failed == 0
    r3 = worker.process_batch()
    assert r3.succeeded == 1 and worker.vec_store.has_vector(n1.id)

    # Case B: permanent failure transitions to 'failed' without echoing raw node content
    n2 = _make_node("Perm Fail Node", "PRIVATE_NODE_TEXT_777")
    store.save_node(n2)
    always_fail = _FlakyProvider(spec, fail_times=10)
    w_fail = AsyncEmbeddingWorker(
        cfg, embedder=HotSwappableEmbedder(always_fail), vec_store=SqliteVecStore(cfg), max_attempts=2
    )
    w_fail.enqueue_node(n2.id)
    w_fail.process_batch()
    r_perm = w_fail.process_batch()
    assert r_perm.failed == 1
    with store.repository.sqlite.connect() as conn:
        row = dict(
            conn.execute("SELECT status, attempts, last_error FROM embedding_jobs WHERE node_id = ?", (n2.id,)).fetchone()
        )
    assert row["status"] == "failed" and row["attempts"] == 2
    assert "PRIVATE_NODE_TEXT_777" not in str(row["last_error"])

    # Healthy Doctor still passes on a vault that has native vec0 tables & embedding_jobs!
    doc = run_health_check(cfg)
    assert doc.healthy is True and doc.error_count == 0

    # Strict CLI short-command zero-cold-load check (doctor & rebuild-index MUST NOT import ML/vec stack)
    for subcmd in ("doctor", "rebuild-index"):
        proc = subprocess.run(
            [
                sys.executable,
                "-c",
                (
                    "import sys; from synapse_core.interfaces.cli import main; "
                    f"rc = main([{subcmd!r}, '--vault', {str(cfg.vault_root)!r}, '--json']); "
                    "heavy = [m for m in ('onnxruntime','tokenizers','numpy','sqlite_vec','apsw','torch','transformers') if m in sys.modules]; "
                    "assert not heavy, f'cold-loaded forbidden modules: {heavy}'; "
                    "assert rc == 0"
                ),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, f"{subcmd} failed: {proc.stderr} {proc.stdout}"


# ---------------------------------------------------------------------------
# 6. Dual-SQLite Isolation Stress Test (Zero SIGBUS) & Rebuild Cleanup
# ---------------------------------------------------------------------------


def test_concurrent_vectors_db_worker_and_index_db_polling_zero_sigbus_and_rebuild_cleanup(
    tmp_path: Path,
) -> None:
    cfg, store = _make_vault(tmp_path, "vec_isolation_stress")
    spec = MODEL_SPECS[ModelProfile.LIGHTWEIGHT_MULTILINGUAL]
    embedder = HotSwappableEmbedder(HashEmbeddingProvider(spec))
    vec_store = SqliteVecStore(cfg)
    assert vec_store.db_path == (cfg.derived_dir / "vectors.db").resolve()

    node_ids: list[str] = []
    for i in range(24):
        node = _make_node(f"Concurrent Node {i}", f"Isolation stress payload number {i}.")
        store.save_node(node)
        node_ids.append(node.id)

    worker = AsyncEmbeddingWorker(cfg, embedder=embedder, vec_store=vec_store, batch_size=3)
    assert worker.enqueue_missing_nodes() == 24

    # Aggressively open/close stdlib sqlite3 on index.db while background apsw writes vectors.db
    with worker:
        polls = 0
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            stats = worker.get_queue_stats()
            _ = store.get_node_record(node_ids[polls % len(node_ids)])
            polls += 1
            if stats["pending"] == 0 and stats["running"] == 0:
                break
            time.sleep(0.002)
        assert worker.drain(timeout=5.0) is True

    assert vec_store.db_path.exists()
    assert vec_store.count_vectors() == 24
    assert len(vec_store.get_embedded_meta_map()) == 24

    # Verify index.db contains ZERO vector tables (strict physical separation!)
    with store.repository.sqlite.connect() as conn:
        tables = {
            str(r[0])
            for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()
        }
    assert "memory_vectors" not in tables
    assert "memory_vectors_meta" not in tables
    assert "vector_index_meta" not in tables

    # Verify rebuild_index() automatically wipes vectors.db (+ -wal/-shm) cleanly
    rebuild_index(cfg)
    assert not vec_store.db_path.exists()
    assert not Path(f"{vec_store.db_path}-wal").exists()
    assert not Path(f"{vec_store.db_path}-shm").exists()
    assert vec_store.count_vectors() == 0
    assert vec_store.get_embedded_meta_map() == {}
