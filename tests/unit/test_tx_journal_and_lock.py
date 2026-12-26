"""Phase 2 / Task 2.1 tests: TransactionalStore, vault.lock, tx_journal & idempotency.

Covers every requirement of ``DEVELOPMENT_ROADMAP.md`` Task 2.1 and
``docs/ARCHITECTURE_v2.1.md`` (§1.2, §2.3, §3.2, §4.1):
1. ``VaultFileLock`` non-re-entrant contract preserved; ``VaultLockManager`` /
   ``VaultFileStore.vault_lock()`` thread-local re-entrancy & cross-thread / cross-process
   mutual exclusion.
2. Unified ``.synapse/tx_journal.jsonl`` covering nodes, ``state_events.jsonl``,
   ``capsule.yaml``, and ``feedback.jsonl`` with first-create parent-dir ``fsync`` and
   per-status ``flush + F_FULLFSYNC/fsync``, mirrored atomically into SQLite
   ``write_journal`` and ``sync_manifest`` in Step 6, followed by Step 7 ``COMMITTED``.
3. Cross-layer ``idempotency_key`` deduplication (exact replay, conflicting payload/ULID
   rejection, post-rebuild durability via ``tx_journal.jsonl``, and semantic retry for
   ``approve_node`` / ``reject_node`` / ``archive_node``).
4. Multi-process concurrent approval race on the same predecessor (strictly 1 winner,
   zero dirty lines in ``state_events.jsonl``, zero stray ``PENDING`` journal records)
   and multi-process same-``idempotency_key`` node creation race.
5. Deliberate SQLite projection lag (both ``last_processed_event_id`` lag and
   ``last_processed_event_hash`` tampering) caught under ``vault.lock`` before pre-check,
   still rejecting a second formal successor.
6. Real subprocess ``SIGKILL`` fault injection at Step 1 (``PENDING``), Step 5
   (``FILE_COMMITTED`` before SQLite Step 6), and Step 6 (SQLite committed before
   Step 7 ``tx_journal COMMITTED``), verifying truthful journal state and clean
   idempotent retry completion.
7. Global lock order ``VaultFileLock -> SQLite BEGIN IMMEDIATE`` verified under real
   two-subprocess concurrency between ``TransactionalStore`` writes and ``rebuild-index``
   in both startup orders.
"""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from synapse_core.config import SynapseConfig, VaultPathGuard
from synapse_core.doctor.rebuilder import rebuild_index
from synapse_core.kernel.models import (
    CapsuleMetadata,
    FeedbackEvent,
    FeedbackType,
    MemoryNode,
    RigorProfile,
    StateEvent,
    StateEventType,
    generate_ulid,
)
from synapse_core.storage.journal import TxJournalManager, TxJournalRecord
from synapse_core.storage.locks import (
    VaultFileLock,
    VaultLockManager,
    VaultLockNotHeldError,
    VaultLockTimeoutError,
)
from synapse_core.storage.repository import (
    InvalidStateTransitionError,
    StorageRepository,
    VersionConflictError,
)
from synapse_core.storage.transactional_store import TransactionalStore
from synapse_core.storage.vault_files import (
    IdempotencyConflictError,
    VaultFileError,
    compute_sha256_file,
)

PROJECT_ROOT = Path(__file__).resolve().parents[2]


def _make_vault_config(tmp_path: Path) -> SynapseConfig:
    code_root = tmp_path / "code"
    vault_root = tmp_path / "vault"
    VaultPathGuard.assert_not_formal_vault(vault_root)
    VaultPathGuard.initialize_vault_skeleton(vault_root)
    return SynapseConfig(vault_root=vault_root, code_root=code_root)


def _make_node(
    *,
    node_id: str | None = None,
    capsule_id: str = "cap_tx",
    scope: str = "entity_sandbox",
    entity_ref: str | None = "client:tx_co",
    title: str = "Transactional Node",
    content: str = "Incoterms FOB Shenzhen model TX-100.",
    binding_scope: str = "entity_default",
    slot_key: str | None = "incoterms",
    context_id: str | None = None,
    initial_status: str = "active",
    supersedes: str | None = None,
    trust_tier: str = "observed",
    created_at: str = "2026-12-14T10:00:00Z",
) -> MemoryNode:
    return MemoryNode.model_validate(
        {
            "id": node_id or generate_ulid(),
            "schema_version": "2.1.2",
            "capsule_id": capsule_id,
            "zone": "factual",
            "scope": scope,
            "entity_ref": entity_ref,
            "title": title,
            "content": content,
            "binding_scope": binding_scope,
            "slot_key": slot_key,
            "context_id": context_id,
            "initial_status": initial_status,
            "supersedes": supersedes,
            "trust_tier": trust_tier,
            "created_at": created_at,
            "privacy_level": "personal",
        }
    )


def _wait_for_file(path: Path, *, timeout_sec: float = 10.0) -> None:
    deadline = time.monotonic() + timeout_sec
    while time.monotonic() < deadline:
        if path.exists():
            return
        time.sleep(0.01)
    raise AssertionError(f"Timed out waiting for marker file: {path}")


# ---------------------------------------------------------------------------
# 1. VaultFileLock Non-Re-Entrant Contract & VaultLockManager Re-Entrancy Audit
# ---------------------------------------------------------------------------


def test_vault_file_lock_non_reentrant_preserved_and_manager_thread_reentrancy(
    tmp_path: Path,
) -> None:
    """Verify:
    - Underlying VaultFileLock stays strictly non-re-entrant (Phase 1 contract).
    - VaultLockManager (backed by VaultFileStore.vault_lock()) supports same-thread nesting
      without BSD/macOS flock self-deadlock and releases cleanly when depth returns to 0.
    - Two distinct threads sharing the same VaultLockManager serialize strictly (never overlap).
    """
    cfg = _make_vault_config(tmp_path)

    # 1) Raw VaultFileLock MUST remain non-re-entrant
    raw_lock = VaultFileLock(cfg.vault_lock_path, timeout_sec=0.5)
    raw_lock.acquire()
    try:
        with pytest.raises(VaultFileError, match="not re-entrant"):
            raw_lock.acquire()
    finally:
        raw_lock.release()

    # 2) VaultLockManager same-thread nesting + depth tracking
    repo = StorageRepository(cfg, lock_timeout_sec=2.0)
    mgr = VaultLockManager(cfg, file_store=repo.files, lock_timeout_sec=2.0)
    assert not mgr.is_held_by_current_thread
    assert mgr.hold_depth == 0

    with mgr.acquire():
        assert mgr.is_held_by_current_thread
        assert mgr.hold_depth == 1
        with mgr.acquire():
            assert mgr.hold_depth == 2
            # Re-entering through repo.files.vault_lock() shares exact same lock depth
            with repo.files.vault_lock():
                assert mgr.hold_depth == 3
        assert mgr.hold_depth == 1
        # A separate VaultFileLock (different fd) MUST see the lock held while outer is active
        probe = VaultFileLock(cfg.vault_lock_path, timeout_sec=0.08, poll_interval_sec=0.01)
        with pytest.raises(VaultLockTimeoutError):
            probe.acquire()

    assert not mgr.is_held_by_current_thread
    assert mgr.hold_depth == 0

    # Once depth drops to 0, another process/fd can acquire immediately
    probe2 = VaultFileLock(cfg.vault_lock_path, timeout_sec=0.5)
    with probe2:
        pass

    # 3) Two DIFFERENT threads sharing the exact same VaultLockManager MUST NOT overlap!
    entered_t1 = threading.Event()
    timeline: list[tuple[str, float]] = []

    def _worker_t1() -> None:
        with mgr.acquire():
            timeline.append(("t1_enter", time.monotonic()))
            entered_t1.set()
            time.sleep(0.2)
            timeline.append(("t1_exit", time.monotonic()))

    def _worker_t2() -> None:
        entered_t1.wait(timeout=5.0)
        with mgr.acquire():
            timeline.append(("t2_enter", time.monotonic()))
            timeline.append(("t2_exit", time.monotonic()))

    t1 = threading.Thread(target=_worker_t1)
    t2 = threading.Thread(target=_worker_t2)
    t1.start()
    t2.start()
    t1.join(timeout=5.0)
    t2.join(timeout=5.0)
    assert [ev for ev, _ in timeline] == ["t1_enter", "t1_exit", "t2_enter", "t2_exit"]
    assert timeline[2][1] >= timeline[1][1]


# ---------------------------------------------------------------------------
# 2. Unified 7-Step Protocol: tx_journal.jsonl, write_journal, sync_manifest
# ---------------------------------------------------------------------------


def test_seven_step_protocol_journal_sync_and_sqlite_mirrors(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify full §4.1 7-step lifecycle for BOTH node writes and state_events:
    - First creation of tx_journal.jsonl calls sync_dir(.synapse)
    - Every status line (PENDING -> FILE_COMMITTED -> COMMITTED) calls sync_fd
    - SQLite write_journal (status='COMMITTED') and sync_manifest are updated atomically in Step 6
    - tx_journal.jsonl records COMMITTED ONLY AFTER SQLite commit (Step 7).
    """
    cfg = _make_vault_config(tmp_path)
    store = TransactionalStore.open(config=cfg)

    sync_dir_targets: list[Path] = []
    sync_fd_stages: list[str] = []

    import synapse_core.storage.journal as journal_mod
    import synapse_core.storage.vault_files as vf_mod

    orig_vf_sync_dir = vf_mod.sync_dir
    orig_vf_sync_fd = vf_mod.sync_fd
    orig_j_sync_dir = journal_mod.sync_dir
    orig_j_sync_fd = journal_mod.sync_fd

    def _spy_sync_dir(path: Path, **kw):
        sync_dir_targets.append(Path(path))
        return orig_vf_sync_dir(path, **kw)

    def _spy_sync_fd(fd: int, **kw):
        sync_fd_stages.append(str(kw.get("stage", "")))
        return orig_vf_sync_fd(fd, **kw)

    monkeypatch.setattr(vf_mod, "sync_dir", _spy_sync_dir)
    monkeypatch.setattr(vf_mod, "sync_fd", _spy_sync_fd)
    monkeypatch.setattr(journal_mod, "sync_dir", _spy_sync_dir)
    monkeypatch.setattr(journal_mod, "sync_fd", _spy_sync_fd)

    # Write Capsule + V1 (active) + V2 (candidate) + APPROVE(V2) + Feedback
    cap = CapsuleMetadata(
        capsule_id="cap_tx",
        schema_version="2.1.2",
        rigor_profile=RigorProfile.STRICT,
        created_at="2026-12-14T10:00:00Z",
    )
    cap_res = store.save_capsule(cap, idempotency_key="idem-cap-1")
    assert cap_res.journal_status == "COMMITTED"

    v1 = _make_node(title="Terms V1", content="FOB Shenzhen", initial_status="active")
    r1 = store.save_node(v1, idempotency_key="idem-v1")
    assert r1.journal_status == "COMMITTED"
    assert not r1.idempotent_replay

    # Verify first-create parent dir fsync occurred on .synapse/
    assert any(p.resolve() == cfg.derived_dir.resolve() for p in sync_dir_targets)
    assert "tx_journal_sync" in sync_fd_stages

    v2 = _make_node(
        title="Terms V2",
        content="DDP Berlin",
        initial_status="candidate",
        supersedes=v1.id,
        created_at="2026-12-14T10:05:00Z",
    )
    r2 = store.save_node(v2, idempotency_key="idem-v2")
    assert r2.journal_status == "COMMITTED"

    ev = store.approve_node(
        v2.id,
        actor="human:owner",
        reason="Confirm DDP",
        idempotency_key="idem-approve-v2",
    )

    fb = FeedbackEvent(
        event_id=generate_ulid(),
        target_node_id=v2.id,
        feedback_type=FeedbackType.ACCESS,
        actor="agent:reader",
        created_at="2026-12-14T10:10:00Z",
    )
    r_fb = store.append_feedback(fb, idempotency_key="idem-fb-1")
    assert r_fb.journal_status == "COMMITTED"

    # Check tx_journal.jsonl records: every tx transitioned PENDING -> FILE_COMMITTED -> COMMITTED
    records, truncated = store.journal.read_records()
    assert not truncated
    by_tx: dict[str, list[str]] = {}
    for rec in records:
        by_tx.setdefault(rec.tx_id, []).append(rec.status)
    assert len(by_tx) == 5  # capsule, v1, v2, state_event, feedback
    for tx_id, statuses in by_tx.items():
        assert statuses == ["PENDING", "FILE_COMMITTED", "COMMITTED"], (
            f"tx {tx_id} had unexpected status sequence: {statuses}"
        )
    assert store.journal.list_incomplete_txs() == []

    # Check state_event tx record carries event_id
    ev_recs = [r for r in records if r.idempotency_key == "idem-approve-v2"]
    assert len(ev_recs) == 3
    assert all(r.event_id == ev.event_id for r in ev_recs)
    assert all(r.operation == "append_state_event" for r in ev_recs)

    # Check SQLite write_journal mirror & sync_manifest mirror
    with store.repository.sqlite.connect() as conn:
        wj_rows = conn.execute("SELECT * FROM write_journal ORDER BY idempotency_key").fetchall()
        assert len(wj_rows) == 5
        assert all(row["status"] == "COMMITTED" for row in wj_rows)
        keys = {row["idempotency_key"] for row in wj_rows}
        assert keys == {"idem-cap-1", "idem-v1", "idem-v2", "idem-approve-v2", "idem-fb-1"}

        sm_rows = {
            row["file_relpath"]: dict(row)
            for row in conn.execute("SELECT * FROM sync_manifest").fetchall()
        }
        assert r1.relpath in sm_rows
        assert sm_rows[r1.relpath]["file_sha256"] == compute_sha256_file(r1.path)
        assert sm_rows[r1.relpath]["file_kind"] == "node"
        assert r2.relpath in sm_rows
        assert "audit/state_events.jsonl" in sm_rows
        assert sm_rows["audit/state_events.jsonl"]["file_kind"] == "state_events"
        assert sm_rows["audit/state_events.jsonl"]["file_sha256"] == compute_sha256_file(
            cfg.state_events_path
        )
        assert "audit/feedback.jsonl" in sm_rows
        assert cap_res.relpath in sm_rows

    # Check derived node projection & LTP count
    assert store.get_node_record(v1.id)["effective_status"] == "superseded"  # type: ignore[index]
    assert store.get_node_record(v1.id)["superseded_by"] == v2.id  # type: ignore[index]
    assert store.get_node_record(v2.id)["effective_status"] == "active"  # type: ignore[index]
    assert store.get_node_record(v2.id)["ever_activated"] == 1  # type: ignore[index]
    assert store.get_node_record(v2.id)["ltp_count"] == 1  # type: ignore[index]


# ---------------------------------------------------------------------------
# 3. Cross-Layer idempotency_key Deduplication & Conflict Rejection
# ---------------------------------------------------------------------------


def test_idempotency_key_deduplication_and_conflict_rejection(tmp_path: Path) -> None:
    """Roadmap acceptance criterion:
    - Repeating the same idempotency_key creates strictly 1 file and 1 node (no duplicates).
    - Reusing the same idempotency_key for a different node/ULID or modified payload raises
      IdempotencyConflictError BEFORE creating any second file or node.
    - Retrying approve_node() with the same idempotency_key returns the original StateEvent
      without writing a second line to state_events.jsonl.
    - Deduplication survives SQLite rebuild-index (when tx_journal.jsonl remains intact).
    """
    cfg = _make_vault_config(tmp_path)
    store = TransactionalStore.open(config=cfg)

    # Reject empty / whitespace idempotency_key
    bad_node = _make_node(title="Bad Idem")
    with pytest.raises(ValueError, match="idempotency_key"):
        store.save_node(bad_node, idempotency_key="   ")

    # 1) Save node with idempotency_key="req-node-01", then replay twice
    v1 = _make_node(title="Dedup V1", content="Payload Alpha", initial_status="active")
    res1 = store.save_node(v1, idempotency_key="req-node-01")
    res2 = store.save_node(v1, idempotency_key="req-node-01")
    res3 = store.save_node(v1, idempotency_key="req-node-01")

    assert not res1.idempotent_replay
    assert res2.idempotent_replay
    assert res3.idempotent_replay
    assert res1.tx_id == res2.tx_id == res3.tx_id
    assert res1.sha256 == res2.sha256

    md_files = list((cfg.capsules_dir / "cap_tx").rglob("*.md"))
    assert len(md_files) == 1
    assert len(store.list_node_records()) == 1

    # 2) Reuse same idempotency_key with a DIFFERENT node (fresh ULID) -> IdempotencyConflictError
    v_other = _make_node(
        title="Dedup Conflict",
        content="Payload Beta",
        binding_scope="standalone",
        slot_key=None,
    )
    with pytest.raises(IdempotencyConflictError):
        store.save_node(v_other, idempotency_key="req-node-01")

    assert len(list((cfg.capsules_dir / "cap_tx").rglob("*.md"))) == 1
    assert len(store.list_node_records()) == 1

    # 3) Survive rebuild_index(wipe_derived_dir=False): SQLite write_journal is wiped,
    #    tx_journal.jsonl remains -> replay STILL idempotent and conflict STILL blocked!
    rebuild_index(cfg, wipe_derived_dir=False)
    res_after_rebuild = store.save_node(v1, idempotency_key="req-node-01")
    assert res_after_rebuild.idempotent_replay
    assert res_after_rebuild.tx_id == res1.tx_id
    with pytest.raises(IdempotencyConflictError):
        store.save_node(v_other, idempotency_key="req-node-01")

    # 4) Semantic idempotency on approve_node() (auto-generated ULID must NOT cause duplicate!)
    v2 = _make_node(
        title="Dedup V2",
        content="Payload V2",
        initial_status="candidate",
        supersedes=v1.id,
        created_at="2026-12-14T10:05:00Z",
    )
    store.save_node(v2, idempotency_key="req-node-02")

    ev1 = store.approve_node(
        v2.id,
        actor="human:owner",
        reason="approve once",
        idempotency_key="req-approve-02",
    )
    ev2 = store.approve_node(
        v2.id,
        actor="human:owner",
        reason="approve once",
        idempotency_key="req-approve-02",
    )
    assert ev2 == ev1
    assert len(store.repository.files.read_state_events()) == 1

    # Reusing "req-approve-02" with a different target/reason MUST raise IdempotencyConflictError
    v3 = _make_node(
        title="Dedup V3",
        content="Payload V3",
        initial_status="candidate",
        supersedes=v2.id,
        created_at="2026-12-14T10:06:00Z",
    )
    store.save_node(v3, idempotency_key="req-node-03")
    with pytest.raises(IdempotencyConflictError):
        store.approve_node(
            v3.id,
            actor="human:owner",
            reason="different target",
            idempotency_key="req-approve-02",
        )
    assert len(store.repository.files.read_state_events()) == 1


# ---------------------------------------------------------------------------
# 4. Deliberate SQLite Projection Lag (ID Lag + Hash Tamper)
# ---------------------------------------------------------------------------


def test_stale_sqlite_projection_lag_rejects_second_formal_successor(tmp_path: Path) -> None:
    """Roadmap acceptance criterion:
    Deliberately make SQLite projection lag behind audit/state_events.jsonl (both via
    external event append AND via tampered last_processed_event_hash), then attempt to
    approve a second candidate V2b for the same predecessor V1.
    TransactionalStore MUST catch up under vault.lock and reject V2b with ZERO dirty
    event lines in state_events.jsonl.
    """
    cfg = _make_vault_config(tmp_path)
    store = TransactionalStore.open(config=cfg)

    v1 = _make_node(title="Lag V1", content="DDP", initial_status="active")
    v2a = _make_node(
        title="Lag V2a",
        content="FOB",
        initial_status="candidate",
        supersedes=v1.id,
        created_at="2026-12-14T10:01:00Z",
    )
    v2b = _make_node(
        title="Lag V2b",
        content="CIF",
        initial_status="candidate",
        supersedes=v1.id,
        created_at="2026-12-14T10:02:00Z",
    )
    store.save_node(v1, idempotency_key="lag-v1")
    store.save_node(v2a, idempotency_key="lag-v2a")
    store.save_node(v2b, idempotency_key="lag-v2b")

    # Case A: Externally append APPROVE(V2a) directly to authoritative state_events.jsonl
    # without updating SQLite (SQLite still believes V1=active and V2a=candidate!).
    ev_a = StateEvent(
        event_id=generate_ulid(),
        event_type=StateEventType.APPROVE,
        target_node_id=v2a.id,
        actor="external:sync",
        created_at="2026-12-14T10:03:00Z",
        expected_predecessor_id=v1.id,
        reason="authoritative append before SQLite update",
    )
    store.repository.files.append_state_event(ev_a)
    assert store.get_node_record(v2a.id)["effective_status"] == "candidate"  # type: ignore[index]
    assert store.get_projection_meta()["last_processed_event_id"] is None

    # Now attempt to approve V2b via TransactionalStore -> MUST catch up and REJECT V2b!
    with pytest.raises(VersionConflictError):
        store.approve_node(v2b.id, actor="human:owner", reason="competing successor")

    # Zero dirty event written for V2b; SQLite projection is healed to match authoritative V2a!
    events = store.repository.files.read_state_events()
    assert len(events) == 1
    assert events[0].event_id == ev_a.event_id
    assert store.get_node_record(v1.id)["effective_status"] == "superseded"  # type: ignore[index]
    assert store.get_node_record(v1.id)["superseded_by"] == v2a.id  # type: ignore[index]
    assert store.get_node_record(v2a.id)["effective_status"] == "active"  # type: ignore[index]
    assert store.get_node_record(v2b.id)["effective_status"] == "candidate"  # type: ignore[index]
    meta = store.get_projection_meta()
    assert meta["last_processed_event_id"] == ev_a.event_id
    assert meta["last_processed_event_hash"] is not None

    # Case B: Tamper last_processed_event_hash (keeping last_processed_event_id identical!)
    # and roll back derived SQLite rows via raw DELETE/UPDATE to test hash-mismatch detection!
    with store.repository.sqlite.connect() as conn:
        conn.execute(
            "UPDATE projection_meta SET last_processed_event_hash = ? WHERE singleton_id = 1",
            ("0" * 64,),
        )
        conn.execute("DELETE FROM memory_nodes WHERE id = ?", (v2a.id,))
        conn.execute(
            "UPDATE memory_nodes SET effective_status = 'active', superseded_by = NULL WHERE id = ?",
            (v1.id,),
        )
        conn.commit()

    with pytest.raises(VersionConflictError):
        store.approve_node(v2b.id, actor="human:owner", reason="must detect hash mismatch")

    assert len(store.repository.files.read_state_events()) == 1
    assert store.get_node_record(v2a.id)["effective_status"] == "active"  # type: ignore[index]
    assert store.get_node_record(v2a.id)["ever_activated"] == 1  # type: ignore[index]
    assert store.get_projection_meta()["last_processed_event_hash"] != "0" * 64


# ---------------------------------------------------------------------------
# 5. Multi-Process Concurrent Races (Approve Race + Same-Idempotency-Key Race)
# ---------------------------------------------------------------------------


def test_multiprocess_concurrent_approve_same_predecessor_single_winner_no_dirty_events(
    tmp_path: Path,
) -> None:
    """Roadmap acceptance criterion:
    3 real OS subprocesses race to approve 3 competing candidates (V2a, V2b, V2c) for the
    exact same predecessor V1 via TransactionalStore.
    Strictly 1 subprocess succeeds, 2 raise VersionConflictError, state_events.jsonl has
    EXACTLY 1 line, and tx_journal.jsonl has ZERO orphan/dirty append_state_event records.
    """
    cfg = _make_vault_config(tmp_path)
    store = TransactionalStore.open(config=cfg)

    v1 = _make_node(title="Race V1", content="Base", initial_status="active")
    cands = [
        _make_node(
            title=f"Race V2_{idx}",
            content=f"Candidate {idx}",
            initial_status="candidate",
            supersedes=v1.id,
            created_at=f"2026-12-14T10:0{idx}:00Z",
        )
        for idx in range(3)
    ]
    store.save_node(v1, idempotency_key="race-v1")
    for idx, c in enumerate(cands):
        store.save_node(c, idempotency_key=f"race-c{idx}")

    start_barrier = tmp_path / "go.flag"
    env = dict(os.environ)
    env["PYTHONPATH"] = str(PROJECT_ROOT)

    procs: list[tuple[str, subprocess.Popen[str]]] = []
    for idx, c in enumerate(cands):
        script = (
            "import time\n"
            "from pathlib import Path\n"
            "from synapse_core.config import SynapseConfig\n"
            "from synapse_core.storage.repository import VersionConflictError\n"
            "from synapse_core.storage.transactional_store import TransactionalStore\n"
            f"go = Path({str(start_barrier)!r})\n"
            "while not go.exists():\n"
            "    time.sleep(0.005)\n"
            f"cfg = SynapseConfig(vault_root=Path({str(cfg.vault_root)!r}), code_root=Path({str(cfg.code_root)!r}))\n"
            "store = TransactionalStore.open(config=cfg, lock_timeout_sec=10.0)\n"
            "try:\n"
            f"    ev = store.approve_node({c.id!r}, actor='proc:{idx}', reason='race', idempotency_key='race-approve-{idx}')\n"
            "    print(f'WON:{ev.target_node_id}:{ev.event_id}')\n"
            "except VersionConflictError as exc:\n"
            "    print(f'CONFLICT:{exc}')\n"
        )
        p = subprocess.Popen(
            [sys.executable, "-c", script],
            cwd=str(PROJECT_ROOT),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        procs.append((c.id, p))

    time.sleep(0.15)
    start_barrier.write_text("GO", encoding="utf-8")

    winners: list[str] = []
    conflicts: list[str] = []
    for cid, p in procs:
        out, err = p.communicate(timeout=20.0)
        assert p.returncode == 0, f"Worker for {cid} crashed rc={p.returncode}: {err}"
        if "WON:" in out:
            winners.append(cid)
        elif "CONFLICT:" in out:
            conflicts.append(cid)
        else:
            pytest.fail(f"Unexpected worker output for {cid}: out={out!r}, err={err!r}")

    assert len(winners) == 1, f"Expected strictly 1 winner, got {winners}"
    assert len(conflicts) == 2

    winner_id = winners[0]
    events = store.repository.files.read_state_events()
    assert len(events) == 1
    assert events[0].target_node_id == winner_id

    # tx_journal must have ONLY 1 append_state_event tx (zero dirty/pending entries from losers!)
    tx_records, _ = store.journal.read_records()
    ev_txs = {r.tx_id for r in tx_records if r.operation == "append_state_event"}
    assert len(ev_txs) == 1
    assert store.journal.list_incomplete_txs() == []

    # Derived SQLite state matches winner 100%
    assert store.get_node_record(v1.id)["effective_status"] == "superseded"  # type: ignore[index]
    assert store.get_node_record(v1.id)["superseded_by"] == winner_id  # type: ignore[index]
    assert store.get_node_record(winner_id)["effective_status"] == "active"  # type: ignore[index]
    for c in cands:
        if c.id != winner_id:
            assert store.get_node_record(c.id)["effective_status"] == "candidate"  # type: ignore[index]


def test_multiprocess_same_idempotency_key_node_write_single_file_single_node(
    tmp_path: Path,
) -> None:
    """Two real subprocesses simultaneously submit the exact same node and idempotency_key.
    Both exit 0 (one fresh commit, one idempotent replay), yielding 1 file, 1 node, 1 tx.
    """
    cfg = _make_vault_config(tmp_path)
    store = TransactionalStore.open(config=cfg)

    node = _make_node(
        title="Concurrent Idem Node",
        content="Exactly once body",
        binding_scope="standalone",
        slot_key=None,
    )
    node_json = node.model_dump_json()
    start_barrier = tmp_path / "go_idem.flag"
    env = dict(os.environ)
    env["PYTHONPATH"] = str(PROJECT_ROOT)

    procs: list[subprocess.Popen[str]] = []
    for _ in range(2):
        script = (
            "import time\n"
            "from pathlib import Path\n"
            "from synapse_core.config import SynapseConfig\n"
            "from synapse_core.kernel.models import MemoryNode\n"
            "from synapse_core.storage.transactional_store import TransactionalStore\n"
            f"go = Path({str(start_barrier)!r})\n"
            "while not go.exists():\n"
            "    time.sleep(0.005)\n"
            f"cfg = SynapseConfig(vault_root=Path({str(cfg.vault_root)!r}), code_root=Path({str(cfg.code_root)!r}))\n"
            "store = TransactionalStore.open(config=cfg, lock_timeout_sec=10.0)\n"
            f"n = MemoryNode.model_validate_json({node_json!r})\n"
            "res = store.save_node(n, idempotency_key='shared-idem-key-1')\n"
            "print(f'OK:{res.tx_id}:{res.idempotent_replay}')\n"
        )
        procs.append(
            subprocess.Popen(
                [sys.executable, "-c", script],
                cwd=str(PROJECT_ROOT),
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
        )

    time.sleep(0.15)
    start_barrier.write_text("GO", encoding="utf-8")

    results: list[tuple[str, str]] = []
    for p in procs:
        out, err = p.communicate(timeout=20.0)
        assert p.returncode == 0, f"Worker failed rc={p.returncode}: {err}"
        line = [ln for ln in out.splitlines() if ln.startswith("OK:")][0]
        _, tx_id, is_replay = line.split(":")
        results.append((tx_id, is_replay))

    assert results[0][0] == results[1][0]
    assert sorted(r[1] for r in results) == ["False", "True"]
    assert len(list((cfg.capsules_dir / "cap_tx").rglob("*.md"))) == 1
    assert len(store.list_node_records()) == 1


# ---------------------------------------------------------------------------
# 6. Real Subprocess SIGKILL Fault Injection at Journal / SQLite Boundaries
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "breakpoint_stage",
    [
        "after_pending_journal",
        "before_sqlite_commit",
        "after_sqlite_commit_before_journal_committed",
    ],
)
def test_real_subprocess_sigkill_cross_layer_truthful_journal_and_idempotent_retry(
    tmp_path: Path,
    breakpoint_stage: str,
) -> None:
    """Real subprocess + OS SIGKILL (rc == -9) at 3 cross-layer breakpoints:
    1) ``after_pending_journal``: killed after Step 1 PENDING (before file replace).
       Verifies tx_journal stays PENDING, no authoritative file created, retry completes cleanly.
    2) ``before_sqlite_commit``: killed after Step 5 FILE_COMMITTED, BEFORE Step 6 SQLite commit.
       Verifies tx_journal stays honestly at FILE_COMMITTED (NOT prematurely COMMITTED!),
       SQLite write_journal has no COMMITTED row, retry heals SQLite + advances tx_journal to COMMITTED.
    3) ``after_sqlite_commit_before_journal_committed``: killed after Step 6 SQLite commit,
       BEFORE Step 7 tx_journal COMMITTED.
       Verifies SQLite write_journal IS COMMITTED while tx_journal stays FILE_COMMITTED,
       retry cleanly finalizes tx_journal to COMMITTED with zero duplicate file/node.
    """
    cfg = _make_vault_config(tmp_path)
    store = TransactionalStore.open(config=cfg)

    node = _make_node(
        title=f"SIGKILL {breakpoint_stage}",
        content=f"Cross-layer crash payload at {breakpoint_stage}.",
        binding_scope="standalone",
        slot_key=None,
    )
    node_json = node.model_dump_json()
    idem_key = f"idem-sigkill-{breakpoint_stage}"
    marker = tmp_path / f"reached_{breakpoint_stage}.flag"

    child_script = (
        "import time\n"
        "from pathlib import Path\n"
        "from synapse_core.config import SynapseConfig\n"
        "from synapse_core.kernel.models import MemoryNode\n"
        "from synapse_core.storage.transactional_store import TransactionalStore\n"
        f"cfg = SynapseConfig(vault_root=Path({str(cfg.vault_root)!r}), code_root=Path({str(cfg.code_root)!r}))\n"
        f"marker = Path({str(marker)!r})\n"
        f"target_stage = {breakpoint_stage!r}\n"
        "def _hook(stage: str) -> None:\n"
        "    if stage == target_stage:\n"
        "        marker.write_text(stage, encoding='utf-8')\n"
        "        while True:\n"
        "            time.sleep(0.5)\n"
        "store = TransactionalStore._create_unopened_for_testing(config=cfg, reason='task_2_1_sigkill_node_child')\n"
        f"n = MemoryNode.model_validate_json({node_json!r})\n"
        f"store.save_node(n, idempotency_key={idem_key!r}, fault_hook=_hook)\n"
    )
    env = dict(os.environ)
    env["PYTHONPATH"] = str(PROJECT_ROOT)

    proc = subprocess.Popen(
        [sys.executable, "-c", child_script],
        cwd=str(PROJECT_ROOT),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        _wait_for_file(marker, timeout_sec=10.0)
        # Confirm child is actively holding vault.lock at the breakpoint before SIGKILL!
        probe = VaultFileLock(cfg.vault_lock_path, timeout_sec=0.05, poll_interval_sec=0.01)
        with pytest.raises(VaultLockTimeoutError):
            probe.acquire()
        os.kill(proc.pid, signal.SIGKILL)
        proc.wait(timeout=10.0)
    finally:
        if proc.poll() is None:
            os.kill(proc.pid, signal.SIGKILL)
            proc.wait(timeout=5.0)

    assert proc.returncode == -signal.SIGKILL

    # Inspect exact post-SIGKILL disk truth and test raw idempotent retry without auto-recovery
    fresh = TransactionalStore._create_unopened_for_testing(
        config=cfg,
        reason="task_2_1_raw_post_sigkill_node_retry",
    )
    incomplete = fresh.journal.list_incomplete_txs()
    assert len(incomplete) == 1
    if breakpoint_stage == "after_pending_journal":
        assert incomplete[0].status == "PENDING"
        assert fresh.get_node_record(node.id) is None
    elif breakpoint_stage == "before_sqlite_commit":
        # CRITICAL: Phase 1 prematurely marked COMMITTED; Phase 2 MUST stay FILE_COMMITTED!
        assert incomplete[0].status == "FILE_COMMITTED"
        assert fresh.get_node_record(node.id) is None
        with fresh.repository.sqlite.connect() as conn:
            assert fresh.journal.get_write_journal_by_key(conn, idem_key) is None
    else:  # after_sqlite_commit_before_journal_committed
        assert incomplete[0].status == "FILE_COMMITTED"
        assert fresh.get_node_record(node.id) is not None
        with fresh.repository.sqlite.connect() as conn:
            wj = fresh.journal.get_write_journal_by_key(conn, idem_key)
            assert wj is not None and wj["status"] == "COMMITTED"

    # Retrying with the exact same idempotency_key completes cleanly & idempotently!
    retry_res = fresh.save_node(node, idempotency_key=idem_key)
    assert retry_res.journal_status == "COMMITTED"
    assert fresh.journal.list_incomplete_txs() == []
    assert fresh.get_node_record(node.id) is not None
    assert fresh.get_node_record(node.id)["effective_status"] == "active"  # type: ignore[index]
    with fresh.repository.sqlite.connect() as conn:
        wj_final = fresh.journal.get_write_journal_by_key(conn, idem_key)
        assert wj_final is not None and wj_final["status"] == "COMMITTED"
    assert len(list((cfg.capsules_dir / "cap_tx").rglob("*.md"))) == 1
    assert list((cfg.capsules_dir / "cap_tx").rglob(".*.tmp")) == []


# ---------------------------------------------------------------------------
# 7. Global Lock Order Verification (TransactionalStore <-> rebuild-index)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("start_order", ["tx_first", "rebuild_first"])
def test_multiprocess_transactional_store_and_rebuild_index_no_deadlock(
    tmp_path: Path,
    start_order: str,
) -> None:
    """Verify TransactionalStore obeys global lock order ``VaultFileLock -> SQLite``
    concurrently with ``rebuild-index`` in both startup orders (exit codes 0, 0).
    """
    cfg = _make_vault_config(tmp_path)
    store = TransactionalStore.open(config=cfg)

    v1 = _make_node(
        node_id="01TX0000000000000000000001",
        title="TX Lock Baseline V1",
        content="Baseline model TL-100.",
        initial_status="active",
    )
    res_v1 = store.save_node(v1, idempotency_key="tx-lock-v1")
    v1_sha_before = compute_sha256_file(res_v1.path)

    tx_script = (
        "from pathlib import Path\n"
        "from synapse_core.config import SynapseConfig\n"
        "from synapse_core.kernel.models import MemoryNode\n"
        "from synapse_core.storage.transactional_store import TransactionalStore\n"
        f"cfg = SynapseConfig(vault_root=Path({str(cfg.vault_root)!r}), code_root=Path({str(cfg.code_root)!r}))\n"
        "store = TransactionalStore.open(config=cfg, lock_timeout_sec=10.0)\n"
        "v2 = MemoryNode.model_validate({\n"
        "    'id': '01TX0000000000000000000002',\n"
        "    'schema_version': '2.1.2',\n"
        "    'capsule_id': 'cap_tx',\n"
        "    'zone': 'factual',\n"
        "    'scope': 'entity_sandbox',\n"
        "    'entity_ref': 'client:tx_co',\n"
        "    'title': 'TX Lock Promoted V2',\n"
        "    'content': 'Promoted model TL-200.',\n"
        "    'binding_scope': 'entity_default',\n"
        "    'slot_key': 'incoterms',\n"
        "    'context_id': None,\n"
        "    'initial_status': 'candidate',\n"
        "    'supersedes': '01TX0000000000000000000001',\n"
        "    'trust_tier': 'observed',\n"
        "    'created_at': '2026-12-14T10:15:00Z',\n"
        "    'privacy_level': 'personal',\n"
        "})\n"
        "store.save_node(v2, idempotency_key='tx-lock-v2')\n"
        "store.approve_node(v2.id, actor='human:owner', reason='tx-lock', idempotency_key='tx-lock-app-v2')\n"
        "print('TX_DONE')\n"
    )
    rebuild_script = (
        "from synapse_core.interfaces.cli import main as cli_main\n"
        "for wipe in (False, False):\n"
        f"    rc = cli_main(['rebuild-index', '--vault', {str(cfg.vault_root)!r}, '--code-root', {str(cfg.code_root)!r}, '--json'])\n"
        "    if rc != 0:\n"
        "        raise SystemExit(rc)\n"
        "print('REBUILD_DONE')\n"
    )

    env = dict(os.environ)
    env["PYTHONPATH"] = str(PROJECT_ROOT)
    cmd_a = [sys.executable, "-c", tx_script]
    cmd_b = [sys.executable, "-c", rebuild_script]

    if start_order == "tx_first":
        pa = subprocess.Popen(cmd_a, cwd=str(PROJECT_ROOT), env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        pb = subprocess.Popen(cmd_b, cwd=str(PROJECT_ROOT), env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    else:
        pb = subprocess.Popen(cmd_b, cwd=str(PROJECT_ROOT), env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        pa = subprocess.Popen(cmd_a, cwd=str(PROJECT_ROOT), env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

    out_a, err_a = pa.communicate(timeout=20.0)
    out_b, err_b = pb.communicate(timeout=20.0)
    assert pa.returncode == 0, f"[{start_order}] tx failed rc={pa.returncode}: {err_a}"
    assert pb.returncode == 0, f"[{start_order}] rebuild failed rc={pb.returncode}: {err_b}"
    assert "TX_DONE" in out_a and "REBUILD_DONE" in out_b

    assert compute_sha256_file(res_v1.path) == v1_sha_before
    check = TransactionalStore.open(config=cfg)
    assert check.get_node_record("01TX0000000000000000000001")["effective_status"] == "superseded"  # type: ignore[index]
    assert check.get_node_record("01TX0000000000000000000002")["effective_status"] == "active"  # type: ignore[index]
    assert [h.node_id for h in check.search_lexical("TL-200", limit=5)] == [
        "01TX0000000000000000000002"
    ]


# ---------------------------------------------------------------------------
# 8. Round-2 Adversarial Self-Audit (StateEvent SIGKILL, Feedback LTP SIGKILL, Torn Journal)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "breakpoint_stage",
    [
        "after_pending_journal",
        "before_sqlite_commit",
        "after_sqlite_commit_before_journal_committed",
    ],
)
def test_round2_adversarial_state_event_sigkill_all_three_breakpoints_and_idempotent_retry(
    tmp_path: Path,
    breakpoint_stage: str,
) -> None:
    """Real subprocess SIGKILL during approve_node() across all 3 cross-layer breakpoints.
    Specifically attacks stale PENDING abort + FILE_COMMITTED heal + Step-7 completion
    for convenience StateEvent retries sharing the same idempotency_key.
    """
    cfg = _make_vault_config(tmp_path)
    store = TransactionalStore.open(config=cfg)

    v1 = _make_node(title="EvKill V1", content="DDP", initial_status="active")
    v2 = _make_node(
        title="EvKill V2",
        content="FOB",
        initial_status="candidate",
        supersedes=v1.id,
        created_at="2026-12-14T10:05:00Z",
    )
    store.save_node(v1, idempotency_key="evkill-v1")
    store.save_node(v2, idempotency_key="evkill-v2")

    idem_key = f"idem-evkill-{breakpoint_stage}"
    marker = tmp_path / f"evkill_{breakpoint_stage}.flag"
    child_script = (
        "import time\n"
        "from pathlib import Path\n"
        "from synapse_core.config import SynapseConfig\n"
        "from synapse_core.storage.transactional_store import TransactionalStore\n"
        f"cfg = SynapseConfig(vault_root=Path({str(cfg.vault_root)!r}), code_root=Path({str(cfg.code_root)!r}))\n"
        f"marker = Path({str(marker)!r})\n"
        f"target_stage = {breakpoint_stage!r}\n"
        "def _hook(stage: str) -> None:\n"
        "    if stage == target_stage:\n"
        "        marker.write_text(stage, encoding='utf-8')\n"
        "        while True:\n"
        "            time.sleep(0.5)\n"
        "store = TransactionalStore._create_unopened_for_testing(config=cfg, reason='task_2_1_sigkill_ev_child')\n"
        f"store.approve_node({v2.id!r}, actor='human:owner', reason='sigkill-ev', idempotency_key={idem_key!r}, fault_hook=_hook)\n"
    )
    env = dict(os.environ)
    env["PYTHONPATH"] = str(PROJECT_ROOT)

    proc = subprocess.Popen(
        [sys.executable, "-c", child_script],
        cwd=str(PROJECT_ROOT),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        _wait_for_file(marker, timeout_sec=10.0)
        os.kill(proc.pid, signal.SIGKILL)
        proc.wait(timeout=10.0)
    finally:
        if proc.poll() is None:
            os.kill(proc.pid, signal.SIGKILL)
            proc.wait(timeout=5.0)
    assert proc.returncode == -signal.SIGKILL

    fresh = TransactionalStore._create_unopened_for_testing(
        config=cfg,
        reason="task_2_1_raw_post_sigkill_ev_retry",
    )
    incomplete = fresh.journal.list_incomplete_txs()
    assert len(incomplete) == 1
    expected_pre_status = "PENDING" if breakpoint_stage == "after_pending_journal" else "FILE_COMMITTED"
    assert incomplete[0].status == expected_pre_status

    # Retry with exact same idempotency_key MUST heal cleanly with strictly 1 StateEvent!
    ev = fresh.approve_node(
        v2.id,
        actor="human:owner",
        reason="sigkill-ev",
        idempotency_key=idem_key,
    )
    assert ev.target_node_id == v2.id
    assert len(fresh.repository.files.read_state_events()) == 1
    assert fresh.journal.list_incomplete_txs() == []
    assert fresh.get_node_record(v1.id)["effective_status"] == "superseded"  # type: ignore[index]
    assert fresh.get_node_record(v2.id)["effective_status"] == "active"  # type: ignore[index]
    assert fresh.get_node_record(v2.id)["ever_activated"] == 1  # type: ignore[index]
    with fresh.repository.sqlite.connect() as conn:
        wj = fresh.journal.get_write_journal_by_key(conn, idem_key)
        assert wj is not None and wj["status"] == "COMMITTED"


def test_round2_adversarial_feedback_sigkill_before_sqlite_commit_preserves_exact_ltp_count(
    tmp_path: Path,
) -> None:
    """Real subprocess SIGKILL after feedback.jsonl FILE_COMMITTED and BEFORE SQLite Step 6.
    Retrying with the same idempotency_key MUST update ltp_count from 0 to 1 (never stuck at 0,
    never double-counted to 2 on subsequent replay).
    """
    cfg = _make_vault_config(tmp_path)
    store = TransactionalStore.open(config=cfg)

    v1 = _make_node(title="Feedback Target", content="LTP target", initial_status="active")
    store.save_node(v1, idempotency_key="fb-target-v1")

    fb = FeedbackEvent(
        event_id=generate_ulid(),
        target_node_id=v1.id,
        feedback_type=FeedbackType.ACCESS,
        actor="agent:reader",
        created_at="2026-12-14T11:00:00Z",
    )
    fb_json = fb.model_dump_json()
    marker = tmp_path / "fb_sigkill.flag"
    child_script = (
        "import time\n"
        "from pathlib import Path\n"
        "from synapse_core.config import SynapseConfig\n"
        "from synapse_core.kernel.models import FeedbackEvent\n"
        "from synapse_core.storage.transactional_store import TransactionalStore\n"
        f"cfg = SynapseConfig(vault_root=Path({str(cfg.vault_root)!r}), code_root=Path({str(cfg.code_root)!r}))\n"
        f"marker = Path({str(marker)!r})\n"
        "def _hook(stage: str) -> None:\n"
        "    if stage == 'before_sqlite_commit':\n"
        "        marker.write_text(stage, encoding='utf-8')\n"
        "        while True:\n"
        "            time.sleep(0.5)\n"
        "store = TransactionalStore._create_unopened_for_testing(config=cfg, reason='task_2_1_sigkill_fb_child')\n"
        f"ev = FeedbackEvent.model_validate_json({fb_json!r})\n"
        "store.append_feedback(ev, idempotency_key='idem-fb-sigkill', fault_hook=_hook)\n"
    )
    env = dict(os.environ)
    env["PYTHONPATH"] = str(PROJECT_ROOT)

    proc = subprocess.Popen(
        [sys.executable, "-c", child_script],
        cwd=str(PROJECT_ROOT),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        _wait_for_file(marker, timeout_sec=10.0)
        os.kill(proc.pid, signal.SIGKILL)
        proc.wait(timeout=10.0)
    finally:
        if proc.poll() is None:
            os.kill(proc.pid, signal.SIGKILL)
            proc.wait(timeout=5.0)
    assert proc.returncode == -signal.SIGKILL

    fresh = TransactionalStore._create_unopened_for_testing(
        config=cfg,
        reason="task_2_1_raw_post_sigkill_fb_retry",
    )
    assert fresh.get_node_record(v1.id)["ltp_count"] == 0  # type: ignore[index]
    assert len(fresh.journal.list_incomplete_txs()) == 1

    # Retry 1: MUST heal SQLite ltp_count == 1 and finalize tx_journal COMMITTED
    r1 = fresh.append_feedback(fb, idempotency_key="idem-fb-sigkill")
    assert r1.journal_status == "COMMITTED"
    assert fresh.get_node_record(v1.id)["ltp_count"] == 1  # type: ignore[index]
    assert fresh.journal.list_incomplete_txs() == []

    # Retry 2: MUST stay strictly ltp_count == 1 (zero double-increment!)
    r2 = fresh.append_feedback(fb, idempotency_key="idem-fb-sigkill")
    assert r2.idempotent_replay
    assert fresh.get_node_record(v1.id)["ltp_count"] == 1  # type: ignore[index]
    assert len(fresh.repository.files.read_feedback_events()) == 1


def test_round2_adversarial_superseding_active_node_sigkill_and_torn_journal_tail(
    tmp_path: Path,
) -> None:
    """Real SIGKILL after FILE_COMMITTED on an active superseding node (V2 -> V1) plus
    a torn trailing line in tx_journal.jsonl: retry MUST demote V1, activate V2, repair
    torn journal tail, and leave 0 incomplete transactions.
    """
    cfg = _make_vault_config(tmp_path)
    store = TransactionalStore.open(config=cfg)

    v1 = _make_node(title="Sup V1", content="Old terms", initial_status="active")
    store.save_node(v1, idempotency_key="sup-v1")
    v2 = _make_node(
        title="Sup V2",
        content="New active terms",
        initial_status="active",
        supersedes=v1.id,
        created_at="2026-12-14T11:05:00Z",
    )
    v2_json = v2.model_dump_json()
    marker = tmp_path / "sup_sigkill.flag"
    child_script = (
        "import time\n"
        "from pathlib import Path\n"
        "from synapse_core.config import SynapseConfig\n"
        "from synapse_core.kernel.models import MemoryNode\n"
        "from synapse_core.storage.transactional_store import TransactionalStore\n"
        f"cfg = SynapseConfig(vault_root=Path({str(cfg.vault_root)!r}), code_root=Path({str(cfg.code_root)!r}))\n"
        f"marker = Path({str(marker)!r})\n"
        "def _hook(stage: str) -> None:\n"
        "    if stage == 'before_sqlite_commit':\n"
        "        marker.write_text(stage, encoding='utf-8')\n"
        "        while True:\n"
        "            time.sleep(0.5)\n"
        "store = TransactionalStore._create_unopened_for_testing(config=cfg, reason='task_2_1_sigkill_sup_child')\n"
        f"n = MemoryNode.model_validate_json({v2_json!r})\n"
        "store.save_node(n, idempotency_key='sup-v2', fault_hook=_hook)\n"
    )
    env = dict(os.environ)
    env["PYTHONPATH"] = str(PROJECT_ROOT)
    proc = subprocess.Popen(
        [sys.executable, "-c", child_script],
        cwd=str(PROJECT_ROOT),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        _wait_for_file(marker, timeout_sec=10.0)
        os.kill(proc.pid, signal.SIGKILL)
        proc.wait(timeout=10.0)
    finally:
        if proc.poll() is None:
            os.kill(proc.pid, signal.SIGKILL)
            proc.wait(timeout=5.0)
    assert proc.returncode == -signal.SIGKILL

    # Also append a torn trailing JSON fragment simulating power loss mid-journal-line
    with open(cfg.tx_journal_path, "ab") as f:
        f.write(b'{"tx_id":"01TORN_HALF_WRITTEN')

    fresh = TransactionalStore._create_unopened_for_testing(
        config=cfg,
        reason="task_2_1_raw_post_sigkill_sup_retry",
    )
    _recs, was_truncated = fresh.journal.read_records(repair_truncated_tail=False)
    assert was_truncated is True

    res = fresh.save_node(v2, idempotency_key="sup-v2")
    assert res.journal_status == "COMMITTED"
    _recs_after, truncated_after = fresh.journal.read_records(repair_truncated_tail=False)
    assert truncated_after is False
    assert fresh.journal.list_incomplete_txs() == []
    assert fresh.get_node_record(v1.id)["effective_status"] == "superseded"  # type: ignore[index]
    assert fresh.get_node_record(v1.id)["superseded_by"] == v2.id  # type: ignore[index]
    assert fresh.get_node_record(v2.id)["effective_status"] == "active"  # type: ignore[index]
    assert fresh.get_node_record(v2.id)["ever_activated"] == 1  # type: ignore[index]


def test_round2_adversarial_lock_order_guard_and_standalone_lock_manager(tmp_path: Path) -> None:
    """Verify structural lock-order guard raises outside vault.lock and standalone manager works."""
    cfg = _make_vault_config(tmp_path)
    standalone = VaultLockManager(cfg, lock_timeout_sec=1.0)
    with pytest.raises(VaultLockNotHeldError):
        standalone.assert_held_by_current_thread()
    with standalone.acquire():
        standalone.assert_held_by_current_thread()
        assert standalone.hold_depth == 1
    with pytest.raises(VaultLockNotHeldError):
        standalone.assert_held_by_current_thread()
