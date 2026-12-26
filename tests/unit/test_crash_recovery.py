"""Phase 2 / Task 2.2 tests: Multi-stage fault injection & automatic startup crash recovery.

Covers ALL FIVE fault scenarios specified in ``DEVELOPMENT_ROADMAP.md`` Task 2.2 and
``docs/ARCHITECTURE_v2.1.md`` §4.1 using real OS subprocesses + ``SIGKILL`` and real
SQLite commit failures:
1. Fault 1: Crash after ``PENDING`` (``after_pending_journal`` / ``before_replace`` ->
   safe ``ABORTED`` + ``.tmp`` cleanup; ``after_replace_before_dir_sync`` /
   ``after_jsonl_append_before_file_committed`` -> roll forward through SQLite to ``COMMITTED``).
2. Fault 2: Crash after ``FILE_COMMITTED`` before SQLite Step 6 (node incl. active
   predecessor supersession, ``capsule.yaml``, and ``feedback.jsonl`` LTP).
3. Fault 3: Crash after ``FILE_COMMITTED`` for ``audit/state_events.jsonl`` before SQLite Step 6.
4. Fault 4: SQLite Step 6 commit failure (transient bounded retry succeeds without duplicate
   file/JSONL writes; exhausted retries stay honestly at ``FILE_COMMITTED`` and heal on restart).
5. Fault 5: Crash after SQLite Step 6 committed (``write_journal='COMMITTED'``) and BEFORE
   Step 7 ``tx_journal.jsonl`` ``COMMITTED``.
Plus strict repeat-recovery idempotency, immutable history SHA-256 invariance, and global
lock-order (``VaultFileLock -> SQLite BEGIN IMMEDIATE``) multi-process concurrency.
"""

from __future__ import annotations

import os
import signal
import sqlite3
import subprocess
import sys
import time
from pathlib import Path

import pytest

from synapse_core.config import SynapseConfig, VaultPathGuard
from synapse_core.kernel.models import (
    CapsuleMetadata,
    FeedbackEvent,
    FeedbackType,
    MemoryNode,
    RigorProfile,
    generate_ulid,
)
from synapse_core.storage.locks import VaultFileLock, VaultLockTimeoutError
from synapse_core.storage.recovery import (
    CrashRecoveryEngine,
    CrashRecoveryReport,
    RecoveryCommitError,
)
from synapse_core.storage.transactional_store import (
    StartupRecoveryError,
    TransactionalStore,
)
from synapse_core.storage.vault_files import compute_sha256_file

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
    capsule_id: str = "cap_rec",
    scope: str = "entity_sandbox",
    entity_ref: str | None = "client:rec_co",
    title: str = "Recovery Node",
    content: str = "Incoterms FOB Shenzhen model REC-100.",
    binding_scope: str = "entity_default",
    slot_key: str | None = "incoterms",
    context_id: str | None = None,
    initial_status: str = "active",
    supersedes: str | None = None,
    trust_tier: str = "observed",
    created_at: str = "2026-12-14T12:00:00Z",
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


def _wait_for_marker(path: Path, *, timeout_sec: float = 10.0) -> None:
    deadline = time.monotonic() + timeout_sec
    while time.monotonic() < deadline:
        if path.exists():
            return
        time.sleep(0.01)
    raise AssertionError(f"Timed out waiting for marker file: {path}")


def _run_sigkill_child(cfg: SynapseConfig, marker: Path, child_script: str) -> None:
    """Spawn a real OS subprocess, confirm vault.lock is held at breakpoint, then SIGKILL (-9)."""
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
        _wait_for_marker(marker, timeout_sec=10.0)
        # Confirm child is actively holding vault.lock right before SIGKILL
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


def _list_managed_tmps(vault_root: Path) -> list[Path]:
    out: list[Path] = []
    for sub in ("core_self", "capsules", "audit"):
        base = vault_root / sub
        if base.exists():
            out.extend(p for p in base.rglob(".*.tmp") if p.is_file())
    return out


# ---------------------------------------------------------------------------
# Fault 1: Crash after PENDING (pre-replace abort + .tmp cleanup, & post-replace roll-forward)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("breakpoint_stage", ["after_pending_journal", "before_replace"])
def test_fault1_sigkill_after_pending_pre_replace_aborts_and_cleans_tmp(
    tmp_path: Path,
    breakpoint_stage: str,
) -> None:
    """Fault Scenario 1a: real subprocess SIGKILL after PENDING (before os.replace).
    Startup recovery MUST mark the tx ABORTED (never COMMITTED), clean leftover .tmp files,
    preserve existing authoritative files byte-for-byte, and leave SQLite consistent.
    """
    cfg = _make_vault_config(tmp_path)
    store = TransactionalStore.open(config=cfg)

    v1 = _make_node(title="Baseline V1", content="Immutable V1", initial_status="active")
    res_v1 = store.save_node(v1, idempotency_key="f1-base-v1")
    v1_sha = compute_sha256_file(res_v1.path)

    v2 = _make_node(
        title="Aborted V2",
        content="Never replaced",
        initial_status="candidate",
        supersedes=v1.id,
        created_at="2026-12-14T12:05:00Z",
    )
    marker = tmp_path / f"f1_{breakpoint_stage}.flag"
    child_script = (
        "import time\n"
        "from pathlib import Path\n"
        "from synapse_core.config import SynapseConfig\n"
        "from synapse_core.kernel.models import MemoryNode\n"
        "from synapse_core.storage.transactional_store import TransactionalStore\n"
        f"cfg = SynapseConfig(vault_root=Path({str(cfg.vault_root)!r}), code_root=Path({str(cfg.code_root)!r}))\n"
        f"marker = Path({str(marker)!r})\n"
        f"target = {breakpoint_stage!r}\n"
        "def _hook(stage: str) -> None:\n"
        "    if stage == target:\n"
        "        marker.write_text(stage, encoding='utf-8')\n"
        "        while True:\n"
        "            time.sleep(0.5)\n"
        "s = TransactionalStore._create_unopened_for_testing(config=cfg, reason='sigkill_fault1a_child')\n"
        f"n = MemoryNode.model_validate_json({v2.model_dump_json()!r})\n"
        "s.save_node(n, idempotency_key='f1-v2', fault_hook=_hook)\n"
    )
    _run_sigkill_child(cfg, marker, child_script)

    if breakpoint_stage == "before_replace":
        assert len(_list_managed_tmps(cfg.vault_root)) == 1

    # Restart with automatic startup recovery via formal TransactionalStore.open()!
    restarted = TransactionalStore.open(config=cfg)
    assert restarted.last_recovery_report is not None
    report: CrashRecoveryReport = restarted.last_recovery_report

    assert len(report.aborted_txs) == 1
    assert report.rolled_forward_txs == ()
    assert report.journal_finalized_txs == ()
    assert report.unresolved_txs == ()
    assert report.errors == ()
    if breakpoint_stage == "before_replace":
        assert len(report.cleaned_tmp_files) == 1
    assert _list_managed_tmps(cfg.vault_root) == []

    # Verify tx_journal recorded ABORTED (never COMMITTED!)
    latest = restarted.journal.latest_states_by_tx()
    assert latest[report.aborted_txs[0]].status == "ABORTED"
    assert restarted.journal.list_incomplete_txs() == []

    # Verify authoritative V1 untouched and V2 absent from both disk and SQLite
    assert compute_sha256_file(res_v1.path) == v1_sha
    assert not restarted.repository.files.node_path(v2).exists()
    assert restarted.get_node_record(v2.id) is None
    assert restarted.get_node_record(v1.id)["effective_status"] == "active"  # type: ignore[index]


@pytest.mark.parametrize(
    "kind,breakpoint_stage",
    [
        ("node", "after_replace_before_dir_sync"),
        ("state_event", "after_jsonl_append_before_file_committed"),
    ],
)
def test_fault1b_sigkill_pending_but_authoritative_landed_rolls_forward(
    tmp_path: Path,
    kind: str,
    breakpoint_stage: str,
) -> None:
    """Fault Scenario 1b: real subprocess SIGKILL after os.replace / JSONL append but BEFORE
    FILE_COMMITTED is logged (journal still shows PENDING while authoritative data landed).
    Startup recovery MUST sync parent dir, advance PENDING -> FILE_COMMITTED -> SQLite -> COMMITTED.
    """
    cfg = _make_vault_config(tmp_path)
    store = TransactionalStore.open(config=cfg)

    v1 = _make_node(title="F1b V1", content="Base", initial_status="active")
    res_v1 = store.save_node(v1, idempotency_key="f1b-v1")
    v1_sha = compute_sha256_file(res_v1.path)
    v2 = _make_node(
        title="F1b V2",
        content="Promoted model F1B-200",
        initial_status="candidate" if kind == "state_event" else "active",
        supersedes=v1.id,
        created_at="2026-12-14T12:05:00Z",
    )
    if kind == "state_event":
        store.save_node(v2, idempotency_key="f1b-v2-cand")

    marker = tmp_path / f"f1b_{kind}.flag"
    if kind == "node":
        op_line = f"s.save_node(MemoryNode.model_validate_json({v2.model_dump_json()!r}), idempotency_key='f1b-op', fault_hook=_hook)"
    else:
        op_line = f"s.approve_node({v2.id!r}, actor='human:owner', reason='f1b', idempotency_key='f1b-op', fault_hook=_hook)"

    child_script = (
        "import time\n"
        "from pathlib import Path\n"
        "from synapse_core.config import SynapseConfig\n"
        "from synapse_core.kernel.models import MemoryNode\n"
        "from synapse_core.storage.transactional_store import TransactionalStore\n"
        f"cfg = SynapseConfig(vault_root=Path({str(cfg.vault_root)!r}), code_root=Path({str(cfg.code_root)!r}))\n"
        f"marker = Path({str(marker)!r})\n"
        f"target = {breakpoint_stage!r}\n"
        "def _hook(stage: str) -> None:\n"
        "    if stage == target:\n"
        "        marker.write_text(stage, encoding='utf-8')\n"
        "        while True:\n"
        "            time.sleep(0.5)\n"
        "s = TransactionalStore._create_unopened_for_testing(config=cfg, reason='sigkill_fault1b_child')\n"
        f"{op_line}\n"
    )
    _run_sigkill_child(cfg, marker, child_script)

    pre = TransactionalStore(config=cfg)
    assert pre.journal.list_incomplete_txs()[0].status == "PENDING"

    restarted = TransactionalStore.open(config=cfg)
    assert restarted.last_recovery_report is not None
    report = restarted.last_recovery_report
    assert len(report.rolled_forward_txs) == 1
    assert report.aborted_txs == ()
    assert report.errors == ()
    assert restarted.journal.list_incomplete_txs() == []
    assert compute_sha256_file(res_v1.path) == v1_sha
    assert restarted.get_node_record(v1.id)["effective_status"] == "superseded"  # type: ignore[index]
    assert restarted.get_node_record(v1.id)["superseded_by"] == v2.id  # type: ignore[index]
    assert restarted.get_node_record(v2.id)["effective_status"] == "active"  # type: ignore[index]
    assert restarted.get_node_record(v2.id)["ever_activated"] == 1  # type: ignore[index]
    with restarted.repository.sqlite.connect() as conn:
        wj = restarted.journal.get_write_journal_by_key(conn, "f1b-op")
        assert wj is not None and wj["status"] == "COMMITTED"


# ---------------------------------------------------------------------------
# Fault 2: Crash after FILE_COMMITTED before SQLite Step 6 (Node, Capsule, Feedback)
# ---------------------------------------------------------------------------


def test_fault2_sigkill_after_file_committed_before_sqlite_node_capsule_feedback(
    tmp_path: Path,
) -> None:
    """Fault Scenario 2: real subprocess SIGKILL after FILE_COMMITTED, BEFORE SQLite commit,
    tested across node supersession, capsule metadata update, and feedback LTP append.
    Formal startup ``TransactionalStore.open(config=cfg)`` heals all 3 cleanly!
    """
    cfg = _make_vault_config(tmp_path)
    store = TransactionalStore.open(config=cfg)

    cap_v1 = CapsuleMetadata(
        capsule_id="cap_rec",
        schema_version="2.1.2",
        rigor_profile=RigorProfile.BALANCED,
        created_at="2026-12-14T12:00:00Z",
    )
    store.save_capsule(cap_v1, idempotency_key="f2-cap-v1")
    v1 = _make_node(title="F2 V1", content="Old terms", initial_status="active")
    res_v1 = store.save_node(v1, idempotency_key="f2-v1")
    v1_sha = compute_sha256_file(res_v1.path)

    # 2a) SIGKILL during active superseding node V2 -> V1 at before_sqlite_commit
    v2 = _make_node(
        title="F2 V2 Active",
        content="New terms model F2-900",
        initial_status="active",
        supersedes=v1.id,
        created_at="2026-12-14T12:05:00Z",
    )
    m_node = tmp_path / "f2_node.flag"
    _run_sigkill_child(
        cfg,
        m_node,
        (
            "import time\n"
            "from pathlib import Path\n"
            "from synapse_core.config import SynapseConfig\n"
            "from synapse_core.kernel.models import MemoryNode\n"
            "from synapse_core.storage.transactional_store import TransactionalStore\n"
            f"cfg = SynapseConfig(vault_root=Path({str(cfg.vault_root)!r}), code_root=Path({str(cfg.code_root)!r}))\n"
            f"marker = Path({str(m_node)!r})\n"
            "def _hook(stage: str) -> None:\n"
            "    if stage == 'before_sqlite_commit':\n"
            "        marker.write_text(stage, encoding='utf-8')\n"
            "        while True: time.sleep(0.5)\n"
            "s = TransactionalStore._create_unopened_for_testing(config=cfg, reason='sigkill_fault2a_child')\n"
            f"s.save_node(MemoryNode.model_validate_json({v2.model_dump_json()!r}), idempotency_key='f2-v2', fault_hook=_hook)\n"
        ),
    )

    # 2b) SIGKILL during capsule.yaml update at before_sqlite_commit
    cap_v2 = CapsuleMetadata(
        capsule_id="cap_rec",
        schema_version="2.1.2",
        rigor_profile=RigorProfile.STRICT,
        created_at="2026-12-14T12:00:00Z",
    )
    m_cap = tmp_path / "f2_cap.flag"
    _run_sigkill_child(
        cfg,
        m_cap,
        (
            "import time\n"
            "from pathlib import Path\n"
            "from synapse_core.config import SynapseConfig\n"
            "from synapse_core.kernel.models import CapsuleMetadata\n"
            "from synapse_core.storage.transactional_store import TransactionalStore\n"
            f"cfg = SynapseConfig(vault_root=Path({str(cfg.vault_root)!r}), code_root=Path({str(cfg.code_root)!r}))\n"
            f"marker = Path({str(m_cap)!r})\n"
            "def _hook(stage: str) -> None:\n"
            "    if stage == 'before_sqlite_commit':\n"
            "        marker.write_text(stage, encoding='utf-8')\n"
            "        while True: time.sleep(0.5)\n"
            "s = TransactionalStore._create_unopened_for_testing(config=cfg, reason='sigkill_fault2b_child')\n"
            f"s.save_capsule(CapsuleMetadata.model_validate_json({cap_v2.model_dump_json()!r}), idempotency_key='f2-cap-v2', fault_hook=_hook)\n"
        ),
    )

    # 2c) SIGKILL during feedback append on V2 at before_sqlite_commit
    fb = FeedbackEvent(
        event_id=generate_ulid(),
        target_node_id=v2.id,
        feedback_type=FeedbackType.ACCESS,
        actor="agent:reader",
        created_at="2026-12-14T12:10:00Z",
    )
    m_fb = tmp_path / "f2_fb.flag"
    _run_sigkill_child(
        cfg,
        m_fb,
        (
            "import time\n"
            "from pathlib import Path\n"
            "from synapse_core.config import SynapseConfig\n"
            "from synapse_core.kernel.models import FeedbackEvent\n"
            "from synapse_core.storage.transactional_store import TransactionalStore\n"
            f"cfg = SynapseConfig(vault_root=Path({str(cfg.vault_root)!r}), code_root=Path({str(cfg.code_root)!r}))\n"
            f"marker = Path({str(m_fb)!r})\n"
            "def _hook(stage: str) -> None:\n"
            "    if stage == 'before_sqlite_commit':\n"
            "        marker.write_text(stage, encoding='utf-8')\n"
            "        while True: time.sleep(0.5)\n"
            "s = TransactionalStore._create_unopened_for_testing(config=cfg, reason='sigkill_fault2c_child')\n"
            f"s.append_feedback(FeedbackEvent.model_validate_json({fb.model_dump_json()!r}), idempotency_key='f2-fb', fault_hook=_hook)\n"
        ),
    )

    # Pure construction inspects pre-recovery disk truth without disk side effects
    pre = TransactionalStore(config=cfg)
    assert not pre.is_ready_for_service
    assert len(pre.journal.list_incomplete_txs()) == 3
    assert all(r.status == "FILE_COMMITTED" for r in pre.journal.list_incomplete_txs())
    assert pre.repository.get_node_record(v2.id) is None
    assert pre.repository.sqlite.get_capsule("cap_rec")["rigor_profile"] == "balanced"  # type: ignore[index]

    # Automatic startup recovery via formal TransactionalStore.open() (zero caller retries!)
    healed = TransactionalStore.open(config=cfg)
    assert healed.is_ready_for_service
    report = healed.last_recovery_report
    assert report is not None
    assert len(report.rolled_forward_txs) == 3
    assert report.unresolved_txs == ()
    assert report.errors == ()
    assert healed.journal.list_incomplete_txs() == []

    # 100% consistency between authoritative files and SQLite
    assert compute_sha256_file(res_v1.path) == v1_sha
    assert healed.get_node_record(v1.id)["effective_status"] == "superseded"  # type: ignore[index]
    assert healed.get_node_record(v1.id)["superseded_by"] == v2.id  # type: ignore[index]
    assert healed.get_node_record(v2.id)["effective_status"] == "active"  # type: ignore[index]
    assert healed.get_node_record(v2.id)["ever_activated"] == 1  # type: ignore[index]
    assert healed.get_node_record(v2.id)["ltp_count"] == 1  # type: ignore[index]
    assert healed.repository.sqlite.get_capsule("cap_rec")["rigor_profile"] == "strict"  # type: ignore[index]
    assert [h.node_id for h in healed.search_lexical("F2-900", limit=5)] == [v2.id]
    with healed.repository.sqlite.connect() as conn:
        for k in ("f2-v2", "f2-cap-v2", "f2-fb"):
            wj = healed.journal.get_write_journal_by_key(conn, k)
            assert wj is not None and wj["status"] == "COMMITTED"


# ---------------------------------------------------------------------------
# Fault 3: Crash after FILE_COMMITTED for audit/state_events.jsonl before SQLite
# ---------------------------------------------------------------------------


def test_fault3_sigkill_after_state_event_file_committed_before_sqlite(tmp_path: Path) -> None:
    """Fault Scenario 3: real subprocess SIGKILL after APPROVE event appended to
    audit/state_events.jsonl (FILE_COMMITTED) and BEFORE SQLite Step 6 commit.
    Startup recovery MUST project V1->superseded, V2->active(ever_activated=1), advance
    projection_meta, update write_journal & sync_manifest, and mark tx COMMITTED.
    """
    cfg = _make_vault_config(tmp_path)
    store = TransactionalStore.open(config=cfg)

    v1 = _make_node(title="F3 V1", content="DDP", initial_status="active")
    res_v1 = store.save_node(v1, idempotency_key="f3-v1")
    v1_sha = compute_sha256_file(res_v1.path)
    v2 = _make_node(
        title="F3 V2",
        content="EXW",
        initial_status="candidate",
        supersedes=v1.id,
        created_at="2026-12-14T12:05:00Z",
    )
    store.save_node(v2, idempotency_key="f3-v2")

    marker = tmp_path / "f3_ev.flag"
    _run_sigkill_child(
        cfg,
        marker,
        (
            "import time\n"
            "from pathlib import Path\n"
            "from synapse_core.config import SynapseConfig\n"
            "from synapse_core.storage.transactional_store import TransactionalStore\n"
            f"cfg = SynapseConfig(vault_root=Path({str(cfg.vault_root)!r}), code_root=Path({str(cfg.code_root)!r}))\n"
            f"marker = Path({str(marker)!r})\n"
            "def _hook(stage: str) -> None:\n"
            "    if stage == 'before_sqlite_commit':\n"
            "        marker.write_text(stage, encoding='utf-8')\n"
            "        while True: time.sleep(0.5)\n"
            "s = TransactionalStore._create_unopened_for_testing(config=cfg, reason='sigkill_fault3_child')\n"
            f"s.approve_node({v2.id!r}, actor='human:owner', reason='f3', idempotency_key='f3-approve', fault_hook=_hook)\n"
        ),
    )

    pre = TransactionalStore(config=cfg)
    assert len(pre.repository.files.read_state_events()) == 1
    assert pre.repository.get_node_record(v2.id)["effective_status"] == "candidate"  # type: ignore[index]
    assert pre.repository.sqlite.get_projection_meta()["last_processed_event_id"] is None

    healed = TransactionalStore.open(config=cfg)
    assert healed.last_recovery_report is not None
    report = healed.last_recovery_report
    assert len(report.rolled_forward_txs) == 1
    assert report.unresolved_txs == ()
    assert report.errors == ()

    events = healed.repository.files.read_state_events()
    assert len(events) == 1
    assert compute_sha256_file(res_v1.path) == v1_sha
    assert healed.get_node_record(v1.id)["effective_status"] == "superseded"  # type: ignore[index]
    assert healed.get_node_record(v1.id)["superseded_by"] == v2.id  # type: ignore[index]
    assert healed.get_node_record(v2.id)["effective_status"] == "active"  # type: ignore[index]
    assert healed.get_node_record(v2.id)["ever_activated"] == 1  # type: ignore[index]
    meta = healed.get_projection_meta()
    assert meta["last_processed_event_id"] == events[0].event_id
    assert meta["last_applied_event_id"] == events[0].event_id
    assert healed.journal.list_incomplete_txs() == []


# ---------------------------------------------------------------------------
# Fault 4: SQLite Step 6 Commit Failures (Transient Bounded Retry + Exhausted -> Restart Heal)
# ---------------------------------------------------------------------------


def test_fault4a_transient_sqlite_commit_failure_recovers_via_bounded_retry(
    tmp_path: Path,
) -> None:
    """Fault Scenario 4a: inject transient sqlite3.OperationalError on the first 2 Step-6
    attempts for BOTH save_node and approve_node. Bounded retry (max_retries=3) MUST succeed
    on attempt 3 WITHOUT rewriting authoritative files or appending duplicate events.
    """
    cfg = _make_vault_config(tmp_path)
    store = TransactionalStore.open(
        config=cfg,
        sqlite_max_retries=3,
        sqlite_retry_backoff_sec=0.005,
    )

    v1 = _make_node(title="F4a V1", content="Base", initial_status="active")
    store.save_node(v1, idempotency_key="f4a-v1")

    # Inject 2 transient SQLite failures during save_node(v2)
    node_attempts = 0

    def _flaky_node(stage: str) -> None:
        nonlocal node_attempts
        if stage == "before_sqlite_commit":
            node_attempts += 1
            if node_attempts <= 2:
                raise sqlite3.OperationalError("database is locked (injected transient)")

    v2 = _make_node(
        title="F4a V2",
        content="Transient retry candidate",
        initial_status="candidate",
        supersedes=v1.id,
        created_at="2026-12-14T12:05:00Z",
    )
    res = store.save_node(v2, idempotency_key="f4a-v2", fault_hook=_flaky_node)
    assert node_attempts == 3
    assert res.journal_status == "COMMITTED"
    assert store.get_node_record(v2.id) is not None
    assert store.journal.list_incomplete_txs() == []

    # Verify only 1 tx_id was created for f4a-v2 (Step 1-5 NEVER duplicated!)
    recs, _ = store.journal.read_records()
    v2_txs = {r.tx_id for r in recs if r.idempotency_key == "f4a-v2"}
    assert len(v2_txs) == 1

    # Inject 2 transient SQLite failures during approve_node(v2)
    ev_attempts = 0

    def _flaky_ev(stage: str) -> None:
        nonlocal ev_attempts
        if stage == "before_sqlite_commit":
            ev_attempts += 1
            if ev_attempts <= 2:
                raise sqlite3.OperationalError("database is busy (injected transient)")

    ev = store.approve_node(
        v2.id,
        actor="human:owner",
        reason="f4a-transient",
        idempotency_key="f4a-approve",
        fault_hook=_flaky_ev,
    )
    assert ev_attempts == 3
    assert len(store.repository.files.read_state_events()) == 1
    assert store.get_node_record(v1.id)["effective_status"] == "superseded"  # type: ignore[index]
    assert store.get_node_record(v2.id)["effective_status"] == "active"  # type: ignore[index]
    assert store.get_projection_meta()["last_applied_event_id"] == ev.event_id
    assert store.journal.list_incomplete_txs() == []


def test_fault4b_exhausted_sqlite_commit_retries_stays_file_committed_and_heals_on_restart(
    tmp_path: Path,
) -> None:
    """Fault Scenario 4b: persistent sqlite3.OperationalError exhausts all bounded retries.
    - Operation raises sqlite3.OperationalError.
    - tx_journal.jsonl MUST stay honestly at FILE_COMMITTED (NEVER falsely COMMITTED!).
    - Restart recovery (even with 1 transient SQLite error during recovery!) heals 100%.
    """
    cfg = _make_vault_config(tmp_path)
    store = TransactionalStore.open(
        config=cfg,
        sqlite_max_retries=3,
        sqlite_retry_backoff_sec=0.005,
    )

    v1 = _make_node(title="F4b V1", content="Base", initial_status="active")
    store.save_node(v1, idempotency_key="f4b-v1")

    fail_count = 0

    def _always_fail_sqlite(stage: str) -> None:
        nonlocal fail_count
        if stage == "before_sqlite_commit":
            fail_count += 1
            raise sqlite3.OperationalError("injected persistent sqlite failure")

    v2 = _make_node(
        title="F4b V2",
        content="Persisted on disk, SQLite failed",
        initial_status="active",
        supersedes=v1.id,
        created_at="2026-12-14T12:05:00Z",
    )
    with pytest.raises(sqlite3.OperationalError, match="injected persistent"):
        store.save_node(v2, idempotency_key="f4b-v2", fault_hook=_always_fail_sqlite)

    assert fail_count == 3  # Bounded retry tried strictly max_retries=3 times!
    # CRITICAL: tx_journal MUST stay FILE_COMMITTED, NEVER COMMITTED!
    incomplete = store.journal.list_incomplete_txs()
    assert len(incomplete) == 1
    assert incomplete[0].status == "FILE_COMMITTED"
    assert store.get_node_record(v2.id) is None
    assert store.get_node_record(v1.id)["effective_status"] == "active"  # type: ignore[index]

    # Restart recovery with 1 transient SQLite failure inside recovery itself!
    rec_attempts = 0

    def _flaky_recovery(stage: str) -> None:
        nonlocal rec_attempts
        if stage == "before_recovery_sqlite_commit":
            rec_attempts += 1
            if rec_attempts == 1:
                raise sqlite3.OperationalError("transient lock during recovery")

    restarted = TransactionalStore(
        config=cfg,
        sqlite_max_retries=3,
        sqlite_retry_backoff_sec=0.005,
    )
    report = restarted.recover_on_startup(fault_hook=_flaky_recovery)
    assert rec_attempts == 2
    assert report.sqlite_retry_attempts == 1
    assert len(report.rolled_forward_txs) == 1
    assert report.unresolved_txs == ()
    assert report.errors == ()
    assert restarted.journal.list_incomplete_txs() == []
    healed = TransactionalStore.open(config=cfg)
    assert healed.get_node_record(v1.id)["effective_status"] == "superseded"  # type: ignore[index]
    assert healed.get_node_record(v2.id)["effective_status"] == "active"  # type: ignore[index]
    assert healed.get_node_record(v2.id)["ever_activated"] == 1  # type: ignore[index]


# ---------------------------------------------------------------------------
# Fault 5: SQLite Step 6 Committed, BEFORE Step 7 tx_journal COMMITTED (Real SIGKILL)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("kind", ["node", "state_event", "feedback"])
def test_fault5_sigkill_after_sqlite_commit_before_journal_committed(
    tmp_path: Path,
    kind: str,
) -> None:
    """Fault Scenario 5: real subprocess SIGKILL AFTER SQLite Step 6 committed
    (write_journal='COMMITTED') and BEFORE Step 7 appended COMMITTED to tx_journal.jsonl.
    Startup recovery MUST finalize tx_journal to COMMITTED without duplicating files,
    state events, or feedback LTP increments.
    """
    cfg = _make_vault_config(tmp_path)
    store = TransactionalStore.open(config=cfg)

    v1 = _make_node(title="F5 V1", content="Base", initial_status="active")
    res_v1 = store.save_node(v1, idempotency_key="f5-v1")
    v1_sha = compute_sha256_file(res_v1.path)

    v2 = _make_node(
        title="F5 V2",
        content="Target V2",
        initial_status="candidate" if kind == "state_event" else "active",
        supersedes=v1.id,
        created_at="2026-12-14T12:05:00Z",
    )
    if kind == "state_event":
        store.save_node(v2, idempotency_key="f5-v2-cand")

    fb = FeedbackEvent(
        event_id=generate_ulid(),
        target_node_id=v1.id,
        feedback_type=FeedbackType.ACCESS,
        actor="agent:reader",
        created_at="2026-12-14T12:10:00Z",
    )

    marker = tmp_path / f"f5_{kind}.flag"
    if kind == "node":
        op_line = f"s.save_node(MemoryNode.model_validate_json({v2.model_dump_json()!r}), idempotency_key='f5-op', fault_hook=_hook)"
    elif kind == "state_event":
        op_line = f"s.approve_node({v2.id!r}, actor='human:owner', reason='f5', idempotency_key='f5-op', fault_hook=_hook)"
    else:
        op_line = f"s.append_feedback(FeedbackEvent.model_validate_json({fb.model_dump_json()!r}), idempotency_key='f5-op', fault_hook=_hook)"

    _run_sigkill_child(
        cfg,
        marker,
        (
            "import time\n"
            "from pathlib import Path\n"
            "from synapse_core.config import SynapseConfig\n"
            "from synapse_core.kernel.models import FeedbackEvent, MemoryNode\n"
            "from synapse_core.storage.transactional_store import TransactionalStore\n"
            f"cfg = SynapseConfig(vault_root=Path({str(cfg.vault_root)!r}), code_root=Path({str(cfg.code_root)!r}))\n"
            f"marker = Path({str(marker)!r})\n"
            "def _hook(stage: str) -> None:\n"
            "    if stage == 'after_sqlite_commit_before_journal_committed':\n"
            "        marker.write_text(stage, encoding='utf-8')\n"
            "        while True: time.sleep(0.5)\n"
            "s = TransactionalStore._create_unopened_for_testing(config=cfg, reason='sigkill_fault5_child')\n"
            f"{op_line}\n"
        ),
    )

    pre = TransactionalStore(config=cfg)
    incomplete = pre.journal.list_incomplete_txs()
    assert len(incomplete) == 1
    assert incomplete[0].status == "FILE_COMMITTED"
    with pre.repository.sqlite.connect() as conn:
        wj = pre.journal.get_write_journal_by_key(conn, "f5-op")
        assert wj is not None and wj["status"] == "COMMITTED"

    restarted = TransactionalStore.open(config=cfg)
    assert restarted.last_recovery_report is not None
    report = restarted.last_recovery_report
    assert len(report.journal_finalized_txs) == 1
    assert report.rolled_forward_txs == ()
    assert report.aborted_txs == ()
    assert report.unresolved_txs == ()
    assert report.errors == ()
    assert restarted.journal.list_incomplete_txs() == []
    assert compute_sha256_file(res_v1.path) == v1_sha

    if kind == "feedback":
        # CRITICAL: ltp_count MUST remain 1 (NEVER double-incremented to 2!)
        assert restarted.get_node_record(v1.id)["ltp_count"] == 1  # type: ignore[index]
        assert len(restarted.repository.files.read_feedback_events()) == 1
    elif kind == "state_event":
        assert len(restarted.repository.files.read_state_events()) == 1
        assert restarted.get_node_record(v2.id)["effective_status"] == "active"  # type: ignore[index]
    else:
        assert restarted.get_node_record(v2.id)["effective_status"] == "active"  # type: ignore[index]


# ---------------------------------------------------------------------------
# Idempotency on Repeated Recovery + Concurrent Recovery vs Writer Lock Order
# ---------------------------------------------------------------------------


def test_recovery_strictly_idempotent_across_repeated_runs(tmp_path: Path) -> None:
    """Running recovery 3 times in a row produces zero extra journal lines, zero file mutations,
    and identical SQLite state on runs 2 and 3.
    """
    cfg = _make_vault_config(tmp_path)
    store = TransactionalStore.open(config=cfg)
    v1 = _make_node(title="IdemRec V1", content="Base", initial_status="active")
    res_v1 = store.save_node(v1, idempotency_key="ir-v1")
    v1_sha = compute_sha256_file(res_v1.path)

    # Plant an orphaned managed .tmp file and a torn journal tail
    orphan_tmp = res_v1.path.parent / ".orphan.01TEST.99999.tmp"
    orphan_tmp.write_bytes(b"orphan-temp")
    with open(cfg.tx_journal_path, "ab") as f:
        f.write(b'{"tx_id":"01TORN_TAIL')

    engine = CrashRecoveryEngine(store)
    r1 = engine.recover()
    assert r1.truncated_journal_tail is True
    assert len(r1.cleaned_tmp_files) == 1
    assert not orphan_tmp.exists()
    assert r1.errors == ()

    journal_sha_after_r1 = compute_sha256_file(cfg.tx_journal_path)
    nodes_after_r1 = store.list_node_records()

    # Runs 2 and 3 MUST be strict byte-level no-ops!
    r2 = engine.recover()
    r3 = engine.recover()
    for rep in (r2, r3):
        assert rep.rolled_forward_txs == ()
        assert rep.journal_finalized_txs == ()
        assert rep.aborted_txs == ()
        assert rep.unresolved_txs == ()
        assert rep.cleaned_tmp_files == ()
        assert rep.truncated_journal_tail is False
        assert rep.errors == ()
    assert compute_sha256_file(cfg.tx_journal_path) == journal_sha_after_r1
    assert compute_sha256_file(res_v1.path) == v1_sha
    assert store.list_node_records() == nodes_after_r1


def test_multiprocess_startup_recovery_and_concurrent_writer_no_deadlock(
    tmp_path: Path,
) -> None:
    """Verify CrashRecoveryEngine obeys global lock order ``VaultFileLock -> SQLite``
    concurrently with an active TransactionalStore writer subprocess (exit codes 0, 0).
    """
    cfg = _make_vault_config(tmp_path)
    store = TransactionalStore.open(config=cfg)
    v1 = _make_node(title="ConcRec V1", content="Base", initial_status="active")
    store.save_node(v1, idempotency_key="cr-v1")

    # Leave one real SIGKILL FILE_COMMITTED node V2 pending recovery
    v2 = _make_node(
        title="ConcRec V2",
        content="Unrecovered V2",
        initial_status="candidate",
        supersedes=v1.id,
        created_at="2026-12-14T12:05:00Z",
    )
    marker = tmp_path / "cr_v2.flag"
    _run_sigkill_child(
        cfg,
        marker,
        (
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
            "        while True: time.sleep(0.5)\n"
            "s = TransactionalStore._create_unopened_for_testing(config=cfg, reason='sigkill_concrec_child')\n"
            f"s.save_node(MemoryNode.model_validate_json({v2.model_dump_json()!r}), idempotency_key='cr-v2', fault_hook=_hook)\n"
        ),
    )

    v3 = _make_node(
        title="ConcRec V3",
        content="Concurrent standalone write",
        binding_scope="standalone",
        slot_key=None,
        created_at="2026-12-14T12:06:00Z",
    )
    env = dict(os.environ)
    env["PYTHONPATH"] = str(PROJECT_ROOT)

    rec_script = (
        "from pathlib import Path\n"
        "from synapse_core.config import SynapseConfig\n"
        "from synapse_core.storage.transactional_store import TransactionalStore\n"
        f"cfg = SynapseConfig(vault_root=Path({str(cfg.vault_root)!r}), code_root=Path({str(cfg.code_root)!r}))\n"
        "s = TransactionalStore.open(config=cfg, lock_timeout_sec=10.0)\n"
        "assert s.is_ready_for_service\n"
        "assert s.last_recovery_report is not None and s.last_recovery_report.errors == ()\n"
        "print('REC_OK')\n"
    )
    writer_script = (
        "from pathlib import Path\n"
        "from synapse_core.config import SynapseConfig\n"
        "from synapse_core.kernel.models import MemoryNode\n"
        "from synapse_core.storage.transactional_store import TransactionalStore\n"
        f"cfg = SynapseConfig(vault_root=Path({str(cfg.vault_root)!r}), code_root=Path({str(cfg.code_root)!r}))\n"
        "s = TransactionalStore.open(config=cfg, lock_timeout_sec=10.0)\n"
        f"s.save_node(MemoryNode.model_validate_json({v3.model_dump_json()!r}), idempotency_key='cr-v3')\n"
        "print('WRITER_OK')\n"
    )

    pa = subprocess.Popen(
        [sys.executable, "-c", rec_script],
        cwd=str(PROJECT_ROOT),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    pb = subprocess.Popen(
        [sys.executable, "-c", writer_script],
        cwd=str(PROJECT_ROOT),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    out_a, err_a = pa.communicate(timeout=20.0)
    out_b, err_b = pb.communicate(timeout=20.0)
    assert pa.returncode == 0, f"Recovery process failed rc={pa.returncode}: {err_a}"
    assert pb.returncode == 0, f"Writer process failed rc={pb.returncode}: {err_b}"
    assert "REC_OK" in out_a and "WRITER_OK" in out_b

    check = TransactionalStore.open(config=cfg)
    assert check.journal.list_incomplete_txs() == []
    assert check.get_node_record(v1.id) is not None
    assert check.get_node_record(v2.id) is not None
    assert check.get_node_record(v3.id) is not None


# ---------------------------------------------------------------------------
# Round-2 Adversarial Self-Audit Tests
# ---------------------------------------------------------------------------


def test_round2_adversarial_step6_commit_failure_with_caught_up_projection_still_retries_cleanly(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Adversarial Attack 3B: SQLite starts lagging (so caught_up=True inside save_node) AND
    Attempt 1's SQLite conn.commit() raises transient sqlite3.OperationalError.
    The except handler MUST roll back cleanly (never call conn.commit() again inside except!)
    so bounded Step-6 retry succeeds on Attempt 2 without rewriting the authoritative .md file.
    """
    cfg = _make_vault_config(tmp_path)
    store = TransactionalStore.open(
        config=cfg,
        sqlite_max_retries=3,
        sqlite_retry_backoff_sec=0.005,
    )

    v1 = _make_node(title="LagRetry V1", content="Base", initial_status="active")
    store.save_node(v1, idempotency_key="lr-v1")
    v1_cand = _make_node(
        title="LagRetry V1b",
        content="External event target",
        initial_status="candidate",
        supersedes=v1.id,
        created_at="2026-12-14T12:01:00Z",
    )
    store.save_node(v1_cand, idempotency_key="lr-v1b")

    # Create deliberate SQLite projection lag so save_node triggers caught_up=True!
    from synapse_core.kernel.models import StateEvent, StateEventType

    ext_ev = StateEvent(
        event_id=generate_ulid(),
        event_type=StateEventType.APPROVE,
        target_node_id=v1_cand.id,
        actor="external:sync",
        created_at="2026-12-14T12:02:00Z",
        expected_predecessor_id=v1.id,
        reason="create lag",
    )
    store.repository.files.append_state_event(ext_ev)

    # Wrap sqlite.connect() so Attempt 1's commit() fails with sqlite3.OperationalError!
    from contextlib import contextmanager

    orig_connect = store.repository.sqlite.connect
    commit_calls = 0

    class _FlakyConnProxy:
        def __init__(self, real_conn: sqlite3.Connection) -> None:
            self._real = real_conn
            self._in_immediate = False

        def execute(self, *args, **kwargs):
            if args and str(args[0]).strip().upper().startswith("BEGIN IMMEDIATE"):
                self._in_immediate = True
            return self._real.execute(*args, **kwargs)

        def commit(self) -> None:
            nonlocal commit_calls
            if self._in_immediate:
                commit_calls += 1
                if commit_calls <= 2:
                    # Fail attempts 1 & 2 (and any buggy commit inside except!)
                    raise sqlite3.OperationalError("database is locked on commit")
            self._real.commit()

        def rollback(self) -> None:
            self._real.rollback()

    @contextmanager
    def _flaky_connect():
        with orig_connect() as real_conn:
            yield _FlakyConnProxy(real_conn)

    monkeypatch.setattr(store.repository.sqlite, "connect", _flaky_connect)

    v2 = _make_node(
        title="LagRetry Standalone",
        content="Must succeed on bounded retry",
        binding_scope="standalone",
        slot_key=None,
        created_at="2026-12-14T12:05:00Z",
    )
    res = store.save_node(v2, idempotency_key="lr-v2")
    assert res.journal_status == "COMMITTED"
    assert commit_calls == 3  # Failed on attempts 1 & 2, succeeded on attempt 3!
    assert store.journal.list_incomplete_txs() == []
    assert store.get_node_record(v2.id) is not None
    assert store.get_node_record(v1_cand.id)["effective_status"] == "active"  # type: ignore[index]


def test_round2_adversarial_sigkill_during_recovery_itself_heals_on_second_restart(
    tmp_path: Path,
) -> None:
    """Real subprocess SIGKILL *during* CrashRecoveryEngine.recover() itself (after SQLite
    Step 6 commits, before Step 7 tx_journal COMMITTED): a second restart MUST finalize
    Step 7 idempotently with zero duplicates and zero double-counted LTP.
    """
    cfg = _make_vault_config(tmp_path)
    store = TransactionalStore.open(config=cfg)

    v1 = _make_node(title="RecKill V1", content="Base", initial_status="active")
    store.save_node(v1, idempotency_key="rk-v1")
    fb = FeedbackEvent(
        event_id=generate_ulid(),
        target_node_id=v1.id,
        feedback_type=FeedbackType.ACCESS,
        actor="agent:reader",
        created_at="2026-12-14T12:10:00Z",
    )

    # Crash 1: SIGKILL during append_feedback before SQLite commit
    m1 = tmp_path / "rk_c1.flag"
    _run_sigkill_child(
        cfg,
        m1,
        (
            "import time\n"
            "from pathlib import Path\n"
            "from synapse_core.config import SynapseConfig\n"
            "from synapse_core.kernel.models import FeedbackEvent\n"
            "from synapse_core.storage.transactional_store import TransactionalStore\n"
            f"cfg = SynapseConfig(vault_root=Path({str(cfg.vault_root)!r}), code_root=Path({str(cfg.code_root)!r}))\n"
            f"marker = Path({str(m1)!r})\n"
            "def _hook(stage: str) -> None:\n"
            "    if stage == 'before_sqlite_commit':\n"
            "        marker.write_text(stage, encoding='utf-8')\n"
            "        while True: time.sleep(0.5)\n"
            "s = TransactionalStore._create_unopened_for_testing(config=cfg, reason='sigkill_reckill_child')\n"
            f"s.append_feedback(FeedbackEvent.model_validate_json({fb.model_dump_json()!r}), idempotency_key='rk-fb', fault_hook=_hook)\n"
        ),
    )

    # Crash 2: SIGKILL *inside* recover_on_startup() after SQLite committed, before Step 7!
    m2 = tmp_path / "rk_c2.flag"
    _run_sigkill_child(
        cfg,
        m2,
        (
            "import time\n"
            "from pathlib import Path\n"
            "from synapse_core.config import SynapseConfig\n"
            "from synapse_core.storage.transactional_store import TransactionalStore\n"
            f"cfg = SynapseConfig(vault_root=Path({str(cfg.vault_root)!r}), code_root=Path({str(cfg.code_root)!r}))\n"
            f"marker = Path({str(m2)!r})\n"
            "def _hook(stage: str) -> None:\n"
            "    if stage == 'after_recovery_sqlite_before_journal_committed':\n"
            "        marker.write_text(stage, encoding='utf-8')\n"
            "        while True: time.sleep(0.5)\n"
            "s = TransactionalStore(config=cfg)\n"
            "s.recover_on_startup(fault_hook=_hook)\n"
        ),
    )

    # Restart 3: formal open() recovers cleanly, finalizes Step 7, ltp_count stays strictly 1!
    final_store = TransactionalStore.open(config=cfg)
    assert final_store.last_recovery_report is not None
    rep = final_store.last_recovery_report
    assert len(rep.journal_finalized_txs) == 1
    assert rep.rolled_forward_txs == ()
    assert rep.errors == ()
    assert final_store.journal.list_incomplete_txs() == []
    assert final_store.get_node_record(v1.id)["ltp_count"] == 1  # type: ignore[index]
    assert len(final_store.repository.files.read_feedback_events()) == 1


def test_round2_adversarial_corrupted_file_committed_and_malicious_tmp_path_never_marked_committed(
    tmp_path: Path,
) -> None:
    """Adversarial corruption & path-traversal defense:
    - FILE_COMMITTED tx whose authoritative .md file was tampered (SHA-256 mismatch) MUST NOT
      be marked COMMITTED or ABORTED, and MUST be reported in unresolved_txs & errors.
    - Corrupted journal record setting tmp_relpath to an authoritative .md file OR a '../'
      traversal path MUST NOT unlink the authoritative file or outside file.
    """
    from synapse_core.storage.journal import TxJournalRecord

    cfg = _make_vault_config(tmp_path)
    store = TransactionalStore.open(config=cfg)

    v1 = _make_node(title="Protected V1", content="Immutable truth", initial_status="active")
    res_v1 = store.save_node(v1, idempotency_key="prot-v1")
    v1_sha = compute_sha256_file(res_v1.path)

    outside_tmp = tmp_path / ".outside.01EVIL.1.tmp"
    outside_tmp.write_bytes(b"outside-secret")

    # Craft 2 adversarial unfinished journal records:
    # 1) FILE_COMMITTED pointing to a tampered/non-matching SHA-256 with malicious tmp_relpath=v1
    bad_fc_tx = generate_ulid()
    bad_pend_tx = generate_ulid()
    with store.locks.acquire():
        store.journal.append_record(
            TxJournalRecord(
                tx_id=bad_fc_tx,
                idempotency_key="bad-fc",
                operation="write_node",
                target_relpath=res_v1.relpath,
                tmp_relpath=res_v1.relpath,  # Malicious: authoritative .md disguised as tmp!
                expected_sha256="f" * 64,  # Mismatched SHA-256!
                event_id=None,
                status="FILE_COMMITTED",
                created_at="2026-12-14T12:20:00Z",
            )
        )
        store.journal.append_record(
            TxJournalRecord(
                tx_id=bad_pend_tx,
                idempotency_key="bad-pend",
                operation="write_node",
                target_relpath="capsules/cap_rec/factual/01MISSING00000000000000000.md",
                tmp_relpath="../.outside.01EVIL.1.tmp",  # Malicious traversal!
                expected_sha256="a" * 64,
                event_id=None,
                status="PENDING",
                created_at="2026-12-14T12:21:00Z",
            )
        )

    rep = store.recover_on_startup()
    # Protected V1 and outside file MUST remain 100% untouched!
    assert res_v1.path.exists()
    assert compute_sha256_file(res_v1.path) == v1_sha
    assert outside_tmp.exists()

    # bad_fc_tx MUST stay unresolved (NEVER marked COMMITTED!), bad_pend_tx aborted cleanly
    assert bad_fc_tx in rep.unresolved_txs
    assert bad_fc_tx not in rep.rolled_forward_txs
    assert bad_fc_tx not in rep.journal_finalized_txs
    assert bad_pend_tx in rep.aborted_txs
    assert len(rep.errors) >= 3  # non-tmp refusal + traversal refusal + SHA-256 mismatch!
    assert store.journal.latest_states_by_tx()[bad_fc_tx].status == "FILE_COMMITTED"


def test_round2_adversarial_recovery_exhausted_sqlite_retries_leaves_journal_file_committed(
    tmp_path: Path,
) -> None:
    """When CrashRecoveryEngine itself hits persistent SQLite failures exceeding max_retries:
    - raise_on_sqlite_failure=False returns unresolved_txs & leaves tx_journal at FILE_COMMITTED.
    - raise_on_sqlite_failure=True raises RecoveryCommitError & leaves tx_journal at FILE_COMMITTED.
    - Once SQLite recovers, subsequent recover() finishes cleanly.
    """
    cfg = _make_vault_config(tmp_path)
    store = TransactionalStore.open(config=cfg, sqlite_max_retries=2, sqlite_retry_backoff_sec=0.005)

    v1 = _make_node(title="RecExh V1", content="Base", initial_status="active")
    marker = tmp_path / "rec_exh.flag"
    _run_sigkill_child(
        cfg,
        marker,
        (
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
            "        while True: time.sleep(0.5)\n"
            "s = TransactionalStore._create_unopened_for_testing(config=cfg, reason='sigkill_recexh_child')\n"
            f"s.save_node(MemoryNode.model_validate_json({v1.model_dump_json()!r}), idempotency_key='re-v1', fault_hook=_hook)\n"
        ),
    )

    def _always_fail(stage: str) -> None:
        if stage == "before_recovery_sqlite_commit":
            raise sqlite3.OperationalError("persistent recovery sqlite failure")

    # Mode 1: non-raising report
    r_fail = store.recover_on_startup(fault_hook=_always_fail, raise_on_sqlite_failure=False)
    assert len(r_fail.unresolved_txs) == 1
    assert r_fail.rolled_forward_txs == ()
    assert r_fail.sqlite_retry_attempts == 1  # max_retries=2 -> 1 retry after initial attempt
    assert store.journal.list_incomplete_txs()[0].status == "FILE_COMMITTED"

    # Mode 2: raising RecoveryCommitError
    with pytest.raises(RecoveryCommitError):
        store.recover_on_startup(fault_hook=_always_fail, raise_on_sqlite_failure=True)
    assert store.journal.list_incomplete_txs()[0].status == "FILE_COMMITTED"

    # Mode 3: SQLite recovers -> clean roll-forward to COMMITTED!
    r_ok = store.recover_on_startup()
    assert len(r_ok.rolled_forward_txs) == 1
    assert r_ok.unresolved_txs == ()
    assert r_ok.errors == ()
    assert store.journal.list_incomplete_txs() == []
    assert store.get_node_record(v1.id) is not None


# ---------------------------------------------------------------------------
# Formal Startup Entrypoint Tests: Pure __init__ vs Fail-Closed TransactionalStore.open()
# ---------------------------------------------------------------------------


def test_pure_constructor_has_zero_disk_side_effects_on_uninitialized_or_missing_vault(
    tmp_path: Path,
) -> None:
    """Requirement 4: pure TransactionalStore(config=cfg) MUST NOT create .synapse/,
    vault.lock, or index.db on an uninitialized or non-existent Vault.
    """
    # Case A: Non-existent vault_root
    code_root = tmp_path / "code_missing"
    missing_vault = tmp_path / "nonexistent_vault"
    VaultPathGuard.assert_not_formal_vault(missing_vault)
    cfg_missing = SynapseConfig(vault_root=missing_vault, code_root=code_root)

    pure_missing = TransactionalStore(config=cfg_missing)
    assert not pure_missing.is_ready_for_service
    assert pure_missing.last_recovery_report is None
    assert not missing_vault.exists()
    assert not cfg_missing.derived_dir.exists()
    assert not cfg_missing.vault_lock_path.exists()
    assert not cfg_missing.index_db_path.exists()

    # Formal open() on non-existent vault MUST fail closed without creating .synapse/
    with pytest.raises(StartupRecoveryError):
        TransactionalStore.open(config=cfg_missing)
    assert not missing_vault.exists()
    assert not cfg_missing.derived_dir.exists()

    # Case B: Existing empty Vault skeleton (not yet initialized)
    cfg_empty = _make_vault_config(tmp_path / "empty_case")
    pure_empty = TransactionalStore(config=cfg_empty)
    assert not pure_empty.is_ready_for_service
    with pytest.raises(StartupRecoveryError):
        pure_empty.assert_ready_for_service()
    assert pure_empty.last_recovery_report is None
    assert not cfg_empty.derived_dir.exists()
    assert not cfg_empty.vault_lock_path.exists()
    assert not cfg_empty.index_db_path.exists()

    opened_empty = TransactionalStore.open(config=cfg_empty)
    opened_empty.assert_ready_for_service()
    assert opened_empty.is_ready_for_service


def test_open_automatically_recovers_and_consecutive_opens_are_strictly_idempotent(
    tmp_path: Path,
) -> None:
    """Requirements 1 & 6: TransactionalStore.open() automatically recovers unfinished
    transactions on startup; consecutive open() calls are strictly idempotent (zero extra
    journal bytes, zero duplicate events/LTP, identical authoritative SHA-256).
    """
    cfg = _make_vault_config(tmp_path)
    init_store = TransactionalStore.open(config=cfg)
    assert init_store.is_ready_for_service

    v1 = _make_node(title="OpenIdem V1", content="Base", initial_status="active")
    res_v1 = init_store.save_node(v1, idempotency_key="oi-v1")
    v1_sha = compute_sha256_file(res_v1.path)
    v2 = _make_node(
        title="OpenIdem V2",
        content="Candidate",
        initial_status="candidate",
        supersedes=v1.id,
        created_at="2026-12-14T12:05:00Z",
    )
    init_store.save_node(v2, idempotency_key="oi-v2")

    # Real SIGKILL during approve_node before SQLite Step 6
    marker = tmp_path / "oi_sigkill.flag"
    _run_sigkill_child(
        cfg,
        marker,
        (
            "import time\n"
            "from pathlib import Path\n"
            "from synapse_core.config import SynapseConfig\n"
            "from synapse_core.storage.transactional_store import TransactionalStore\n"
            f"cfg = SynapseConfig(vault_root=Path({str(cfg.vault_root)!r}), code_root=Path({str(cfg.code_root)!r}))\n"
            f"marker = Path({str(marker)!r})\n"
            "def _hook(stage: str) -> None:\n"
            "    if stage == 'before_sqlite_commit':\n"
            "        marker.write_text(stage, encoding='utf-8')\n"
            "        while True: time.sleep(0.5)\n"
            "s = TransactionalStore._create_unopened_for_testing(config=cfg, reason='sigkill_open_idem_child')\n"
            f"s.approve_node({v2.id!r}, actor='human:owner', reason='open-test', idempotency_key='oi-app', fault_hook=_hook)\n"
        ),
    )

    # First open() automatically recovers without any manual recover_on_startup() call!
    s1 = TransactionalStore.open(config=cfg)
    assert s1.is_ready_for_service
    assert s1.last_recovery_report is not None
    assert len(s1.last_recovery_report.rolled_forward_txs) == 1
    assert s1.last_recovery_report.errors == ()
    assert s1.get_node_record(v1.id)["effective_status"] == "superseded"  # type: ignore[index]
    assert s1.get_node_record(v2.id)["effective_status"] == "active"  # type: ignore[index]
    assert s1.get_node_record(v2.id)["ever_activated"] == 1  # type: ignore[index]

    journal_sha_1 = compute_sha256_file(cfg.tx_journal_path)
    nodes_1 = s1.list_node_records()

    # Consecutive open() calls #2 and #3 are strict byte-level no-ops!
    s2 = TransactionalStore.open(config=cfg)
    s3 = TransactionalStore.open(config=cfg)
    for s in (s2, s3):
        assert s.is_ready_for_service
        rep = s.last_recovery_report
        assert rep is not None
        assert rep.rolled_forward_txs == ()
        assert rep.journal_finalized_txs == ()
        assert rep.aborted_txs == ()
        assert rep.unresolved_txs == ()
        assert rep.errors == ()
    assert compute_sha256_file(cfg.tx_journal_path) == journal_sha_1
    assert compute_sha256_file(res_v1.path) == v1_sha
    assert s3.list_node_records() == nodes_1
    assert len(s3.repository.files.read_state_events()) == 1


def test_open_fails_closed_when_recovery_has_unresolved_corruption_or_sqlite_failure(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Requirement 3: when startup recovery fails (exhausted SQLite retries OR corrupted
    FILE_COMMITTED target), TransactionalStore.open() MUST raise and NEVER return a usable instance.
    """
    from synapse_core.storage.journal import TxJournalRecord

    # Failure Mode A: exhausted SQLite retries during open() -> raises RecoveryCommitError
    cfg_a = _make_vault_config(tmp_path / "fail_sqlite")
    base_a = TransactionalStore.open(config=cfg_a)
    v1 = _make_node(title="OpenFailA V1", content="Base", initial_status="active")
    marker_a = tmp_path / "fail_a.flag"
    _run_sigkill_child(
        cfg_a,
        marker_a,
        (
            "import time\n"
            "from pathlib import Path\n"
            "from synapse_core.config import SynapseConfig\n"
            "from synapse_core.kernel.models import MemoryNode\n"
            "from synapse_core.storage.transactional_store import TransactionalStore\n"
            f"cfg = SynapseConfig(vault_root=Path({str(cfg_a.vault_root)!r}), code_root=Path({str(cfg_a.code_root)!r}))\n"
            f"marker = Path({str(marker_a)!r})\n"
            "def _hook(stage: str) -> None:\n"
            "    if stage == 'before_sqlite_commit':\n"
            "        marker.write_text(stage, encoding='utf-8')\n"
            "        while True: time.sleep(0.5)\n"
            "s = TransactionalStore._create_unopened_for_testing(config=cfg, reason='sigkill_open_fail_a')\n"
            f"s.save_node(MemoryNode.model_validate_json({v1.model_dump_json()!r}), idempotency_key='ofa-v1', fault_hook=_hook)\n"
        ),
    )

    def _always_fail_sqlite(stage: str) -> None:
        if stage == "before_recovery_sqlite_commit":
            raise sqlite3.OperationalError("persistent sqlite lock on open")

    orig_recover = CrashRecoveryEngine.recover

    def _recover_injecting_sqlite_fault(
        self: CrashRecoveryEngine,
        *,
        fault_hook=None,
        raise_on_sqlite_failure: bool = False,
    ) -> CrashRecoveryReport:
        return orig_recover(
            self,
            fault_hook=_always_fail_sqlite,
            raise_on_sqlite_failure=raise_on_sqlite_failure,
        )

    with monkeypatch.context() as mp:
        mp.setattr(CrashRecoveryEngine, "recover", _recover_injecting_sqlite_fault)
        with pytest.raises(RecoveryCommitError):
            TransactionalStore.open(
                config=cfg_a,
                sqlite_max_retries=2,
                sqlite_retry_backoff_sec=0.005,
            )
    # Journal stays honestly at FILE_COMMITTED
    assert base_a.journal.list_incomplete_txs()[0].status == "FILE_COMMITTED"

    # Failure Mode B: tampered/missing FILE_COMMITTED target -> raises StartupRecoveryError
    cfg_b = _make_vault_config(tmp_path / "fail_corrupt")
    base_b = TransactionalStore.open(config=cfg_b)
    bad_tx = generate_ulid()
    with base_b.locks.acquire():
        base_b.journal.append_record(
            TxJournalRecord(
                tx_id=bad_tx,
                idempotency_key="corrupt-fc",
                operation="write_node",
                target_relpath="capsules/cap_rec/factual/01MISSING00000000000000000.md",
                tmp_relpath=None,
                expected_sha256="e" * 64,
                event_id=None,
                status="FILE_COMMITTED",
                created_at="2026-12-14T12:30:00Z",
            )
        )

    with pytest.raises(StartupRecoveryError) as exc_info:
        TransactionalStore.open(config=cfg_b)
    assert exc_info.value.report is not None
    assert bad_tx in exc_info.value.report.unresolved_txs
    assert len(exc_info.value.report.errors) >= 1
    assert base_b.journal.latest_states_by_tx()[bad_tx].status == "FILE_COMMITTED"


# ---------------------------------------------------------------------------
# Task 2.2 Final Closeout Tests (SYNAPSE-HO-20261214-T2.2-DECISION-03 · Plan A)
# ---------------------------------------------------------------------------


def test_unopened_store_rejects_all_formal_business_read_and_write_methods(
    tmp_path: Path,
) -> None:
    """Plan A: plain TransactionalStore(config=cfg) is pure (zero disk side effects) and
    MUST reject ALL formal business read/write methods with StartupRecoveryError until
    opened via TransactionalStore.open(). Explicit _create_unopened_for_testing() requires
    a non-empty reason, allows low-level test operations, yet NEVER passes
    is_ready_for_service / assert_ready_for_service().
    """
    from synapse_core.kernel.models import StateEvent, StateEventType

    cfg = _make_vault_config(tmp_path)
    opened = TransactionalStore.open(config=cfg)
    assert opened.is_ready_for_service
    opened.assert_ready_for_service()

    # Seed baseline data via formal opened store
    cap = CapsuleMetadata(
        capsule_id="cap_rec",
        schema_version="2.1.2",
        rigor_profile=RigorProfile.BALANCED,
        created_at="2026-12-14T12:00:00Z",
    )
    opened.save_capsule(cap, idempotency_key="plana-cap")
    v1 = _make_node(title="PlanA V1", content="Base content", initial_status="active")
    opened.save_node(v1, idempotency_key="plana-v1")
    v2 = _make_node(
        title="PlanA V2",
        content="Candidate content",
        initial_status="candidate",
        supersedes=v1.id,
        created_at="2026-12-14T12:05:00Z",
    )
    opened.save_node(v2, idempotency_key="plana-v2")

    # Plain constructor MUST reject every formal business read/write entrypoint!
    unopened = TransactionalStore(config=cfg)
    assert not unopened.is_ready_for_service
    with pytest.raises(StartupRecoveryError):
        unopened.assert_ready_for_service()

    ev = StateEvent(
        event_id=generate_ulid(),
        event_type=StateEventType.APPROVE,
        target_node_id=v2.id,
        actor="human:owner",
        reason="should-be-blocked",
        created_at="2026-12-14T12:06:00Z",
        expected_predecessor_id=v1.id,
    )
    fb = FeedbackEvent(
        event_id=generate_ulid(),
        target_node_id=v1.id,
        feedback_type=FeedbackType.ACCESS,
        actor="agent:reader",
        created_at="2026-12-14T12:06:30Z",
    )
    v3 = _make_node(
        title="PlanA V3",
        content="Blocked node",
        initial_status="active",
        entity_ref="client:blocked",
        created_at="2026-12-14T12:07:00Z",
    )

    blocked_calls = [
        lambda: unopened.save_capsule(cap, idempotency_key="blocked-cap"),
        lambda: unopened.save_node(v3, idempotency_key="blocked-node"),
        lambda: unopened.create_rollback_node(
            v1.id,
            reason="blocked-rb",
            idempotency_key="blocked-rb",
            created_at="2026-12-14T12:08:00Z",
        ),
        lambda: unopened.append_state_event(ev, idempotency_key="blocked-ev"),
        lambda: unopened.approve_node(v2.id, actor="human:owner", idempotency_key="blocked-app"),
        lambda: unopened.reject_node(v2.id, actor="human:owner", idempotency_key="blocked-rej"),
        lambda: unopened.archive_node(v2.id, actor="human:owner", idempotency_key="blocked-arc"),
        lambda: unopened.resolve_conflict(
            winning_node_id=v2.id,
            resolved_conflict_event_ids=(ev.event_id,),
            actor="human:owner",
            reason="blocked-res",
            idempotency_key="blocked-res",
        ),
        lambda: unopened.append_feedback(fb, idempotency_key="blocked-fb"),
        lambda: unopened.verify_and_catch_up_projection(),
        lambda: unopened.get_node_record(v1.id),
        lambda: unopened.list_node_records(),
        lambda: unopened.get_projection_meta(),
        lambda: unopened.search_lexical("Base"),
    ]
    for call in blocked_calls:
        with pytest.raises(StartupRecoveryError):
            call()

    # Verify unopened rejections produced ZERO mutations on disk or SQLite
    assert opened.get_node_record(v3.id) is None
    assert opened.get_node_record(v2.id)["effective_status"] == "candidate"  # type: ignore[index]
    assert len(opened.repository.files.read_state_events()) == 0
    assert len(opened.repository.files.read_feedback_events()) == 0

    # Test-only factory MUST require non-empty reason, NEVER pass assert_ready_for_service(),
    # yet permit explicit low-level test read/write operations
    with pytest.raises(ValueError, match="reason"):
        TransactionalStore._create_unopened_for_testing(config=cfg, reason="   ")

    test_store = TransactionalStore._create_unopened_for_testing(
        config=cfg,
        reason="verify_test_only_channel_boundary",
    )
    assert not test_store.is_ready_for_service
    with pytest.raises(StartupRecoveryError):
        test_store.assert_ready_for_service()
    assert test_store.get_node_record(v1.id) is not None
    assert len(test_store.list_node_records()) == 2


def test_open_signature_excludes_fault_hook_while_recover_on_startup_retains_it(
    tmp_path: Path,
) -> None:
    """Requirement 3: formal TransactionalStore.open() MUST NOT expose fault_hook,
    while low-level recover_on_startup() retains fault_hook for recovery tests.
    """
    import inspect

    open_params = inspect.signature(TransactionalStore.open).parameters
    assert "fault_hook" not in open_params

    recover_params = inspect.signature(TransactionalStore.recover_on_startup).parameters
    assert "fault_hook" in recover_params

    cfg = _make_vault_config(tmp_path)
    with pytest.raises(TypeError):
        TransactionalStore.open(config=cfg, fault_hook=lambda _stage: None)  # type: ignore[call-arg]


def test_vault_root_terminal_symlink_rejected_before_resolve_and_real_or_missing_dirs_behave_correctly(
    tmp_path: Path,
) -> None:
    """Requirements 4 & 5 (items 6, 7, 8):
    - Normal real directory opens cleanly;
    - Terminal symlink vault_root rejected BEFORE resolve() with zero .synapse/ created;
    - Post-config TOCTOU real-dir-swapped-to-symlink rejected by open() with zero .synapse/;
    - Non-existent normal directory keeps existing fail-closed behavior without creating .synapse/.
    """
    from synapse_core.config import PathBoundaryViolationError

    # 1. Normal real directory opens cleanly
    cfg_real = _make_vault_config(tmp_path / "real_ok")
    s_real = TransactionalStore.open(config=cfg_real)
    assert s_real.is_ready_for_service
    assert cfg_real.index_db_path.exists()

    # 2. Terminal symlink pointing to real target directory is rejected before resolve()
    code_root = tmp_path / "code_sym"
    target_dir = tmp_path / "sym_target_vault"
    VaultPathGuard.initialize_vault_skeleton(target_dir)
    symlink_vault = tmp_path / "vault_terminal_symlink"
    symlink_vault.symlink_to(target_dir, target_is_directory=True)

    with pytest.raises(PathBoundaryViolationError, match="symlink"):
        SynapseConfig(vault_root=symlink_vault, code_root=code_root)
    assert not (target_dir / ".synapse").exists()

    # 3. Post-config TOCTOU: real directory replaced with symlink BEFORE open() -> fail closed!
    toctou_code = tmp_path / "code_toctou"
    toctou_dir = tmp_path / "toctou_vault"
    toctou_dir.mkdir()
    toctou_target = tmp_path / "toctou_redirect_target"
    VaultPathGuard.initialize_vault_skeleton(toctou_target)
    cfg_toctou = SynapseConfig(vault_root=toctou_dir, code_root=toctou_code)
    toctou_dir.rmdir()
    toctou_dir.symlink_to(toctou_target, target_is_directory=True)

    with pytest.raises(StartupRecoveryError, match="symlink"):
        TransactionalStore.open(config=cfg_toctou)
    assert not (toctou_target / ".synapse").exists()

    # 4. Non-existent normal directory keeps existing behavior without creating .synapse/
    missing_vault = tmp_path / "missing_vault_check"
    cfg_missing = SynapseConfig(vault_root=missing_vault, code_root=tmp_path / "code_miss")
    pure = TransactionalStore(config=cfg_missing)
    assert not pure.is_ready_for_service
    assert not missing_vault.exists()
    with pytest.raises(StartupRecoveryError):
        TransactionalStore.open(config=cfg_missing)
    assert not missing_vault.exists()
    assert not cfg_missing.derived_dir.exists()


def test_open_rejects_legacy_user_version_1_sqlite_without_mutating_db_and_verifies_recovery_contract(
    tmp_path: Path,
) -> None:
    """Requirement 5 (item 9): legacy PRAGMA user_version=1 index.db MUST be rejected on open()
    with SchemaVersionMismatchError, leaving legacy DB schema, rows, and user_version=1 intact.
    Explicitly verifies the pre-SQLite recovery contract (torn journal tail repair / orphan .tmp
    cleanup) without falsely claiming zero filesystem side effects prior to schema check.
    """
    from synapse_core.storage.journal import TxJournalRecord
    from synapse_core.storage.sqlite_store import SchemaVersionMismatchError

    def _create_legacy_v1_db(db_path: Path) -> tuple[list[tuple[str, str]], list[tuple[int, str]]]:
        db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(db_path))
        try:
            conn.execute("PRAGMA journal_mode = WAL")
            conn.execute(
                "CREATE TABLE legacy_sentinel (id INTEGER PRIMARY KEY, note TEXT NOT NULL)"
            )
            conn.execute("INSERT INTO legacy_sentinel (id, note) VALUES (1, 'v1-intact')")
            conn.execute("PRAGMA user_version = 1")
            conn.commit()
            schema = sorted(
                (str(r[0]), str(r[1]))
                for r in conn.execute(
                    "SELECT type, name FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'"
                ).fetchall()
            )
            rows = [
                (int(r[0]), str(r[1]))
                for r in conn.execute("SELECT id, note FROM legacy_sentinel ORDER BY id").fetchall()
            ]
            return schema, rows
        finally:
            conn.close()

    def _inspect_db(db_path: Path) -> tuple[int, list[tuple[str, str]], list[tuple[int, str]]]:
        conn = sqlite3.connect(str(db_path))
        try:
            ver = int(conn.execute("PRAGMA user_version").fetchone()[0])
            schema = sorted(
                (str(r[0]), str(r[1]))
                for r in conn.execute(
                    "SELECT type, name FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'"
                ).fetchall()
            )
            rows = [
                (int(r[0]), str(r[1]))
                for r in conn.execute("SELECT id, note FROM legacy_sentinel ORDER BY id").fetchall()
            ]
            return ver, schema, rows
        finally:
            conn.close()

    # Case A: Clean vault + legacy user_version=1 DB
    cfg_a = _make_vault_config(tmp_path / "legacy_clean")
    expected_schema_a, expected_rows_a = _create_legacy_v1_db(cfg_a.index_db_path)

    with pytest.raises(SchemaVersionMismatchError):
        TransactionalStore.open(config=cfg_a)
    ver_a, schema_a, rows_a = _inspect_db(cfg_a.index_db_path)
    assert ver_a == 1
    assert schema_a == expected_schema_a
    assert rows_a == expected_rows_a

    # Case B: Legacy user_version=1 DB + torn tx_journal tail + orphan .*.tmp + authoritative .md
    # Explicitly verify pre-SQLite recovery contract (journal tail repaired & orphan .tmp cleaned)
    # while authoritative .md AND legacy v1 DB remain 100% unmodified.
    cfg_b = _make_vault_config(tmp_path / "legacy_with_pre_sqlite_cleanup")
    expected_schema_b, expected_rows_b = _create_legacy_v1_db(cfg_b.index_db_path)

    # Seed one valid authoritative node file directly via VaultFileStore (no v2 SQLite created)
    pure_b = TransactionalStore(config=cfg_b)
    v1_b = _make_node(title="Legacy Auth V1", content="Immutable authoritative content")
    auth_res = pure_b.repository.files.write_node(v1_b, auto_commit_file_tx=True)
    auth_sha_before = compute_sha256_file(auth_res.path)

    # Append a torn trailing line to tx_journal.jsonl and plant an orphaned managed .*.tmp
    with cfg_b.tx_journal_path.open("ab") as fh:
        fh.write(b'{"tx_id":"TORN_PARTIAL_TAIL')
    orphan_tmp = cfg_b.capsules_dir / "cap_rec" / "factual" / ".orphan.deadbeef.tmp"
    orphan_tmp.parent.mkdir(parents=True, exist_ok=True)
    orphan_tmp.write_bytes(b"orphaned partial write")

    with pytest.raises(SchemaVersionMismatchError):
        TransactionalStore.open(config=cfg_b)

    # Verify legacy v1 SQLite was NEVER modified
    ver_b, schema_b, rows_b = _inspect_db(cfg_b.index_db_path)
    assert ver_b == 1
    assert schema_b == expected_schema_b
    assert rows_b == expected_rows_b
    # Verify authoritative .md is untouched
    assert compute_sha256_file(auth_res.path) == auth_sha_before
    # Explicitly verify pre-SQLite recovery contract WAS executed (not falsely "zero side effects"):
    assert not orphan_tmp.exists()
    raw_journal_b = cfg_b.tx_journal_path.read_bytes()
    assert b"TORN_PARTIAL_TAIL" not in raw_journal_b
    assert raw_journal_b.endswith(b"\n")

    # Case C: Legacy user_version=1 DB + unfinished FILE_COMMITTED tx awaiting SQLite Step 6
    # Recovery hits sqlite_store.initialize() BEFORE any SQL write and fails closed cleanly;
    # tx MUST remain FILE_COMMITTED (never falsely COMMITTED) and legacy v1 DB stays intact.
    cfg_c = _make_vault_config(tmp_path / "legacy_with_file_committed")
    expected_schema_c, expected_rows_c = _create_legacy_v1_db(cfg_c.index_db_path)
    pure_c = TransactionalStore(config=cfg_c)
    v1_c = _make_node(title="Legacy FC V1", content="File committed awaiting v2 rebuild")
    fc_res = pure_c.repository.files.write_node(v1_c, auto_commit_file_tx=False)
    assert fc_res.journal_status == "FILE_COMMITTED"
    fc_sha_before = compute_sha256_file(fc_res.path)

    with pytest.raises(SchemaVersionMismatchError):
        TransactionalStore.open(config=cfg_c)

    ver_c, schema_c, rows_c = _inspect_db(cfg_c.index_db_path)
    assert ver_c == 1
    assert schema_c == expected_schema_c
    assert rows_c == expected_rows_c
    assert compute_sha256_file(fc_res.path) == fc_sha_before
    # Journal MUST honestly remain at FILE_COMMITTED (never falsely promoted to COMMITTED)
    assert pure_c.journal.latest_states_by_tx()[fc_res.tx_id].status == "FILE_COMMITTED"
    assert isinstance(
        pure_c.journal.latest_states_by_tx()[fc_res.tx_id],
        TxJournalRecord,
    )


def test_same_process_multithreaded_concurrent_open_serializes_cleanly_without_deadlock_or_duplication(
    tmp_path: Path,
) -> None:
    """Requirement 5 (item 10): same-process multithreaded concurrent TransactionalStore.open()
    MUST serialize cleanly via OS flock per open file description without deadlock, duplicate
    initialization, or duplicate recovery commits.
    """
    import threading

    num_threads = 6

    # Sub-case A: 6 threads concurrently open() a brand-new empty Vault (cold .synapse/ + index.db init)
    cfg_cold = _make_vault_config(tmp_path / "mt_cold")
    barrier_cold = threading.Barrier(num_threads)
    cold_stores: list[TransactionalStore] = []
    cold_errors: list[BaseException] = []
    res_lock_a = threading.Lock()

    def _worker_cold() -> None:
        try:
            barrier_cold.wait(timeout=5.0)
            s = TransactionalStore.open(config=cfg_cold, lock_timeout_sec=10.0)
            with res_lock_a:
                cold_stores.append(s)
        except BaseException as exc:  # noqa: BLE001
            with res_lock_a:
                cold_errors.append(exc)

    threads_a = [threading.Thread(target=_worker_cold) for _ in range(num_threads)]
    for t in threads_a:
        t.start()
    for t in threads_a:
        t.join(timeout=15.0)
        assert not t.is_alive(), "Deadlock detected in multithreaded cold open()"

    assert cold_errors == []
    assert len(cold_stores) == num_threads
    assert all(s.is_ready_for_service for s in cold_stores)
    assert cold_stores[0].repository.sqlite.get_user_version() == 2
    with cold_stores[0].repository.sqlite.connect() as conn:
        meta_cnt = int(conn.execute("SELECT COUNT(*) FROM projection_meta").fetchone()[0])
    assert meta_cnt == 1

    # Sub-case B: 6 threads concurrently open() a post-SIGKILL crashed Vault with unfinished FILE_COMMITTED tx
    cfg_crash = _make_vault_config(tmp_path / "mt_crash")
    seed = TransactionalStore.open(config=cfg_crash)
    v1 = _make_node(title="MT Crash V1", content="Base", initial_status="active")
    res_v1 = seed.save_node(v1, idempotency_key="mt-v1")
    v1_sha = compute_sha256_file(res_v1.path)
    v2 = _make_node(
        title="MT Crash V2",
        content="Candidate for MT recovery",
        initial_status="candidate",
        supersedes=v1.id,
        created_at="2026-12-14T12:05:00Z",
    )
    seed.save_node(v2, idempotency_key="mt-v2")

    marker = tmp_path / "mt_sigkill.flag"
    _run_sigkill_child(
        cfg_crash,
        marker,
        (
            "import time\n"
            "from pathlib import Path\n"
            "from synapse_core.config import SynapseConfig\n"
            "from synapse_core.storage.transactional_store import TransactionalStore\n"
            f"cfg = SynapseConfig(vault_root=Path({str(cfg_crash.vault_root)!r}), code_root=Path({str(cfg_crash.code_root)!r}))\n"
            f"marker = Path({str(marker)!r})\n"
            "def _hook(stage: str) -> None:\n"
            "    if stage == 'before_sqlite_commit':\n"
            "        marker.write_text(stage, encoding='utf-8')\n"
            "        while True: time.sleep(0.5)\n"
            "s = TransactionalStore._create_unopened_for_testing(config=cfg, reason='mt_sigkill_child')\n"
            f"s.approve_node({v2.id!r}, actor='human:owner', reason='mt-open', idempotency_key='mt-app', fault_hook=_hook)\n"
        ),
    )

    barrier_crash = threading.Barrier(num_threads)
    crash_stores: list[TransactionalStore] = []
    crash_errors: list[BaseException] = []
    res_lock_b = threading.Lock()

    def _worker_crash() -> None:
        try:
            barrier_crash.wait(timeout=5.0)
            s = TransactionalStore.open(config=cfg_crash, lock_timeout_sec=10.0)
            with res_lock_b:
                crash_stores.append(s)
        except BaseException as exc:  # noqa: BLE001
            with res_lock_b:
                crash_errors.append(exc)

    threads_b = [threading.Thread(target=_worker_crash) for _ in range(num_threads)]
    for t in threads_b:
        t.start()
    for t in threads_b:
        t.join(timeout=15.0)
        assert not t.is_alive(), "Deadlock detected in multithreaded crash-recovery open()"

    assert crash_errors == []
    assert len(crash_stores) == num_threads
    assert all(s.is_ready_for_service for s in crash_stores)

    # Exactly ONE thread performed the roll-forward; the remaining 5 observed a clean no-op!
    rolled_counts = [
        len(s.last_recovery_report.rolled_forward_txs)
        for s in crash_stores
        if s.last_recovery_report is not None
    ]
    assert len(rolled_counts) == num_threads
    assert sorted(rolled_counts) == [0] * (num_threads - 1) + [1]

    # Verify zero duplicate COMMITTED entries for the recovered tx_id and intact authoritative files
    winner_store = next(
        s for s in crash_stores if s.last_recovery_report and s.last_recovery_report.rolled_forward_txs
    )
    recovered_tx_id = winner_store.last_recovery_report.rolled_forward_txs[0]  # type: ignore[union-attr]
    records, _ = winner_store.journal.read_records(repair_truncated_tail=False)
    committed_for_tx = [
        r for r in records if r.tx_id == recovered_tx_id and r.status == "COMMITTED"
    ]
    assert len(committed_for_tx) == 1
    assert compute_sha256_file(res_v1.path) == v1_sha
    assert len(winner_store.repository.files.read_state_events()) == 1
    assert winner_store.get_node_record(v1.id)["effective_status"] == "superseded"  # type: ignore[index]
    assert winner_store.get_node_record(v2.id)["effective_status"] == "active"  # type: ignore[index]
    assert winner_store.get_node_record(v2.id)["ever_activated"] == 1  # type: ignore[index]
