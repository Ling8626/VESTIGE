"""Unit and fault-injection tests for Task 1.3: Authoritative Vault File I/O.

All tests execute exclusively inside pytest's ``tmp_path`` using synthetic data
from ``tests/fixtures/sample_nodes.json`` and never touch the formal Memory-Vault.
"""

from __future__ import annotations

import errno
import fcntl
import json
import multiprocessing
import os
import signal
import stat
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest

from synapse_core.config import (
    LegacyPlaceholderWriteError,
    PathBoundaryViolationError,
    SynapseConfig,
    VaultPathGuard,
)
from synapse_core.kernel.models import (
    CapsuleMetadata,
    CapsuleStatus,
    FeedbackEvent,
    FeedbackType,
    MemoryNode,
    RigorProfile,
    SecretExposureError,
    StateEvent,
    StateEventType,
    generate_ulid,
)
from synapse_core.storage.vault_files import (
    DurabilitySyncError,
    FaultInjectionError,
    IdempotencyConflictError,
    ImmutableNodeOverwriteError,
    VaultFileCorruptError,
    VaultFileLock,
    VaultFileStore,
    VaultLockTimeoutError,
    VaultSymlinkError,
    compute_sha256_bytes,
    compute_sha256_file,
    parse_node_markdown,
    serialize_node_markdown,
    sync_dir,
    sync_fd,
)

FIXTURE_PATH = Path(__file__).resolve().parents[1] / "fixtures" / "sample_nodes.json"


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _make_store(tmp_path: Path, **kwargs: Any) -> tuple[SynapseConfig, VaultFileStore]:
    code_root = tmp_path / "code"
    vault_root = tmp_path / "vault"
    VaultPathGuard.assert_not_formal_vault(vault_root)
    VaultPathGuard.initialize_vault_skeleton(vault_root)
    cfg = SynapseConfig(vault_root=vault_root, code_root=code_root)
    return cfg, VaultFileStore(cfg, **kwargs)


def _sample_non_secret_node(**overrides: Any) -> MemoryNode:
    payload: dict[str, Any] = {
        "id": "01JEXX95000000000000000001",
        "schema_version": "2.1.2",
        "capsule_id": "cap_alpha_01",
        "zone": "factual",
        "scope": "entity_sandbox",
        "entity_ref": "entity:partner_a",
        "title": "中英混排标题: T3-Pro #v2.1 [yes/no/null] 'quoted' \"double\"",
        "content": (
            "第一段：包含 YAML 分隔线与特殊字符。\n"
            "---\n"
            "not_frontmatter: true\n"
            "yes: no\n"
            "---\n"
            "第二段：保留 CRLF\r\n与尾部换行。\n\n"
        ),
        "binding_scope": "entity_default",
        "slot_key": "spec.delivery_mode",
        "context_id": None,
        "initial_status": "active",
        "relations": [
            {
                "type": "DERIVED_FROM",
                "target_id": "01JEXX95000000000000000099",
                "weight": 0.75,
            },
            {
                "type": "CAUSED_BY",
                "target_id": "01JEXX95000000000000000098",
                "weight": 1.0,
            },
        ],
        "trust_tier": "verified",
        "provenance": {
            "source_type": "document",
            "source_id": "doc_01",
            "locator": "section: 2.1 #中文",
            "content_hash": "a" * 64,
            "captured_at": "2026-12-11T10:00:00Z",
            "verified_by": "human:owner",
        },
        "created_at": "2026-12-11T10:00:00Z",
        "privacy_level": "personal",
        "modalities": [
            {
                "modality": "document",
                "uri": "assets/spec.pdf",
                "mime_type": "application/pdf",
                "sha256": "b" * 64,
                "size_bytes": 1024,
                "encrypted": False,
            }
        ],
        "context_triggers": [
            {
                "intents": ["check_spec"],
                "keywords": ["yes", "null", "T3-Pro", "中文关键词"],
                "priority": 50,
                "cooldown_sec": 600,
                "quiet_hours": ["22:00", "08:00"],
                "max_daily_fires": 5,
            }
        ],
        "x_custom_nested": {"items": ["yes", "no", "0123", "---"], "level": 2},
    }
    payload.update(overrides)
    return MemoryNode.model_validate(payload)


def _mp_append_worker(vault_root_str: str, code_root_str: str, worker_idx: int, count: int) -> list[str]:
    cfg = SynapseConfig(vault_root=Path(vault_root_str), code_root=Path(code_root_str))
    store = VaultFileStore(cfg, lock_timeout_sec=15.0)
    emitted_ids: list[str] = []
    for i in range(count):
        eid = generate_ulid()
        nid = generate_ulid()
        evt = StateEvent(
            event_id=eid,
            event_type=StateEventType.APPROVE,
            target_node_id=nid,
            actor=f"worker:{worker_idx}",
            created_at="2026-12-11T12:00:00Z",
            reason=f"w{worker_idx}-item-{i}",
        )
        store.append_state_event(evt, idempotency_key=f"mp-{worker_idx}-{i}")
        emitted_ids.append(eid)
    return emitted_ids


# ---------------------------------------------------------------------------
# 1. Lossless YAML+Markdown, capsule.yaml, JSONL round-trip & immutability
# ---------------------------------------------------------------------------


def test_markdown_node_lossless_round_trip_special_chars_and_fixtures(tmp_path: Path) -> None:
    cfg, store = _make_store(tmp_path)
    fixture = _load_fixture()

    # Every non-secret node in sample_nodes.json must round-trip losslessly
    non_secret_nodes = [
        MemoryNode.model_validate(raw)
        for raw in fixture["nodes"]
        if raw.get("privacy_level") != "vault_secret"
    ]
    assert len(non_secret_nodes) == 6
    for node in non_secret_nodes:
        res = store.write_node(node)
        assert res.path.exists()
        assert res.sha256 == compute_sha256_file(res.path)
        assert res.idempotent_replay is False
        assert res.journal_status == "COMMITTED"
        loaded = store.read_node(res.path)
        assert loaded == node
        assert loaded.model_dump(mode="json") == node.model_dump(mode="json")

    # Tricky node with Chinese, YAML booleans, '---' in body, CRLF, relations, modalities, extras
    tricky = _sample_non_secret_node()
    res = store.write_node(tricky, idempotency_key="tricky-1")
    loaded = store.read_node(res.path)
    assert loaded == tricky
    assert loaded.content == tricky.content
    assert loaded.title == tricky.title
    assert loaded.relations == tricky.relations
    assert loaded.model_dump()["x_custom_nested"] == tricky.model_dump()["x_custom_nested"]

    # Idempotent retry with same idempotency_key returns replay without modifying file
    mtime_before = res.path.stat().st_mtime_ns
    replay = store.write_node(tricky, idempotency_key="tricky-1")
    assert replay.idempotent_replay is True
    assert replay.sha256 == res.sha256
    assert res.path.stat().st_mtime_ns == mtime_before

    # Immutable node overwrite with DIFFERENT content must be rejected; original file untouched
    mutated_same_id = tricky.model_copy(update={"title": "Tampered title"})
    with pytest.raises(ImmutableNodeOverwriteError):
        store.write_node(mutated_same_id, idempotency_key="tricky-overwrite-attempt")
    assert compute_sha256_file(res.path) == res.sha256
    assert store.read_node(res.path) == tricky

    # Same idempotency_key with different payload must raise IdempotencyConflictError
    other_node = _sample_non_secret_node(id="01JEXX95000000000000000002", title="Different")
    with pytest.raises(IdempotencyConflictError):
        store.write_node(other_node, idempotency_key="tricky-1")

    # vault_secret MUST NEVER be written through the plaintext Markdown writer
    secret_node = MemoryNode.model_validate(fixture["nodes"][6])
    with pytest.raises(SecretExposureError):
        store.write_node(secret_node)


def test_capsule_yaml_create_update_and_fault_preserves_old_file(tmp_path: Path) -> None:
    cfg, store = _make_store(tmp_path)
    cap_v1 = CapsuleMetadata(
        capsule_id="cap_work_01",
        rigor_profile=RigorProfile.STRICT,
        capsule_status=CapsuleStatus.ACTIVE,
        created_at="2026-12-11T08:00:00Z",
        x_note="initial",
    )
    r1 = store.write_capsule_metadata(cap_v1, idempotency_key="cap-v1")
    assert r1.path == cfg.capsules_dir / "cap_work_01" / "capsule.yaml"
    assert store.read_capsule_metadata("cap_work_01") == cap_v1

    # Fault during update to frozen MUST leave old capsule.yaml byte-identical
    cap_v2 = CapsuleMetadata(
        capsule_id="cap_work_01",
        rigor_profile=RigorProfile.STRICT,
        capsule_status=CapsuleStatus.FROZEN,
        frozen_at="2026-12-11T09:00:00Z",
        created_at="2026-12-11T08:00:00Z",
        x_note="frozen",
    )

    def _boom_before_replace(stage: str) -> None:
        if stage == "before_replace":
            raise FaultInjectionError("simulated power loss before os.replace")

    with pytest.raises(FaultInjectionError):
        store.write_capsule_metadata(
            cap_v2, idempotency_key="cap-v2-fail", fault_hook=_boom_before_replace
        )

    assert compute_sha256_file(r1.path) == r1.sha256
    assert store.read_capsule_metadata("cap_work_01") == cap_v1

    # Valid update succeeds atomically and preserves frozen_at + extra
    r2 = store.write_capsule_metadata(cap_v2, idempotency_key="cap-v2-ok")
    assert r2.sha256 != r1.sha256
    assert store.read_capsule_metadata("cap_work_01") == cap_v2


def test_append_state_and_feedback_jsonl_idempotency_and_corrupt_tail_detection(tmp_path: Path) -> None:
    cfg, store = _make_store(tmp_path)
    fixture = _load_fixture()
    se1 = StateEvent.model_validate(fixture["state_events"][0])
    se2 = StateEvent.model_validate(fixture["state_events"][1])
    fb1 = FeedbackEvent.model_validate(fixture["feedback_events"][0])

    r1 = store.append_state_event(se1, idempotency_key="se-1")
    assert r1.dir_sync is not None  # first creation must fsync parent dir (§4.1)
    assert r1.file_sync is not None

    # Idempotent replay by same idempotency_key does not duplicate line
    r1_dup = store.append_state_event(se1, idempotency_key="se-1")
    assert r1_dup.idempotent_replay is True
    assert len(store.read_state_events()) == 1

    # Duplicate event_id with identical payload is idempotent even under new key
    r1_same_eid = store.append_state_event(se1, idempotency_key="se-1-retry-new-key")
    assert r1_same_eid.idempotent_replay is True
    assert len(store.read_state_events()) == 1

    # Duplicate event_id with DIFFERENT payload raises IdempotencyConflictError
    se1_tampered = se1.model_copy(update={"reason": "tampered reason"})
    with pytest.raises(IdempotencyConflictError):
        store.append_state_event(se1_tampered, idempotency_key="se-1-conflict")

    store.append_state_event(se2, idempotency_key="se-2")
    events, last_id, last_hash = store.read_state_events_with_tail()
    assert events == [se1, se2]
    assert last_id == se2.event_id
    assert last_hash is not None and len(last_hash) == 64

    # Feedback JSONL round-trip
    store.append_feedback_event(fb1, idempotency_key="fb-1")
    assert store.read_feedback_events() == [fb1]

    # Torn non-newline-terminated tail in authoritative JSONL must be rejected on read & append
    with open(cfg.state_events_path, "ab") as f:
        f.write(b'{"truncated_json": true')
    with pytest.raises(VaultFileCorruptError):
        store.read_state_events()
    se3 = se2.model_copy(update={"event_id": generate_ulid()})
    with pytest.raises(VaultFileCorruptError):
        store.append_state_event(se3, idempotency_key="se-3-after-corrupt")


# ---------------------------------------------------------------------------
# 2. Fault injection at EVERY stage & idempotent crash recovery
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "fail_stage",
    [
        "after_pending_journal",
        "during_tmp_write",
        "before_tmp_sync",
        "before_replace",
        "after_replace_before_dir_sync",
        "after_dir_sync_before_file_committed",
        "after_file_committed_before_committed",
    ],
)
def test_fault_injection_and_idempotent_recovery_every_stage(tmp_path: Path, fail_stage: str) -> None:
    cfg, store = _make_store(tmp_path)
    node = _sample_non_secret_node(id=generate_ulid())
    target_path = store.node_path(node)

    def _inject(stage: str) -> None:
        if stage == fail_stage:
            raise FaultInjectionError(f"injected crash at {stage}")

    with pytest.raises(FaultInjectionError):
        store.write_node(node, idempotency_key=f"tx-{fail_stage}", fault_hook=_inject)

    # Run crash recovery and verify deterministic outcome
    report = store.recover_pending_writes()
    assert report.errors == ()

    post_replace_stages = {
        "after_replace_before_dir_sync",
        "after_dir_sync_before_file_committed",
        "after_file_committed_before_committed",
    }
    if fail_stage in post_replace_stages:
        # Target file was replaced before crash -> recovery rolls forward & commits
        assert target_path.exists()
        assert store.read_node(target_path) == node
        assert len(report.rolled_forward_txs) == 1
        assert len(report.aborted_txs) == 0
    else:
        # Crash happened before os.replace -> recovery cleans .tmp & aborts cleanly
        assert not target_path.exists()
        assert len(report.aborted_txs) == 1
        assert len(report.rolled_forward_txs) == 0

    # Zero leftover .tmp files anywhere in vault
    leftover_tmps = [p for p in cfg.vault_root.rglob("*.tmp")]
    assert leftover_tmps == []

    # Repeated recovery must be 100% idempotent (zero new journal records or changes)
    journal_bytes_after_first = cfg.tx_journal_path.read_bytes()
    report2 = store.recover_pending_writes()
    assert report2.rolled_forward_txs == ()
    assert report2.aborted_txs == ()
    assert report2.cleaned_tmp_files == ()
    assert report2.errors == ()
    assert cfg.tx_journal_path.read_bytes() == journal_bytes_after_first


def test_jsonl_append_fault_injection_and_orphan_tmp_plus_truncated_wal_recovery(tmp_path: Path) -> None:
    cfg, store = _make_store(tmp_path)
    evt = StateEvent(
        event_id=generate_ulid(),
        event_type=StateEventType.APPROVE,
        target_node_id=generate_ulid(),
        actor="human:owner",
        created_at="2026-12-11T11:00:00Z",
    )

    def _fail_after_append(stage: str) -> None:
        if stage == "after_jsonl_append_before_file_committed":
            raise FaultInjectionError("crash right after JSONL append")

    with pytest.raises(FaultInjectionError):
        store.append_state_event(evt, idempotency_key="evt-crash-1", fault_hook=_fail_after_append)

    # Plant an unmanaged orphan .tmp file AND a truncated trailing WAL line in tx_journal.jsonl
    orphan_dir = cfg.capsules_dir / "cap_orphan" / "factual"
    orphan_dir.mkdir(parents=True, exist_ok=True)
    orphan_tmp = orphan_dir / ".01JEXX.01JEXX.99999.tmp"
    orphan_tmp.write_bytes(b"half written garbage")
    with open(cfg.tx_journal_path, "ab") as f:
        f.write(b'{"tx_id": "partial_crash_line')

    report = store.recover_pending_writes()
    assert report.truncated_journal_tail is True
    assert len(report.rolled_forward_txs) == 1
    assert not orphan_tmp.exists()
    assert len(report.cleaned_tmp_files) == 1
    assert store.read_state_events() == [evt]

    # Re-running recovery stays idempotent and does not duplicate event
    report2 = store.recover_pending_writes()
    assert report2.rolled_forward_txs == ()
    assert report2.aborted_txs == ()
    assert store.read_state_events() == [evt]


def test_replace_succeeds_but_parent_dir_fsync_fails_propagates_and_recovers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg, store = _make_store(tmp_path)
    node = _sample_non_secret_node(id=generate_ulid())
    target = store.node_path(node)

    real_sync_dir = sync_dir

    def _failing_dir_sync(dir_path: Path, **kwargs: Any) -> Any:
        if dir_path == target.parent:
            raise DurabilitySyncError(
                "simulated EIO on parent directory fsync",
                stage="parent_dir_sync",
                replaced=False,
            )
        return real_sync_dir(dir_path, **kwargs)

    monkeypatch.setattr("synapse_core.storage.vault_files.sync_dir", _failing_dir_sync)
    with pytest.raises(DurabilitySyncError) as exc_info:
        store.write_node(node, idempotency_key="dir-sync-fail-tx")
    assert exc_info.value.replaced is True
    assert target.exists()  # os.replace already occurred

    # Restore real sync_dir and run recovery -> rolls forward cleanly
    monkeypatch.setattr("synapse_core.storage.vault_files.sync_dir", real_sync_dir)
    report = store.recover_pending_writes()
    assert len(report.rolled_forward_txs) == 1
    assert report.errors == ()
    assert store.read_node(target) == node


# ---------------------------------------------------------------------------
# 3. Real multi-process concurrency, lock contention, & lock timeout
# ---------------------------------------------------------------------------


def test_multiprocess_concurrent_appends_serialized_by_vault_lock(tmp_path: Path) -> None:
    cfg, store = _make_store(tmp_path)
    ctx = multiprocessing.get_context("spawn")
    workers = 4
    per_worker = 10
    with ctx.Pool(processes=workers) as pool:
        results = pool.starmap(
            _mp_append_worker,
            [(str(cfg.vault_root), str(cfg.code_root), i, per_worker) for i in range(workers)],
        )

    expected_ids = {eid for batch in results for eid in batch}
    assert len(expected_ids) == workers * per_worker

    events = store.read_state_events()
    assert len(events) == workers * per_worker
    assert {e.event_id for e in events} == expected_ids


def test_vault_lock_timeout_and_lockfile_retained(tmp_path: Path) -> None:
    cfg, _store = _make_store(tmp_path)
    lock_path = cfg.vault_lock_path

    with VaultFileLock(lock_path, timeout_sec=1.0):
        assert lock_path.exists()
        with pytest.raises(VaultLockTimeoutError):
            with VaultFileLock(lock_path, timeout_sec=0.08, poll_interval_sec=0.01):
                pass
    # Lock file MUST remain on disk (never unlinked on release to preserve inode locking)
    assert lock_path.exists()


# ---------------------------------------------------------------------------
# 4. Symlink, path traversal, D-2 frozen_capsules/, permissions & corrupt files
# ---------------------------------------------------------------------------


def test_symlink_path_traversal_and_legacy_frozen_blocked(tmp_path: Path) -> None:
    cfg, store = _make_store(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    (cfg.vault_root / "frozen_capsules").mkdir()

    # Path traversal & outside absolute path blocked
    with pytest.raises(PathBoundaryViolationError):
        store.atomic_write_bytes(cfg.vault_root / ".." / "outside" / "evil.md", b"x")
    with pytest.raises(PathBoundaryViolationError):
        store.atomic_write_bytes(outside / "evil.md", b"x")

    # D-2 frozen_capsules write blocked
    with pytest.raises(LegacyPlaceholderWriteError):
        store.atomic_write_bytes(cfg.vault_root / "frozen_capsules" / "a.md", b"x")

    # In-vault symlink target blocked (both read and write)
    real_target = cfg.capsules_dir / "cap_real" / "factual" / "real.md"
    real_target.parent.mkdir(parents=True, exist_ok=True)
    real_target.write_bytes(b"real data")
    link_target = cfg.capsules_dir / "cap_real" / "factual" / "link.md"
    link_target.symlink_to(real_target)

    with pytest.raises(VaultSymlinkError):
        store.atomic_write_bytes(link_target, b"overwrite via symlink")
    with pytest.raises(VaultSymlinkError):
        store.read_node(link_target)

    # Intermediate directory symlink blocked
    link_dir = cfg.capsules_dir / "cap_symlinked"
    link_dir.symlink_to(cfg.capsules_dir / "cap_real")
    with pytest.raises(VaultSymlinkError):
        store.atomic_write_bytes(link_dir / "factual" / "x.md", b"nope")

    # Symlink on vault.lock blocked
    cfg.derived_dir.mkdir(parents=True, exist_ok=True)
    decoy = outside / "lock_decoy"
    decoy.write_text("decoy", encoding="utf-8")
    cfg.vault_lock_path.symlink_to(decoy)
    with pytest.raises(VaultSymlinkError):
        with VaultFileLock(cfg.vault_lock_path):
            pass


def test_file_permissions_and_corrupt_markdown_handling(tmp_path: Path) -> None:
    cfg, store = _make_store(tmp_path)
    restricted = cfg.capsules_dir / "cap_perm" / "secret_stub.bin"
    res = store.atomic_write_bytes(restricted, b"restricted payload", mode=0o600)
    assert stat.S_IMODE(res.path.stat().st_mode) == 0o600

    # Corrupt frontmatter cases raise VaultFileCorruptError
    for bad_bytes in [
        b"\xff\xfeinvalid utf8",
        b"no frontmatter delimiter",
        b"---\nkey: [unclosed yaml\n---\nbody",
        b"---\n- not_a_mapping\n---\nbody",
        b"---\nkey: value\nno closing delimiter",
    ]:
        with pytest.raises(VaultFileCorruptError):
            parse_node_markdown(bad_bytes)


# ---------------------------------------------------------------------------
# 5. macOS F_FULLFSYNC empirical behavior, fallback on ENOTSUP, & real EIO error
# ---------------------------------------------------------------------------


def test_macos_fullfsync_availability_fallback_and_real_error_propagation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    probe_file = tmp_path / "sync_probe.dat"
    fd = os.open(probe_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    try:
        os.write(fd, b"apfs sync test\n")
        res = sync_fd(fd, prefer_fullfsync=True)
        if hasattr(fcntl, "F_FULLFSYNC"):
            assert res.f_fullfsync_attempted is True
            assert res.method == "F_FULLFSYNC"
            assert res.f_fullfsync_errno is None
        else:
            assert res.method == "fsync"
        assert res.elapsed_ms >= 0.0

        # Ensure F_FULLFSYNC exists on non-macOS platforms so mocked fallback/error paths execute
        if not hasattr(fcntl, "F_FULLFSYNC"):
            monkeypatch.setattr(fcntl, "F_FULLFSYNC", 51, raising=False)

        # Simulate ENOTSUP on F_FULLFSYNC -> must cleanly fall back to os.fsync
        def _enotsup_fcntl(_fd: int, _cmd: int, *_args: Any) -> int:
            raise OSError(errno.ENOTSUP, "Operation not supported")

        monkeypatch.setattr(fcntl, "fcntl", _enotsup_fcntl)
        fb = sync_fd(fd, prefer_fullfsync=True)
        assert fb.method == "fsync_fallback"
        assert fb.f_fullfsync_attempted is True
        assert fb.f_fullfsync_errno == errno.ENOTSUP

        # Simulate real I/O error (EIO) on F_FULLFSYNC -> MUST NOT swallow or fall back
        def _eio_fcntl(_fd: int, _cmd: int, *_args: Any) -> int:
            raise OSError(errno.EIO, "Input/output error")

        monkeypatch.setattr(fcntl, "fcntl", _eio_fcntl)
        with pytest.raises(DurabilitySyncError):
            sync_fd(fd, prefer_fullfsync=True)
    finally:
        os.close(fd)

    # Real parent directory sync on APFS
    monkeypatch.undo()
    dres = sync_dir(tmp_path, prefer_fullfsync=True)
    if hasattr(fcntl, "F_FULLFSYNC"):
        assert dres.method in ("F_FULLFSYNC", "fsync_fallback")
    assert dres.elapsed_ms >= 0.0


# ---------------------------------------------------------------------------
# 6. Second-pass red-team adversarial tests (self-audit findings)
# ---------------------------------------------------------------------------


def test_truncated_wal_tail_repaired_before_next_write_prevents_journal_corruption(
    tmp_path: Path,
) -> None:
    cfg, store = _make_store(tmp_path)
    n1 = _sample_non_secret_node(id=generate_ulid())
    n2 = _sample_non_secret_node(id=generate_ulid())
    store.write_node(n1, idempotency_key="wal-1")

    # Simulate crash mid-write leaving a truncated non-newline line at end of tx_journal.jsonl
    with open(cfg.tx_journal_path, "ab") as f:
        f.write(b'{"tx_id":"torn_crash_entry')

    # Next write WITHOUT calling recover_pending_writes() first must NOT concatenate onto torn line
    r2 = store.write_node(n2, idempotency_key="wal-2")
    assert r2.journal_status == "COMMITTED"

    records, truncated = store.read_tx_journal()
    assert truncated is False
    assert any(rec.tx_id == r2.tx_id and rec.status == "COMMITTED" for rec in records)


def test_retry_same_idempotency_key_after_post_replace_crash_rolls_forward_cleanly(
    tmp_path: Path,
) -> None:
    cfg, store = _make_store(tmp_path)
    cap = CapsuleMetadata(
        capsule_id="cap_retry_01",
        rigor_profile=RigorProfile.BALANCED,
        capsule_status=CapsuleStatus.ACTIVE,
        created_at="2026-12-11T10:00:00Z",
    )

    def _crash_after_replace(stage: str) -> None:
        if stage == "after_replace_before_dir_sync":
            raise FaultInjectionError("crash right after os.replace")

    with pytest.raises(FaultInjectionError):
        store.write_capsule_metadata(cap, idempotency_key="cap-retry-k1", fault_hook=_crash_after_replace)

    # Immediate retry with same key (before manual recover) must roll forward PENDING tx, not duplicate
    res = store.write_capsule_metadata(cap, idempotency_key="cap-retry-k1")
    assert res.idempotent_replay is True
    assert res.journal_status == "COMMITTED"

    # Also verify JSONL append crash right before FILE_COMMITTED + immediate retry rolls forward cleanly
    evt = StateEvent(
        event_id=generate_ulid(),
        event_type=StateEventType.APPROVE,
        target_node_id=generate_ulid(),
        actor="user",
        created_at="2026-12-11T10:05:00Z",
    )

    def _crash_after_jsonl(stage: str) -> None:
        if stage == "after_jsonl_append_before_file_committed":
            raise FaultInjectionError("crash right after JSONL append")

    with pytest.raises(FaultInjectionError):
        store.append_state_event(evt, idempotency_key="evt-retry-k1", fault_hook=_crash_after_jsonl)

    evt_res = store.append_state_event(evt, idempotency_key="evt-retry-k1")
    assert evt_res.idempotent_replay is True
    assert evt_res.journal_status == "COMMITTED"
    assert len(store.read_state_events()) == 1

    # Subsequent recover_pending_writes() must see ZERO unfinished transactions
    rep = store.recover_pending_writes()
    assert rep.rolled_forward_txs == ()
    assert rep.aborted_txs == ()
    assert rep.errors == ()


def test_recovery_refuses_to_unlink_non_tmp_file_even_if_journal_corrupted(tmp_path: Path) -> None:
    cfg, store = _make_store(tmp_path)
    precious = _sample_non_secret_node(id=generate_ulid())
    res = store.write_node(precious, idempotency_key="precious-1")

    # Inject a tampered PENDING record whose tmp_relpath points to the real authoritative .md file
    malicious_line = (
        json.dumps(
            {
                "tx_id": generate_ulid(),
                "idempotency_key": "evil-tmp-unlink",
                "operation": "write_node",
                "target_relpath": "capsules/cap_alpha_01/factual/nonexistent.md",
                "tmp_relpath": res.relpath,
                "expected_sha256": "f" * 64,
                "event_id": None,
                "status": "PENDING",
                "created_at": "2026-12-11T12:00:00Z",
            }
        )
        + "\n"
    ).encode("utf-8")
    with open(cfg.tx_journal_path, "ab") as f:
        f.write(malicious_line)

    rep = store.recover_pending_writes()
    assert res.path.exists()
    assert compute_sha256_file(res.path) == res.sha256
    assert res.relpath not in rep.cleaned_tmp_files


def test_sigkill_process_holding_vault_lock_releases_lock_and_recovers(tmp_path: Path) -> None:
    cfg, store = _make_store(tmp_path)
    ready_file = tmp_path / "child_locked.ready"
    repo_root = str(Path(__file__).resolve().parents[2])
    script = (
        "import sys, time\n"
        "from pathlib import Path\n"
        f"sys.path.insert(0, {repo_root!r})\n"
        "from synapse_core.storage.vault_files import VaultFileLock\n"
        f"lock_path = Path({str(cfg.vault_lock_path)!r})\n"
        f"ready = Path({str(ready_file)!r})\n"
        "with VaultFileLock(lock_path, timeout_sec=5.0):\n"
        "    ready.write_text('locked', encoding='utf-8')\n"
        "    time.sleep(30)\n"
    )
    proc = subprocess.Popen([sys.executable, "-c", script])
    try:
        # Wait up to 5s for child to acquire the lock
        deadline = os.times().elapsed + 5.0
        while not ready_file.exists() and os.times().elapsed < deadline:
            pass
        assert ready_file.exists(), "child process failed to acquire lock in time"

        # Confirm main process is genuinely blocked while child is alive
        with pytest.raises(VaultLockTimeoutError):
            with VaultFileLock(cfg.vault_lock_path, timeout_sec=0.05, poll_interval_sec=0.01):
                pass

        # Brutally SIGKILL the lock holder (kill -9)
        proc.kill()
        proc.wait(timeout=5.0)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5.0)

    # OS kernel must immediately release flock -> normal write succeeds cleanly
    node = _sample_non_secret_node(id=generate_ulid())
    res = store.write_node(node, idempotency_key="post-sigkill-write")
    assert res.path.exists()
    assert store.read_node(res.path) == node


def test_multiline_title_yaml_scalars_secret_corrupt_redaction_readonly_dir_and_phase2_mode(
    tmp_path: Path,
) -> None:
    cfg, store = _make_store(tmp_path)

    # 1. Multi-line title containing '---' and YAML 1.1 edge scalars round-trip losslessly
    edge_node = _sample_non_secret_node(
        id=generate_ulid(),
        title="第一行\n---\n第二行: ~ .inf .nan 2026-12-11",
        content="---",
        x_yaml_edges={
            "tilde": "~",
            "inf_str": ".inf",
            "nan_str": ".nan",
            "date_str": "2026-12-11",
            "sexagesimal": "1:20",
            "bool_words": ["yes", "no", "on", "off", "true", "false", "null"],
        },
    )
    res = store.write_node(edge_node, idempotency_key="yaml-edges")
    loaded = store.read_node(res.path)
    assert loaded == edge_node
    assert loaded.title == edge_node.title
    assert loaded.content == "---"
    assert loaded.model_dump()["x_yaml_edges"] == edge_node.model_dump()["x_yaml_edges"]

    # 2. Malformed YAML in a vault_secret file must NOT echo secret snippets in error text
    corrupt_secret = (
        b"---\n"
        b"privacy_level: vault_secret\n"
        b"title: [SUPER_SECRET_YAML_LEAK_TOKEN\n"
        b"---\n"
        b"body"
    )
    with pytest.raises(VaultFileCorruptError) as exc_info:
        parse_node_markdown(corrupt_secret)
    assert "SUPER_SECRET_YAML_LEAK_TOKEN" not in str(exc_info.value)

    # 3. Relative path traversal into frozen_capsules/ blocked
    (cfg.vault_root / "frozen_capsules").mkdir(exist_ok=True)
    with pytest.raises(LegacyPlaceholderWriteError):
        store.atomic_write_bytes(Path("capsules/cap_a/../../frozen_capsules/sneaky.md"), b"x")

    # 4. Read-only directory write failure leaves no .tmp and recovers cleanly
    if os.geteuid() != 0:
        ro_dir = cfg.capsules_dir / "cap_readonly" / "factual"
        ro_dir.mkdir(parents=True, exist_ok=True)
        ro_dir.chmod(0o555)
        try:
            ro_node = _sample_non_secret_node(id=generate_ulid(), capsule_id="cap_readonly")
            with pytest.raises(PermissionError):
                store.write_node(ro_node, idempotency_key="ro-fail")
        finally:
            ro_dir.chmod(0o755)
        assert list(ro_dir.glob("*.tmp")) == []
        rep_ro = store.recover_pending_writes()
        assert len(rep_ro.aborted_txs) == 1

    # 5. Phase 2 handoff mode (auto_commit_file_tx=False, complete_file_only_tx=False)
    p2_node = _sample_non_secret_node(id=generate_ulid())
    p2_res = store.write_node(p2_node, idempotency_key="phase2-tx", auto_commit_file_tx=False)
    assert p2_res.journal_status == "FILE_COMMITTED"
    rep_p2 = store.recover_pending_writes(complete_file_only_tx=False)
    assert rep_p2.rolled_forward_txs == ()
    assert rep_p2.aborted_txs == ()
    assert rep_p2.errors == ()


# ---------------------------------------------------------------------------
# 7. Real subprocess SIGKILL verification at 4 exact persistence breakpoints
# ---------------------------------------------------------------------------

_SIGKILL_CHILD_SCRIPT = r"""
import json
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, sys.argv[1])
params = json.loads(Path(sys.argv[2]).read_text(encoding="utf-8"))

from synapse_core.config import SynapseConfig
from synapse_core.kernel.models import MemoryNode
from synapse_core.storage.vault_files import VaultFileStore

cfg = SynapseConfig(
    vault_root=Path(params["vault_root"]),
    code_root=Path(params["code_root"]),
)
store = VaultFileStore(cfg)
node = MemoryNode.model_validate(params["node_dict"])
target_stage = params["target_stage"]
marker_path = Path(params["marker_path"])
marker_tmp = Path(params["marker_tmp"])


def _stage_hook(stage: str) -> None:
    if stage == target_stage:
        payload = json.dumps({"pid": os.getpid(), "stage": stage}).encode("utf-8")
        fd = os.open(str(marker_tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, payload)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(marker_tmp, marker_path)
        # Hold lock and stay blocked at this exact stage until parent sends SIGKILL.
        time.sleep(60)


store.write_node(node, idempotency_key=params["idempotency_key"], fault_hook=_stage_hook)
"""


def _all_tmp_files(vault_root: Path) -> list[Path]:
    found = set(vault_root.rglob("*.tmp")) | set(vault_root.rglob(".*.tmp"))
    return sorted(found)


@pytest.mark.parametrize(
    ("target_stage", "expect_pre_kill_tmp", "expect_committed"),
    [
        ("after_pending_journal", False, False),
        ("before_replace", True, False),
        ("after_replace_before_dir_sync", False, True),
        ("after_file_committed_before_committed", False, True),
    ],
)
def test_real_subprocess_sigkill_at_four_persistence_breakpoints(
    tmp_path: Path,
    target_stage: str,
    expect_pre_kill_tmp: bool,
    expect_committed: bool,
) -> None:
    """Spawn a real child process, confirm arrival at the exact persistence stage,
    terminate via OS SIGKILL (no Python finally), then verify fresh-store recovery
    and repeated-recovery idempotency.
    """
    cfg, setup_store = _make_store(tmp_path)

    # Commit an existing baseline authoritative node in the same directory to verify
    # pre-existing authoritative files remain 100% intact across child SIGKILL + recovery.
    baseline_node = _sample_non_secret_node(
        id=generate_ulid(),
        title="既有权威基线节点",
        content="基线正文：跨子进程强杀与崩溃恢复不得发生任何字节变化。\n",
        binding_scope="standalone",
        slot_key=None,
    )
    baseline_res = setup_store.write_node(baseline_node, idempotency_key="sigkill-baseline")
    baseline_sha = baseline_res.sha256

    target_node = _sample_non_secret_node(
        id=generate_ulid(),
        title=f"SIGKILL 断点验证节点 ({target_stage})",
        content=f"断点阶段：{target_stage}\n验证权威文件内容、SHA-256 与事务日志状态。\n",
        binding_scope="standalone",
        slot_key=None,
    )
    expected_bytes = serialize_node_markdown(target_node)
    expected_sha = compute_sha256_bytes(expected_bytes)
    target_path = setup_store.node_path(target_node)
    idem_key = f"sigkill-{target_stage}"

    marker_path = tmp_path / "stage_reached.json"
    marker_tmp = tmp_path / ".stage_reached.tmp"
    params_path = tmp_path / "child_params.json"
    params_path.write_text(
        json.dumps(
            {
                "vault_root": str(cfg.vault_root),
                "code_root": str(cfg.code_root),
                "node_dict": target_node.model_dump(mode="json"),
                "target_stage": target_stage,
                "idempotency_key": idem_key,
                "marker_path": str(marker_path),
                "marker_tmp": str(marker_tmp),
            }
        ),
        encoding="utf-8",
    )

    project_root = Path(__file__).resolve().parents[2]
    proc = subprocess.Popen(
        [sys.executable, "-c", _SIGKILL_CHILD_SCRIPT, str(project_root), str(params_path)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        deadline = time.monotonic() + 10.0
        while not marker_path.exists() and time.monotonic() < deadline:
            if proc.poll() is not None:
                out, err = proc.communicate(timeout=2.0)
                pytest.fail(
                    f"Child exited prematurely (rc={proc.returncode}) before reaching "
                    f"{target_stage!r}. stdout={out!r} stderr={err!r}"
                )
            time.sleep(0.01)

        assert marker_path.exists(), f"Timed out waiting for child to reach {target_stage!r}"
        marker = json.loads(marker_path.read_text(encoding="utf-8"))
        assert marker["pid"] == proc.pid
        assert marker["stage"] == target_stage
        assert proc.poll() is None, "Child must still be alive when breakpoint marker is observed"

        # Confirm child genuinely still holds .synapse/vault.lock right before SIGKILL.
        with pytest.raises(VaultLockTimeoutError):
            with VaultFileLock(cfg.vault_lock_path, timeout_sec=0.05, poll_interval_sec=0.01):
                pass

        # Confirm exact persisted disk state at the breakpoint BEFORE sending SIGKILL.
        pre_records, pre_trunc = VaultFileStore(cfg).read_tx_journal()
        assert pre_trunc is False
        crashed_records = [r for r in pre_records if r.idempotency_key == idem_key]
        assert len(crashed_records) >= 1
        crashed_tx_id = crashed_records[0].tx_id
        pre_statuses = [r.status for r in crashed_records]
        if target_stage == "after_file_committed_before_committed":
            assert pre_statuses == ["PENDING", "FILE_COMMITTED"]
        else:
            assert pre_statuses == ["PENDING"]

        expected_tmp_rel = crashed_records[0].tmp_relpath
        assert expected_tmp_rel is not None
        if expect_pre_kill_tmp:
            tmp_abs = cfg.vault_root / expected_tmp_rel
            assert tmp_abs.exists(), "Synced .tmp file must exist on disk right before os.replace"
            assert compute_sha256_file(tmp_abs) == expected_sha
            assert not target_path.exists()
        elif expect_committed:
            assert target_path.exists(), "Target .md must exist on disk after os.replace"
            assert compute_sha256_file(target_path) == expected_sha
        else:
            assert not target_path.exists()
            assert not (cfg.vault_root / expected_tmp_rel).exists()

        # Brutally terminate child via OS SIGKILL (no Python finally / __exit__ cleanup).
        os.kill(proc.pid, signal.SIGKILL)
        rc = proc.wait(timeout=5.0)
        assert rc == -signal.SIGKILL
    finally:
        if proc.poll() is None:
            os.kill(proc.pid, signal.SIGKILL)
            proc.wait(timeout=5.0)
        if proc.stdout is not None:
            proc.stdout.close()
        if proc.stderr is not None:
            proc.stderr.close()

    # Recreate a completely fresh VaultFileStore simulating restart in a new process.
    fresh_store = VaultFileStore(cfg)
    rep1 = fresh_store.recover_pending_writes()
    assert rep1.errors == ()
    assert rep1.truncated_journal_tail is False

    # Baseline authoritative file must remain byte-for-byte intact.
    assert baseline_res.path.exists()
    assert compute_sha256_file(baseline_res.path) == baseline_sha
    assert fresh_store.read_node(baseline_res.path) == baseline_node

    # Zero residual .tmp files anywhere under temporary Vault.
    assert _all_tmp_files(cfg.vault_root) == []

    # Check authoritative target file content, SHA-256, and journal transitions.
    post_records, post_trunc = fresh_store.read_tx_journal()
    assert post_trunc is False
    tx_statuses = [r.status for r in post_records if r.tx_id == crashed_tx_id]

    if expect_committed:
        assert rep1.rolled_forward_txs == (crashed_tx_id,)
        assert rep1.aborted_txs == ()
        assert rep1.cleaned_tmp_files == ()
        assert tx_statuses == ["PENDING", "FILE_COMMITTED", "COMMITTED"]
        assert target_path.exists()
        assert compute_sha256_file(target_path) == expected_sha
        assert fresh_store.read_node(target_path) == target_node
    else:
        assert rep1.rolled_forward_txs == ()
        assert rep1.aborted_txs == (crashed_tx_id,)
        if expect_pre_kill_tmp:
            assert rep1.cleaned_tmp_files == (expected_tmp_rel,)
        else:
            assert rep1.cleaned_tmp_files == ()
        assert tx_statuses == ["PENDING", "ABORTED"]
        assert not target_path.exists()

    # Snapshot journal bytes, then execute recovery a SECOND time to prove strict idempotency.
    journal_bytes_after_rep1 = cfg.tx_journal_path.read_bytes()
    rep2 = fresh_store.recover_pending_writes()
    assert rep2.rolled_forward_txs == ()
    assert rep2.aborted_txs == ()
    assert rep2.cleaned_tmp_files == ()
    assert rep2.truncated_journal_tail is False
    assert rep2.errors == ()
    assert cfg.tx_journal_path.read_bytes() == journal_bytes_after_rep1
    assert _all_tmp_files(cfg.vault_root) == []

    # Verify post-recovery retry with the same idempotency_key behaves cleanly.
    retry_res = fresh_store.write_node(target_node, idempotency_key=idem_key)
    assert retry_res.journal_status == "COMMITTED"
    assert compute_sha256_file(target_path) == expected_sha
    assert fresh_store.read_node(target_path) == target_node
    if expect_committed:
        assert retry_res.idempotent_replay is True
        assert retry_res.tx_id == crashed_tx_id
    else:
        assert retry_res.idempotent_replay is False
        assert retry_res.tx_id != crashed_tx_id


_SIGKILL_CAPSULE_CHILD_SCRIPT = r"""
import json
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, sys.argv[1])
params = json.loads(Path(sys.argv[2]).read_text(encoding="utf-8"))

from synapse_core.config import SynapseConfig
from synapse_core.kernel.models import CapsuleMetadata
from synapse_core.storage.vault_files import VaultFileStore

cfg = SynapseConfig(
    vault_root=Path(params["vault_root"]),
    code_root=Path(params["code_root"]),
)
store = VaultFileStore(cfg)
meta = CapsuleMetadata.model_validate(params["capsule_dict"])
target_stage = params["target_stage"]
marker_path = Path(params["marker_path"])
marker_tmp = Path(params["marker_tmp"])


def _stage_hook(stage: str) -> None:
    if stage == target_stage:
        payload = json.dumps({"pid": os.getpid(), "stage": stage}).encode("utf-8")
        fd = os.open(str(marker_tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, payload)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(marker_tmp, marker_path)
        time.sleep(60)


store.write_capsule_metadata(meta, idempotency_key=params["idempotency_key"], fault_hook=_stage_hook)
"""


@pytest.mark.parametrize(
    ("target_stage", "expect_v2"),
    [
        ("before_replace", False),
        ("after_replace_before_dir_sync", True),
    ],
)
def test_real_subprocess_sigkill_capsule_update_preserves_old_or_commits_new(
    tmp_path: Path,
    target_stage: str,
    expect_v2: bool,
) -> None:
    """Verify real SIGKILL during in-place capsule.yaml update leaves either intact v1 or intact v2."""
    cfg, setup_store = _make_store(tmp_path)
    v1 = CapsuleMetadata(
        capsule_id="cap_sigkill_upd",
        rigor_profile=RigorProfile.BALANCED,
        capsule_status=CapsuleStatus.ACTIVE,
        created_at="2026-12-11T10:00:00Z",
    )
    v2 = CapsuleMetadata(
        capsule_id="cap_sigkill_upd",
        rigor_profile=RigorProfile.STRICT,
        capsule_status=CapsuleStatus.FROZEN,
        created_at="2026-12-11T10:00:00Z",
        frozen_at="2026-12-11T12:00:00Z",
    )
    r_v1 = setup_store.write_capsule_metadata(v1, idempotency_key="cap-v1")

    marker_path = tmp_path / "cap_stage.json"
    marker_tmp = tmp_path / ".cap_stage.tmp"
    params_path = tmp_path / "cap_params.json"
    params_path.write_text(
        json.dumps(
            {
                "vault_root": str(cfg.vault_root),
                "code_root": str(cfg.code_root),
                "capsule_dict": v2.model_dump(mode="json"),
                "target_stage": target_stage,
                "idempotency_key": f"cap-v2-{target_stage}",
                "marker_path": str(marker_path),
                "marker_tmp": str(marker_tmp),
            }
        ),
        encoding="utf-8",
    )

    project_root = Path(__file__).resolve().parents[2]
    proc = subprocess.Popen(
        [sys.executable, "-c", _SIGKILL_CAPSULE_CHILD_SCRIPT, str(project_root), str(params_path)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        deadline = time.monotonic() + 10.0
        while not marker_path.exists() and time.monotonic() < deadline:
            if proc.poll() is not None:
                out, err = proc.communicate(timeout=2.0)
                pytest.fail(f"Child exited early (rc={proc.returncode}): {out!r} {err!r}")
            time.sleep(0.01)
        assert marker_path.exists()
        assert proc.poll() is None
        os.kill(proc.pid, signal.SIGKILL)
        assert proc.wait(timeout=5.0) == -signal.SIGKILL
    finally:
        if proc.poll() is None:
            os.kill(proc.pid, signal.SIGKILL)
            proc.wait(timeout=5.0)
        if proc.stdout is not None:
            proc.stdout.close()
        if proc.stderr is not None:
            proc.stderr.close()

    fresh_store = VaultFileStore(cfg)
    rep1 = fresh_store.recover_pending_writes()
    assert rep1.errors == ()
    assert _all_tmp_files(cfg.vault_root) == []

    cap_path = fresh_store.capsule_metadata_path("cap_sigkill_upd")
    loaded = fresh_store.read_capsule_metadata("cap_sigkill_upd")
    if expect_v2:
        assert loaded == v2
        assert len(rep1.rolled_forward_txs) == 1
        assert rep1.aborted_txs == ()
    else:
        assert loaded == v1
        assert compute_sha256_file(cap_path) == r_v1.sha256
        assert rep1.rolled_forward_txs == ()
        assert len(rep1.aborted_txs) == 1
        assert len(rep1.cleaned_tmp_files) == 1

    journal_snapshot = cfg.tx_journal_path.read_bytes()
    rep2 = fresh_store.recover_pending_writes()
    assert rep2.rolled_forward_txs == ()
    assert rep2.aborted_txs == ()
    assert rep2.cleaned_tmp_files == ()
    assert rep2.errors == ()
    assert cfg.tx_journal_path.read_bytes() == journal_snapshot
