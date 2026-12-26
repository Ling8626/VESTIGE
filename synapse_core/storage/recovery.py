"""Startup automatic crash recovery engine for Synapse-Core v2.1.2 (Phase 2 / Task 2.2).

Implements ``docs/ARCHITECTURE_v2.1.md`` §4.1 and ``DEVELOPMENT_ROADMAP.md`` Task 2.2:
- Acquires outer ``vault.lock`` via ``TransactionalStore.locks`` BEFORE touching SQLite,
  strictly preserving the single global lock order:

      VaultFileLock (.synapse/vault.lock) -> SQLite (index.db BEGIN IMMEDIATE)

- Never bypasses ``TransactionalStore`` or ``TxJournalManager``; never overwrites or
  modifies immutable historical authoritative files; never marks an unfinished or
  corrupted transaction as ``COMMITTED``.
- Handles all five Task 2.2 fault scenarios idempotently by scanning ``.synapse/tx_journal.jsonl``
  by ``tx_id`` in creation order:
  1. Crash after ``PENDING``:
     - Pre-replace / pre-append (authoritative target missing or digest mismatch):
       safely cleans managed ``.*.tmp`` files and records ``ABORTED``.
     - Post-replace / post-append (authoritative target matches ``expected_sha256``):
       runs parent-dir ``fsync``, records ``FILE_COMMITTED``, and reconciles SQLite + Step 7.
  2. Crash after ``FILE_COMMITTED`` before SQLite Step 6 (node / capsule / feedback):
     reconciles SQLite projection + ``sync_manifest`` + ``write_journal='COMMITTED'``
     and appends Step 7 ``COMMITTED``.
  3. Crash after ``FILE_COMMITTED`` for ``audit/state_events.jsonl`` before SQLite Step 6:
     verifies ``event_id`` + line SHA-256 on disk, replays projection + ``projection_meta``
     + ``sync_manifest`` + ``write_journal='COMMITTED'``, and appends Step 7 ``COMMITTED``.
  4. SQLite Step 6 commit failures: bounded finite retries on transient
     ``sqlite3.OperationalError`` without rewriting authoritative files; if retries are
     exhausted, leaves transactions truthfully at ``FILE_COMMITTED`` in ``unresolved_txs``.
  5. SQLite Step 6 already committed (``write_journal='COMMITTED'``) before Step 7
     ``tx_journal.jsonl`` ``COMMITTED``: finalizes Step 7 ``COMMITTED`` without duplicating
     authoritative files, state events, or feedback LTP increments.
"""

from __future__ import annotations

import sqlite3
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING

from synapse_core.storage.journal import TxJournalRecord, sync_dir
from synapse_core.storage.vault_files import (
    FaultHook,
    VaultFileCorruptError,
    VaultFileStore,
    compute_sha256_bytes,
    compute_sha256_file,
)

if TYPE_CHECKING:
    from synapse_core.storage.transactional_store import TransactionalStore

_AUTHORITATIVE_TMP_SWEEP_DIRS: tuple[str, ...] = ("core_self", "capsules", "audit")


def _utc_now_z() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


@dataclass(frozen=True, slots=True)
class CrashRecoveryReport:
    """Deterministic summary produced by ``CrashRecoveryEngine.recover``."""

    scanned_txs: int
    rolled_forward_txs: tuple[str, ...]
    journal_finalized_txs: tuple[str, ...]
    aborted_txs: tuple[str, ...]
    unresolved_txs: tuple[str, ...]
    cleaned_tmp_files: tuple[str, ...]
    truncated_journal_tail: bool
    sqlite_retry_attempts: int
    errors: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class _VerifiedTxCandidate:
    record: TxJournalRecord
    target_path: Path
    file_kind: str
    node_id: str | None
    was_pending_rolled_to_file_committed: bool


class RecoveryCommitError(RuntimeError):
    """Raised when ``recover(raise_on_sqlite_failure=True)`` exhausts SQLite Step-6 retries."""


def _infer_file_kind_and_node_id(
    files: VaultFileStore,
    record: TxJournalRecord,
    target_path: Path,
) -> tuple[str, str | None]:
    if record.operation == "write_node":
        node = files.read_node(target_path)
        return "node", node.id
    if record.operation == "write_capsule":
        return "capsule", None
    if record.operation == "append_state_event":
        return "state_events", None
    if record.operation == "append_feedback_event":
        return "feedback", None
    return "node", None


class CrashRecoveryEngine:
    """Idempotent startup crash recovery engine composing ``TransactionalStore``."""

    def __init__(
        self,
        store: TransactionalStore,
        *,
        sqlite_max_retries: int | None = None,
        sqlite_retry_backoff_sec: float | None = None,
    ) -> None:
        self._store = store
        self._max_retries = (
            sqlite_max_retries
            if sqlite_max_retries is not None
            else store.sqlite_max_retries
        )
        self._retry_backoff_sec = (
            sqlite_retry_backoff_sec
            if sqlite_retry_backoff_sec is not None
            else store.sqlite_retry_backoff_sec
        )
        if self._max_retries < 1:
            raise ValueError("sqlite_max_retries must be >= 1")
        if self._retry_backoff_sec < 0.0:
            raise ValueError("sqlite_retry_backoff_sec must be >= 0.0")

    def recover(
        self,
        *,
        fault_hook: FaultHook | None = None,
        raise_on_sqlite_failure: bool = False,
    ) -> CrashRecoveryReport:
        """Scan ``tx_journal.jsonl`` by ``tx_id`` under ``vault.lock`` and idempotently recover."""
        files = self._store.repository.files
        journal = self._store.journal
        sqlite_store = self._store.repository.sqlite
        vault_root = self._store.config.vault_root

        rolled_forward: list[str] = []
        journal_finalized: list[str] = []
        aborted: list[str] = []
        unresolved: list[str] = []
        cleaned_tmps: list[str] = []
        errors: list[str] = []
        sqlite_retry_attempts = 0

        with self._store.locks.acquire():
            records, truncated_tail = journal.read_records(repair_truncated_tail=True)

            # Group by tx_id preserving creation order
            tx_order: list[str] = []
            tx_latest: dict[str, TxJournalRecord] = {}
            tx_first_tmp: dict[str, str | None] = {}
            for rec in records:
                if rec.tx_id not in tx_latest:
                    tx_order.append(rec.tx_id)
                    tx_first_tmp[rec.tx_id] = rec.tmp_relpath
                elif rec.tmp_relpath is not None:
                    tx_first_tmp[rec.tx_id] = rec.tmp_relpath
                tx_latest[rec.tx_id] = rec

            verified_for_sqlite: list[_VerifiedTxCandidate] = []

            for tx_id in tx_order:
                latest = tx_latest[tx_id]
                if latest.status in ("COMMITTED", "ABORTED"):
                    continue

                try:
                    target = files._validate_path_strict(latest.target_relpath)
                except Exception as exc:
                    errors.append(f"tx {tx_id}: unsafe target {latest.target_relpath!r}: {exc}")
                    unresolved.append(tx_id)
                    continue

                # Clean any managed .*.tmp file referenced by this transaction
                tmp_rel = latest.tmp_relpath or tx_first_tmp.get(tx_id)
                if tmp_rel is not None:
                    try:
                        validated_tmp = files._validate_path_strict(tmp_rel)
                    except Exception as exc:
                        errors.append(f"tx {tx_id}: unsafe tmp path {tmp_rel!r}: {exc}")
                    else:
                        if not files._is_managed_tmp_name(validated_tmp.name):
                            errors.append(
                                f"tx {tx_id}: refused to unlink non-tmp path {tmp_rel!r}"
                            )
                        elif files._safe_unlink_tmp_unlocked(validated_tmp):
                            cleaned_tmps.append(tmp_rel)

                # Verify whether authoritative payload actually landed on disk
                if latest.operation in ("append_state_event", "append_feedback_event"):
                    found_matching = False
                    try:
                        rows = files._scan_jsonl_lines_unlocked(target)
                        for line_bytes, obj in rows:
                            if (
                                latest.event_id is not None
                                and obj.get("event_id") == latest.event_id
                                and compute_sha256_bytes(line_bytes) == latest.expected_sha256
                            ):
                                found_matching = True
                                break
                    except VaultFileCorruptError as exc:
                        errors.append(f"tx {tx_id}: target JSONL corrupt during recovery: {exc}")
                        unresolved.append(tx_id)
                        continue

                    if not found_matching:
                        if latest.status == "PENDING":
                            journal.mark_aborted(
                                tx_id=tx_id,
                                operation=latest.operation,
                                target_relpath=latest.target_relpath,
                                expected_sha256=latest.expected_sha256,
                                idempotency_key=latest.idempotency_key,
                                event_id=latest.event_id,
                            )
                            aborted.append(tx_id)
                        else:
                            errors.append(
                                f"tx {tx_id}: FILE_COMMITTED event {latest.event_id!r} "
                                f"missing from {latest.target_relpath}"
                            )
                            unresolved.append(tx_id)
                        continue
                else:
                    target_matches = (
                        target.exists()
                        and not target.is_symlink()
                        and compute_sha256_file(target) == latest.expected_sha256
                    )
                    if not target_matches:
                        if latest.status == "PENDING":
                            journal.mark_aborted(
                                tx_id=tx_id,
                                operation=latest.operation,
                                target_relpath=latest.target_relpath,
                                expected_sha256=latest.expected_sha256,
                                idempotency_key=latest.idempotency_key,
                                event_id=latest.event_id,
                            )
                            aborted.append(tx_id)
                        else:
                            errors.append(
                                f"tx {tx_id}: FILE_COMMITTED target {latest.target_relpath!r} "
                                "missing or SHA-256 mismatch"
                            )
                            unresolved.append(tx_id)
                        continue

                # Validate authoritative file content before allowing SQLite reconciliation
                try:
                    file_kind, node_id = _infer_file_kind_and_node_id(files, latest, target)
                except Exception as exc:
                    errors.append(
                        f"tx {tx_id}: authoritative target {latest.target_relpath!r} unreadable: {exc}"
                    )
                    unresolved.append(tx_id)
                    continue

                was_pending = latest.status == "PENDING"
                if was_pending:
                    sync_dir(target.parent, prefer_fullfsync=files._prefer_fullfsync)
                    fc_rec = TxJournalRecord(
                        tx_id=tx_id,
                        idempotency_key=latest.idempotency_key,
                        operation=latest.operation,
                        target_relpath=latest.target_relpath,
                        tmp_relpath=None,
                        expected_sha256=latest.expected_sha256,
                        event_id=latest.event_id,
                        status="FILE_COMMITTED",
                        created_at=_utc_now_z(),
                    )
                    journal.append_record(fc_rec)
                    latest = fc_rec

                verified_for_sqlite.append(
                    _VerifiedTxCandidate(
                        record=latest,
                        target_path=target,
                        file_kind=file_kind,
                        node_id=node_id,
                        was_pending_rolled_to_file_committed=was_pending,
                    )
                )

            # Sweep any remaining orphaned managed .*.tmp files (never symlinks, never frozen_capsules/)
            for subdir_name in _AUTHORITATIVE_TMP_SWEEP_DIRS:
                base = vault_root / subdir_name
                if not base.exists() or base.is_symlink() or not base.is_dir():
                    continue
                for candidate in sorted(base.rglob(".*.tmp")):
                    if candidate.is_symlink() or not candidate.is_file():
                        continue
                    if not files._is_managed_tmp_name(candidate.name):
                        continue
                    rel = candidate.relative_to(vault_root).as_posix()
                    if files._safe_unlink_tmp_unlocked(candidate):
                        if rel not in cleaned_tmps:
                            cleaned_tmps.append(rel)

            # Step 6 reconciliation (bounded finite retry on transient sqlite3.OperationalError)
            if verified_for_sqlite:
                sqlite_store.initialize()
                already_sqlite_committed: dict[str, bool] = {}
                sqlite_ok = False
                last_sqlite_exc: sqlite3.OperationalError | None = None

                for attempt in range(1, self._max_retries + 1):
                    try:
                        with sqlite_store.connect() as conn:
                            conn.execute("BEGIN IMMEDIATE")
                            try:
                                already_sqlite_committed = {}
                                any_needs_sqlite = False
                                for item in verified_for_sqlite:
                                    wj = journal.get_write_journal_by_tx(conn, item.record.tx_id)
                                    is_committed = (
                                        wj is not None and wj.get("status") == "COMMITTED"
                                    )
                                    already_sqlite_committed[item.record.tx_id] = is_committed
                                    if not is_committed:
                                        any_needs_sqlite = True

                                # Also verify derived projection is caught up (idempotent!)
                                _nodes, _raw, _proj, caught_up = (
                                    self._store._ensure_caught_up_strict_in_tx(conn)
                                )
                                if any_needs_sqlite:
                                    if not caught_up:
                                        self._store.repository._sync_full_projection_in_tx(conn)
                                    for item in verified_for_sqlite:
                                        manifest_sha = compute_sha256_file(item.target_path)
                                        journal.upsert_sync_manifest_in_tx(
                                            conn,
                                            file_path=item.target_path,
                                            file_relpath=item.record.target_relpath,
                                            node_id=item.node_id,
                                            file_kind=item.file_kind,
                                            file_sha256=manifest_sha,
                                        )
                                        journal.upsert_write_journal_in_tx(
                                            conn,
                                            tx_id=item.record.tx_id,
                                            idempotency_key=item.record.idempotency_key,
                                            operation=item.record.operation,
                                            target_relpath=item.record.target_relpath,
                                            expected_sha256=item.record.expected_sha256,
                                            status="COMMITTED",
                                        )

                                if fault_hook is not None:
                                    fault_hook("before_recovery_sqlite_commit")
                                conn.commit()
                                sqlite_ok = True
                                break
                            except Exception:
                                conn.rollback()
                                raise
                    except sqlite3.OperationalError as exc:
                        last_sqlite_exc = exc
                        if attempt < self._max_retries:
                            sqlite_retry_attempts += 1
                            if self._retry_backoff_sec > 0.0:
                                time.sleep(self._retry_backoff_sec)
                            continue
                        break

                if not sqlite_ok:
                    msg = (
                        f"SQLite Step 6 recovery failed after {self._max_retries} attempts: "
                        f"{last_sqlite_exc}"
                    )
                    errors.append(msg)
                    for item in verified_for_sqlite:
                        unresolved.append(item.record.tx_id)
                    if raise_on_sqlite_failure:
                        raise RecoveryCommitError(msg) from last_sqlite_exc
                else:
                    if fault_hook is not None:
                        fault_hook("after_recovery_sqlite_before_journal_committed")

                    # Step 7: Finalize tx_journal.jsonl COMMITTED strictly AFTER SQLite commit!
                    for item in verified_for_sqlite:
                        journal.mark_committed(
                            tx_id=item.record.tx_id,
                            operation=item.record.operation,
                            target_relpath=item.record.target_relpath,
                            expected_sha256=item.record.expected_sha256,
                            idempotency_key=item.record.idempotency_key,
                            event_id=item.record.event_id,
                        )
                        if (
                            already_sqlite_committed.get(item.record.tx_id, False)
                            and not item.was_pending_rolled_to_file_committed
                        ):
                            journal_finalized.append(item.record.tx_id)
                        else:
                            rolled_forward.append(item.record.tx_id)

        return CrashRecoveryReport(
            scanned_txs=len(tx_order),
            rolled_forward_txs=tuple(rolled_forward),
            journal_finalized_txs=tuple(journal_finalized),
            aborted_txs=tuple(aborted),
            unresolved_txs=tuple(unresolved),
            cleaned_tmp_files=tuple(cleaned_tmps),
            truncated_journal_tail=truncated_tail,
            sqlite_retry_attempts=sqlite_retry_attempts,
            errors=tuple(errors),
        )


__all__ = [
    "CrashRecoveryEngine",
    "CrashRecoveryReport",
    "RecoveryCommitError",
]
