"""Unified transaction journal & SQLite mirror manager for Synapse-Core v2.1.2 (Task 2.1).

Implements ``docs/ARCHITECTURE_v2.1.md`` (§3.2, §4.1) and ``DEVELOPMENT_ROADMAP.md`` Task 2.1:
- Durable append-only ``.synapse/tx_journal.jsonl`` covering nodes, ``state_events.jsonl``,
  ``capsule.yaml``, and ``feedback.jsonl`` with first-create parent directory ``fsync`` and
  per-record ``flush + F_FULLFSYNC/fsync`` (reusing ``vault_files.py`` primitives).
- Step-6 SQLite mirror helpers updating ``write_journal`` (with ``idempotency_key UNIQUE``)
  and ``sync_manifest`` atomically inside the caller's ``BEGIN IMMEDIATE`` transaction.
- Cross-layer ``idempotency_key`` lookup unifying ``tx_journal.jsonl`` and SQLite
  ``write_journal`` so deduplication holds both in steady state and after derived-DB rebuilds.
"""

from __future__ import annotations

import errno
import os
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from synapse_core.config import SynapseConfig
from synapse_core.storage.vault_files import (
    DurabilitySyncError,
    IdempotencyConflictError,
    SyncResult,
    TxJournalRecord,
    VaultFileStore,
    VaultSymlinkError,
    WriteResult,
    _write_all,
    sync_dir,
    sync_fd,
)

_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_INCOMPLETE_STATUSES: frozenset[str] = frozenset({"PENDING", "FILE_COMMITTED"})


def _utc_now_z() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def validate_idempotency_key(idempotency_key: str | None) -> str | None:
    """Validate optional ``idempotency_key`` (rejecting empty/whitespace or control chars)."""
    if idempotency_key is None:
        return None
    if not isinstance(idempotency_key, str):
        raise ValueError("idempotency_key must be a string or None")
    if not idempotency_key or not idempotency_key.strip():
        raise ValueError("idempotency_key must be non-empty and not pure whitespace")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in idempotency_key):
        raise ValueError("idempotency_key must not contain control characters")
    return idempotency_key


@dataclass(frozen=True, slots=True)
class IdempotencyMatch:
    """Unified cross-layer lookup result for an ``idempotency_key``."""

    tx_id: str
    idempotency_key: str
    operation: str
    target_relpath: str
    expected_sha256: str
    event_id: str | None
    journal_status: str | None  # Latest status in .synapse/tx_journal.jsonl (or None)
    sqlite_status: str | None  # Status in SQLite write_journal (or None)
    tmp_relpath: str | None = None

    @property
    def is_fully_committed(self) -> bool:
        return self.journal_status == "COMMITTED" and self.sqlite_status == "COMMITTED"


class TxJournalManager:
    """Manages ``.synapse/tx_journal.jsonl`` and SQLite ``write_journal`` / ``sync_manifest``."""

    def __init__(
        self,
        config: SynapseConfig,
        *,
        file_store: VaultFileStore | None = None,
        prefer_fullfsync: bool = True,
    ) -> None:
        self._config = config
        self._files = (
            file_store
            if file_store is not None
            else VaultFileStore(config, prefer_fullfsync=prefer_fullfsync)
        )
        self._prefer_fullfsync = prefer_fullfsync

    @property
    def journal_path(self) -> Path:
        return self._config.tx_journal_path

    # --- Durable JSONL Journal Operations (caller holds vault.lock for writes) ---

    def read_records(
        self,
        *,
        repair_truncated_tail: bool = False,
    ) -> tuple[list[TxJournalRecord], bool]:
        """Read ``.synapse/tx_journal.jsonl`` (optionally truncating a torn final line)."""
        return self._files._read_tx_journal_unlocked(
            repair_truncated_tail=repair_truncated_tail
        )

    def append_record(self, record: TxJournalRecord) -> SyncResult:
        """Append one immutable ``TxJournalRecord`` with ``F_FULLFSYNC``/``fsync`` and first-create dir sync."""
        jpath = self._files._validate_path_strict(self._config.tx_journal_path)
        self._files._ensure_dir_safe(jpath.parent)
        created = not jpath.exists()
        if jpath.is_symlink():
            raise VaultSymlinkError(f"refusing symlink tx_journal: {jpath}")

        line = record.to_json_line()
        try:
            fd = os.open(
                str(jpath),
                os.O_WRONLY | os.O_CREAT | os.O_APPEND | _O_NOFOLLOW,
                0o600,
            )
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise VaultSymlinkError(f"refusing symlink tx_journal: {jpath}") from exc
            raise
        try:
            _write_all(fd, line)
            sync_res = sync_fd(
                fd, prefer_fullfsync=self._prefer_fullfsync, stage="tx_journal_sync"
            )
        finally:
            os.close(fd)
        if created:
            sync_dir(jpath.parent, prefer_fullfsync=self._prefer_fullfsync)
        return sync_res

    def mark_committed(
        self,
        *,
        tx_id: str,
        operation: str,
        target_relpath: str,
        expected_sha256: str,
        idempotency_key: str | None = None,
        event_id: str | None = None,
    ) -> TxJournalRecord:
        """Append Step-7 ``COMMITTED`` record to ``tx_journal.jsonl`` after SQLite Step 6 commits."""
        rec = TxJournalRecord(
            tx_id=tx_id,
            idempotency_key=idempotency_key,
            operation=operation,
            target_relpath=target_relpath,
            tmp_relpath=None,
            expected_sha256=expected_sha256,
            event_id=event_id,
            status="COMMITTED",
            created_at=_utc_now_z(),
        )
        self.append_record(rec)
        return rec

    def mark_aborted(
        self,
        *,
        tx_id: str,
        operation: str,
        target_relpath: str,
        expected_sha256: str,
        idempotency_key: str | None = None,
        event_id: str | None = None,
    ) -> TxJournalRecord:
        """Append an ``ABORTED`` record for a transaction that failed before committing."""
        rec = TxJournalRecord(
            tx_id=tx_id,
            idempotency_key=idempotency_key,
            operation=operation,
            target_relpath=target_relpath,
            tmp_relpath=None,
            expected_sha256=expected_sha256,
            event_id=event_id,
            status="ABORTED",
            created_at=_utc_now_z(),
        )
        self.append_record(rec)
        return rec

    def latest_states_by_tx(
        self,
        *,
        repair_truncated_tail: bool = False,
    ) -> dict[str, TxJournalRecord]:
        """Return mapping ``tx_id -> latest TxJournalRecord`` preserving first-seen order."""
        records, _ = self.read_records(repair_truncated_tail=repair_truncated_tail)
        latest: dict[str, TxJournalRecord] = {}
        for rec in records:
            latest[rec.tx_id] = rec
        return latest

    def list_incomplete_txs(
        self,
        *,
        repair_truncated_tail: bool = False,
    ) -> list[TxJournalRecord]:
        """Return all transactions whose latest durable status is ``PENDING`` or ``FILE_COMMITTED``."""
        latest = self.latest_states_by_tx(repair_truncated_tail=repair_truncated_tail)
        return [rec for rec in latest.values() if rec.status in _INCOMPLETE_STATUSES]

    # --- Cross-Layer Idempotency Lookup (tx_journal.jsonl + SQLite write_journal) ---

    def lookup_idempotency_key(
        self,
        idempotency_key: str,
        *,
        conn: sqlite3.Connection | None = None,
        repair_truncated_tail: bool = False,
    ) -> IdempotencyMatch | None:
        """Locate the latest non-``ABORTED`` record for ``idempotency_key`` across both layers."""
        key = validate_idempotency_key(idempotency_key)
        assert key is not None

        records, _ = self.read_records(repair_truncated_tail=repair_truncated_tail)
        latest_by_tx: dict[str, TxJournalRecord] = {}
        first_tmp_by_tx: dict[str, str | None] = {}
        for rec in records:
            if rec.tx_id not in first_tmp_by_tx or rec.tmp_relpath is not None:
                first_tmp_by_tx[rec.tx_id] = rec.tmp_relpath
            latest_by_tx[rec.tx_id] = rec

        journal_match: TxJournalRecord | None = None
        journal_tmp: str | None = None
        for rec in reversed(records):
            if rec.idempotency_key != key:
                continue
            latest = latest_by_tx[rec.tx_id]
            if latest.status == "ABORTED":
                continue
            journal_match = latest
            journal_tmp = first_tmp_by_tx.get(rec.tx_id)
            break

        sqlite_row: dict[str, Any] | None = None
        if conn is not None:
            sqlite_row = self.get_write_journal_by_key(conn, key)
            if sqlite_row is not None and sqlite_row["status"] == "ABORTED":
                sqlite_row = None

        if journal_match is None and sqlite_row is None:
            return None

        if journal_match is not None and sqlite_row is not None:
            if (
                sqlite_row["target_relpath"] != journal_match.target_relpath
                or sqlite_row["expected_sha256"] != journal_match.expected_sha256
                or sqlite_row["operation"] != journal_match.operation
            ):
                raise IdempotencyConflictError(
                    f"Cross-layer write_journal/tx_journal mismatch for idempotency_key {key!r}"
                )
            return IdempotencyMatch(
                tx_id=journal_match.tx_id,
                idempotency_key=key,
                operation=journal_match.operation,
                target_relpath=journal_match.target_relpath,
                expected_sha256=journal_match.expected_sha256,
                event_id=journal_match.event_id,
                journal_status=journal_match.status,
                sqlite_status=str(sqlite_row["status"]),
                tmp_relpath=journal_tmp,
            )

        if journal_match is not None:
            return IdempotencyMatch(
                tx_id=journal_match.tx_id,
                idempotency_key=key,
                operation=journal_match.operation,
                target_relpath=journal_match.target_relpath,
                expected_sha256=journal_match.expected_sha256,
                event_id=journal_match.event_id,
                journal_status=journal_match.status,
                sqlite_status=None,
                tmp_relpath=journal_tmp,
            )

        assert sqlite_row is not None
        return IdempotencyMatch(
            tx_id=str(sqlite_row["tx_id"]),
            idempotency_key=key,
            operation=str(sqlite_row["operation"]),
            target_relpath=str(sqlite_row["target_relpath"]),
            expected_sha256=str(sqlite_row["expected_sha256"]),
            event_id=None,
            journal_status=None,
            sqlite_status=str(sqlite_row["status"]),
            tmp_relpath=None,
        )

    # --- Step-6 SQLite Mirror Helpers (caller holds vault.lock + BEGIN IMMEDIATE) ---

    def get_write_journal_by_key(
        self,
        conn: sqlite3.Connection,
        idempotency_key: str,
    ) -> dict[str, Any] | None:
        row = conn.execute(
            "SELECT * FROM write_journal WHERE idempotency_key = ?",
            (idempotency_key,),
        ).fetchone()
        return dict(row) if row is not None else None

    def get_write_journal_by_tx(
        self,
        conn: sqlite3.Connection,
        tx_id: str,
    ) -> dict[str, Any] | None:
        row = conn.execute(
            "SELECT * FROM write_journal WHERE tx_id = ?",
            (tx_id,),
        ).fetchone()
        return dict(row) if row is not None else None

    def upsert_write_journal_in_tx(
        self,
        conn: sqlite3.Connection,
        *,
        tx_id: str,
        idempotency_key: str | None,
        operation: str,
        target_relpath: str,
        expected_sha256: str,
        status: str = "COMMITTED",
    ) -> None:
        """Upsert ``write_journal`` mirror row inside an active SQLite write transaction."""
        now = _utc_now_z()
        if idempotency_key is not None:
            existing = self.get_write_journal_by_key(conn, idempotency_key)
            if existing is not None and existing["tx_id"] != tx_id:
                if (
                    existing["target_relpath"] != target_relpath
                    or existing["expected_sha256"] != expected_sha256
                    or existing["operation"] != operation
                ):
                    raise IdempotencyConflictError(
                        f"write_journal idempotency_key {idempotency_key!r} already bound "
                        "to a different target or payload"
                    )
                conn.execute(
                    "UPDATE write_journal SET status = ?, updated_at = ? WHERE tx_id = ?",
                    (status, now, existing["tx_id"]),
                )
                return

        conn.execute(
            """
            INSERT INTO write_journal (
                tx_id, idempotency_key, operation, target_relpath,
                expected_sha256, status, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(tx_id) DO UPDATE SET
                status = excluded.status,
                updated_at = excluded.updated_at
            """,
            (tx_id, idempotency_key, operation, target_relpath, expected_sha256, status, now),
        )

    def upsert_sync_manifest_in_tx(
        self,
        conn: sqlite3.Connection,
        *,
        file_path: Path,
        file_relpath: str,
        node_id: str | None,
        file_kind: str,
        file_sha256: str,
    ) -> None:
        """Upsert ``sync_manifest`` file digest entry inside an active SQLite write transaction."""
        st = file_path.stat()
        now = _utc_now_z()
        conn.execute(
            """
            INSERT INTO sync_manifest (
                file_relpath, node_id, file_kind, file_sha256,
                file_size, mtime_ns, synced_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(file_relpath) DO UPDATE SET
                node_id = excluded.node_id,
                file_kind = excluded.file_kind,
                file_sha256 = excluded.file_sha256,
                file_size = excluded.file_size,
                mtime_ns = excluded.mtime_ns,
                synced_at = excluded.synced_at
            """,
            (file_relpath, node_id, file_kind, file_sha256, int(st.st_size), int(st.st_mtime_ns), now),
        )


__all__ = [
    "DurabilitySyncError",
    "IdempotencyConflictError",
    "IdempotencyMatch",
    "SyncResult",
    "TxJournalManager",
    "TxJournalRecord",
    "WriteResult",
    "sync_dir",
    "sync_fd",
    "validate_idempotency_key",
]
