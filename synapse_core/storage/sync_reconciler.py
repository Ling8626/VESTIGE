"""SHA-256 hash reconciliation & incremental external-edit sync engine (Phase 2 / Task 2.3).

Implements ``docs/ARCHITECTURE_v2.1.md`` (§1.3, §2.1–§2.4, §3.2, §4.1, §4.2 P-01) and
``DEVELOPMENT_ROADMAP.md`` Task 2.3:
- Explicit composition over an opened ``TransactionalStore`` (Plan A: enforces
  ``store.assert_ready_for_service()``, zero dynamic hooks, never duplicates
  ``CrashRecoveryEngine``).
- Strict global lock order ``VaultFileLock (.synapse/vault.lock) -> SQLite (BEGIN IMMEDIATE)``.
- Fail-closed on unfinished ``.synapse/tx_journal.jsonl`` transactions (``PENDING``,
  ``FILE_COMMITTED``, or truncated journal tail) without mutating ``tx_journal.jsonl``.
- Directory-FD relative traversal (``O_DIRECTORY | O_NOFOLLOW`` + ``dir_fd``) rejecting
  symlinks at EVERY directory and file level (never crossing outside ``vault_root``, never
  scanning legacy ``frozen_capsules/``, ``.synapse/``, ``backups/``, or ``review_inbox/``).
- Single-FD read/hash/fstat/lstat snapshot reader preventing hash-vs-content TOCTOU skew.
- Strict logical read-only ``inspect()`` / ``reconcile(dry_run=True)`` using SQLite URI
  ``?mode=ro`` + ``PRAGMA query_only = ON`` (never calling ``sqlite.initialize()``, refusing
  missing/symlink ``vault.lock`` without auto-creating it, never modifying authoritative
  files, SQLite business rows, ``sync_manifest``, ``tx_journal.jsonl``, or ``.*.tmp``;
  permits SQLite WAL shared-memory mapping so uncheckpointed WAL frames stay visible).
- True incremental SQLite synchronization using in-place ``UPDATE`` / ``ON CONFLICT DO UPDATE``
  (never ``INSERT OR REPLACE`` or wholesale ``DELETE FROM memory_nodes``), preserving
  ``trg_prevent_ever_activated_downgrade`` and untouched ``embedding_jobs``.
- Application-layer immutable identity/version field lock on tracked nodes, unconditional
  no-delete protection for all ``ever_activated == 1`` nodes and referenced nodes/capsules,
  governance approval gates for externally added ``Core Self`` / ``Strict`` / ``frozen`` /
  ``distilling`` files, and 100% reuse of ``repository.derive_version_projection()``.
"""

from __future__ import annotations

import errno
import hashlib
import json
import os
import sqlite3
import stat
import time
from collections.abc import Mapping, Set as AbstractSet
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import quote

import yaml

from synapse_core.kernel.models import (
    BindingScope,
    CapsuleMetadata,
    CapsuleStatus,
    EdgeType,
    EffectiveStatus,
    FeedbackEvent,
    FeedbackType,
    InitialStatus,
    MemoryEdge,
    MemoryNode,
    PrivacyLevel,
    RigorProfile,
    SpaceScope,
    StateEvent,
    TrustTier,
    Zone,
)
from synapse_core.storage.fts_tokenizer import tokenize_document
from synapse_core.storage.repository import (
    DerivedProjection,
    VersionDerivationError,
    _active_slot_key,
    _supersedes_ancestors,
    derive_version_projection,
)
from synapse_core.storage.sqlite_store import (
    SCHEMA_USER_VERSION,
    SchemaVersionMismatchError,
)
from synapse_core.storage.transactional_store import TransactionalStore
from synapse_core.storage.vault_files import (
    TxJournalRecord,
    VaultFileCorruptError,
    compute_sha256_bytes,
    parse_capsule_yaml,
    parse_node_markdown,
)

_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_INCOMPLETE_TX_STATUSES: frozenset[str] = frozenset({"PENDING", "FILE_COMMITTED"})
_MAX_SNAPSHOT_ATTEMPTS = 2


def _utc_now_z() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


class SyncReconcileError(RuntimeError):
    """Base error for ``SyncReconciler`` operations."""


class UnfinishedTransactionError(SyncReconcileError):
    """Raised fail-closed when ``tx_journal.jsonl`` still has unrecovered transactions."""

    def __init__(
        self,
        message: str,
        *,
        incomplete_txs: tuple[TxJournalRecord, ...] = (),
        truncated_journal_tail: bool = False,
    ) -> None:
        super().__init__(message)
        self.incomplete_txs = incomplete_txs
        self.truncated_journal_tail = truncated_journal_tail


class _SymlinkDetectedError(Exception):
    """Internal signal for rejected symlink directories or files."""


class _NonRegularFileError(Exception):
    """Internal signal for non-regular entries encountered where a file was expected."""


class _ConcurrentExternalModError(Exception):
    """Internal signal when single-FD snapshot detects persistent external mutation mid-read."""


@dataclass(frozen=True, slots=True)
class QuarantinedFile:
    """Structured audit alert for an isolated/rejected authoritative file or directory."""

    file_relpath: str
    file_kind: str
    reason_code: str
    message: str
    node_id: str | None = None
    file_sha256: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "file_relpath": self.file_relpath,
            "file_kind": self.file_kind,
            "reason_code": self.reason_code,
            "message": self.message,
            "node_id": self.node_id,
            "file_sha256": self.file_sha256,
        }


@dataclass(frozen=True, slots=True)
class SyncReconcileReport:
    """Deterministic summary produced by ``SyncReconciler.inspect()`` / ``reconcile()``."""

    dry_run: bool
    scanned_files: int
    unchanged_files: tuple[str, ...]
    added_files: tuple[str, ...]
    modified_files: tuple[str, ...]
    deleted_files: tuple[str, ...]
    manifest_bootstrapped_files: tuple[str, ...]
    quarantined_files: tuple[QuarantinedFile, ...]
    fts_updated_node_ids: tuple[str, ...]
    fts_deleted_node_ids: tuple[str, ...]
    version_recomputed: bool
    rejected_event_ids: tuple[str, ...]
    conflict_quarantined_node_ids: tuple[str, ...]
    elapsed_ms: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "dry_run": self.dry_run,
            "scanned_files": self.scanned_files,
            "unchanged_files": list(self.unchanged_files),
            "added_files": list(self.added_files),
            "modified_files": list(self.modified_files),
            "deleted_files": list(self.deleted_files),
            "manifest_bootstrapped_files": list(self.manifest_bootstrapped_files),
            "quarantined_files": [q.to_dict() for q in self.quarantined_files],
            "fts_updated_node_ids": list(self.fts_updated_node_ids),
            "fts_deleted_node_ids": list(self.fts_deleted_node_ids),
            "version_recomputed": self.version_recomputed,
            "rejected_event_ids": list(self.rejected_event_ids),
            "conflict_quarantined_node_ids": list(self.conflict_quarantined_node_ids),
            "elapsed_ms": round(self.elapsed_ms, 3),
        }


@dataclass(frozen=True, slots=True)
class _FileSnapshot:
    relpath: str
    file_kind: str
    raw_bytes: bytes | None
    sha256: str
    size: int
    mtime_ns: int
    dev: int
    ino: int


@dataclass(frozen=True, slots=True)
class _AuthoritativeNodeRefs:
    """Minimal authoritative reference IDs extracted from an unchanged on-disk ``.md`` node."""

    supersedes: str | None
    reverted_from: str | None
    relation_targets: tuple[str, ...]


# ---------------------------------------------------------------------------
# Single-FD Snapshot & Directory-FD Safe Traversal Primitives (Zero TOCTOU)
# ---------------------------------------------------------------------------


def _fstat_after_read(fd: int, _relpath: str) -> os.stat_result:
    """Thin wrapper around ``os.fstat(fd)`` (isolates post-read stability check)."""
    return os.fstat(fd)


def _lstat_post_read(name: str, dir_fd: int) -> os.stat_result:
    """Thin wrapper around ``os.lstat(name, dir_fd=dir_fd)`` (isolates inode swap check)."""
    return os.lstat(name, dir_fd=dir_fd)


def _open_dir_nofollow(parent_fd: int, name: str) -> int:
    """Open a single child directory component relative to ``parent_fd`` refusing symlinks."""
    st = os.lstat(name, dir_fd=parent_fd)
    if stat.S_ISLNK(st.st_mode):
        raise _SymlinkDetectedError(f"symlink directory rejected: {name}")
    if not stat.S_ISDIR(st.st_mode):
        raise _NonRegularFileError(f"expected directory: {name}")
    try:
        return os.open(name, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW, dir_fd=parent_fd)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            try:
                st2 = os.lstat(name, dir_fd=parent_fd)
                if stat.S_ISLNK(st2.st_mode):
                    raise _SymlinkDetectedError(f"symlink directory rejected: {name}") from exc
            except OSError:
                pass
            raise _SymlinkDetectedError(f"non-directory or symlink rejected: {name}") from exc
        raise


def _read_snapshot_from_dir_fd(
    parent_fd: int,
    name: str,
    relpath: str,
    file_kind: str,
    *,
    expected_unchanged_sha: str | None,
    force_keep_bytes: bool = False,
) -> _FileSnapshot:
    """Read file bytes, compute SHA-256, and verify stat/inode stability on ONE descriptor."""
    for _attempt in range(_MAX_SNAPSHOT_ATTEMPTS):
        st_entry = os.lstat(name, dir_fd=parent_fd)
        if stat.S_ISLNK(st_entry.st_mode):
            raise _SymlinkDetectedError(f"symlink file rejected: {relpath}")
        if not stat.S_ISREG(st_entry.st_mode):
            raise _NonRegularFileError(f"non-regular file skipped: {relpath}")

        try:
            fd = os.open(name, os.O_RDONLY | _O_NOFOLLOW, dir_fd=parent_fd)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise _SymlinkDetectedError(f"symlink file rejected on open: {relpath}") from exc
            raise

        try:
            st_before = os.fstat(fd)
            if not stat.S_ISREG(st_before.st_mode):
                raise _NonRegularFileError(f"non-regular fd skipped: {relpath}")

            h = hashlib.sha256()
            chunks: list[bytes] = []
            total_len = 0
            while True:
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                h.update(chunk)
                chunks.append(chunk)
                total_len += len(chunk)

            st_after = _fstat_after_read(fd, relpath)
        finally:
            os.close(fd)

        if (
            st_after.st_size != st_before.st_size
            or st_after.st_size != total_len
            or st_after.st_mtime_ns != st_before.st_mtime_ns
        ):
            continue

        try:
            st_post = _lstat_post_read(name, parent_fd)
        except FileNotFoundError:
            continue

        if stat.S_ISLNK(st_post.st_mode):
            raise _SymlinkDetectedError(f"file replaced by symlink mid-read: {relpath}")
        if (
            st_post.st_dev != st_before.st_dev
            or st_post.st_ino != st_before.st_ino
            or st_post.st_size != st_before.st_size
            or st_post.st_mtime_ns != st_before.st_mtime_ns
        ):
            continue

        sha = h.hexdigest()
        keep = force_keep_bytes or expected_unchanged_sha is None or sha != expected_unchanged_sha
        return _FileSnapshot(
            relpath=relpath,
            file_kind=file_kind,
            raw_bytes=b"".join(chunks) if keep else None,
            sha256=sha,
            size=int(st_before.st_size),
            mtime_ns=int(st_before.st_mtime_ns),
            dev=int(st_before.st_dev),
            ino=int(st_before.st_ino),
        )

    raise _ConcurrentExternalModError(
        f"File {relpath!r} changed concurrently during single-FD snapshot read"
    )


def _scan_vault_dir_fd(
    vault_root: Path,
    manifest_by_relpath: Mapping[str, Mapping[str, Any]],
    *,
    force_keep_audit_bytes: bool = False,
    force_keep_relpaths: AbstractSet[str] = frozenset(),
) -> tuple[dict[str, _FileSnapshot], list[QuarantinedFile]]:
    """Safely scan authoritative Vault files using relative ``dir_fd`` traversal only.

    Strictly traverses ONLY:
    - ``core_self/**/*.md``
    - ``capsules/<cap_id>/capsule.yaml`` and ``capsules/<cap_id>/**/*.md``
    - ``audit/state_events.jsonl`` and ``audit/feedback.jsonl``

    Never touches ``frozen_capsules/``, ``.synapse/``, ``backups/``, ``review_inbox/``,
    hidden dotfiles (``.DS_Store``, ``.*.tmp``), or any symlink at any directory level.
    """
    snapshots: dict[str, _FileSnapshot] = {}
    quarantined: list[QuarantinedFile] = []

    vault_fd = os.open(str(vault_root), os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW)
    try:
        def _record_file(
            parent_fd: int,
            name: str,
            relpath: str,
            file_kind: str,
            *,
            force_keep: bool = False,
        ) -> None:
            m_row = manifest_by_relpath.get(relpath)
            expected_sha = str(m_row["file_sha256"]) if m_row is not None else None
            try:
                snap = _read_snapshot_from_dir_fd(
                    parent_fd,
                    name,
                    relpath,
                    file_kind,
                    expected_unchanged_sha=expected_sha,
                    force_keep_bytes=force_keep or (relpath in force_keep_relpaths),
                )
            except _SymlinkDetectedError as exc:
                quarantined.append(
                    QuarantinedFile(
                        file_relpath=relpath,
                        file_kind=file_kind,
                        reason_code="symlink_rejected",
                        message=str(exc),
                    )
                )
            except _ConcurrentExternalModError as exc:
                quarantined.append(
                    QuarantinedFile(
                        file_relpath=relpath,
                        file_kind=file_kind,
                        reason_code="concurrent_external_modification",
                        message=str(exc),
                    )
                )
            except _NonRegularFileError:
                return
            except FileNotFoundError:
                return
            else:
                snapshots[relpath] = snap

        def _walk_md_tree(
            dir_fd: int,
            rel_prefix: str,
            *,
            skip_capsule_yaml: bool = False,
        ) -> None:
            for entry in sorted(os.listdir(dir_fd)):
                if entry.startswith("."):
                    continue
                if skip_capsule_yaml and entry == "capsule.yaml":
                    continue
                child_rel = f"{rel_prefix}/{entry}"
                try:
                    st = os.lstat(entry, dir_fd=dir_fd)
                except FileNotFoundError:
                    continue
                if stat.S_ISLNK(st.st_mode):
                    quarantined.append(
                        QuarantinedFile(
                            file_relpath=child_rel,
                            file_kind="node" if entry.endswith(".md") else "directory",
                            reason_code="symlink_rejected",
                            message=f"symlink entry rejected during Vault scan: {child_rel}",
                        )
                    )
                    continue
                if stat.S_ISDIR(st.st_mode):
                    try:
                        sub_fd = _open_dir_nofollow(dir_fd, entry)
                    except _SymlinkDetectedError as exc:
                        quarantined.append(
                            QuarantinedFile(
                                file_relpath=child_rel,
                                file_kind="directory",
                                reason_code="symlink_rejected",
                                message=str(exc),
                            )
                        )
                        continue
                    except (_NonRegularFileError, FileNotFoundError):
                        continue
                    try:
                        _walk_md_tree(sub_fd, child_rel)
                    finally:
                        os.close(sub_fd)
                elif stat.S_ISREG(st.st_mode) and entry.endswith(".md"):
                    _record_file(dir_fd, entry, child_rel, "node")

        # 1. core_self/
        try:
            cs_fd = _open_dir_nofollow(vault_fd, "core_self")
        except FileNotFoundError:
            cs_fd = None
        except _SymlinkDetectedError as exc:
            quarantined.append(
                QuarantinedFile(
                    file_relpath="core_self",
                    file_kind="directory",
                    reason_code="symlink_rejected",
                    message=str(exc),
                )
            )
            cs_fd = None
        except _NonRegularFileError:
            cs_fd = None
        if cs_fd is not None:
            try:
                _walk_md_tree(cs_fd, "core_self")
            finally:
                os.close(cs_fd)

        # 2. capsules/
        try:
            caps_fd = _open_dir_nofollow(vault_fd, "capsules")
        except FileNotFoundError:
            caps_fd = None
        except _SymlinkDetectedError as exc:
            quarantined.append(
                QuarantinedFile(
                    file_relpath="capsules",
                    file_kind="directory",
                    reason_code="symlink_rejected",
                    message=str(exc),
                )
            )
            caps_fd = None
        except _NonRegularFileError:
            caps_fd = None
        if caps_fd is not None:
            try:
                for cap_name in sorted(os.listdir(caps_fd)):
                    if cap_name.startswith("."):
                        continue
                    cap_rel = f"capsules/{cap_name}"
                    try:
                        cap_st = os.lstat(cap_name, dir_fd=caps_fd)
                    except FileNotFoundError:
                        continue
                    if stat.S_ISLNK(cap_st.st_mode):
                        quarantined.append(
                            QuarantinedFile(
                                file_relpath=cap_rel,
                                file_kind="directory",
                                reason_code="symlink_rejected",
                                message=f"symlink capsule directory rejected: {cap_rel}",
                            )
                        )
                        continue
                    if not stat.S_ISDIR(cap_st.st_mode):
                        continue
                    try:
                        cap_fd = _open_dir_nofollow(caps_fd, cap_name)
                    except _SymlinkDetectedError as exc:
                        quarantined.append(
                            QuarantinedFile(
                                file_relpath=cap_rel,
                                file_kind="directory",
                                reason_code="symlink_rejected",
                                message=str(exc),
                            )
                        )
                        continue
                    except (_NonRegularFileError, FileNotFoundError):
                        continue
                    try:
                        # Check capsule.yaml directly inside capsules/<cap_name>/
                        try:
                            os.lstat("capsule.yaml", dir_fd=cap_fd)
                            _record_file(
                                cap_fd,
                                "capsule.yaml",
                                f"{cap_rel}/capsule.yaml",
                                "capsule",
                            )
                        except FileNotFoundError:
                            pass
                        _walk_md_tree(cap_fd, cap_rel, skip_capsule_yaml=True)
                    finally:
                        os.close(cap_fd)
            finally:
                os.close(caps_fd)

        # 3. audit/ (state_events.jsonl & feedback.jsonl)
        try:
            audit_fd = _open_dir_nofollow(vault_fd, "audit")
        except FileNotFoundError:
            audit_fd = None
        except _SymlinkDetectedError as exc:
            quarantined.append(
                QuarantinedFile(
                    file_relpath="audit",
                    file_kind="directory",
                    reason_code="symlink_rejected",
                    message=str(exc),
                )
            )
            audit_fd = None
        except _NonRegularFileError:
            audit_fd = None
        if audit_fd is not None:
            try:
                for fname, fkind in (
                    ("state_events.jsonl", "state_events"),
                    ("feedback.jsonl", "feedback"),
                ):
                    try:
                        os.lstat(fname, dir_fd=audit_fd)
                    except FileNotFoundError:
                        continue
                    _record_file(
                        audit_fd,
                        fname,
                        f"audit/{fname}",
                        fkind,
                        force_keep=force_keep_audit_bytes or (fkind == "state_events"),
                    )
            finally:
                os.close(audit_fd)
    finally:
        os.close(vault_fd)

    return snapshots, quarantined


# ---------------------------------------------------------------------------
# Parsing, Metadata/Path Validation & SQLite Row Reconstruction Helpers
# ---------------------------------------------------------------------------


def _connect_readonly(db_path: Path) -> sqlite3.Connection:
    """Open disposable ``index.db`` strictly read-only via SQLite URI ``?mode=ro``."""
    if db_path.is_symlink():
        raise SyncReconcileError(f"Refusing symlink index.db: {db_path}")
    if not db_path.exists() or not db_path.is_file():
        raise SyncReconcileError(f"Derived index.db does not exist: {db_path}")
    uri = f"file:{quote(str(db_path), safe='/')}?mode=ro"
    conn = sqlite3.connect(uri, uri=True, timeout=5.0)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA query_only = ON")
        ver = int(conn.execute("PRAGMA user_version").fetchone()[0])
        if ver != SCHEMA_USER_VERSION:
            raise SchemaVersionMismatchError(
                f"Derived index.db PRAGMA user_version={ver} != expected {SCHEMA_USER_VERSION}; "
                f"rebuild-index required."
            )
    except Exception:
        conn.close()
        raise
    return conn


def _parse_state_events_bytes(raw: bytes) -> list[tuple[str, StateEvent]]:
    if not raw:
        return []
    if not raw.endswith(b"\n"):
        raise VaultFileCorruptError("audit/state_events.jsonl has truncated non-newline tail")
    out: list[tuple[str, StateEvent]] = []
    for idx, line_bytes in enumerate(raw.splitlines(keepends=True), start=1):
        try:
            obj = json.loads(line_bytes.decode("utf-8"))
            ev = StateEvent.model_validate(obj)
        except Exception as exc:
            raise VaultFileCorruptError(
                f"Invalid StateEvent at line {idx} of audit/state_events.jsonl "
                f"({type(exc).__name__}; details redacted)"
            ) from None
        out.append((compute_sha256_bytes(line_bytes), ev))
    return out


def _parse_feedback_bytes(raw: bytes) -> list[FeedbackEvent]:
    if not raw:
        return []
    if not raw.endswith(b"\n"):
        raise VaultFileCorruptError("audit/feedback.jsonl has truncated non-newline tail")
    out: list[FeedbackEvent] = []
    for idx, line_bytes in enumerate(raw.splitlines(keepends=True), start=1):
        try:
            obj = json.loads(line_bytes.decode("utf-8"))
            ev = FeedbackEvent.model_validate(obj)
        except Exception as exc:
            raise VaultFileCorruptError(
                f"Invalid FeedbackEvent at line {idx} of audit/feedback.jsonl "
                f"({type(exc).__name__}; details redacted)"
            ) from None
        out.append(ev)
    return out


def _parse_node_sanitized(raw: bytes) -> tuple[MemoryNode | None, str | None, str | None]:
    """Parse Markdown node frontmatter + contract with Q4 privacy & redaction guarantees.

    Returns ``(node, reason_code, sanitized_message)``. Never echoes raw YAML lines,
    Markdown body content, or Pydantic field values into ``sanitized_message``, and
    determines ``vault_secret`` from parsed frontmatter ``privacy_level`` (never a
    whole-file byte substring match that false-positives on normal body prose).
    """
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None, "corrupt_yaml", "Invalid UTF-8 encoding in Markdown node file (details redacted)"

    if not text.startswith("---\n"):
        return None, "corrupt_yaml", "Missing opening YAML frontmatter delimiter ('---')"
    closing_idx = text.find("\n---\n", 3)
    if closing_idx == -1:
        return None, "corrupt_yaml", "Missing closing YAML frontmatter delimiter ('---')"

    fm_str = text[4 : closing_idx + 1]
    try:
        fm_data = yaml.safe_load(fm_str)
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        if mark is not None and isinstance(getattr(mark, "line", None), int):
            msg = f"Malformed YAML frontmatter at line {mark.line + 1} (details redacted)"
        else:
            msg = "Malformed YAML frontmatter (details redacted)"
        return None, "corrupt_yaml", msg

    if not isinstance(fm_data, dict):
        return None, "corrupt_yaml", "YAML frontmatter must deserialize to a mapping"

    if fm_data.get("privacy_level") == PrivacyLevel.VAULT_SECRET.value:
        return (
            None,
            "secret_plaintext_rejected",
            "vault_secret file cannot be indexed as plaintext (<REDACTED>)",
        )

    try:
        node = parse_node_markdown(raw)
    except VaultFileCorruptError:
        return (
            None,
            "corrupt_yaml",
            "Markdown node failed schema/contract validation (details redacted)",
        )

    if node.privacy_level == PrivacyLevel.VAULT_SECRET:
        return (
            None,
            "secret_plaintext_rejected",
            "vault_secret node cannot be indexed as plaintext (<REDACTED>)",
        )

    return node, None, None


def _reread_authoritative_node_refs_dir_fd(
    vault_root: Path,
    relpath: str,
    expected_sha256: str,
    expected_node_id: str,
) -> tuple[_AuthoritativeNodeRefs | None, str | None, str | None]:
    """Stream-read one unchanged on-disk ``.md`` node via relative ``dir_fd`` (``O_NOFOLLOW``).

    Verifies SHA-256 equals ``expected_sha256``, parses via ``_parse_node_sanitized()``,
    and immediately releases raw bytes and the full ``MemoryNode`` object, returning ONLY
    ``(_AuthoritativeNodeRefs, None, None)`` on success or ``(None, reason_code, message)``
    on any SHA-256 drift, disappeared file, symlink swap, parse error, or identity mismatch.
    """
    parts = relpath.split("/")
    if not parts or any(p in ("", ".", "..") for p in parts):
        return (
            None,
            "authoritative_reference_check_incomplete",
            f"Unsafe relative path during authoritative reference check: {relpath}",
        )

    try:
        cur_fd = os.open(str(vault_root), os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            return (
                None,
                "symlink_rejected",
                f"Symlink vault_root rejected during authoritative reference check: {relpath}",
            )
        return (
            None,
            "concurrent_external_modification",
            f"Failed opening vault_root during authoritative reference check: {relpath}",
        )

    try:
        for comp in parts[:-1]:
            try:
                nxt_fd = _open_dir_nofollow(cur_fd, comp)
            except _SymlinkDetectedError:
                return (
                    None,
                    "symlink_rejected",
                    f"Symlink directory rejected during authoritative reference check: {relpath}",
                )
            except (_NonRegularFileError, FileNotFoundError):
                return (
                    None,
                    "concurrent_external_modification",
                    f"Directory vanished during authoritative reference check: {relpath}",
                )
            os.close(cur_fd)
            cur_fd = nxt_fd

        try:
            re_snap = _read_snapshot_from_dir_fd(
                cur_fd,
                parts[-1],
                relpath,
                "node",
                expected_unchanged_sha=None,
                force_keep_bytes=True,
            )
        except _SymlinkDetectedError:
            return (
                None,
                "symlink_rejected",
                f"Symlink file rejected during authoritative reference check: {relpath}",
            )
        except (_ConcurrentExternalModError, _NonRegularFileError, FileNotFoundError):
            return (
                None,
                "concurrent_external_modification",
                f"File changed or vanished during authoritative reference check: {relpath}",
            )
    finally:
        os.close(cur_fd)

    if re_snap.sha256 != expected_sha256:
        return (
            None,
            "concurrent_external_modification",
            f"SHA-256 drifted during authoritative reference check: {relpath}",
        )

    assert re_snap.raw_bytes is not None
    node, parse_reason, parse_msg = _parse_node_sanitized(re_snap.raw_bytes)
    if node is None:
        return (
            None,
            parse_reason or "corrupt_yaml",
            parse_msg or "Failed authoritative parse during reference check (details redacted)",
        )
    if node.id != expected_node_id:
        return (
            None,
            "immutable_version_tampered",
            f"Node id mismatch during authoritative reference check: {relpath}",
        )

    refs = _AuthoritativeNodeRefs(
        supersedes=node.supersedes,
        reverted_from=node.reverted_from,
        relation_targets=tuple(rel.target_id for rel in node.relations),
    )
    return refs, None, None


def _compute_ltp_from_events(events: list[FeedbackEvent]) -> dict[str, tuple[int, str | None]]:
    ltp: dict[str, int] = {}
    last_acc: dict[str, str] = {}
    for ev in events:
        if ev.feedback_type in (FeedbackType.ACCESS, FeedbackType.ADOPT):
            ltp[ev.target_node_id] = ltp.get(ev.target_node_id, 0) + 1
            ts = ev.model_dump(mode="json")["created_at"]
            prev_ts = last_acc.get(ev.target_node_id)
            if prev_ts is None or ts > prev_ts:
                last_acc[ev.target_node_id] = ts
    return {nid: (cnt, last_acc.get(nid)) for nid, cnt in ltp.items()}


def _validate_node_path_matches_metadata(relpath: str, node: MemoryNode) -> str | None:
    """Return error description if ``relpath`` disagrees with node's scope/capsule_id/zone."""
    parts = relpath.split("/")
    if parts[0] == "core_self":
        if len(parts) < 3:
            return f"Node file under core_self/ must match core_self/<zone>/<file>.md: {relpath}"
        if node.scope != SpaceScope.CORE_SELF or node.capsule_id != "core_self":
            return (
                f"File under core_self/ declares scope={node.scope.value!r}, "
                f"capsule_id={node.capsule_id!r}"
            )
        dir_zone = parts[1]
        if node.zone.value != dir_zone:
            return (
                f"Path zone directory {dir_zone!r} does not match YAML zone={node.zone.value!r}"
            )
        return None
    if parts[0] == "capsules":
        if len(parts) < 4:
            return f"Node file under capsules/ must match capsules/<capsule_id>/<zone>/<file>.md: {relpath}"
        dir_cap = parts[1]
        dir_zone = parts[2]
        if node.scope == SpaceScope.CORE_SELF:
            return f"core_self node placed inside capsules/: {relpath}"
        if node.capsule_id != dir_cap:
            return (
                f"Path capsule directory {dir_cap!r} does not match YAML capsule_id={node.capsule_id!r}"
            )
        if node.zone.value != dir_zone:
            return (
                f"Path zone directory {dir_zone!r} does not match YAML zone={node.zone.value!r}"
            )
        return None
    return f"Unsupported authoritative path root for node: {relpath}"


def _immutable_fields_diff(
    node: MemoryNode,
    existing_row: Mapping[str, Any],
    manifest_node_id: str | None,
) -> list[str]:
    """Return list of immutable identity/version-topology fields altered vs existing SQLite row."""
    dumped = node.model_dump(mode="json")
    diffs: list[str] = []
    if manifest_node_id is not None and node.id != manifest_node_id:
        diffs.append(f"manifest_node_id({manifest_node_id}->{node.id})")

    checks: tuple[tuple[str, Any, Any], ...] = (
        ("id", existing_row["id"], dumped["id"]),
        ("privacy_level", existing_row["privacy_level"], dumped["privacy_level"]),
        ("scope", existing_row["scope"], dumped["scope"]),
        ("capsule_id", existing_row["capsule_id"], dumped["capsule_id"]),
        ("zone", existing_row["zone"], dumped["zone"]),
        ("entity_ref", existing_row["entity_ref"], dumped["entity_ref"]),
        ("binding_scope", existing_row["binding_scope"], dumped["binding_scope"]),
        ("slot_key", existing_row["slot_key"], dumped["slot_key"]),
        ("context_id", existing_row["context_id"], dumped["context_id"]),
        ("initial_status", existing_row["initial_status"], dumped["initial_status"]),
        ("supersedes", existing_row["supersedes"], dumped["supersedes"]),
        ("reverted_from", existing_row["reverted_from"], dumped["reverted_from"]),
        ("created_at", existing_row["created_at"], dumped["created_at"]),
    )
    for field_name, old_val, new_val in checks:
        if old_val != new_val:
            diffs.append(field_name)

    # Protect Core Self active verified trust_tier from external downgrade
    if (
        existing_row["scope"] == "core_self"
        and existing_row["effective_status"] == "active"
        and existing_row["initial_status"] == "active"
        and dumped["trust_tier"] != "verified"
    ):
        diffs.append("trust_tier")
    # Block illegal (candidate, verified) mutation
    if existing_row["effective_status"] == "candidate" and dumped["trust_tier"] == "verified":
        diffs.append("trust_tier")

    return diffs


def _reconstruct_node_from_db_row(
    row: Mapping[str, Any],
    outgoing_relations: list[dict[str, Any]],
) -> MemoryNode:
    """Reconstruct a validated ``MemoryNode`` from an existing non-secret SQLite row."""
    # Note: a Core Self node created as (candidate, observed) and promoted via APPROVE stores
    # initial_status='candidate', trust_tier='verified' in SQLite. Reconstruct with pre-promotion
    # 'observed' so Pydantic accepts it; derive_version_projection() re-derives 'verified'.
    tier = row["trust_tier"]
    if row["initial_status"] == "candidate" and tier == "verified":
        tier = "observed"

    payload: dict[str, Any] = {
        "id": row["id"],
        "schema_version": row["schema_version"],
        "privacy_level": row["privacy_level"],
        "capsule_id": row["capsule_id"],
        "public_alias": row["public_alias"],
        "zone": row["zone"],
        "scope": row["scope"],
        "entity_ref": row["entity_ref"],
        "title": row["title"],
        "content": row["content"],
        "binding_scope": row["binding_scope"],
        "slot_key": row["slot_key"],
        "context_id": row["context_id"],
        "initial_status": row["initial_status"],
        "supersedes": row["supersedes"],
        "reverted_from": row["reverted_from"],
        "immune": bool(row["immune"]),
        "trust_tier": tier,
        "provenance": json.loads(row["provenance_json"]) if row["provenance_json"] else None,
        "modalities": json.loads(row["modalities_json"]) if row["modalities_json"] else [],
        "context_triggers": (
            json.loads(row["context_triggers_json"]) if row["context_triggers_json"] else []
        ),
        "relations": outgoing_relations,
        "created_at": row["created_at"],
    }
    return MemoryNode.model_validate(payload)


def _find_cycle_nodes(nodes: Mapping[str, MemoryNode]) -> set[str]:
    """Return every node_id participating in or leading into a ``supersedes`` cycle."""
    cycle_members: set[str] = set()
    for start in sorted(nodes.keys()):
        visited_order: list[str] = []
        visited_idx: dict[str, int] = {}
        cur: str | None = start
        while cur is not None and cur in nodes:
            if cur in visited_idx:
                cycle_members.update(visited_order[visited_idx[cur] :])
                break
            visited_idx[cur] = len(visited_order)
            visited_order.append(cur)
            cur = nodes[cur].supersedes
    return cycle_members


def _upsert_sync_manifest_row(
    conn: sqlite3.Connection,
    *,
    relpath: str,
    node_id: str | None,
    file_kind: str,
    snap: _FileSnapshot,
) -> None:
    """Upsert ``sync_manifest`` strictly from single-FD ``_FileSnapshot`` (zero secondary stat)."""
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
        (
            relpath,
            node_id,
            file_kind,
            snap.sha256,
            snap.size,
            snap.mtime_ns,
            _utc_now_z(),
        ),
    )


def _upsert_capsule_row(conn: sqlite3.Connection, meta: CapsuleMetadata) -> None:
    d = meta.model_dump(mode="json")
    conn.execute(
        """
        INSERT INTO capsules (
            capsule_id, schema_version, rigor_profile, capsule_status,
            frozen_at, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(capsule_id) DO UPDATE SET
            schema_version = excluded.schema_version,
            rigor_profile = excluded.rigor_profile,
            capsule_status = excluded.capsule_status,
            frozen_at = excluded.frozen_at,
            created_at = excluded.created_at,
            updated_at = excluded.updated_at
        """,
        (
            d["capsule_id"],
            d["schema_version"],
            d["rigor_profile"],
            d["capsule_status"],
            d["frozen_at"],
            d["created_at"],
            _utc_now_z(),
        ),
    )


def _update_node_content_in_place(
    conn: sqlite3.Connection,
    node: MemoryNode,
    *,
    file_relpath: str,
    file_sha256: str,
    keep_trust_tier: str,
) -> None:
    """In-place UPDATE of mutable content fields ONLY (preserves derived state & embedding_jobs)."""
    d = node.model_dump(mode="json")
    toks = tokenize_document(node.title, node.content)
    conn.execute(
        """
        UPDATE memory_nodes
        SET schema_version = ?,
            public_alias = ?,
            title = ?,
            content = ?,
            immune = ?,
            trust_tier = ?,
            provenance_json = ?,
            modalities_json = ?,
            context_triggers_json = ?,
            file_relpath = ?,
            file_sha256 = ?
        WHERE id = ?
        """,
        (
            d["schema_version"],
            d["public_alias"],
            d["title"],
            d["content"],
            1 if d["immune"] else 0,
            keep_trust_tier,
            json.dumps(d["provenance"], ensure_ascii=False) if d["provenance"] is not None else None,
            json.dumps(d["modalities"], ensure_ascii=False),
            json.dumps(d["context_triggers"], ensure_ascii=False),
            file_relpath,
            file_sha256,
            node.id,
        ),
    )
    conn.execute("DELETE FROM memory_fts WHERE node_id = ?", (node.id,))
    conn.execute(
        """
        INSERT INTO memory_fts (node_id, fts_model_exact, fts_title_tokens, fts_body_tokens)
        VALUES (?, ?, ?, ?)
        """,
        (node.id, toks.fts_model_exact, toks.fts_title_tokens, toks.fts_body_tokens),
    )


# ---------------------------------------------------------------------------
# SyncReconciler
# ---------------------------------------------------------------------------


class SyncReconciler:
    """SHA-256 ``sync_manifest`` reconciler & incremental external-edit synchronizer."""

    def __init__(self, store: TransactionalStore) -> None:
        store.assert_ready_for_service()
        self._store = store

    def inspect(self) -> SyncReconcileReport:
        """Logically read-only Vault hash inspection (SQLite URI ``?mode=ro``, zero business
        data or authoritative file mutations; refuses missing/symlink ``vault.lock``)."""
        return self.reconcile(dry_run=True)

    def reconcile(self, *, dry_run: bool = False) -> SyncReconcileReport:
        """Scan authoritative Vault files, diff SHA-256 against ``sync_manifest``, quarantine
        corrupt/conflicting files, and incrementally synchronize valid changes under ``vault.lock``.
        """
        t0 = time.perf_counter()
        self._store.assert_ready_for_service()

        repo = self._store.repository
        cfg = self._store.config
        journal = self._store.journal

        if dry_run:
            lock_path = cfg.vault_lock_path
            if lock_path.parent.is_symlink():
                raise SyncReconcileError(
                    f"Refusing dry-run inspect inside symlink derived directory: {lock_path.parent}"
                )
            if lock_path.is_symlink():
                raise SyncReconcileError(
                    f"Refusing dry-run inspect on symlink vault.lock: {lock_path}"
                )
            if not lock_path.exists():
                raise SyncReconcileError(
                    f"Refusing dry-run inspect without existing vault.lock (will not auto-create): {lock_path}"
                )

        with self._store.locks.acquire():
            # Fail-closed on unfinished tx_journal records or truncated tail (zero mutation!)
            records, truncated_tail = journal.read_records(repair_truncated_tail=False)
            latest_by_tx: dict[str, TxJournalRecord] = {}
            for rec in records:
                latest_by_tx[rec.tx_id] = rec
            incomplete = tuple(
                r for r in latest_by_tx.values() if r.status in _INCOMPLETE_TX_STATUSES
            )
            if incomplete or truncated_tail:
                raise UnfinishedTransactionError(
                    "Refusing SyncReconciler run while tx_journal.jsonl has unfinished "
                    f"transactions (incomplete={len(incomplete)}, truncated_tail={truncated_tail}); "
                    "run TransactionalStore.open() / CrashRecoveryEngine first.",
                    incomplete_txs=incomplete,
                    truncated_journal_tail=truncated_tail,
                )

            if dry_run:
                ro_conn = _connect_readonly(cfg.index_db_path)
                try:
                    return self._execute_reconcile(ro_conn, dry_run=True, t0=t0)
                finally:
                    ro_conn.close()

            # Write mode: verify schema version before opening BEGIN IMMEDIATE
            repo.sqlite.initialize()
            with repo.sqlite.connect() as conn:
                conn.execute("BEGIN IMMEDIATE")
                try:
                    report = self._execute_reconcile(conn, dry_run=False, t0=t0)
                    conn.commit()
                    return report
                except Exception:
                    conn.rollback()
                    raise

    def _execute_reconcile(
        self,
        conn: sqlite3.Connection,
        *,
        dry_run: bool,
        t0: float,
    ) -> SyncReconcileReport:
        repo = self._store.repository
        cfg = self._store.config

        # 1. Load existing SQLite derived state (sync_manifest, memory_nodes, capsules, edges)
        manifest_by_relpath: dict[str, dict[str, Any]] = {
            str(r["file_relpath"]): dict(r)
            for r in conn.execute("SELECT * FROM sync_manifest").fetchall()
        }
        existing_nodes_by_id: dict[str, dict[str, Any]] = {
            str(r["id"]): dict(r)
            for r in conn.execute("SELECT * FROM memory_nodes").fetchall()
        }
        existing_nodes_by_relpath: dict[str, dict[str, Any]] = {
            str(row["file_relpath"]): row for row in existing_nodes_by_id.values()
        }
        existing_capsules: dict[str, dict[str, Any]] = {
            str(r["capsule_id"]): dict(r)
            for r in conn.execute("SELECT * FROM capsules").fetchall()
        }
        existing_non_derived_edges: dict[str, list[dict[str, Any]]] = {}
        for erow in conn.execute(
            "SELECT source_id, target_id, edge_type, weight FROM memory_edges WHERE derived = 0"
        ).fetchall():
            existing_non_derived_edges.setdefault(str(erow["source_id"]), []).append(
                {
                    "type": str(erow["edge_type"]),
                    "target_id": str(erow["target_id"]),
                    "weight": float(erow["weight"]),
                }
            )

        # 2. Safe dir_fd scan + single-FD snapshot read with exact SHA-256.
        # Pre-mark any manifest-tracked file whose SQLite row is missing or hash-mismatched
        # so its bytes are captured directly on the single FD (zero Path.read_bytes() fallback!).
        force_keep_relpaths: set[str] = set()
        for relpath, m_row in manifest_by_relpath.items():
            fkind = m_row["file_kind"]
            if fkind in ("node", "secret_envelope"):
                db_by_path = existing_nodes_by_relpath.get(relpath)
                if db_by_path is None or db_by_path["file_sha256"] != m_row["file_sha256"]:
                    force_keep_relpaths.add(relpath)
            elif fkind == "capsule":
                parts = relpath.split("/")
                dir_cap_id = parts[1] if len(parts) == 3 else ""
                if dir_cap_id not in existing_capsules:
                    force_keep_relpaths.add(relpath)

        disk_snapshots, quarantined = _scan_vault_dir_fd(
            cfg.vault_root,
            manifest_by_relpath,
            force_keep_audit_bytes=False,
            force_keep_relpaths=force_keep_relpaths,
        )

        unchanged_files: list[str] = []
        bootstrapped_files: list[str] = []
        added_files: list[str] = []
        modified_files: list[str] = []
        deleted_files: list[str] = []
        fts_updated_ids: list[str] = []
        fts_deleted_ids: list[str] = []

        # --- Phase A: Reconcile capsules/<id>/capsule.yaml ---
        effective_capsules: dict[str, CapsuleMetadata] = {}
        for cid, crow in existing_capsules.items():
            effective_capsules[cid] = CapsuleMetadata.model_validate(
                {
                    "capsule_id": crow["capsule_id"],
                    "schema_version": crow["schema_version"],
                    "rigor_profile": crow["rigor_profile"],
                    "capsule_status": crow["capsule_status"],
                    "frozen_at": crow["frozen_at"],
                    "created_at": crow["created_at"],
                }
            )

        caps_to_upsert: list[tuple[str, CapsuleMetadata, _FileSnapshot]] = []
        caps_to_bootstrap: list[tuple[str, str, _FileSnapshot]] = []

        for relpath in sorted(disk_snapshots.keys()):
            snap = disk_snapshots[relpath]
            if snap.file_kind != "capsule":
                continue
            m_row = manifest_by_relpath.get(relpath)
            parts = relpath.split("/")
            dir_cap_id = parts[1] if len(parts) == 3 else ""

            if m_row is not None and m_row["file_sha256"] == snap.sha256 and dir_cap_id in existing_capsules:
                unchanged_files.append(relpath)
                continue

            assert snap.raw_bytes is not None
            try:
                meta = parse_capsule_yaml(snap.raw_bytes)
            except VaultFileCorruptError:
                quarantined.append(
                    QuarantinedFile(
                        file_relpath=relpath,
                        file_kind="capsule",
                        reason_code="corrupt_yaml",
                        message="Invalid or malformed capsule.yaml metadata (details redacted)",
                        file_sha256=snap.sha256,
                    )
                )
                continue
            if meta.capsule_id != dir_cap_id:
                quarantined.append(
                    QuarantinedFile(
                        file_relpath=relpath,
                        file_kind="capsule",
                        reason_code="path_metadata_mismatch",
                        message=(
                            f"capsule.yaml capsule_id={meta.capsule_id!r} "
                            f"does not match directory {dir_cap_id!r}"
                        ),
                        file_sha256=snap.sha256,
                    )
                )
                continue

            effective_capsules[meta.capsule_id] = meta
            if m_row is None and meta.capsule_id in existing_capsules:
                # Check if existing DB row already matches capsule metadata (post rebuild-index bootstrap)
                crow = existing_capsules[meta.capsule_id]
                d = meta.model_dump(mode="json")
                if (
                    crow["schema_version"] == d["schema_version"]
                    and crow["rigor_profile"] == d["rigor_profile"]
                    and crow["capsule_status"] == d["capsule_status"]
                    and crow["frozen_at"] == d["frozen_at"]
                    and crow["created_at"] == d["created_at"]
                ):
                    caps_to_bootstrap.append((relpath, meta.capsule_id, snap))
                    bootstrapped_files.append(relpath)
                    continue
            caps_to_upsert.append((relpath, meta, snap))
            if m_row is None and meta.capsule_id not in existing_capsules:
                added_files.append(relpath)
            else:
                modified_files.append(relpath)

        # --- Phase B: Parse audit/state_events.jsonl & audit/feedback.jsonl ---
        state_events_snap = disk_snapshots.get("audit/state_events.jsonl")
        state_events_m = manifest_by_relpath.get("audit/state_events.jsonl")
        state_events_valid = True
        state_events_changed = False
        state_events_bootstrapped = False
        valid_raw_events: list[tuple[str, StateEvent]] = []

        if state_events_snap is not None:
            assert state_events_snap.raw_bytes is not None
            try:
                valid_raw_events = _parse_state_events_bytes(state_events_snap.raw_bytes)
            except VaultFileCorruptError as exc:
                state_events_valid = False
                quarantined.append(
                    QuarantinedFile(
                        file_relpath="audit/state_events.jsonl",
                        file_kind="state_events",
                        reason_code="corrupt_jsonl",
                        message=str(exc),
                        file_sha256=state_events_snap.sha256,
                    )
                )
            else:
                # Phase B semantic integrity check: detect conflicting duplicate event_id
                # BEFORE Phase E (additions) and Phase F (deletions) run (Q1-Strict).
                seen_eid_sha: dict[str, str] = {}
                conflict_eid: str | None = None
                for line_sha, ev in valid_raw_events:
                    prev_sha = seen_eid_sha.get(ev.event_id)
                    if prev_sha is not None and prev_sha != line_sha:
                        conflict_eid = ev.event_id
                        break
                    seen_eid_sha[ev.event_id] = line_sha

                if conflict_eid is not None:
                    state_events_valid = False
                    valid_raw_events = []
                    quarantined.append(
                        QuarantinedFile(
                            file_relpath="audit/state_events.jsonl",
                            file_kind="state_events",
                            reason_code="conflicting_duplicate_event_id",
                            message=(
                                f"Conflicting duplicate event_id {conflict_eid!r} in "
                                "audit/state_events.jsonl"
                            ),
                            file_sha256=state_events_snap.sha256,
                        )
                    )
                elif (
                    state_events_m is not None
                    and state_events_m["file_sha256"] == state_events_snap.sha256
                ):
                    unchanged_files.append("audit/state_events.jsonl")
                elif state_events_m is None:
                    # Check if projection_meta already processed the exact tail event (post rebuild-index bootstrap)
                    pm = conn.execute(
                        "SELECT last_processed_event_id, last_processed_event_hash FROM projection_meta WHERE singleton_id = 1"
                    ).fetchone()
                    tail_id = valid_raw_events[-1][1].event_id if valid_raw_events else None
                    tail_hash = valid_raw_events[-1][0] if valid_raw_events else None
                    if (
                        pm is not None
                        and pm["last_processed_event_id"] == tail_id
                        and pm["last_processed_event_hash"] == tail_hash
                    ):
                        state_events_bootstrapped = True
                        bootstrapped_files.append("audit/state_events.jsonl")
                    else:
                        state_events_changed = True
                        added_files.append("audit/state_events.jsonl")
                else:
                    state_events_changed = True
                    modified_files.append("audit/state_events.jsonl")
        else:
            # Disappeared state_events.jsonl when historical events were already applied -> quarantine!
            pm = conn.execute(
                "SELECT last_processed_event_id FROM projection_meta WHERE singleton_id = 1"
            ).fetchone()
            if pm is not None and pm["last_processed_event_id"] is not None:
                state_events_valid = False
                quarantined.append(
                    QuarantinedFile(
                        file_relpath="audit/state_events.jsonl",
                        file_kind="state_events",
                        reason_code="missing_state_events_log",
                        message="Authoritative audit/state_events.jsonl disappeared while historical events were applied",
                        file_sha256=str(state_events_m["file_sha256"]) if state_events_m is not None else None,
                    )
                )
            elif state_events_m is not None:
                deleted_files.append("audit/state_events.jsonl")

        feedback_snap = disk_snapshots.get("audit/feedback.jsonl")
        feedback_m = manifest_by_relpath.get("audit/feedback.jsonl")
        feedback_valid = True
        feedback_changed = False
        feedback_deleted = False
        feedback_bootstrapped = False
        parsed_feedback_events: list[FeedbackEvent] = []

        if feedback_snap is not None:
            if feedback_m is not None and feedback_m["file_sha256"] == feedback_snap.sha256:
                unchanged_files.append("audit/feedback.jsonl")
            else:
                assert feedback_snap.raw_bytes is not None
                try:
                    parsed_feedback_events = _parse_feedback_bytes(feedback_snap.raw_bytes)
                except VaultFileCorruptError as exc:
                    feedback_valid = False
                    quarantined.append(
                        QuarantinedFile(
                            file_relpath="audit/feedback.jsonl",
                            file_kind="feedback",
                            reason_code="corrupt_jsonl",
                            message=str(exc),
                            file_sha256=feedback_snap.sha256,
                        )
                    )
                else:
                    if feedback_m is None:
                        ltp_disk = _compute_ltp_from_events(parsed_feedback_events)
                        all_match = all(
                            int(existing_nodes_by_id[nid]["ltp_count"]) == cnt
                            and existing_nodes_by_id[nid]["last_accessed_at"] == ts
                            for nid, (cnt, ts) in ltp_disk.items()
                            if nid in existing_nodes_by_id
                        ) and all(
                            int(row["ltp_count"]) == 0
                            for nid, row in existing_nodes_by_id.items()
                            if nid not in ltp_disk
                        )
                        if all_match:
                            feedback_bootstrapped = True
                            bootstrapped_files.append("audit/feedback.jsonl")
                        else:
                            feedback_changed = True
                            added_files.append("audit/feedback.jsonl")
                    else:
                        feedback_changed = True
                        modified_files.append("audit/feedback.jsonl")
        elif feedback_m is not None:
            feedback_deleted = True
            deleted_files.append("audit/feedback.jsonl")

        # --- Phase C: Classify & Validate Node .md Files ---
        # Track parsed candidates before duplicate-id & governance checks
        parsed_node_candidates: list[tuple[str, MemoryNode, _FileSnapshot]] = []
        nodes_to_bootstrap: list[tuple[str, str, str, _FileSnapshot]] = []
        unchanged_node_relpaths: set[str] = set()

        for relpath in sorted(disk_snapshots.keys()):
            snap = disk_snapshots[relpath]
            if snap.file_kind != "node":
                continue
            m_row = manifest_by_relpath.get(relpath)
            db_by_path = existing_nodes_by_relpath.get(relpath)

            # Unchanged fast-path (exact SHA-256 match AND row present in memory_nodes)
            if (
                m_row is not None
                and m_row["file_sha256"] == snap.sha256
                and db_by_path is not None
                and db_by_path["file_sha256"] == snap.sha256
            ):
                unchanged_files.append(relpath)
                unchanged_node_relpaths.add(relpath)
                continue

            # Bootstrap fast-path (post rebuild-index: missing from sync_manifest, yet identical row in memory_nodes)
            if (
                m_row is None
                and db_by_path is not None
                and db_by_path["file_sha256"] == snap.sha256
            ):
                boot_kind = (
                    "secret_envelope"
                    if db_by_path["privacy_level"] == PrivacyLevel.VAULT_SECRET.value
                    else "node"
                )
                nodes_to_bootstrap.append((relpath, str(db_by_path["id"]), boot_kind, snap))
                bootstrapped_files.append(relpath)
                unchanged_node_relpaths.add(relpath)
                continue

            assert snap.raw_bytes is not None
            raw = snap.raw_bytes

            node, parse_reason, parse_msg = _parse_node_sanitized(raw)
            if node is None:
                assert parse_reason is not None and parse_msg is not None
                quarantined.append(
                    QuarantinedFile(
                        file_relpath=relpath,
                        file_kind=(
                            "secret_envelope"
                            if parse_reason == "secret_plaintext_rejected"
                            else "node"
                        ),
                        reason_code=parse_reason,
                        message=parse_msg,
                        node_id=str(m_row["node_id"]) if m_row and m_row.get("node_id") else None,
                        file_sha256=snap.sha256,
                    )
                )
                continue

            path_err = _validate_node_path_matches_metadata(relpath, node)
            if path_err is not None:
                quarantined.append(
                    QuarantinedFile(
                        file_relpath=relpath,
                        file_kind="node",
                        reason_code="path_metadata_mismatch",
                        message=path_err,
                        node_id=node.id,
                        file_sha256=snap.sha256,
                    )
                )
                continue

            parsed_node_candidates.append((relpath, node, snap))

        # --- Phase D: Duplicate node.id Detection (Finder copy defense) ---
        # Map node_id -> tracked canonical relpath if already in SQLite
        candidates_by_id: dict[str, list[tuple[str, MemoryNode, _FileSnapshot]]] = {}
        for item in parsed_node_candidates:
            candidates_by_id.setdefault(item[1].id, []).append(item)

        deduped_candidates: list[tuple[str, MemoryNode, _FileSnapshot]] = []
        for nid in sorted(candidates_by_id.keys()):
            group = candidates_by_id[nid]
            existing_row = existing_nodes_by_id.get(nid)
            canonical_rel = str(existing_row["file_relpath"]) if existing_row is not None else None

            if canonical_rel is not None and canonical_rel in disk_snapshots:
                # Existing tracked node still lives at canonical_rel: keep canonical if present,
                # quarantine any OTHER path claiming the same node.id!
                for relpath, node, snap in group:
                    if relpath == canonical_rel:
                        deduped_candidates.append((relpath, node, snap))
                    else:
                        quarantined.append(
                            QuarantinedFile(
                                file_relpath=relpath,
                                file_kind="node",
                                reason_code="duplicate_node_id",
                                message=(
                                    f"Duplicate node.id {nid!r} conflicts with tracked file "
                                    f"{canonical_rel!r}"
                                ),
                                node_id=nid,
                                file_sha256=snap.sha256,
                            )
                        )
            elif len(group) > 1:
                # Multiple untracked files claim the same node.id -> quarantine ALL (no arbitrary winner)
                for relpath, node, snap in group:
                    quarantined.append(
                        QuarantinedFile(
                            file_relpath=relpath,
                            file_kind="node",
                            reason_code="duplicate_node_id",
                            message=f"Ambiguous duplicate node.id {nid!r} across multiple untracked files",
                            node_id=nid,
                            file_sha256=snap.sha256,
                        )
                    )
            else:
                deduped_candidates.append(group[0])

        # --- Phase E: Split Valid Modified Tracked Nodes vs Newly Added Nodes + Governance Gates ---
        modified_nodes: list[tuple[str, MemoryNode, _FileSnapshot, dict[str, Any]]] = []
        newly_added_nodes: dict[str, tuple[str, MemoryNode, _FileSnapshot]] = {}

        for relpath, node, snap in deduped_candidates:
            m_row = manifest_by_relpath.get(relpath)
            existing_row = existing_nodes_by_id.get(node.id)
            manifest_nid = str(m_row["node_id"]) if m_row and m_row.get("node_id") else None

            # Case 1: Path previously tracked node A, now externally edited to carry node B's id
            if manifest_nid is not None and manifest_nid != node.id:
                quarantined.append(
                    QuarantinedFile(
                        file_relpath=relpath,
                        file_kind="node",
                        reason_code="immutable_version_tampered",
                        message=(
                            f"Immutable node.id at {relpath!r} changed from "
                            f"{manifest_nid!r} to {node.id!r}"
                        ),
                        node_id=manifest_nid,
                        file_sha256=snap.sha256,
                    )
                )
                continue

            if existing_row is not None:
                # Tracked existing node modified: enforce application-layer immutable field lock!
                diffs = _immutable_fields_diff(node, existing_row, manifest_nid)
                if diffs:
                    quarantined.append(
                        QuarantinedFile(
                            file_relpath=relpath,
                            file_kind="node",
                            reason_code="immutable_version_tampered",
                            message=(
                                f"Refusing external mutation of immutable identity/version fields "
                                f"on tracked node {node.id!r}: {', '.join(diffs)}"
                            ),
                            node_id=node.id,
                            file_sha256=snap.sha256,
                        )
                    )
                    continue
                modified_nodes.append((relpath, node, snap, existing_row))
                continue

            # Case 2: Truly newly added node (not in memory_nodes) -> enforce Q1-Strict & governance gates!
            if not state_events_valid:
                quarantined.append(
                    QuarantinedFile(
                        file_relpath=relpath,
                        file_kind="node",
                        reason_code="state_events_untrusted",
                        message=(
                            f"Deferring externally added node {node.id!r} while "
                            "audit/state_events.jsonl is untrusted or corrupt (Q1-Strict)."
                        ),
                        node_id=node.id,
                        file_sha256=snap.sha256,
                    )
                )
                continue

            cap_meta = effective_capsules.get(node.capsule_id)
            if cap_meta is not None and cap_meta.capsule_status in (
                CapsuleStatus.FROZEN,
                CapsuleStatus.DISTILLING,
            ):
                quarantined.append(
                    QuarantinedFile(
                        file_relpath=relpath,
                        file_kind="node",
                        reason_code="readonly_capsule_write_blocked",
                        message=(
                            f"Refusing externally added node {node.id!r} into "
                            f"{cap_meta.capsule_status.value!r} capsule {node.capsule_id!r}"
                        ),
                        node_id=node.id,
                        file_sha256=snap.sha256,
                    )
                )
                continue

            # Core Self approval gate: initial_status='active' externally dropped is ALWAYS blocked!
            if node.scope == SpaceScope.CORE_SELF and node.initial_status == InitialStatus.ACTIVE:
                quarantined.append(
                    QuarantinedFile(
                        file_relpath=relpath,
                        file_kind="node",
                        reason_code="unapproved_core_self_activation",
                        message=(
                            f"Refusing externally added Core Self node {node.id!r} with "
                            "initial_status='active'; Core Self nodes must enter as 'candidate' "
                            "and be promoted via a validated APPROVE event."
                        ),
                        node_id=node.id,
                        file_sha256=snap.sha256,
                    )
                )
                continue

            # Strict capsule approval gate: protected active additions require candidate -> APPROVE!
            if (
                cap_meta is not None
                and cap_meta.rigor_profile == RigorProfile.STRICT
                and node.initial_status == InitialStatus.ACTIVE
                and (
                    node.binding_scope == BindingScope.ENTITY_DEFAULT
                    or node.zone == Zone.PROCEDURAL
                    or node.supersedes is not None
                )
            ):
                quarantined.append(
                    QuarantinedFile(
                        file_relpath=relpath,
                        file_kind="node",
                        reason_code="unapproved_strict_activation",
                        message=(
                            f"Refusing externally added Strict-capsule active node {node.id!r} "
                            "(entity_default / procedural / slot supersession requires candidate + APPROVE)."
                        ),
                        node_id=node.id,
                        file_sha256=snap.sha256,
                    )
                )
                continue

            newly_added_nodes[node.id] = (relpath, node, snap)

        # --- Phase F: Safe Deletion Protection via Final-Retained Reference Closure (D-04 & Q1-Strict) ---
        # Identify all node files that disappeared from disk (tracked in sync_manifest or memory_nodes)
        modified_node_map: dict[str, MemoryNode] = {n.id: n for _, n, _, _ in modified_nodes}
        missing_node_candidates: list[tuple[str, str, dict[str, Any]]] = []
        seen_missing_ids: set[str] = set()

        for relpath, m_row in sorted(manifest_by_relpath.items()):
            if m_row["file_kind"] != "node":
                continue
            if relpath in disk_snapshots:
                continue
            nid = str(m_row["node_id"]) if m_row.get("node_id") else None
            db_row = existing_nodes_by_id.get(nid) if nid is not None else existing_nodes_by_relpath.get(relpath)
            if db_row is None:
                # Stale orphan manifest entry whose node row is already absent -> safe to remove manifest row
                deleted_files.append(relpath)
                continue
            missing_node_candidates.append((relpath, str(db_row["id"]), db_row))
            seen_missing_ids.add(str(db_row["id"]))

        for nid, db_row in sorted(existing_nodes_by_id.items()):
            if nid in seen_missing_ids:
                continue
            relpath = str(db_row["file_relpath"])
            if relpath not in disk_snapshots and db_row["privacy_level"] != "vault_secret":
                missing_node_candidates.append((relpath, nid, db_row))
                seen_missing_ids.add(nid)

        missing_id_set = {nid for _, nid, _ in missing_node_candidates}
        nodes_safe_to_delete: list[tuple[str, str]] = []  # (relpath, node_id)

        if not state_events_valid:
            # Q1-Strict (D-05): refuse ALL node deletions while audit/state_events.jsonl is untrusted!
            for relpath, nid, db_row in missing_node_candidates:
                if int(db_row["ever_activated"]) == 1:
                    quarantined.append(
                        QuarantinedFile(
                            file_relpath=relpath,
                            file_kind="node",
                            reason_code="missing_activated_node",
                            message=(
                                f"Refusing to delete ever_activated=1 historical node {nid!r} "
                                f"whose file {relpath!r} disappeared from disk."
                            ),
                            node_id=nid,
                            file_sha256=str(db_row["file_sha256"]),
                        )
                    )
                else:
                    quarantined.append(
                        QuarantinedFile(
                            file_relpath=relpath,
                            file_kind="node",
                            reason_code="state_events_untrusted",
                            message=(
                                f"Refusing to delete node {nid!r} while audit/state_events.jsonl "
                                "is untrusted or corrupt (Q1-Strict)."
                            ),
                            node_id=nid,
                            file_sha256=str(db_row["file_sha256"]),
                        )
                    )
        else:
            state_event_targets: set[str] = {ev.target_node_id for _h, ev in valid_raw_events}
            intrinsic_protected: dict[str, tuple[str, str]] = {}

            # Step F1: Intrinsic hard protections (ever_activated == 1 and state_events targets)
            for relpath, nid, db_row in missing_node_candidates:
                if int(db_row["ever_activated"]) == 1:
                    intrinsic_protected[nid] = (
                        "missing_activated_node",
                        (
                            f"Refusing to delete ever_activated=1 historical node {nid!r} "
                            f"whose file {relpath!r} disappeared from disk."
                        ),
                    )
                elif nid in state_event_targets:
                    intrinsic_protected[nid] = (
                        "missing_referenced_node_state_event",
                        f"Refusing to delete node {nid!r} referenced by audit/state_events.jsonl.",
                    )

            def _compute_reference_closure(
                base_protected: Mapping[str, tuple[str, str]],
                authoritative_unchanged_refs: Mapping[str, _AuthoritativeNodeRefs] | None,
            ) -> dict[str, tuple[str, str]]:
                """Compute full fixed-point reference closure over the ENTIRE final retained set.

                Reference precedence:
                - Newly added & modified nodes: parsed authoritative YAML from this run.
                - On-disk unchanged non-secret nodes (when re-read): authoritative YAML ONLY.
                - Vanished-but-protected historical nodes (e.g. ever_activated=1) or quarantined
                  disk files: SQLite historical projection (memory_nodes + derived=0 memory_edges).
                """
                protected: dict[str, tuple[str, str]] = dict(base_protected)
                retained_existing_ids: set[str] = (
                    set(existing_nodes_by_id.keys()) - missing_id_set
                ) | set(protected.keys())

                version_refs: set[str] = set()
                relation_targets: set[str] = set()
                for _nid, (_rel, new_node, _snap) in newly_added_nodes.items():
                    if new_node.supersedes is not None:
                        version_refs.add(new_node.supersedes)
                    if new_node.reverted_from is not None:
                        version_refs.add(new_node.reverted_from)
                    for rel in new_node.relations:
                        relation_targets.add(rel.target_id)

                expanded_sources: set[str] = set()
                closure_changed = True
                while closure_changed:
                    closure_changed = False
                    for src_id in sorted(retained_existing_ids - expanded_sources):
                        expanded_sources.add(src_id)
                        if src_id in modified_node_map:
                            m_node = modified_node_map[src_id]
                            if m_node.supersedes is not None:
                                version_refs.add(m_node.supersedes)
                            if m_node.reverted_from is not None:
                                version_refs.add(m_node.reverted_from)
                            for rel in m_node.relations:
                                relation_targets.add(rel.target_id)
                        elif (
                            authoritative_unchanged_refs is not None
                            and src_id in authoritative_unchanged_refs
                        ):
                            a_refs = authoritative_unchanged_refs[src_id]
                            if a_refs.supersedes is not None:
                                version_refs.add(a_refs.supersedes)
                            if a_refs.reverted_from is not None:
                                version_refs.add(a_refs.reverted_from)
                            relation_targets.update(a_refs.relation_targets)
                        else:
                            src_row = existing_nodes_by_id[src_id]
                            if src_row["supersedes"] is not None:
                                version_refs.add(str(src_row["supersedes"]))
                            if src_row["reverted_from"] is not None:
                                version_refs.add(str(src_row["reverted_from"]))
                            for edge in existing_non_derived_edges.get(src_id, ()):
                                relation_targets.add(str(edge["target_id"]))

                    for _relpath, nid, _db_row in missing_node_candidates:
                        if nid in protected:
                            continue
                        if nid in version_refs:
                            protected[nid] = (
                                "missing_referenced_node_version_chain",
                                (
                                    f"Refusing to delete node {nid!r} still referenced by "
                                    "retained supersedes/reverted_from chain."
                                ),
                            )
                            retained_existing_ids.add(nid)
                            closure_changed = True
                        elif nid in relation_targets:
                            protected[nid] = (
                                "missing_referenced_node_incoming_relation",
                                (
                                    f"Refusing to delete node {nid!r} still targeted by "
                                    "retained node relations[]."
                                ),
                            )
                            retained_existing_ids.add(nid)
                            closure_changed = True

                return protected

            # Step F2a: Fast-path trigger check (zero disk re-read when no tentative deletions exist)
            protected_missing_reasons = _compute_reference_closure(intrinsic_protected, None)
            tentative_deletable = [
                (relpath, nid)
                for relpath, nid, _db_row in missing_node_candidates
                if nid not in protected_missing_reasons
            ]

            # Step F2b: On-demand streaming dir_fd authoritative re-read ONLY when tentative_deletable
            # is non-empty, followed by full-set closure recomputation (or batch Fail-Closed on drift).
            if tentative_deletable:
                unchanged_ids_to_verify = sorted(
                    nid
                    for nid, row in existing_nodes_by_id.items()
                    if nid not in missing_id_set
                    and nid not in modified_node_map
                    and row["privacy_level"] != PrivacyLevel.VAULT_SECRET.value
                    and str(row["file_relpath"]) in unchanged_node_relpaths
                )
                authoritative_unchanged_refs: dict[str, _AuthoritativeNodeRefs] = {}
                reread_failed = False

                for src_id in unchanged_ids_to_verify:
                    src_rel = str(existing_nodes_by_id[src_id]["file_relpath"])
                    snap_src = disk_snapshots[src_rel]
                    a_refs, err_code, err_msg = _reread_authoritative_node_refs_dir_fd(
                        cfg.vault_root,
                        src_rel,
                        snap_src.sha256,
                        src_id,
                    )
                    if a_refs is None:
                        assert err_code is not None and err_msg is not None
                        reread_failed = True
                        if src_rel in unchanged_files:
                            unchanged_files.remove(src_rel)
                        if src_rel in bootstrapped_files:
                            bootstrapped_files.remove(src_rel)
                        nodes_to_bootstrap = [
                            item for item in nodes_to_bootstrap if item[0] != src_rel
                        ]
                        quarantined.append(
                            QuarantinedFile(
                                file_relpath=src_rel,
                                file_kind=(
                                    "secret_envelope"
                                    if err_code == "secret_plaintext_rejected"
                                    else "node"
                                ),
                                reason_code=err_code,
                                message=err_msg,
                                node_id=src_id,
                                file_sha256=snap_src.sha256,
                            )
                        )
                        break
                    authoritative_unchanged_refs[src_id] = a_refs

                if reread_failed:
                    # Fail-Closed ALL tentative deletions in this batch when authoritative
                    # reference verification cannot be completed cleanly.
                    for relpath, nid, _db_row in missing_node_candidates:
                        if nid not in protected_missing_reasons:
                            protected_missing_reasons[nid] = (
                                "authoritative_reference_check_incomplete",
                                (
                                    f"Deferring deletion of node {nid!r} (Fail-Closed): "
                                    "on-demand authoritative reference verification failed or drifted."
                                ),
                            )
                else:
                    # Recompute FULL final-retained-set closure from intrinsic_protected using
                    # authoritative YAML for all on-disk nodes (SQLite fallback ONLY for vanished nodes).
                    protected_missing_reasons = _compute_reference_closure(
                        intrinsic_protected,
                        authoritative_unchanged_refs,
                    )

            for relpath, nid, db_row in missing_node_candidates:
                prot = protected_missing_reasons.get(nid)
                if prot is not None:
                    reason_code, msg = prot
                    quarantined.append(
                        QuarantinedFile(
                            file_relpath=relpath,
                            file_kind="node",
                            reason_code=reason_code,
                            message=msg,
                            node_id=nid,
                            file_sha256=str(db_row["file_sha256"]),
                        )
                    )
                else:
                    nodes_safe_to_delete.append((relpath, nid))

        deleted_node_ids = {nid for _, nid in nodes_safe_to_delete}

        # Disappeared capsule.yaml deletion safety check (block if >= 1 surviving node belongs to capsule)
        surviving_capsule_ids: set[str] = {
            str(row["capsule_id"])
            for nid, row in existing_nodes_by_id.items()
            if nid not in deleted_node_ids and row["capsule_id"] is not None
        }
        surviving_capsule_ids.update(
            new_node.capsule_id for _, new_node, _ in newly_added_nodes.values()
        )

        capsules_safe_to_delete: list[tuple[str, str]] = []  # (relpath, capsule_id)
        for relpath, m_row in sorted(manifest_by_relpath.items()):
            if m_row["file_kind"] != "capsule" or relpath in disk_snapshots:
                continue
            parts = relpath.split("/")
            cid = parts[1] if len(parts) == 3 else ""
            if cid in surviving_capsule_ids:
                quarantined.append(
                    QuarantinedFile(
                        file_relpath=relpath,
                        file_kind="capsule",
                        reason_code="missing_referenced_capsule",
                        message=(
                            f"Refusing to delete capsule {cid!r} metadata while surviving "
                            "nodes still belong to this capsule."
                        ),
                        file_sha256=str(m_row["file_sha256"]),
                    )
                )
            else:
                capsules_safe_to_delete.append((relpath, cid))

        # --- Phase G: Pre-Check Newly Added Predecessors, Cycles & Slot Conflicts via Single-Source derive_version_projection() ---
        # Build surviving non-secret node map (existing surviving + modified + newly added)
        base_surviving_nodes: dict[str, MemoryNode] = {}
        for nid, db_row in existing_nodes_by_id.items():
            if nid in deleted_node_ids or db_row["privacy_level"] == "vault_secret":
                continue
            if nid in modified_node_map:
                base_surviving_nodes[nid] = modified_node_map[nid]
            else:
                base_surviving_nodes[nid] = _reconstruct_node_from_db_row(
                    db_row, existing_non_derived_edges.get(nid, [])
                )

        # Fixed-point filter newly added nodes with missing supersedes / reverted_from
        changed_filter = True
        while changed_filter:
            changed_filter = False
            known_ids = set(base_surviving_nodes.keys()) | set(newly_added_nodes.keys())
            for nid in sorted(list(newly_added_nodes.keys())):
                relpath, node, snap = newly_added_nodes[nid]
                missing_ref: str | None = None
                if node.supersedes is not None and node.supersedes not in known_ids:
                    missing_ref = f"supersedes={node.supersedes!r}"
                elif node.reverted_from is not None and node.reverted_from not in known_ids:
                    missing_ref = f"reverted_from={node.reverted_from!r}"
                if missing_ref is not None:
                    quarantined.append(
                        QuarantinedFile(
                            file_relpath=relpath,
                            file_kind="node",
                            reason_code="missing_predecessor",
                            message=f"Newly added node {nid!r} references missing {missing_ref}",
                            node_id=nid,
                            file_sha256=snap.sha256,
                        )
                    )
                    del newly_added_nodes[nid]
                    changed_filter = True

        # Detect and isolate supersedes cycles introduced by newly added nodes
        combined_for_cycles = {**base_surviving_nodes, **{nid: n for nid, (_, n, _) in newly_added_nodes.items()}}
        cycle_ids = _find_cycle_nodes(combined_for_cycles)
        if cycle_ids:
            for nid in sorted(cycle_ids):
                if nid in newly_added_nodes:
                    relpath, _node, snap = newly_added_nodes.pop(nid)
                    quarantined.append(
                        QuarantinedFile(
                            file_relpath=relpath,
                            file_kind="node",
                            reason_code="version_cycle",
                            message=f"Supersedes cycle detected involving newly added node {nid!r}",
                            node_id=nid,
                            file_sha256=snap.sha256,
                        )
                    )

        def _prune_dangling_newly_added() -> None:
            changed = True
            while changed:
                changed = False
                known = set(base_surviving_nodes.keys()) | set(newly_added_nodes.keys())
                for nid in sorted(list(newly_added_nodes.keys())):
                    relpath, node, snap = newly_added_nodes[nid]
                    missing_ref: str | None = None
                    if node.supersedes is not None and node.supersedes not in known:
                        missing_ref = f"supersedes={node.supersedes!r}"
                    elif node.reverted_from is not None and node.reverted_from not in known:
                        missing_ref = f"reverted_from={node.reverted_from!r}"
                    if missing_ref is not None:
                        quarantined.append(
                            QuarantinedFile(
                                file_relpath=relpath,
                                file_kind="node",
                                reason_code="missing_predecessor",
                                message=f"Newly added node {nid!r} references missing {missing_ref}",
                                node_id=nid,
                                file_sha256=snap.sha256,
                            )
                        )
                        del newly_added_nodes[nid]
                        changed = True

        # Pre-check newly added initial_status='active' nodes against authoritative baseline of
        # existing surviving nodes BEFORE running combined derive_version_projection() so an
        # externally dropped active file can NEVER hijack an existing candidate promoted via APPROVE.
        if any(
            n.initial_status == InitialStatus.ACTIVE for _, n, _ in newly_added_nodes.values()
        ):
            baseline_proj: DerivedProjection | None = None
            if state_events_valid:
                try:
                    baseline_proj = derive_version_projection(
                        base_surviving_nodes, valid_raw_events
                    )
                except VersionDerivationError as exc:
                    if "Conflicting duplicate event_id" in str(exc):
                        state_events_valid = False
                        state_events_changed = False
                        if "audit/state_events.jsonl" in added_files:
                            added_files.remove("audit/state_events.jsonl")
                        if "audit/state_events.jsonl" in modified_files:
                            modified_files.remove("audit/state_events.jsonl")
                        quarantined.append(
                            QuarantinedFile(
                                file_relpath="audit/state_events.jsonl",
                                file_kind="state_events",
                                reason_code="conflicting_duplicate_event_id",
                                message=str(exc),
                                file_sha256=(
                                    state_events_snap.sha256 if state_events_snap else None
                                ),
                            )
                        )
                    else:
                        raise

            if state_events_valid and baseline_proj is not None:
                baseline_active_ids = {
                    nid
                    for nid, st in baseline_proj.nodes.items()
                    if st.effective_status == EffectiveStatus.ACTIVE
                }
                baseline_superseded_by: dict[str, str | None] = {
                    nid: st.superseded_by for nid, st in baseline_proj.nodes.items()
                }
                baseline_ever_activated_preds = {
                    n.supersedes
                    for nid, n in base_surviving_nodes.items()
                    if n.supersedes is not None and baseline_proj.nodes[nid].ever_activated == 1
                }
            else:
                baseline_active_ids = {
                    nid
                    for nid, row in existing_nodes_by_id.items()
                    if nid not in deleted_node_ids and row["effective_status"] == "active"
                }
                baseline_superseded_by = {
                    nid: row["superseded_by"]
                    for nid, row in existing_nodes_by_id.items()
                    if nid not in deleted_node_ids
                }
                baseline_ever_activated_preds = {
                    str(row["supersedes"])
                    for nid, row in existing_nodes_by_id.items()
                    if nid not in deleted_node_ids
                    and row["supersedes"] is not None
                    and int(row["ever_activated"]) == 1
                }

            combined_for_anc = {
                **base_surviving_nodes,
                **{k: v[1] for k, v in newly_added_nodes.items()},
            }
            pre_conflicting: list[tuple[str, str]] = []
            for nid in sorted(newly_added_nodes.keys()):
                _rel, new_node, _snap = newly_added_nodes[nid]
                if new_node.initial_status != InitialStatus.ACTIVE:
                    continue
                if new_node.supersedes is not None and (
                    baseline_superseded_by.get(new_node.supersedes) not in (None, nid)
                    or new_node.supersedes in baseline_ever_activated_preds
                ):
                    pre_conflicting.append((nid, "formal_successor_conflict"))
                    continue
                slot = _active_slot_key(new_node)
                if slot is not None:
                    ancestors = _supersedes_ancestors(nid, combined_for_anc)
                    for o_id in baseline_active_ids:
                        if (
                            o_id in base_surviving_nodes
                            and _active_slot_key(base_surviving_nodes[o_id]) == slot
                            and o_id not in ancestors
                        ):
                            pre_conflicting.append((nid, "slot_conflict"))
                            break

            if pre_conflicting:
                for bad_nid, reason_code in pre_conflicting:
                    if bad_nid in newly_added_nodes:
                        relpath, _bad_node, snap = newly_added_nodes.pop(bad_nid)
                        quarantined.append(
                            QuarantinedFile(
                                file_relpath=relpath,
                                file_kind="node",
                                reason_code=reason_code,
                                message=(
                                    f"Newly added active node {bad_nid!r} conflicts with existing "
                                    f"active slot or formal successor ({reason_code})"
                                ),
                                node_id=bad_nid,
                                file_sha256=snap.sha256,
                            )
                        )
                _prune_dangling_newly_added()

        # Run single-source derive_version_projection() whenever newly added nodes exist or state_events changed
        version_recomputed = bool(newly_added_nodes or (state_events_valid and state_events_changed))
        proj: DerivedProjection | None = None
        rejected_event_ids: tuple[str, ...] = ()
        conflict_quarantined_node_ids: tuple[str, ...] = ()

        if version_recomputed:
            events_for_replay = valid_raw_events if state_events_valid else []

            while True:
                all_nodes_for_proj = {
                    **base_surviving_nodes,
                    **{nid: n for nid, (_, n, _) in newly_added_nodes.items()},
                }
                try:
                    proj = derive_version_projection(all_nodes_for_proj, events_for_replay)
                except VersionDerivationError as exc:
                    if "Conflicting duplicate event_id" in str(exc) and state_events_valid:
                        state_events_valid = False
                        state_events_changed = False
                        events_for_replay = []
                        if "audit/state_events.jsonl" in added_files:
                            added_files.remove("audit/state_events.jsonl")
                        if "audit/state_events.jsonl" in modified_files:
                            modified_files.remove("audit/state_events.jsonl")
                        quarantined.append(
                            QuarantinedFile(
                                file_relpath="audit/state_events.jsonl",
                                file_kind="state_events",
                                reason_code="conflicting_duplicate_event_id",
                                message=str(exc),
                                file_sha256=state_events_snap.sha256 if state_events_snap else None,
                            )
                        )
                        if not newly_added_nodes:
                            proj = None
                            version_recomputed = False
                            break
                        continue
                    raise

                # Isolate any newly added initial_status='active' node that causes a static slot/successor conflict
                conflicting_new_ids: list[tuple[str, str]] = []
                for nid in sorted(newly_added_nodes.keys()):
                    _rel, new_node, _snap = newly_added_nodes[nid]
                    if new_node.initial_status != InitialStatus.ACTIVE:
                        continue
                    if nid in proj.quarantined_node_ids:
                        reason = (
                            "formal_successor_conflict"
                            if new_node.supersedes is not None
                            and any(
                                o_id != nid
                                and o_node.supersedes == new_node.supersedes
                                and proj.nodes[o_id].ever_activated == 1
                                for o_id, o_node in base_surviving_nodes.items()
                            )
                            else "slot_conflict"
                        )
                        conflicting_new_ids.append((nid, reason))
                        continue
                    slot = _active_slot_key(new_node)
                    if slot is not None:
                        for o_id, o_node in base_surviving_nodes.items():
                            if o_id == new_node.supersedes:
                                continue
                            if (
                                proj.nodes[o_id].effective_status == EffectiveStatus.ACTIVE
                                and _active_slot_key(o_node) == slot
                            ):
                                conflicting_new_ids.append((nid, "slot_conflict"))
                                break
                    if (
                        not any(c[0] == nid for c in conflicting_new_ids)
                        and new_node.supersedes is not None
                    ):
                        pred_row = existing_nodes_by_id.get(new_node.supersedes)
                        if (
                            pred_row is not None
                            and pred_row["superseded_by"] is not None
                            and pred_row["superseded_by"] != nid
                        ):
                            conflicting_new_ids.append((nid, "formal_successor_conflict"))

                if not conflicting_new_ids:
                    break

                for bad_nid, reason_code in conflicting_new_ids:
                    if bad_nid in newly_added_nodes:
                        relpath, _bad_node, snap = newly_added_nodes.pop(bad_nid)
                        quarantined.append(
                            QuarantinedFile(
                                file_relpath=relpath,
                                file_kind="node",
                                reason_code=reason_code,
                                message=(
                                    f"Newly added active node {bad_nid!r} conflicts with existing "
                                    f"active slot or formal successor ({reason_code})"
                                ),
                                node_id=bad_nid,
                                file_sha256=snap.sha256,
                            )
                        )
                _prune_dangling_newly_added()
                if not newly_added_nodes and not (state_events_valid and state_events_changed):
                    proj = None
                    version_recomputed = False
                    break

            if proj is not None:
                if state_events_valid:
                    rejected_event_ids = proj.rejected_event_ids
                    conflict_quarantined_node_ids = proj.quarantined_node_ids
                else:
                    rejected_event_ids = ()
                    conflict_quarantined_node_ids = tuple(
                        sorted(
                            nid
                            for nid, row in existing_nodes_by_id.items()
                            if nid not in deleted_node_ids
                            and row["effective_status"] == "conflict_quarantined"
                        )
                    )

        # Finalize report lists for added / modified / deleted nodes & capsules
        for relpath, _nid in nodes_safe_to_delete:
            deleted_files.append(relpath)
            fts_deleted_ids.append(_nid)
        for relpath, _cid in capsules_safe_to_delete:
            deleted_files.append(relpath)
        for relpath, node, _snap, _existing in modified_nodes:
            modified_files.append(relpath)
            fts_updated_ids.append(node.id)
        for nid in sorted(newly_added_nodes.keys()):
            relpath, node, _snap = newly_added_nodes[nid]
            added_files.append(relpath)
            fts_updated_ids.append(node.id)

        # --- Phase H: Atomic Incremental SQLite Write-Back (skipped entirely when dry_run=True!) ---
        if not dry_run:
            # 1. Safe deletions (unreferenced ever_activated=0 nodes + empty capsules + stale manifests)
            for relpath, nid in nodes_safe_to_delete:
                conn.execute("DELETE FROM memory_nodes WHERE id = ?", (nid,))
                conn.execute("DELETE FROM memory_fts WHERE node_id = ?", (nid,))
                conn.execute("DELETE FROM sync_manifest WHERE file_relpath = ?", (relpath,))
            for relpath, cid in capsules_safe_to_delete:
                conn.execute("DELETE FROM capsules WHERE capsule_id = ?", (cid,))
                conn.execute("DELETE FROM sync_manifest WHERE file_relpath = ?", (relpath,))
            # Delete stale manifest rows whose DB records were already absent
            deleted_node_rels = {r for r, _ in nodes_safe_to_delete}
            deleted_cap_rels = {r for r, _ in capsules_safe_to_delete}
            for relpath in deleted_files:
                if relpath not in deleted_node_rels and relpath not in deleted_cap_rels:
                    conn.execute("DELETE FROM sync_manifest WHERE file_relpath = ?", (relpath,))

            # 2. Capsule upserts & bootstraps
            for relpath, meta, snap in caps_to_upsert:
                _upsert_capsule_row(conn, meta)
                _upsert_sync_manifest_row(
                    conn, relpath=relpath, node_id=None, file_kind="capsule", snap=snap
                )
            for relpath, _cid, snap in caps_to_bootstrap:
                _upsert_sync_manifest_row(
                    conn, relpath=relpath, node_id=None, file_kind="capsule", snap=snap
                )

            # 3. Node / secret_envelope bootstraps (manifest-only)
            for relpath, nid, fkind, snap in nodes_to_bootstrap:
                _upsert_sync_manifest_row(
                    conn, relpath=relpath, node_id=nid, file_kind=fkind, snap=snap
                )

            # 4. Two-phase status demotion FIRST when version_recomputed (frees partial unique slots!)
            # CRITICAL: when state_events_valid is False (corrupt/missing state_events.jsonl),
            # NEVER overwrite existing nodes' historical derived state; ONLY demote direct
            # predecessors of newly added valid active nodes!
            if proj is not None:
                if state_events_valid:
                    for nid, existing_row in existing_nodes_by_id.items():
                        if nid in deleted_node_ids or nid not in proj.nodes:
                            continue
                        new_st = proj.nodes[nid]
                        if (
                            existing_row["effective_status"] == "active"
                            and new_st.effective_status != EffectiveStatus.ACTIVE
                        ):
                            conn.execute(
                                """
                                UPDATE memory_nodes
                                SET effective_status = ?,
                                    superseded_by = ?,
                                    trust_tier = ?
                                WHERE id = ?
                                """,
                                (
                                    new_st.effective_status.value,
                                    new_st.superseded_by,
                                    new_st.trust_tier.value,
                                    nid,
                                ),
                            )
                else:
                    for succ_id in sorted(newly_added_nodes.keys()):
                        _srel, succ_node, _ssnap = newly_added_nodes[succ_id]
                        if (
                            proj.nodes[succ_id].ever_activated != 1
                            or succ_node.supersedes is None
                        ):
                            continue
                        pred_id = succ_node.supersedes
                        pred_row = existing_nodes_by_id.get(pred_id)
                        if pred_row is None or pred_id in deleted_node_ids:
                            continue
                        if pred_row["effective_status"] == "active":
                            conn.execute(
                                """
                                UPDATE memory_nodes
                                SET effective_status = 'superseded',
                                    superseded_by = ?
                                WHERE id = ?
                                """,
                                (succ_id, pred_id),
                            )
                        elif pred_row["superseded_by"] is None:
                            conn.execute(
                                "UPDATE memory_nodes SET superseded_by = ? WHERE id = ?",
                                (succ_id, pred_id),
                            )

            # 5. In-place UPDATE for valid modified existing nodes (preserves embedding_jobs & trigger!)
            for relpath, node, snap, existing_row in modified_nodes:
                if state_events_valid and proj is not None and node.id in proj.nodes:
                    keep_tier = proj.nodes[node.id].trust_tier.value
                elif (
                    existing_row["scope"] == "core_self"
                    and existing_row["effective_status"] == "active"
                ):
                    keep_tier = "verified"
                else:
                    keep_tier = node.trust_tier.value
                _update_node_content_in_place(
                    conn,
                    node,
                    file_relpath=relpath,
                    file_sha256=snap.sha256,
                    keep_trust_tier=keep_tier,
                )
                _upsert_sync_manifest_row(
                    conn, relpath=relpath, node_id=node.id, file_kind="node", snap=snap
                )

            # 6. Upsert newly added nodes & update any remaining existing nodes whose derived state changed
            if proj is not None:
                # 6a. Insert newly added nodes
                for nid in sorted(newly_added_nodes.keys()):
                    relpath, node, snap = newly_added_nodes[nid]
                    st = proj.nodes[nid]
                    repo._sql_upsert_node_row(
                        conn,
                        node,
                        effective_status=st.effective_status,
                        ever_activated=st.ever_activated,
                        superseded_by=st.superseded_by,
                        trust_tier=st.trust_tier,
                        file_relpath=relpath,
                        file_sha256=snap.sha256,
                    )
                    _upsert_sync_manifest_row(
                        conn, relpath=relpath, node_id=nid, file_kind="node", snap=snap
                    )

                # 6b. Update existing nodes whose derived status/ever_activated/superseded_by/trust_tier changed
                # ONLY when state_events.jsonl is valid (preserve last valid projection when corrupt/missing!).
                if state_events_valid:
                    for nid, existing_row in existing_nodes_by_id.items():
                        if nid in deleted_node_ids or nid not in proj.nodes:
                            continue
                        st = proj.nodes[nid]
                        if (
                            existing_row["effective_status"] != st.effective_status.value
                            or int(existing_row["ever_activated"]) != int(st.ever_activated)
                            or existing_row["superseded_by"] != st.superseded_by
                            or existing_row["trust_tier"] != st.trust_tier.value
                        ):
                            conn.execute(
                                """
                                UPDATE memory_nodes
                                SET effective_status = ?,
                                    ever_activated = ?,
                                    superseded_by = ?,
                                    trust_tier = ?
                                WHERE id = ?
                                """,
                                (
                                    st.effective_status.value,
                                    int(st.ever_activated),
                                    st.superseded_by,
                                    st.trust_tier.value,
                                    nid,
                                ),
                            )

            # 7. Incremental memory_edges update
            current_node_ids = {
                str(r[0]) for r in conn.execute("SELECT id FROM memory_nodes").fetchall()
            }
            for _rel, node, _snap, _existing in modified_nodes:
                conn.execute(
                    "DELETE FROM memory_edges WHERE source_id = ? AND derived = 0",
                    (node.id,),
                )
                for rel in node.relations:
                    if rel.target_id in current_node_ids:
                        repo._sql_upsert_edge(
                            conn,
                            MemoryEdge(
                                source_id=node.id,
                                target_id=rel.target_id,
                                edge_type=EdgeType(rel.type.value),
                                weight=rel.weight,
                                derived=False,
                            ),
                        )
            for nid in sorted(newly_added_nodes.keys()):
                _rel, node, _snap = newly_added_nodes[nid]
                for rel in node.relations:
                    if rel.target_id in current_node_ids:
                        repo._sql_upsert_edge(
                            conn,
                            MemoryEdge(
                                source_id=node.id,
                                target_id=rel.target_id,
                                edge_type=EdgeType(rel.type.value),
                                weight=rel.weight,
                                derived=False,
                            ),
                        )
            if proj is not None:
                if state_events_valid:
                    conn.execute("DELETE FROM memory_edges WHERE derived = 1")
                    for edge in proj.superseded_by_edges:
                        if edge.source_id in current_node_ids and edge.target_id in current_node_ids:
                            repo._sql_upsert_edge(conn, edge)
                else:
                    for edge in proj.superseded_by_edges:
                        if (
                            edge.target_id in newly_added_nodes
                            and edge.source_id in current_node_ids
                            and edge.target_id in current_node_ids
                        ):
                            repo._sql_upsert_edge(conn, edge)

            # 8. Update projection_meta & sync_manifest for valid state_events.jsonl
            # Note: also refresh projection_meta whenever valid replay ran due to newly_added_nodes
            # (e.g. D-02: restored H_good already contained APPROVE for a newly arriving node!).
            if state_events_valid and state_events_snap is not None:
                if proj is not None:
                    repo._sql_update_projection_meta(
                        conn,
                        last_processed_event_id=proj.last_processed_event_id,
                        last_processed_event_hash=proj.last_processed_event_hash,
                        last_applied_event_id=proj.last_applied_event_id,
                        last_applied_event_hash=proj.last_applied_event_hash,
                    )
                    if state_events_changed or state_events_bootstrapped:
                        _upsert_sync_manifest_row(
                            conn,
                            relpath="audit/state_events.jsonl",
                            node_id=None,
                            file_kind="state_events",
                            snap=state_events_snap,
                        )
                elif state_events_bootstrapped:
                    _upsert_sync_manifest_row(
                        conn,
                        relpath="audit/state_events.jsonl",
                        node_id=None,
                        file_kind="state_events",
                        snap=state_events_snap,
                    )

            # 9. Update LTP & sync_manifest for valid feedback.jsonl changes / deletion
            if feedback_valid:
                if feedback_changed and feedback_snap is not None:
                    ltp_map = _compute_ltp_from_events(parsed_feedback_events)
                    for nid in current_node_ids:
                        cnt, last_ts = ltp_map.get(nid, (0, None))
                        conn.execute(
                            "UPDATE memory_nodes SET ltp_count = ?, last_accessed_at = ? WHERE id = ?",
                            (cnt, last_ts, nid),
                        )
                    _upsert_sync_manifest_row(
                        conn,
                        relpath="audit/feedback.jsonl",
                        node_id=None,
                        file_kind="feedback",
                        snap=feedback_snap,
                    )
                elif feedback_bootstrapped and feedback_snap is not None:
                    _upsert_sync_manifest_row(
                        conn,
                        relpath="audit/feedback.jsonl",
                        node_id=None,
                        file_kind="feedback",
                        snap=feedback_snap,
                    )
                elif feedback_deleted:
                    conn.execute("UPDATE memory_nodes SET ltp_count = 0, last_accessed_at = NULL")
                    conn.execute(
                        "DELETE FROM sync_manifest WHERE file_relpath = 'audit/feedback.jsonl'"
                    )

        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return SyncReconcileReport(
            dry_run=dry_run,
            scanned_files=len(disk_snapshots),
            unchanged_files=tuple(sorted(unchanged_files)),
            added_files=tuple(sorted(added_files)),
            modified_files=tuple(sorted(modified_files)),
            deleted_files=tuple(sorted(deleted_files)),
            manifest_bootstrapped_files=tuple(sorted(bootstrapped_files)),
            quarantined_files=tuple(
                sorted(quarantined, key=lambda q: (q.file_relpath, q.reason_code))
            ),
            fts_updated_node_ids=tuple(sorted(set(fts_updated_ids))),
            fts_deleted_node_ids=tuple(sorted(set(fts_deleted_ids))),
            version_recomputed=version_recomputed,
            rejected_event_ids=rejected_event_ids,
            conflict_quarantined_node_ids=conflict_quarantined_node_ids,
            elapsed_ms=elapsed_ms,
        )


__all__ = [
    "QuarantinedFile",
    "SyncReconcileError",
    "SyncReconcileReport",
    "SyncReconciler",
    "UnfinishedTransactionError",
]
