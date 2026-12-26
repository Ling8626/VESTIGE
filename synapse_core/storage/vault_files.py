"""Authoritative Vault File I/O layer for Synapse-Core v2.1.2 (Task 1.3).

Implements the authoritative file-layer contracts defined in
``docs/ARCHITECTURE_v2.1.md`` (§1.3, §2.3, §3.1, §4.1) and
``DEVELOPMENT_ROADMAP.md`` Task 1.3:
- Lossless YAML+Markdown serialization/deserialization for non-secret ``MemoryNode``
  records (refusing plaintext writes of ``vault_secret`` nodes).
- Atomic ``capsule.yaml`` reads and updates.
- Append-only JSONL durability for ``audit/state_events.jsonl`` and
  ``audit/feedback.jsonl`` with first-create parent directory ``fsync`` and
  torn-tail corruption detection.
- Single-file atomic durable writer (``.tmp`` with ``O_EXCL``/``O_NOFOLLOW`` ->
  write + integrity SHA-256 verification -> ``F_FULLFSYNC`` / fallback ``fsync`` ->
  ``os.replace`` -> parent directory ``fsync``).
- Cross-process ``.synapse/vault.lock`` mutual exclusion (``fcntl.flock`` without
  unlinking the lock anchor file).
- File-layer ``.synapse/tx_journal.jsonl`` write-ahead status tracking and
  idempotent crash recovery (``recover_pending_writes``).

Strict scope boundaries (Task 1.3):
- No SQLite / FTS5 / vector indexing (Tasks 1.4 / 4.1).
- No AES-256-GCM encryption or Keychain management (Task 3.4).
- Does NOT assume SQLite succeeded when authoritative files succeed; SQLite
  projection reconciliation belongs to Phase 2 (Tasks 2.1 / 2.2).
"""

from __future__ import annotations

import errno
import fcntl
import hashlib
import json
import os
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError

from synapse_core.config import (
    AUTHORITATIVE_VAULT_DIRS,
    SynapseConfig,
    VaultPathGuard,
)
from synapse_core.kernel.models import (
    CapsuleMetadata,
    FeedbackEvent,
    MemoryNode,
    PrivacyLevel,
    SchemaMigrationError,
    SecretExposureError,
    SpaceScope,
    StateEvent,
    generate_ulid,
)

FaultHook = Callable[[str], None]

_UNSUPPORTED_FULLFSYNC_ERRNOS: frozenset[int] = frozenset(
    {
        errno.ENOTSUP,
        errno.EOPNOTSUPP,
        errno.EINVAL,
        errno.ENOTTY,
    }
)
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class VaultFileError(RuntimeError):
    """Base exception for authoritative vault file I/O errors."""


class VaultFileCorruptError(VaultFileError):
    """Raised when an authoritative Markdown, YAML, or JSONL file is malformed or corrupted."""


class ImmutableNodeOverwriteError(VaultFileError):
    """Raised when attempting to overwrite an already-committed immutable node ``.md`` file."""


class DurabilitySyncError(VaultFileError):
    """Raised when ``F_FULLFSYNC`` or ``os.fsync`` fails with a real I/O error."""

    def __init__(self, message: str, *, stage: str = "file_sync", replaced: bool = False) -> None:
        super().__init__(message)
        self.stage = stage
        self.replaced = replaced


class VaultLockTimeoutError(VaultFileError):
    """Raised when ``.synapse/vault.lock`` cannot be acquired within ``timeout_sec``."""


class IdempotencyConflictError(VaultFileError):
    """Raised when an ``idempotency_key`` or ``event_id`` is reused with conflicting payload."""


class VaultSymlinkError(VaultFileError):
    """Raised when a symlink is encountered along an authoritative, lock, or journal path."""


class FaultInjectionError(VaultFileError):
    """Raised by test fault hooks to simulate mid-transaction crashes cleanly."""


# ---------------------------------------------------------------------------
# Structured Result & Journal Dataclasses
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class SyncResult:
    """Observed outcome and latency of a single file or directory sync call."""

    method: str  # "F_FULLFSYNC" | "fsync_fallback" | "fsync"
    f_fullfsync_attempted: bool
    f_fullfsync_errno: int | None
    elapsed_ms: float


@dataclass(frozen=True, slots=True)
class WriteResult:
    """Result metadata returned by durable authoritative file writes."""

    path: Path
    relpath: str
    sha256: str
    size_bytes: int
    tx_id: str
    idempotent_replay: bool
    file_sync: SyncResult | None
    dir_sync: SyncResult | None
    journal_status: str


@dataclass(frozen=True, slots=True)
class TxJournalRecord:
    """Single immutable state record persisted in ``.synapse/tx_journal.jsonl``."""

    tx_id: str
    idempotency_key: str | None
    operation: str
    target_relpath: str
    tmp_relpath: str | None
    expected_sha256: str
    event_id: str | None
    status: str  # "PENDING" | "FILE_COMMITTED" | "COMMITTED" | "ABORTED"
    created_at: str

    def to_json_line(self) -> bytes:
        payload = {
            "tx_id": self.tx_id,
            "idempotency_key": self.idempotency_key,
            "operation": self.operation,
            "target_relpath": self.target_relpath,
            "tmp_relpath": self.tmp_relpath,
            "expected_sha256": self.expected_sha256,
            "event_id": self.event_id,
            "status": self.status,
            "created_at": self.created_at,
        }
        return (json.dumps(payload, ensure_ascii=False, separators=(",", ":")) + "\n").encode(
            "utf-8"
        )

    @classmethod
    def from_json_dict(cls, data: dict[str, Any]) -> TxJournalRecord:
        required = (
            "tx_id",
            "operation",
            "target_relpath",
            "expected_sha256",
            "status",
            "created_at",
        )
        for key in required:
            if key not in data or not isinstance(data[key], str) or not data[key]:
                raise VaultFileCorruptError(f"invalid tx_journal record missing {key!r}")
        if data["status"] not in {"PENDING", "FILE_COMMITTED", "COMMITTED", "ABORTED"}:
            raise VaultFileCorruptError(f"invalid tx_journal status: {data['status']!r}")
        return cls(
            tx_id=data["tx_id"],
            idempotency_key=data.get("idempotency_key"),
            operation=data["operation"],
            target_relpath=data["target_relpath"],
            tmp_relpath=data.get("tmp_relpath"),
            expected_sha256=data["expected_sha256"],
            event_id=data.get("event_id"),
            status=data["status"],
            created_at=data["created_at"],
        )


@dataclass(frozen=True, slots=True)
class RecoveryReport:
    """Deterministic summary produced by ``VaultFileStore.recover_pending_writes``."""

    scanned_txs: int
    rolled_forward_txs: tuple[str, ...]
    aborted_txs: tuple[str, ...]
    cleaned_tmp_files: tuple[str, ...]
    truncated_journal_tail: bool
    errors: tuple[str, ...]


# ---------------------------------------------------------------------------
# Pure Cryptographic Hash, Sync & Codec Primitives
# ---------------------------------------------------------------------------


def _utc_now_z() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def compute_sha256_bytes(data: bytes) -> str:
    """Compute lowercase hexadecimal SHA-256 digest of ``data``."""
    return hashlib.sha256(data).hexdigest()


def compute_sha256_file(path: Path) -> str:
    """Compute lowercase hexadecimal SHA-256 digest of a regular file (refusing symlinks)."""
    fd = _open_readonly_nofollow(path)
    try:
        h = hashlib.sha256()
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            h.update(chunk)
        return h.hexdigest()
    finally:
        os.close(fd)


def _open_readonly_nofollow(path: Path) -> int:
    if path.is_symlink():
        raise VaultSymlinkError(f"refusing to follow symlink on read: {path}")
    try:
        return os.open(str(path), os.O_RDONLY | _O_NOFOLLOW)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise VaultSymlinkError(f"refusing to follow symlink on read: {path}") from exc
        raise


def _read_file_bytes_nofollow(path: Path) -> bytes:
    fd = _open_readonly_nofollow(path)
    try:
        chunks: list[bytes] = []
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _write_all(fd: int, data: bytes) -> int:
    view = memoryview(data)
    written = 0
    while written < len(data):
        n = os.write(fd, view[written:])
        if n <= 0:
            raise OSError(errno.EIO, "short/zero write returned by os.write")
        written += n
    return written


def sync_fd(
    fd: int,
    *,
    prefer_fullfsync: bool = True,
    stage: str = "file_sync",
) -> SyncResult:
    """Flush file descriptor to storage using macOS ``F_FULLFSYNC`` with ``os.fsync`` fallback.

    Falls back to ``os.fsync`` ONLY when ``F_FULLFSYNC`` is unavailable or unsupported
    (``ENOTSUP`` / ``EOPNOTSUPP`` / ``EINVAL`` / ``ENOTTY``). Real I/O errors
    (e.g. ``EIO``, ``ENOSPC``, ``EBADF``) raise ``DurabilitySyncError`` immediately.
    """
    t0 = time.perf_counter()
    if prefer_fullfsync and hasattr(fcntl, "F_FULLFSYNC"):
        try:
            fcntl.fcntl(fd, fcntl.F_FULLFSYNC)
            elapsed = (time.perf_counter() - t0) * 1000.0
            return SyncResult(
                method="F_FULLFSYNC",
                f_fullfsync_attempted=True,
                f_fullfsync_errno=None,
                elapsed_ms=elapsed,
            )
        except OSError as exc:
            if exc.errno not in _UNSUPPORTED_FULLFSYNC_ERRNOS:
                raise DurabilitySyncError(
                    f"F_FULLFSYNC failed at {stage}: {exc}", stage=stage
                ) from exc
            try:
                os.fsync(fd)
            except OSError as fsync_exc:
                raise DurabilitySyncError(
                    f"fsync fallback failed after F_FULLFSYNC errno={exc.errno} at {stage}: {fsync_exc}",
                    stage=stage,
                ) from fsync_exc
            elapsed = (time.perf_counter() - t0) * 1000.0
            return SyncResult(
                method="fsync_fallback",
                f_fullfsync_attempted=True,
                f_fullfsync_errno=exc.errno,
                elapsed_ms=elapsed,
            )

    try:
        os.fsync(fd)
    except OSError as exc:
        raise DurabilitySyncError(f"os.fsync failed at {stage}: {exc}", stage=stage) from exc
    elapsed = (time.perf_counter() - t0) * 1000.0
    return SyncResult(
        method="fsync",
        f_fullfsync_attempted=False,
        f_fullfsync_errno=None,
        elapsed_ms=elapsed,
    )


def sync_dir(dir_path: Path, *, prefer_fullfsync: bool = True) -> SyncResult:
    """Sync directory metadata entry to disk (refusing symlinks)."""
    if dir_path.is_symlink():
        raise VaultSymlinkError(f"refusing to sync symlink directory: {dir_path}")
    try:
        dir_fd = os.open(str(dir_path), os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise VaultSymlinkError(f"refusing to sync symlink directory: {dir_path}") from exc
        raise DurabilitySyncError(
            f"failed to open directory for sync ({dir_path}): {exc}", stage="parent_dir_sync"
        ) from exc
    try:
        return sync_fd(dir_fd, prefer_fullfsync=prefer_fullfsync, stage="parent_dir_sync")
    finally:
        os.close(dir_fd)


def serialize_node_markdown(node: MemoryNode) -> bytes:
    """Serialize a non-secret ``MemoryNode`` to lossless UTF-8 YAML+Markdown bytes.

    Refuses ``privacy_level == 'vault_secret'`` nodes with ``SecretExposureError``
    (encrypted envelopes belong to Phase 3 / Task 3.4).
    """
    if node.privacy_level == PrivacyLevel.VAULT_SECRET:
        raise SecretExposureError(
            "Refusing to serialize vault_secret MemoryNode as plaintext Markdown (requires Phase 3 CryptoEnvelope)."
        )
    data = node.model_dump(mode="json")
    body = data.pop("content")
    if not isinstance(body, str):
        raise VaultFileCorruptError("MemoryNode.content must serialize to str")
    fm_yaml = yaml.safe_dump(
        data,
        sort_keys=False,
        allow_unicode=True,
        default_flow_style=False,
        width=4096,
    )
    if not fm_yaml.endswith("\n"):
        fm_yaml += "\n"
    return f"---\n{fm_yaml}---\n{body}".encode("utf-8")


def parse_node_markdown(raw: bytes) -> MemoryNode:
    """Parse UTF-8 YAML+Markdown bytes back into a validated ``MemoryNode``.

    Preserves unknown extension fields and supports forward ``schema_version``
    migration via ``MemoryNode.from_raw_dict``. Redacts error details if the
    input appears to reference ``vault_secret`` to prevent secret leakage in
    exception messages or logs.
    """
    raw_secret_hint = b"vault_secret" in raw
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        if raw_secret_hint:
            raise VaultFileCorruptError(
                "invalid UTF-8 bytes in vault_secret node (<REDACTED>)"
            ) from None
        raise VaultFileCorruptError(f"invalid UTF-8 bytes in node Markdown: {exc}") from exc

    if not text.startswith("---\n"):
        raise VaultFileCorruptError("missing opening YAML frontmatter delimiter '---\\n'")

    closing_idx = text.find("\n---\n", 3)
    if closing_idx == -1:
        raise VaultFileCorruptError("missing closing YAML frontmatter delimiter '\\n---\\n'")

    fm_str = text[4 : closing_idx + 1]
    body = text[closing_idx + 5 :]
    is_secret_hint = raw_secret_hint or ("vault_secret" in fm_str)

    try:
        fm_data = yaml.safe_load(fm_str)
    except yaml.YAMLError as exc:
        if is_secret_hint:
            raise VaultFileCorruptError(
                "malformed YAML frontmatter in vault_secret node (<REDACTED>)"
            ) from None
        raise VaultFileCorruptError(f"malformed YAML frontmatter: {exc}") from exc

    if not isinstance(fm_data, dict):
        raise VaultFileCorruptError("YAML frontmatter must deserialize to a mapping")
    if "content" in fm_data:
        raise VaultFileCorruptError(
            "ambiguous node file: 'content' must live in Markdown body, not YAML frontmatter"
        )

    fm_data["content"] = body
    try:
        return MemoryNode.from_raw_dict(fm_data)
    except (ValidationError, SchemaMigrationError, ValueError) as exc:
        if is_secret_hint or fm_data.get("privacy_level") == PrivacyLevel.VAULT_SECRET.value:
            raise VaultFileCorruptError(
                "vault_secret node contract validation failed (<REDACTED>)"
            ) from None
        raise VaultFileCorruptError(f"node contract validation failed: {exc}") from exc


def serialize_capsule_yaml(meta: CapsuleMetadata) -> bytes:
    """Serialize ``CapsuleMetadata`` to canonical UTF-8 YAML bytes."""
    data = meta.model_dump(mode="json")
    rendered = yaml.safe_dump(
        data,
        sort_keys=False,
        allow_unicode=True,
        default_flow_style=False,
        width=4096,
    )
    if not rendered.endswith("\n"):
        rendered += "\n"
    return rendered.encode("utf-8")


def parse_capsule_yaml(raw: bytes) -> CapsuleMetadata:
    """Parse UTF-8 ``capsule.yaml`` bytes into a validated ``CapsuleMetadata``."""
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise VaultFileCorruptError(f"invalid UTF-8 bytes in capsule.yaml: {exc}") from exc
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise VaultFileCorruptError(f"malformed capsule.yaml: {exc}") from exc
    if not isinstance(data, dict):
        raise VaultFileCorruptError("capsule.yaml must deserialize to a mapping")
    try:
        return CapsuleMetadata.model_validate(data)
    except ValidationError as exc:
        raise VaultFileCorruptError(f"capsule.yaml validation failed: {exc}") from exc


# ---------------------------------------------------------------------------
# Cross-Process Advisory File Lock (.synapse/vault.lock)
# ---------------------------------------------------------------------------


class VaultFileLock:
    """Cross-process exclusive advisory file lock using POSIX ``fcntl.flock``.

    - Never unlinks the lockfile on release so concurrent waiters always contend
      on the exact same inode.
    - Refuses symlinks via ``O_NOFOLLOW`` and explicit ``is_symlink()`` checks.
    - Automatically released by the OS kernel if the holding process terminates
      unexpectedly (e.g. ``SIGKILL``).
    """

    def __init__(
        self,
        lock_path: Path,
        *,
        timeout_sec: float = 10.0,
        poll_interval_sec: float = 0.01,
    ) -> None:
        self._lock_path = Path(lock_path)
        self._timeout_sec = timeout_sec
        self._poll_interval_sec = poll_interval_sec
        self._fd: int | None = None

    def acquire(self) -> None:
        if self._fd is not None:
            raise VaultFileError("VaultFileLock is not re-entrant and is already held")
        parent = self._lock_path.parent
        if parent.is_symlink():
            raise VaultSymlinkError(f"refusing lock inside symlink directory: {parent}")
        parent.mkdir(parents=True, exist_ok=True)
        if parent.is_symlink():
            raise VaultSymlinkError(f"refusing lock inside symlink directory: {parent}")
        if self._lock_path.is_symlink():
            raise VaultSymlinkError(f"refusing symlink lock file: {self._lock_path}")

        try:
            fd = os.open(
                str(self._lock_path),
                os.O_RDWR | os.O_CREAT | _O_NOFOLLOW,
                0o600,
            )
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise VaultSymlinkError(f"refusing symlink lock file: {self._lock_path}") from exc
            raise

        deadline = time.monotonic() + max(0.0, self._timeout_sec)
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                self._fd = fd
                return
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    os.close(fd)
                    raise VaultLockTimeoutError(
                        f"Timed out after {self._timeout_sec:.3f}s waiting for {self._lock_path}"
                    ) from None
                time.sleep(self._poll_interval_sec)
            except OSError:
                os.close(fd)
                raise

    def release(self) -> None:
        if self._fd is None:
            return
        fd = self._fd
        self._fd = None
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)

    def __enter__(self) -> VaultFileLock:
        self.acquire()
        return self

    def __exit__(self, _exc_type: Any, _exc: Any, _tb: Any) -> None:
        self.release()


# ---------------------------------------------------------------------------
# Authoritative Vault File Store
# ---------------------------------------------------------------------------


class VaultFileStore:
    """Durable authoritative file I/O engine scoped to a single ``SynapseConfig`` vault."""

    def __init__(
        self,
        config: SynapseConfig,
        *,
        prefer_fullfsync: bool = True,
        lock_timeout_sec: float = 10.0,
    ) -> None:
        self._config = config
        self._vault_root = config.vault_root.resolve(strict=False)
        self._prefer_fullfsync = prefer_fullfsync
        self._lock_timeout_sec = lock_timeout_sec
        self._lock_state_guard = threading.Lock()
        self._lock_depth = 0
        self._lock_owner_tid: int | None = None

    @property
    def config(self) -> SynapseConfig:
        return self._config

    # --- Canonical authoritative path layout ---

    def node_path(self, node: MemoryNode) -> Path:
        """Return canonical authoritative ``.md`` path inside ``vault_root``."""
        if node.scope == SpaceScope.CORE_SELF:
            rel = Path("core_self") / node.zone.value / f"{node.id}.md"
        else:
            rel = Path("capsules") / node.capsule_id / node.zone.value / f"{node.id}.md"
        return self._validate_path_strict(rel)

    def capsule_metadata_path(self, capsule_id: str) -> Path:
        """Return canonical authoritative ``capsules/<capsule_id>/capsule.yaml`` path."""
        if not capsule_id or capsule_id == "core_self" or "/" in capsule_id or ".." in capsule_id:
            raise VaultFileError(f"invalid capsule_id for capsule.yaml path: {capsule_id!r}")
        return self._validate_path_strict(Path("capsules") / capsule_id / "capsule.yaml")

    # --- Strict boundary & anti-symlink path validation ---

    def _validate_path_strict(self, path_or_relpath: Path | str) -> Path:
        raw = Path(path_or_relpath).expanduser()
        # First check boundary + D-2 frozen_capsules prohibition via Task 1.1 VaultPathGuard.
        resolved = VaultPathGuard.assert_safe_write_path(self._vault_root, raw)

        # Next check EVERY path component inside vault_root (before resolving symlinks!)
        # to block in-vault symlink redirection attacks without rejecting macOS /var -> /private/var.
        candidate = raw if raw.is_absolute() else (self._vault_root / raw)
        rel_parts: tuple[str, ...] | None = None
        for root_prefix in (self._vault_root, self._config.vault_root):
            try:
                rel_parts = candidate.relative_to(root_prefix).parts
                break
            except ValueError:
                continue
        if rel_parts is None:
            rel_parts = resolved.relative_to(self._vault_root).parts

        resolved_parts = resolved.relative_to(self._vault_root).parts
        for parts_seq in (rel_parts, resolved_parts):
            cursor = self._vault_root
            for part in parts_seq:
                if part in ("", "."):
                    continue
                cursor = cursor / part
                if cursor.is_symlink():
                    raise VaultSymlinkError(f"symlink forbidden along vault path: {cursor}")

        if resolved.is_symlink():
            raise VaultSymlinkError(f"symlink forbidden at vault target: {resolved}")
        return resolved

    def _ensure_dir_safe(self, dir_path: Path) -> bool:
        """Create missing subdirectories strictly inside ``vault_root`` without following symlinks.

        Returns True iff ``dir_path`` itself was newly created.
        """
        rel_parts = dir_path.relative_to(self._vault_root).parts
        cursor = self._vault_root
        created_target = False
        for idx, part in enumerate(rel_parts):
            parent = cursor
            cursor = cursor / part
            if cursor.is_symlink():
                raise VaultSymlinkError(f"refusing symlink directory component: {cursor}")
            if not cursor.exists():
                try:
                    cursor.mkdir()
                    sync_dir(parent, prefer_fullfsync=self._prefer_fullfsync)
                    if idx == len(rel_parts) - 1:
                        created_target = True
                except FileExistsError:
                    # Another concurrent process created this directory first; re-verify safety.
                    if cursor.is_symlink():
                        raise VaultSymlinkError(
                            f"refusing symlink directory component: {cursor}"
                        ) from None
                    if not cursor.is_dir():
                        raise VaultFileError(
                            f"path component is not a directory: {cursor}"
                        ) from None
            elif not cursor.is_dir():
                raise VaultFileError(f"path component is not a directory: {cursor}")
        return created_target

    def _acquire_lock(self) -> VaultFileLock:
        self._validate_path_strict(self._config.vault_lock_path)
        self._ensure_dir_safe(self._config.derived_dir)
        return VaultFileLock(self._config.vault_lock_path, timeout_sec=self._lock_timeout_sec)

    @contextmanager
    def vault_lock(self) -> Iterator[None]:
        """Acquire ``.synapse/vault.lock`` (thread-local re-entrant within this store).

        Establishes the single global lock order ``VaultFileLock -> SQLite(BEGIN IMMEDIATE)``
        so outer ``StorageRepository`` / ``rebuild_index`` scopes hold ``vault.lock`` before
        opening SQLite write transactions while internal ``VaultFileStore`` write helpers
        re-enter safely without same-process BSD/macOS ``flock()`` self-deadlock.
        """
        tid = threading.get_ident()
        reentrant = False
        with self._lock_state_guard:
            if self._lock_depth > 0 and self._lock_owner_tid == tid:
                self._lock_depth += 1
                reentrant = True
        if reentrant:
            try:
                yield
            finally:
                with self._lock_state_guard:
                    self._lock_depth -= 1
            return

        lock = self._acquire_lock()
        lock.acquire()
        try:
            with self._lock_state_guard:
                self._lock_owner_tid = tid
                self._lock_depth = 1
            try:
                yield
            finally:
                with self._lock_state_guard:
                    self._lock_depth = 0
                    self._lock_owner_tid = None
        finally:
            lock.release()

    # --- Low-level journal helpers (caller must hold VaultFileLock) ---

    def _append_journal_record_unlocked(self, record: TxJournalRecord) -> None:
        jpath = self._validate_path_strict(self._config.tx_journal_path)
        self._ensure_dir_safe(jpath.parent)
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
            sync_fd(fd, prefer_fullfsync=self._prefer_fullfsync, stage="tx_journal_sync")
        finally:
            os.close(fd)
        if created:
            sync_dir(jpath.parent, prefer_fullfsync=self._prefer_fullfsync)

    def _read_tx_journal_unlocked(
        self, *, repair_truncated_tail: bool = False
    ) -> tuple[list[TxJournalRecord], bool]:
        jpath = self._config.tx_journal_path
        if not jpath.exists():
            return [], False
        self._validate_path_strict(jpath)
        raw = _read_file_bytes_nofollow(jpath)
        if not raw:
            return [], False

        records: list[TxJournalRecord] = []
        truncated_tail = False
        valid_end_offset = 0
        lines = raw.splitlines(keepends=True)

        for idx, line_bytes in enumerate(lines):
            is_last = idx == len(lines) - 1
            if not line_bytes.endswith(b"\n"):
                if is_last:
                    truncated_tail = True
                    break
                raise VaultFileCorruptError(f"tx_journal.jsonl line {idx + 1} missing newline")
            try:
                parsed = json.loads(line_bytes.decode("utf-8"))
                if not isinstance(parsed, dict):
                    raise VaultFileCorruptError("tx_journal entry must be a JSON object")
                rec = TxJournalRecord.from_json_dict(parsed)
            except (UnicodeDecodeError, json.JSONDecodeError, VaultFileCorruptError) as exc:
                if is_last:
                    truncated_tail = True
                    break
                raise VaultFileCorruptError(
                    f"corrupted non-tail tx_journal.jsonl line {idx + 1}: {exc}"
                ) from exc
            records.append(rec)
            valid_end_offset += len(line_bytes)

        if truncated_tail and repair_truncated_tail:
            fd = os.open(str(jpath), os.O_RDWR | _O_NOFOLLOW)
            try:
                os.ftruncate(fd, valid_end_offset)
                sync_fd(fd, prefer_fullfsync=self._prefer_fullfsync, stage="tx_journal_truncate")
            finally:
                os.close(fd)

        return records, truncated_tail

    def read_tx_journal(self) -> tuple[list[TxJournalRecord], bool]:
        """Read ``.synapse/tx_journal.jsonl`` without mutating disk."""
        return self._read_tx_journal_unlocked(repair_truncated_tail=False)

    def _find_idempotent_record_unlocked(
        self,
        records: list[TxJournalRecord],
        *,
        idempotency_key: str | None,
        target_relpath: str,
        expected_sha256: str,
        event_id: str | None = None,
    ) -> tuple[TxJournalRecord | None, str | None]:
        """Locate the latest non-ABORTED journal entry for an ``idempotency_key`` (or ``event_id``).

        Returns ``(latest_record, first_tmp_relpath)`` so callers can clean stale
        temp files and roll forward or abort ``PENDING`` transactions cleanly.
        """
        if idempotency_key is None and event_id is None:
            return None, None

        latest_by_tx: dict[str, TxJournalRecord] = {}
        first_tmp_by_tx: dict[str, str | None] = {}
        for rec in records:
            if rec.tx_id not in first_tmp_by_tx or rec.tmp_relpath is not None:
                first_tmp_by_tx[rec.tx_id] = rec.tmp_relpath
            latest_by_tx[rec.tx_id] = rec

        if idempotency_key is not None:
            for rec in reversed(records):
                if rec.idempotency_key != idempotency_key:
                    continue
                latest = latest_by_tx[rec.tx_id]
                if latest.status == "ABORTED":
                    continue
                if (
                    latest.expected_sha256 != expected_sha256
                    or latest.target_relpath != target_relpath
                    or (event_id is not None and latest.event_id not in (None, event_id))
                ):
                    raise IdempotencyConflictError(
                        f"idempotency_key {idempotency_key!r} already bound to different payload or target"
                    )
                return latest, first_tmp_by_tx.get(rec.tx_id)

        if event_id is not None:
            for rec in reversed(records):
                if rec.event_id != event_id or rec.target_relpath != target_relpath:
                    continue
                latest = latest_by_tx[rec.tx_id]
                if latest.status == "ABORTED":
                    continue
                if latest.expected_sha256 != expected_sha256:
                    raise IdempotencyConflictError(
                        f"event_id {event_id!r} already bound to different payload in tx_journal"
                    )
                return latest, first_tmp_by_tx.get(rec.tx_id)

        return None, None

    # --- Single-file atomic durable writer (§4.1 Steps 1–5 & file-only Step 7) ---

    def atomic_write_bytes(
        self,
        target_path: Path | str,
        payload: bytes,
        *,
        mode: int = 0o644,
        idempotency_key: str | None = None,
        operation: str = "write_file",
        immutable: bool = False,
        auto_commit_file_tx: bool = True,
        fault_hook: FaultHook | None = None,
    ) -> WriteResult:
        """Atomically persist ``payload`` to ``target_path`` with ``vault.lock`` and ``tx_journal``."""
        resolved = self._validate_path_strict(target_path)
        relpath = resolved.relative_to(self._vault_root).as_posix()
        expected_sha = compute_sha256_bytes(payload)

        with self.vault_lock():
            # Repair any torn trailing WAL fragment while holding vault.lock before appending.
            records, _ = self._read_tx_journal_unlocked(repair_truncated_tail=True)
            prior, prior_tmp_rel = self._find_idempotent_record_unlocked(
                records,
                idempotency_key=idempotency_key,
                target_relpath=relpath,
                expected_sha256=expected_sha,
            )
            target_matches = (
                resolved.exists()
                and not resolved.is_symlink()
                and compute_sha256_file(resolved) == expected_sha
            )
            if prior is not None:
                if target_matches:
                    dir_sync: SyncResult | None = None
                    final_status = prior.status
                    if prior.status == "PENDING":
                        if prior_tmp_rel is not None:
                            self._safe_unlink_tmp_unlocked(self._vault_root / prior_tmp_rel)
                        dir_sync = sync_dir(
                            resolved.parent, prefer_fullfsync=self._prefer_fullfsync
                        )
                        self._append_journal_record_unlocked(
                            TxJournalRecord(
                                tx_id=prior.tx_id,
                                idempotency_key=prior.idempotency_key,
                                operation=prior.operation,
                                target_relpath=relpath,
                                tmp_relpath=None,
                                expected_sha256=expected_sha,
                                event_id=None,
                                status="FILE_COMMITTED",
                                created_at=_utc_now_z(),
                            )
                        )
                        final_status = "FILE_COMMITTED"
                    if final_status == "FILE_COMMITTED" and auto_commit_file_tx:
                        self._append_journal_record_unlocked(
                            TxJournalRecord(
                                tx_id=prior.tx_id,
                                idempotency_key=prior.idempotency_key,
                                operation=prior.operation,
                                target_relpath=relpath,
                                tmp_relpath=None,
                                expected_sha256=expected_sha,
                                event_id=None,
                                status="COMMITTED",
                                created_at=_utc_now_z(),
                            )
                        )
                        final_status = "COMMITTED"
                    return WriteResult(
                        path=resolved,
                        relpath=relpath,
                        sha256=expected_sha,
                        size_bytes=len(payload),
                        tx_id=prior.tx_id,
                        idempotent_replay=True,
                        file_sync=None,
                        dir_sync=dir_sync,
                        journal_status=final_status,
                    )
                if prior.status == "PENDING":
                    # Prior attempt crashed before os.replace; clean .tmp and abort stale tx.
                    if prior_tmp_rel is not None:
                        self._safe_unlink_tmp_unlocked(self._vault_root / prior_tmp_rel)
                    self._append_journal_record_unlocked(
                        TxJournalRecord(
                            tx_id=prior.tx_id,
                            idempotency_key=prior.idempotency_key,
                            operation=prior.operation,
                            target_relpath=relpath,
                            tmp_relpath=None,
                            expected_sha256=expected_sha,
                            event_id=None,
                            status="ABORTED",
                            created_at=_utc_now_z(),
                        )
                    )
                    prior = None

            if immutable and resolved.exists():
                existing_sha = compute_sha256_file(resolved)
                if existing_sha != expected_sha:
                    raise ImmutableNodeOverwriteError(
                        f"Refusing to overwrite immutable authoritative file with different content: {relpath}"
                    )
                return WriteResult(
                    path=resolved,
                    relpath=relpath,
                    sha256=existing_sha,
                    size_bytes=len(payload),
                    tx_id=prior.tx_id if prior is not None else generate_ulid(),
                    idempotent_replay=True,
                    file_sync=None,
                    dir_sync=None,
                    journal_status=prior.status if prior is not None else "COMMITTED",
                )

            self._ensure_dir_safe(resolved.parent)
            tx_id = generate_ulid()
            tmp_name = f".{resolved.name}.{tx_id}.{os.getpid()}.tmp"
            tmp_path = resolved.parent / tmp_name
            tmp_relpath = tmp_path.relative_to(self._vault_root).as_posix()

            # Step 1: Write PENDING journal entry & sync.
            pending_rec = TxJournalRecord(
                tx_id=tx_id,
                idempotency_key=idempotency_key,
                operation=operation,
                target_relpath=relpath,
                tmp_relpath=tmp_relpath,
                expected_sha256=expected_sha,
                event_id=None,
                status="PENDING",
                created_at=_utc_now_z(),
            )
            self._append_journal_record_unlocked(pending_rec)
            if fault_hook is not None:
                fault_hook("after_pending_journal")

            # Step 2: Create .tmp in same directory with O_EXCL | O_NOFOLLOW, write, verify & sync.
            fd: int | None = None
            try:
                fd = os.open(
                    str(tmp_path),
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW,
                    mode,
                )
                os.fchmod(fd, mode)
                if len(payload) > 1 and fault_hook is not None:
                    mid = len(payload) // 2
                    _write_all(fd, payload[:mid])
                    fault_hook("during_tmp_write")
                    _write_all(fd, payload[mid:])
                else:
                    _write_all(fd, payload)
                    if fault_hook is not None:
                        fault_hook("during_tmp_write")

                if fault_hook is not None:
                    fault_hook("before_tmp_sync")
                file_sync = sync_fd(fd, prefer_fullfsync=self._prefer_fullfsync, stage="tmp_file_sync")
                os.close(fd)
                fd = None

                # Verify written temp file size and SHA-256 before atomic replace.
                st = os.lstat(tmp_path)
                if st.st_size != len(payload) or compute_sha256_file(tmp_path) != expected_sha:
                    raise VaultFileCorruptError(
                        f"Temp file integrity check failed before os.replace: {tmp_relpath}"
                    )

                if fault_hook is not None:
                    fault_hook("before_replace")
            except FaultInjectionError:
                if fd is not None:
                    os.close(fd)
                # Leave .tmp on disk to realistically simulate crash/SIGKILL for recovery tests.
                raise
            except Exception:
                if fd is not None:
                    os.close(fd)
                try:
                    if tmp_path.exists() and not tmp_path.is_symlink():
                        tmp_path.unlink()
                except OSError:
                    pass
                raise

            # Step 3: Atomic replace.
            os.replace(tmp_path, resolved)
            if fault_hook is not None:
                fault_hook("after_replace_before_dir_sync")

            # Step 4: Parent directory fsync.
            try:
                dir_sync = sync_dir(resolved.parent, prefer_fullfsync=self._prefer_fullfsync)
            except DurabilitySyncError as exc:
                raise DurabilitySyncError(
                    str(exc), stage="parent_dir_sync", replaced=True
                ) from exc

            if fault_hook is not None:
                fault_hook("after_dir_sync_before_file_committed")

            # Step 5: Record FILE_COMMITTED.
            file_committed_rec = TxJournalRecord(
                tx_id=tx_id,
                idempotency_key=idempotency_key,
                operation=operation,
                target_relpath=relpath,
                tmp_relpath=None,
                expected_sha256=expected_sha,
                event_id=None,
                status="FILE_COMMITTED",
                created_at=_utc_now_z(),
            )
            self._append_journal_record_unlocked(file_committed_rec)
            final_status = "FILE_COMMITTED"

            if fault_hook is not None:
                fault_hook("after_file_committed_before_committed")

            # Step 7 (file-layer only): Record COMMITTED when no downstream SQLite step pending.
            if auto_commit_file_tx:
                committed_rec = TxJournalRecord(
                    tx_id=tx_id,
                    idempotency_key=idempotency_key,
                    operation=operation,
                    target_relpath=relpath,
                    tmp_relpath=None,
                    expected_sha256=expected_sha,
                    event_id=None,
                    status="COMMITTED",
                    created_at=_utc_now_z(),
                )
                self._append_journal_record_unlocked(committed_rec)
                final_status = "COMMITTED"

            return WriteResult(
                path=resolved,
                relpath=relpath,
                sha256=expected_sha,
                size_bytes=len(payload),
                tx_id=tx_id,
                idempotent_replay=False,
                file_sync=file_sync,
                dir_sync=dir_sync,
                journal_status=final_status,
            )

    # --- Authoritative MemoryNode & CapsuleMetadata I/O ---

    def write_node(
        self,
        node: MemoryNode,
        *,
        idempotency_key: str | None = None,
        auto_commit_file_tx: bool = True,
        fault_hook: FaultHook | None = None,
    ) -> WriteResult:
        """Persist an immutable non-secret ``MemoryNode`` as canonical YAML+Markdown."""
        payload = serialize_node_markdown(node)
        target = self.node_path(node)
        return self.atomic_write_bytes(
            target,
            payload,
            mode=0o644,
            idempotency_key=idempotency_key,
            operation="write_node",
            immutable=True,
            auto_commit_file_tx=auto_commit_file_tx,
            fault_hook=fault_hook,
        )

    def read_node(self, path_or_relpath: Path | str) -> MemoryNode:
        """Read and validate an authoritative non-secret ``MemoryNode`` file."""
        resolved = self._validate_path_strict(path_or_relpath)
        raw = _read_file_bytes_nofollow(resolved)
        return parse_node_markdown(raw)

    def write_capsule_metadata(
        self,
        meta: CapsuleMetadata,
        *,
        idempotency_key: str | None = None,
        auto_commit_file_tx: bool = True,
        fault_hook: FaultHook | None = None,
    ) -> WriteResult:
        """Atomically create or update ``capsules/<capsule_id>/capsule.yaml``."""
        payload = serialize_capsule_yaml(meta)
        target = self.capsule_metadata_path(meta.capsule_id)
        return self.atomic_write_bytes(
            target,
            payload,
            mode=0o644,
            idempotency_key=idempotency_key,
            operation="write_capsule",
            immutable=False,
            auto_commit_file_tx=auto_commit_file_tx,
            fault_hook=fault_hook,
        )

    def read_capsule_metadata(self, capsule_id: str) -> CapsuleMetadata:
        """Read and validate ``capsules/<capsule_id>/capsule.yaml``."""
        target = self.capsule_metadata_path(capsule_id)
        raw = _read_file_bytes_nofollow(target)
        return parse_capsule_yaml(raw)

    # --- Append-only authoritative audit JSONL I/O ---

    def _scan_jsonl_lines_unlocked(self, path: Path) -> list[tuple[bytes, dict[str, Any]]]:
        if not path.exists():
            return []
        self._validate_path_strict(path)
        raw = _read_file_bytes_nofollow(path)
        if not raw:
            return []
        if not raw.endswith(b"\n"):
            raise VaultFileCorruptError(
                f"Authoritative JSONL has truncated non-newline-terminated tail: {path}"
            )
        parsed_lines: list[tuple[bytes, dict[str, Any]]] = []
        for idx, line_bytes in enumerate(raw.splitlines(keepends=True), start=1):
            try:
                obj = json.loads(line_bytes.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise VaultFileCorruptError(
                    f"Corrupted JSONL line {idx} in {path.name}: {exc}"
                ) from exc
            if not isinstance(obj, dict):
                raise VaultFileCorruptError(
                    f"JSONL line {idx} in {path.name} is not a JSON object"
                )
            parsed_lines.append((line_bytes, obj))
        return parsed_lines

    def _append_event_jsonl(
        self,
        *,
        target_path: Path,
        operation: str,
        event_id: str,
        line_bytes: bytes,
        idempotency_key: str | None,
        auto_commit_file_tx: bool,
        fault_hook: FaultHook | None,
    ) -> WriteResult:
        resolved = self._validate_path_strict(target_path)
        relpath = resolved.relative_to(self._vault_root).as_posix()
        line_sha = compute_sha256_bytes(line_bytes)

        with self.vault_lock():
            # Repair any torn trailing WAL fragment while holding vault.lock before appending.
            records, _ = self._read_tx_journal_unlocked(repair_truncated_tail=True)
            prior, _ = self._find_idempotent_record_unlocked(
                records,
                idempotency_key=idempotency_key,
                target_relpath=relpath,
                expected_sha256=line_sha,
                event_id=event_id,
            )

            existing_lines = self._scan_jsonl_lines_unlocked(resolved)
            for existing_bytes, existing_obj in existing_lines:
                if existing_obj.get("event_id") == event_id:
                    if compute_sha256_bytes(existing_bytes) != line_sha:
                        raise IdempotencyConflictError(
                            f"event_id {event_id!r} already exists in {relpath} with different content"
                        )
                    dir_sync_replay: SyncResult | None = None
                    if prior is not None:
                        final_status = prior.status
                        if prior.status == "PENDING":
                            dir_sync_replay = sync_dir(
                                resolved.parent, prefer_fullfsync=self._prefer_fullfsync
                            )
                            self._append_journal_record_unlocked(
                                TxJournalRecord(
                                    tx_id=prior.tx_id,
                                    idempotency_key=prior.idempotency_key,
                                    operation=prior.operation,
                                    target_relpath=relpath,
                                    tmp_relpath=None,
                                    expected_sha256=line_sha,
                                    event_id=event_id,
                                    status="FILE_COMMITTED",
                                    created_at=_utc_now_z(),
                                )
                            )
                            final_status = "FILE_COMMITTED"
                        if final_status == "FILE_COMMITTED" and auto_commit_file_tx:
                            self._append_journal_record_unlocked(
                                TxJournalRecord(
                                    tx_id=prior.tx_id,
                                    idempotency_key=prior.idempotency_key,
                                    operation=prior.operation,
                                    target_relpath=relpath,
                                    tmp_relpath=None,
                                    expected_sha256=line_sha,
                                    event_id=event_id,
                                    status="COMMITTED",
                                    created_at=_utc_now_z(),
                                )
                            )
                            final_status = "COMMITTED"
                        replay_tx_id = prior.tx_id
                    else:
                        replay_tx_id = generate_ulid()
                        final_status = "COMMITTED"
                    return WriteResult(
                        path=resolved,
                        relpath=relpath,
                        sha256=line_sha,
                        size_bytes=len(line_bytes),
                        tx_id=replay_tx_id,
                        idempotent_replay=True,
                        file_sync=None,
                        dir_sync=dir_sync_replay,
                        journal_status=final_status,
                    )

            if prior is not None and prior.status == "PENDING":
                self._append_journal_record_unlocked(
                    TxJournalRecord(
                        tx_id=prior.tx_id,
                        idempotency_key=prior.idempotency_key,
                        operation=prior.operation,
                        target_relpath=relpath,
                        tmp_relpath=None,
                        expected_sha256=line_sha,
                        event_id=event_id,
                        status="ABORTED",
                        created_at=_utc_now_z(),
                    )
                )

            self._ensure_dir_safe(resolved.parent)
            tx_id = generate_ulid()
            pending_rec = TxJournalRecord(
                tx_id=tx_id,
                idempotency_key=idempotency_key,
                operation=operation,
                target_relpath=relpath,
                tmp_relpath=None,
                expected_sha256=line_sha,
                event_id=event_id,
                status="PENDING",
                created_at=_utc_now_z(),
            )
            self._append_journal_record_unlocked(pending_rec)
            if fault_hook is not None:
                fault_hook("after_pending_journal")

            created = not resolved.exists()
            try:
                fd = os.open(
                    str(resolved),
                    os.O_WRONLY | os.O_CREAT | os.O_APPEND | _O_NOFOLLOW,
                    0o644,
                )
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    raise VaultSymlinkError(f"refusing symlink JSONL target: {resolved}") from exc
                raise

            try:
                _write_all(fd, line_bytes)
                file_sync = sync_fd(
                    fd, prefer_fullfsync=self._prefer_fullfsync, stage="jsonl_append_sync"
                )
            finally:
                os.close(fd)

            dir_sync: SyncResult | None = None
            if created:
                dir_sync = sync_dir(resolved.parent, prefer_fullfsync=self._prefer_fullfsync)

            if fault_hook is not None:
                fault_hook("after_jsonl_append_before_file_committed")

            file_committed_rec = TxJournalRecord(
                tx_id=tx_id,
                idempotency_key=idempotency_key,
                operation=operation,
                target_relpath=relpath,
                tmp_relpath=None,
                expected_sha256=line_sha,
                event_id=event_id,
                status="FILE_COMMITTED",
                created_at=_utc_now_z(),
            )
            self._append_journal_record_unlocked(file_committed_rec)
            final_status = "FILE_COMMITTED"

            if fault_hook is not None:
                fault_hook("after_file_committed_before_committed")

            if auto_commit_file_tx:
                committed_rec = TxJournalRecord(
                    tx_id=tx_id,
                    idempotency_key=idempotency_key,
                    operation=operation,
                    target_relpath=relpath,
                    tmp_relpath=None,
                    expected_sha256=line_sha,
                    event_id=event_id,
                    status="COMMITTED",
                    created_at=_utc_now_z(),
                )
                self._append_journal_record_unlocked(committed_rec)
                final_status = "COMMITTED"

            return WriteResult(
                path=resolved,
                relpath=relpath,
                sha256=line_sha,
                size_bytes=len(line_bytes),
                tx_id=tx_id,
                idempotent_replay=False,
                file_sync=file_sync,
                dir_sync=dir_sync,
                journal_status=final_status,
            )

    def append_state_event(
        self,
        event: StateEvent,
        *,
        idempotency_key: str | None = None,
        auto_commit_file_tx: bool = True,
        fault_hook: FaultHook | None = None,
    ) -> WriteResult:
        """Append a validated ``StateEvent`` line durably to ``audit/state_events.jsonl``."""
        line_bytes = (event.model_dump_json() + "\n").encode("utf-8")
        return self._append_event_jsonl(
            target_path=self._config.state_events_path,
            operation="append_state_event",
            event_id=event.event_id,
            line_bytes=line_bytes,
            idempotency_key=idempotency_key,
            auto_commit_file_tx=auto_commit_file_tx,
            fault_hook=fault_hook,
        )

    def read_state_events_with_tail(self) -> tuple[list[StateEvent], str | None, str | None]:
        """Read all ``StateEvent`` records alongside ``(last_event_id, last_line_sha256)``."""
        rows = self._scan_jsonl_lines_unlocked(self._config.state_events_path)
        events: list[StateEvent] = []
        last_hash: str | None = None
        for idx, (line_bytes, obj) in enumerate(rows, start=1):
            try:
                ev = StateEvent.model_validate(obj)
            except ValidationError as exc:
                raise VaultFileCorruptError(
                    f"Invalid StateEvent at line {idx} of state_events.jsonl: {exc}"
                ) from exc
            events.append(ev)
            last_hash = compute_sha256_bytes(line_bytes)
        last_id = events[-1].event_id if events else None
        return events, last_id, last_hash

    def read_state_events(self) -> list[StateEvent]:
        """Read all validated ``StateEvent`` records from ``audit/state_events.jsonl``."""
        events, _last_id, _last_hash = self.read_state_events_with_tail()
        return events

    def append_feedback_event(
        self,
        event: FeedbackEvent,
        *,
        idempotency_key: str | None = None,
        auto_commit_file_tx: bool = True,
        fault_hook: FaultHook | None = None,
    ) -> WriteResult:
        """Append a validated ``FeedbackEvent`` line durably to ``audit/feedback.jsonl``."""
        line_bytes = (event.model_dump_json() + "\n").encode("utf-8")
        return self._append_event_jsonl(
            target_path=self._config.feedback_log_path,
            operation="append_feedback_event",
            event_id=event.event_id,
            line_bytes=line_bytes,
            idempotency_key=idempotency_key,
            auto_commit_file_tx=auto_commit_file_tx,
            fault_hook=fault_hook,
        )

    def read_feedback_events(self) -> list[FeedbackEvent]:
        """Read all validated ``FeedbackEvent`` records from ``audit/feedback.jsonl``."""
        rows = self._scan_jsonl_lines_unlocked(self._config.feedback_log_path)
        events: list[FeedbackEvent] = []
        for idx, (_line_bytes, obj) in enumerate(rows, start=1):
            try:
                events.append(FeedbackEvent.model_validate(obj))
            except ValidationError as exc:
                raise VaultFileCorruptError(
                    f"Invalid FeedbackEvent at line {idx} of feedback.jsonl: {exc}"
                ) from exc
        return events

    # --- File-Layer Idempotent Crash Recovery ---

    @staticmethod
    def _is_managed_tmp_name(filename: str) -> bool:
        """Strictly match managed temp filenames ``.<target>.<tx_id>.<pid>.tmp``."""
        return filename.startswith(".") and filename.endswith(".tmp") and len(filename) > 5

    def _safe_unlink_tmp_unlocked(self, tmp_path: Path) -> bool:
        try:
            validated = self._validate_path_strict(tmp_path)
        except (VaultFileError, Exception):
            return False
        if not self._is_managed_tmp_name(validated.name):
            return False
        if not validated.exists() or validated.is_symlink() or not validated.is_file():
            return False
        validated.unlink()
        sync_dir(validated.parent, prefer_fullfsync=self._prefer_fullfsync)
        return True

    def recover_pending_writes(
        self,
        *,
        complete_file_only_tx: bool = True,
    ) -> RecoveryReport:
        """Scan ``.synapse/tx_journal.jsonl`` and idempotently recover unfinished file transactions.

        - Truncates any incomplete trailing WAL fragment in ``tx_journal.jsonl`` so
          subsequent writes remain well-formed JSONL.
        - Rolls forward transactions whose target file / JSONL event already matches
          ``expected_sha256`` (re-running parent dir ``fsync`` before advancing journal).
        - Safely aborts ``PENDING`` transactions whose target was never replaced and
          cleans up associated or orphaned ``.*.tmp`` files.
        - Explicitly does NOT touch SQLite (SQLite reconciliation belongs to Phase 2).
        """
        rolled_forward: list[str] = []
        aborted: list[str] = []
        cleaned_tmps: list[str] = []
        errors: list[str] = []

        with self.vault_lock():
            records, truncated_tail = self._read_tx_journal_unlocked(repair_truncated_tail=True)

            # Group transaction history preserving order.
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

            for tx_id in tx_order:
                latest = tx_latest[tx_id]
                if latest.status in ("COMMITTED", "ABORTED"):
                    continue

                try:
                    target = self._validate_path_strict(latest.target_relpath)
                except Exception as exc:
                    errors.append(f"tx {tx_id}: unsafe target {latest.target_relpath!r}: {exc}")
                    continue

                tmp_rel = latest.tmp_relpath or tx_first_tmp.get(tx_id)

                if latest.operation in ("append_state_event", "append_feedback_event"):
                    found_matching = False
                    try:
                        rows = self._scan_jsonl_lines_unlocked(target)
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
                        continue

                    if found_matching:
                        advanced = False
                        if latest.status == "PENDING":
                            if target.exists():
                                sync_dir(target.parent, prefer_fullfsync=self._prefer_fullfsync)
                            self._append_journal_record_unlocked(
                                TxJournalRecord(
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
                            )
                            advanced = True
                        if complete_file_only_tx:
                            self._append_journal_record_unlocked(
                                TxJournalRecord(
                                    tx_id=tx_id,
                                    idempotency_key=latest.idempotency_key,
                                    operation=latest.operation,
                                    target_relpath=latest.target_relpath,
                                    tmp_relpath=None,
                                    expected_sha256=latest.expected_sha256,
                                    event_id=latest.event_id,
                                    status="COMMITTED",
                                    created_at=_utc_now_z(),
                                )
                            )
                            advanced = True
                        if advanced:
                            rolled_forward.append(tx_id)
                    else:
                        if latest.status == "FILE_COMMITTED":
                            errors.append(
                                f"tx {tx_id}: FILE_COMMITTED event {latest.event_id!r} missing from {latest.target_relpath}"
                            )
                        else:
                            self._append_journal_record_unlocked(
                                TxJournalRecord(
                                    tx_id=tx_id,
                                    idempotency_key=latest.idempotency_key,
                                    operation=latest.operation,
                                    target_relpath=latest.target_relpath,
                                    tmp_relpath=None,
                                    expected_sha256=latest.expected_sha256,
                                    event_id=latest.event_id,
                                    status="ABORTED",
                                    created_at=_utc_now_z(),
                                )
                            )
                            aborted.append(tx_id)
                    continue

                # File-write operations (write_node / write_capsule / write_file)
                target_matches = (
                    target.exists()
                    and not target.is_symlink()
                    and compute_sha256_file(target) == latest.expected_sha256
                )
                if tmp_rel is not None:
                    tmp_abs = self._vault_root / tmp_rel
                    if not self._is_managed_tmp_name(tmp_abs.name):
                        errors.append(
                            f"tx {tx_id}: refused to unlink non-tmp path {tmp_rel!r}"
                        )
                    elif self._safe_unlink_tmp_unlocked(tmp_abs):
                        cleaned_tmps.append(tmp_rel)

                if target_matches:
                    advanced = False
                    if latest.status == "PENDING":
                        sync_dir(target.parent, prefer_fullfsync=self._prefer_fullfsync)
                        self._append_journal_record_unlocked(
                            TxJournalRecord(
                                tx_id=tx_id,
                                idempotency_key=latest.idempotency_key,
                                operation=latest.operation,
                                target_relpath=latest.target_relpath,
                                tmp_relpath=None,
                                expected_sha256=latest.expected_sha256,
                                event_id=None,
                                status="FILE_COMMITTED",
                                created_at=_utc_now_z(),
                            )
                        )
                        advanced = True
                    if complete_file_only_tx:
                        self._append_journal_record_unlocked(
                            TxJournalRecord(
                                tx_id=tx_id,
                                idempotency_key=latest.idempotency_key,
                                operation=latest.operation,
                                target_relpath=latest.target_relpath,
                                tmp_relpath=None,
                                expected_sha256=latest.expected_sha256,
                                event_id=None,
                                status="COMMITTED",
                                created_at=_utc_now_z(),
                            )
                        )
                        advanced = True
                    if advanced:
                        rolled_forward.append(tx_id)
                else:
                    if latest.status == "FILE_COMMITTED":
                        errors.append(
                            f"tx {tx_id}: FILE_COMMITTED target missing or SHA-256 mismatch: {latest.target_relpath}"
                        )
                    else:
                        self._append_journal_record_unlocked(
                            TxJournalRecord(
                                tx_id=tx_id,
                                idempotency_key=latest.idempotency_key,
                                operation=latest.operation,
                                target_relpath=latest.target_relpath,
                                tmp_relpath=None,
                                expected_sha256=latest.expected_sha256,
                                event_id=None,
                                status="ABORTED",
                                created_at=_utc_now_z(),
                            )
                        )
                        aborted.append(tx_id)

            # Sweep unmanaged orphaned .*.tmp files strictly inside authoritative dirs (never frozen_capsules/).
            for dirname in AUTHORITATIVE_VAULT_DIRS:
                base = self._vault_root / dirname
                if not base.exists() or base.is_symlink() or not base.is_dir():
                    continue
                for candidate in sorted(base.rglob(".*.tmp")):
                    if candidate.is_symlink() or not candidate.is_file():
                        continue
                    rel = candidate.relative_to(self._vault_root).as_posix()
                    if self._safe_unlink_tmp_unlocked(candidate):
                        cleaned_tmps.append(rel)

        return RecoveryReport(
            scanned_txs=len(tx_order),
            rolled_forward_txs=tuple(rolled_forward),
            aborted_txs=tuple(aborted),
            cleaned_tmp_files=tuple(cleaned_tmps),
            truncated_journal_tail=truncated_tail,
            errors=tuple(errors),
        )


__all__ = [
    "DurabilitySyncError",
    "FaultInjectionError",
    "IdempotencyConflictError",
    "ImmutableNodeOverwriteError",
    "RecoveryReport",
    "SyncResult",
    "TxJournalRecord",
    "VaultFileCorruptError",
    "VaultFileError",
    "VaultFileLock",
    "VaultFileStore",
    "VaultLockTimeoutError",
    "VaultSymlinkError",
    "WriteResult",
    "compute_sha256_bytes",
    "compute_sha256_file",
    "parse_capsule_yaml",
    "parse_node_markdown",
    "serialize_capsule_yaml",
    "serialize_node_markdown",
    "sync_dir",
    "sync_fd",
]
