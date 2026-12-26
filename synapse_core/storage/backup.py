"""Authoritative Vault snapshot backup & lossless restore engine (Phase 2 / Task 2.5).

Implements ``docs/ARCHITECTURE_v2.1.md`` (§1.3, §4.2, §5.1) and
``DEVELOPMENT_ROADMAP.md`` Task 2.5:
- Packages ONLY authoritative Vault data into a deterministic ``tar.gz`` archive
  with a SHA-256 ``backup_manifest.json`` (strictly excludes disposable ``.synapse/``,
  ``backups/``, legacy ``frozen_capsules/``, dotfiles, and ``*.tmp``).
- Acquires ``vault.lock`` during snapshot creation for point-in-time consistency.
- Restores into a verified clean target directory via ``VaultPathGuard``, validates
  100% of archive members and restored file SHA-256 hashes, invokes the reserved
  post-restore ``active_dek_id`` rotation hook (for Task 3.4 ``crypto.py``), rebuilds
  ``.synapse/index.db`` via ``rebuild_index()``, and optionally verifies zero errors
  via ``Memory Doctor``.
"""

from __future__ import annotations

import io
import json
import os
import secrets
import tarfile
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any

from synapse_core.config import (
    DEFAULT_CODE_ROOT,
    LEGACY_FROZEN_DIR_NAME,
    SynapseConfig,
    VaultPathGuard,
)
from synapse_core.doctor.health_check import run_health_check
from synapse_core.doctor.rebuilder import rebuild_index
from synapse_core.kernel.models import CURRENT_SCHEMA_VERSION
from synapse_core.storage.vault_files import (
    VaultFileStore,
    compute_sha256_bytes,
    compute_sha256_file,
    sync_dir,
    sync_fd,
)

BACKUP_FORMAT_VERSION = "1.0.0"
MANIFEST_MEMBER_NAME = "backup_manifest.json"
_EXCLUDED_TOP_DIRS = frozenset({".synapse", "backups", LEGACY_FROZEN_DIR_NAME})

PostRestoreDekHook = Callable[[SynapseConfig], str | None]


class BackupError(RuntimeError):
    """Base error for Vault snapshot backup and restore failures."""


class BackupIntegrityError(BackupError):
    """Raised when a backup archive fails manifest, path-safety, or SHA-256 checks."""


@dataclass(frozen=True, slots=True)
class BackupFileEntry:
    relpath: str
    sha256: str
    size_bytes: int

    def to_dict(self) -> dict[str, Any]:
        return {"relpath": self.relpath, "sha256": self.sha256, "size_bytes": self.size_bytes}


@dataclass(frozen=True, slots=True)
class BackupSnapshotReport:
    archive_path: Path
    archive_sha256: str
    file_count: int
    total_bytes: int
    created_at: str
    elapsed_ms: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "archive_path": str(self.archive_path),
            "archive_sha256": self.archive_sha256,
            "file_count": self.file_count,
            "total_bytes": self.total_bytes,
            "created_at": self.created_at,
            "elapsed_ms": round(self.elapsed_ms, 3),
        }


@dataclass(frozen=True, slots=True)
class BackupVerifyReport:
    archive_path: Path
    archive_sha256: str
    schema_version: str
    file_count: int
    verified: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "archive_path": str(self.archive_path),
            "archive_sha256": self.archive_sha256,
            "schema_version": self.schema_version,
            "file_count": self.file_count,
            "verified": self.verified,
        }


@dataclass(frozen=True, slots=True)
class RestoreReport:
    archive_path: Path
    target_vault_root: Path
    files_restored: int
    rebuilt_nodes: int
    rebuilt_edges: int
    dek_rotation_triggered: bool
    dek_rotation_status: str
    new_active_dek_id: str | None
    doctor_healthy: bool | None
    doctor_error_count: int | None
    doctor_warning_count: int | None
    elapsed_ms: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "archive_path": str(self.archive_path),
            "target_vault_root": str(self.target_vault_root),
            "files_restored": self.files_restored,
            "rebuilt_nodes": self.rebuilt_nodes,
            "rebuilt_edges": self.rebuilt_edges,
            "dek_rotation_triggered": self.dek_rotation_triggered,
            "dek_rotation_status": self.dek_rotation_status,
            "new_active_dek_id": self.new_active_dek_id,
            "doctor_healthy": self.doctor_healthy,
            "doctor_error_count": self.doctor_error_count,
            "doctor_warning_count": self.doctor_warning_count,
            "elapsed_ms": round(self.elapsed_ms, 3),
        }


def _utc_now_z() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _validate_archive_relpath(raw_name: str) -> str:
    """Validate that a tar member path is strictly relative, clean, and allowed."""
    if not raw_name or raw_name.startswith("/") or "\\" in raw_name:
        raise BackupIntegrityError(f"Unsafe archive member path: {raw_name!r}")
    pure = PurePosixPath(raw_name)
    parts = pure.parts
    if not parts or any(p in ("", ".", "..") or p.startswith(".") for p in parts):
        raise BackupIntegrityError(f"Unsafe or hidden archive member path: {raw_name!r}")
    if parts[0].lower() in _EXCLUDED_TOP_DIRS:
        raise BackupIntegrityError(f"Forbidden derived/legacy member in archive: {raw_name!r}")
    if pure.as_posix() != raw_name:
        raise BackupIntegrityError(f"Non-canonical archive member path: {raw_name!r}")
    return raw_name


def _collect_authoritative_files(vault_root: Path) -> list[tuple[str, Path]]:
    """Collect sorted authoritative files inside ``vault_root`` without following symlinks."""
    collected: list[tuple[str, Path]] = []
    stack: list[Path] = [vault_root]
    while stack:
        cur = stack.pop()
        for entry in sorted(cur.iterdir(), key=lambda p: p.name):
            name = entry.name
            if name.startswith(".") or name.endswith(".tmp"):
                continue
            if cur == vault_root and name.lower() in _EXCLUDED_TOP_DIRS:
                continue
            if entry.is_symlink():
                rel = entry.relative_to(vault_root).as_posix()
                raise BackupError(f"Refusing symlink inside authoritative vault: {rel}")
            if entry.is_dir():
                stack.append(entry)
            elif entry.is_file():
                collected.append((entry.relative_to(vault_root).as_posix(), entry))
    return sorted(collected, key=lambda item: item[0])


def _read_and_verify_archive_members(
    archive_path: Path,
) -> tuple[dict[str, Any], dict[str, bytes]]:
    """Open ``tar.gz``, validate safety & manifest, and return ``(manifest, member_bytes)``."""
    if archive_path.is_symlink() or not archive_path.exists() or not archive_path.is_file():
        raise BackupIntegrityError(f"Backup archive not found or unsafe: {archive_path}")

    try:
        tf_ctx = tarfile.open(archive_path, "r:gz")
    except (tarfile.TarError, OSError) as exc:
        raise BackupIntegrityError(f"Unable to open tar.gz archive: {exc}") from exc

    member_bytes: dict[str, bytes] = {}
    manifest_raw: bytes | None = None
    with tf_ctx as tf:
        for member in tf.getmembers():
            if member.issym() or member.islnk() or not member.isfile():
                raise BackupIntegrityError(f"Refusing non-regular archive member: {member.name!r}")
            extracted = tf.extractfile(member)
            if extracted is None:
                raise BackupIntegrityError(f"Unreadable archive member: {member.name!r}")
            data = extracted.read()
            if member.name == MANIFEST_MEMBER_NAME:
                if manifest_raw is not None:
                    raise BackupIntegrityError("Duplicate backup_manifest.json in archive")
                manifest_raw = data
                continue
            rel = _validate_archive_relpath(member.name)
            if rel in member_bytes:
                raise BackupIntegrityError(f"Duplicate archive member: {rel!r}")
            member_bytes[rel] = data

    if manifest_raw is None:
        raise BackupIntegrityError("Archive is missing backup_manifest.json")
    try:
        manifest = json.loads(manifest_raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise BackupIntegrityError(f"Malformed backup_manifest.json: {exc}") from exc
    if not isinstance(manifest, dict) or not isinstance(manifest.get("files"), list):
        raise BackupIntegrityError("Invalid backup_manifest.json structure")

    expected_entries: dict[str, tuple[str, int]] = {}
    for item in manifest["files"]:
        if not isinstance(item, dict):
            raise BackupIntegrityError("Invalid manifest file entry")
        rel = _validate_archive_relpath(str(item.get("relpath", "")))
        sha = str(item.get("sha256", ""))
        raw_size = item.get("size_bytes", -1)
        if isinstance(raw_size, bool):
            raise BackupIntegrityError(f"Invalid manifest size_bytes for {rel!r}")
        try:
            size = int(raw_size)
        except (TypeError, ValueError) as exc:
            raise BackupIntegrityError(f"Invalid manifest size_bytes for {rel!r}") from exc
        if len(sha) != 64 or size < 0:
            raise BackupIntegrityError(f"Invalid manifest hash/size for {rel!r}")
        expected_entries[rel] = (sha, size)

    if set(expected_entries.keys()) != set(member_bytes.keys()):
        raise BackupIntegrityError("Archive member set does not match backup_manifest.json")

    for rel, (exp_sha, exp_size) in expected_entries.items():
        raw = member_bytes[rel]
        if len(raw) != exp_size or compute_sha256_bytes(raw) != exp_sha:
            raise BackupIntegrityError(f"Integrity mismatch for archive member {rel!r}")

    return manifest, member_bytes


def create_vault_snapshot(
    config: SynapseConfig,
    output_path: Path | None = None,
    *,
    lock_timeout_sec: float = 10.0,
) -> BackupSnapshotReport:
    """Create an atomic authoritative-only ``tar.gz`` snapshot (excludes ``.synapse/``)."""
    t0 = time.perf_counter()
    vault_root = config.vault_root
    if vault_root.is_symlink() or not vault_root.exists() or not vault_root.is_dir():
        raise BackupError(f"Vault directory is missing or unsafe: {vault_root}")

    created_at = _utc_now_z()
    if output_path is None:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S_%fZ")
        target_archive = config.backups_dir / f"synapse_backup_{stamp}.tar.gz"
    else:
        raw_out = Path(output_path).expanduser()
        if raw_out.is_symlink():
            raise BackupError(f"Refusing symlink backup output path: {raw_out}")
        target_archive = raw_out.resolve(strict=False)
        legacy_frozen = (vault_root / LEGACY_FROZEN_DIR_NAME).resolve(strict=False)
        if target_archive == legacy_frozen or target_archive.is_relative_to(legacy_frozen):
            raise BackupError("Refusing backup output inside legacy frozen_capsules/")

    target_archive.parent.mkdir(parents=True, exist_ok=True)
    file_store = VaultFileStore(config, lock_timeout_sec=lock_timeout_sec)

    with file_store.vault_lock():
        files = _collect_authoritative_files(vault_root)
        entries: list[BackupFileEntry] = []
        payloads: list[tuple[str, bytes]] = []
        total_bytes = 0
        for rel, full_path in files:
            raw = full_path.read_bytes()
            total_bytes += len(raw)
            entries.append(BackupFileEntry(rel, compute_sha256_bytes(raw), len(raw)))
            payloads.append((rel, raw))

    manifest = {
        "backup_format_version": BACKUP_FORMAT_VERSION,
        "schema_version": CURRENT_SCHEMA_VERSION,
        "created_at": created_at,
        "excluded_dirs": sorted(_EXCLUDED_TOP_DIRS),
        "file_count": len(entries),
        "files": [e.to_dict() for e in entries],
    }
    manifest_bytes = (json.dumps(manifest, ensure_ascii=False, indent=2) + "\n").encode("utf-8")

    tmp_archive = (
        target_archive.parent
        / f".{target_archive.name}.{os.getpid()}.{secrets.token_hex(4)}.tmp"
    )
    try:
        fd = os.open(tmp_archive, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as fh:
            os.fchmod(fh.fileno(), 0o600)
            with tarfile.open(fileobj=fh, mode="w:gz") as tf:
                m_info = tarfile.TarInfo(MANIFEST_MEMBER_NAME)
                m_info.size = len(manifest_bytes)
                m_info.mtime = 0
                tf.addfile(m_info, io.BytesIO(manifest_bytes))
                for rel, raw in payloads:
                    info = tarfile.TarInfo(rel)
                    info.size = len(raw)
                    info.mtime = 0
                    tf.addfile(info, io.BytesIO(raw))
            fh.flush()
            sync_fd(fh.fileno(), stage="backup_archive_write")
        os.replace(tmp_archive, target_archive)
        os.chmod(target_archive, 0o600)
        sync_dir(target_archive.parent)
    except Exception:
        tmp_archive.unlink(missing_ok=True)
        raise

    return BackupSnapshotReport(
        archive_path=target_archive,
        archive_sha256=compute_sha256_file(target_archive),
        file_count=len(entries),
        total_bytes=total_bytes,
        created_at=created_at,
        elapsed_ms=(time.perf_counter() - t0) * 1000.0,
    )


def verify_vault_snapshot(archive_path: Path) -> BackupVerifyReport:
    """Verify archive structure, path safety, and SHA-256 of every packed file."""
    path = Path(archive_path).expanduser()
    manifest, member_bytes = _read_and_verify_archive_members(path)
    return BackupVerifyReport(
        archive_path=path.resolve(strict=False),
        archive_sha256=compute_sha256_file(path),
        schema_version=str(manifest.get("schema_version", CURRENT_SCHEMA_VERSION)),
        file_count=len(member_bytes),
        verified=True,
    )


def restore_vault_snapshot(
    archive_path: Path,
    target_vault_root: Path,
    *,
    code_root: Path = DEFAULT_CODE_ROOT,
    rebuild: bool = True,
    run_doctor: bool = True,
    post_restore_rotate_dek: PostRestoreDekHook | None = None,
) -> RestoreReport:
    """Losslessly restore a verified snapshot into a clean directory and rebuild derived index."""
    t0 = time.perf_counter()
    arch_path = Path(archive_path).expanduser()
    manifest, member_bytes = _read_and_verify_archive_members(arch_path)

    # Validate & initialize clean target directory (refuses symlink & non-empty targets)
    VaultPathGuard.initialize_vault_skeleton(target_vault_root, allow_existing_empty=True)
    restored_cfg = SynapseConfig(vault_root=target_vault_root, code_root=code_root)

    expected_sha = {item["relpath"]: item["sha256"] for item in manifest["files"]}
    for rel, raw in sorted(member_bytes.items()):
        dest = VaultPathGuard.assert_safe_write_path(restored_cfg.vault_root, Path(rel))
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(raw)
        if rel == "vault_keys.json" or rel.startswith("vault_secrets/"):
            os.chmod(dest, 0o600)
        if compute_sha256_file(dest) != expected_sha[rel]:
            raise BackupIntegrityError(f"Post-write SHA-256 verification failed for {rel!r}")

    # Post-restore active_dek_id rotation hook (§4.2 & Task 3.4 integration seam)
    dek_triggered = False
    new_dek_id: str | None = None
    if post_restore_rotate_dek is not None:
        new_dek_id = post_restore_rotate_dek(restored_cfg)
        dek_triggered = True
        dek_status = "rotated"
    elif restored_cfg.vault_keys_path.exists():
        dek_status = "rotation_required_manual"
    else:
        dek_status = "not_applicable"

    rebuilt_nodes = 0
    rebuilt_edges = 0
    if rebuild:
        rb = rebuild_index(restored_cfg)
        rebuilt_nodes = rb.nodes_rebuilt
        rebuilt_edges = rb.edges_rebuilt

    doc_healthy: bool | None = None
    doc_errors: int | None = None
    doc_warnings: int | None = None
    if run_doctor:
        doc = run_health_check(restored_cfg)
        doc_healthy = doc.healthy
        doc_errors = doc.error_count
        doc_warnings = doc.warning_count

    return RestoreReport(
        archive_path=arch_path.resolve(strict=False),
        target_vault_root=restored_cfg.vault_root,
        files_restored=len(member_bytes),
        rebuilt_nodes=rebuilt_nodes,
        rebuilt_edges=rebuilt_edges,
        dek_rotation_triggered=dek_triggered,
        dek_rotation_status=dek_status,
        new_active_dek_id=new_dek_id,
        doctor_healthy=doc_healthy,
        doctor_error_count=doc_errors,
        doctor_warning_count=doc_warnings,
        elapsed_ms=(time.perf_counter() - t0) * 1000.0,
    )


__all__ = [
    "BACKUP_FORMAT_VERSION",
    "BackupError",
    "BackupFileEntry",
    "BackupIntegrityError",
    "BackupSnapshotReport",
    "BackupVerifyReport",
    "MANIFEST_MEMBER_NAME",
    "PostRestoreDekHook",
    "RestoreReport",
    "create_vault_snapshot",
    "restore_vault_snapshot",
    "verify_vault_snapshot",
]
