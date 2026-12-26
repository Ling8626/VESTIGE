"""Disposable SQLite/FTS5 index rebuilder from authoritative Vault files (Task 1.6).

Implements ``docs/ARCHITECTURE_v2.1.md`` (§1.3, §3.2, §5.1) and
``DEVELOPMENT_ROADMAP.md`` Task 1.6:
- Reconstructs ``.synapse/index.db`` deterministically from authoritative files on
  disk (``core_self/**/*.md``, ``capsules/**/*.md``, ``capsules/*/capsule.yaml``,
  ``audit/state_events.jsonl``, ``audit/feedback.jsonl``).
- Physically deletes old ``.synapse/index.db`` (``-wal`` / ``-shm``) or optionally
  the entire disposable ``.synapse/`` directory so schema upgrades (``PRAGMA user_version``)
  never retain stale DDL constraints.
- Strictly read-only with respect to all authoritative Vault files and legacy
  ``frozen_capsules/``.
- Reuses ``StorageRepository`` and ``SqliteDerivedStore`` with zero dynamic hooks.
"""

from __future__ import annotations

import shutil
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from synapse_core.config import SynapseConfig, VaultPathGuard
from synapse_core.kernel.models import EdgeType, MemoryEdge, MemoryNode
from synapse_core.storage.crypto import (
    VAULT_SECRETS_DIR_NAME,
    EnvelopeIntegrityError,
    VaultCryptoSession,
    decrypt_secret_envelope,
    verify_locked_secret_envelope,
)
from synapse_core.storage.repository import StorageRepository
from synapse_core.storage.sqlite_store import SCHEMA_USER_VERSION


class RebuildError(RuntimeError):
    """Raised when ``rebuild-index`` encounters an unsafe or missing Vault path."""


@dataclass(frozen=True, slots=True)
class RebuildReport:
    """Deterministic summary produced by ``rebuild_index``."""

    vault_root: Path
    db_path: Path
    previous_user_version: int
    current_user_version: int
    wiped_derived_dir: bool
    capsules_rebuilt: int
    nodes_rebuilt: int
    edges_rebuilt: int
    events_processed: int
    last_processed_event_id: str | None
    last_processed_event_hash: str | None
    last_applied_event_id: str | None
    last_applied_event_hash: str | None
    quarantined_event_ids: tuple[str, ...]
    quarantined_node_ids: tuple[str, ...]
    duplicate_event_ids: tuple[str, ...]
    elapsed_ms: float
    secret_stubs_rebuilt: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "vault_root": str(self.vault_root),
            "db_path": str(self.db_path),
            "previous_user_version": self.previous_user_version,
            "current_user_version": self.current_user_version,
            "wiped_derived_dir": self.wiped_derived_dir,
            "capsules_rebuilt": self.capsules_rebuilt,
            "nodes_rebuilt": self.nodes_rebuilt,
            "edges_rebuilt": self.edges_rebuilt,
            "secret_stubs_rebuilt": self.secret_stubs_rebuilt,
            "events_processed": self.events_processed,
            "last_processed_event_id": self.last_processed_event_id,
            "last_processed_event_hash": self.last_processed_event_hash,
            "last_applied_event_id": self.last_applied_event_id,
            "last_applied_event_hash": self.last_applied_event_hash,
            "quarantined_event_ids": list(self.quarantined_event_ids),
            "quarantined_node_ids": list(self.quarantined_node_ids),
            "duplicate_event_ids": list(self.duplicate_event_ids),
            "elapsed_ms": round(self.elapsed_ms, 3),
        }


@dataclass(frozen=True, slots=True)
class UnlockedSecretContext:
    """In-memory unlocked secret nodes and semantic edges (never written to regular SQLite)."""

    nodes: dict[str, MemoryNode]
    edges: tuple[MemoryEdge, ...]


def _read_existing_user_version_readonly(db_path: Path) -> int:
    if not db_path.exists() or db_path.is_symlink() or not db_path.is_file():
        return 0
    try:
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
        try:
            row = conn.execute("PRAGMA user_version").fetchone()
            return int(row[0]) if row is not None else 0
        finally:
            conn.close()
    except sqlite3.DatabaseError:
        return 0


def _assert_safe_derived_paths(config: SynapseConfig) -> tuple[Path, Path]:
    """Validate raw (pre-resolution) derived paths to block in-vault symlink redirection attacks."""
    raw_derived = config.derived_dir
    if raw_derived.is_symlink():
        raise RebuildError(f"Refusing symlink derived directory: {raw_derived}")
    if raw_derived.exists() and not raw_derived.is_dir():
        raise RebuildError(f"Derived path is not a directory: {raw_derived}")

    for raw_file in (
        config.index_db_path,
        Path(f"{config.index_db_path}-wal"),
        Path(f"{config.index_db_path}-shm"),
        config.vault_lock_path,
    ):
        if raw_file.is_symlink():
            raise RebuildError(f"Refusing symlink derived file: {raw_file}")

    derived = VaultPathGuard.assert_safe_write_path(config.vault_root, raw_derived)
    db_path = VaultPathGuard.assert_safe_write_path(config.vault_root, config.index_db_path)
    return derived, db_path


def _safe_wipe_derived_contents(derived: Path, lock_path: Path) -> None:
    """Wipe all disposable derived entries inside ``.synapse/`` while preserving the open ``vault.lock`` inode."""
    if derived.is_symlink():
        raise RebuildError(f"Refusing to wipe symlink derived directory: {derived}")
    if not derived.exists():
        return
    if not derived.is_dir():
        raise RebuildError(f"Derived path is not a directory: {derived}")
    for child in list(derived.iterdir()):
        if child == lock_path:
            continue
        if child.is_symlink() or child.is_file():
            child.unlink()
        elif child.is_dir():
            shutil.rmtree(child)
        else:
            child.unlink(missing_ok=True)


def _iter_safe_secret_files(vault_root: Path) -> list[tuple[str, Path]]:
    """List authoritative ``vault_secrets/*.md`` envelopes while refusing any symlink."""
    secrets_dir = vault_root / VAULT_SECRETS_DIR_NAME
    if secrets_dir.is_symlink():
        raise RebuildError(f"Refusing symlink secret directory: {secrets_dir}")
    if not secrets_dir.exists():
        return []
    if not secrets_dir.is_dir():
        raise RebuildError(f"Secret path is not a directory: {secrets_dir}")
    entries: list[tuple[str, Path]] = []
    for entry in sorted(secrets_dir.iterdir(), key=lambda p: p.name):
        if entry.name.startswith(".") or entry.name.endswith(".tmp"):
            continue
        if entry.is_symlink() or not entry.is_file():
            raise RebuildError(f"Refusing symlink or non-file inside vault_secrets/: {entry.name}")
        if entry.name.endswith(".md"):
            entries.append((f"{VAULT_SECRETS_DIR_NAME}/{entry.name}", entry))
    return entries


def rebuild_unlocked_secret_context(
    config: SynapseConfig,
    session: VaultCryptoSession,
) -> UnlockedSecretContext:
    """Decrypt ``vault_secrets/*.md`` into an in-memory graph without touching SQLite tables."""
    vault_root = config.vault_root
    if vault_root.is_symlink() or not vault_root.is_dir():
        raise RebuildError(f"Vault directory is missing or unsafe: {vault_root}")
    nodes: dict[str, MemoryNode] = {}
    edges: list[MemoryEdge] = []
    for relpath, path in _iter_safe_secret_files(vault_root):
        raw = path.read_bytes()
        verify_locked_secret_envelope(raw, relpath)
        node = decrypt_secret_envelope(raw, session)
        nodes[node.id] = node
        for rel in node.relations:
            edges.append(
                MemoryEdge(
                    source_id=node.id,
                    target_id=rel.target_id,
                    edge_type=EdgeType(rel.type.value),
                    weight=rel.weight,
                    derived=False,
                )
            )
        if node.supersedes is not None:
            edges.append(
                MemoryEdge(
                    source_id=node.supersedes,
                    target_id=node.id,
                    edge_type=EdgeType.SUPERSEDED_BY,
                    weight=1.0,
                    derived=True,
                )
            )
    return UnlockedSecretContext(nodes=nodes, edges=tuple(edges))


def rebuild_index(
    config: SynapseConfig,
    *,
    wipe_derived_dir: bool = False,
    lock_timeout_sec: float = 10.0,
) -> RebuildReport:
    """Deterministically rebuild ``.synapse/index.db`` strictly from authoritative Vault files.

    Never writes to or modifies any authoritative Markdown, YAML, JSONL, or legacy
    ``frozen_capsules/`` file. Acquires ``vault.lock`` to serialize against concurrent
    writers, refuses symlink redirection attacks on ``.synapse/`` and database files, and
    physically deletes any existing ``index.db`` (and ``-wal``/``-shm``) before reconstructing
    the schema so DDL upgrades take effect cleanly.
    """
    t0 = time.perf_counter()
    vault_root = config.vault_root
    if vault_root.is_symlink():
        raise RebuildError(f"Refusing symlink vault_root: {vault_root}")
    if not vault_root.exists() or not vault_root.is_dir():
        raise RebuildError(f"Vault directory does not exist or is not a directory: {vault_root}")

    derived, db_path = _assert_safe_derived_paths(config)
    repo = StorageRepository(config, lock_timeout_sec=lock_timeout_sec)

    with repo.files.vault_lock():
        previous_version = _read_existing_user_version_readonly(db_path)

        if wipe_derived_dir:
            _safe_wipe_derived_contents(derived, config.vault_lock_path)
        else:
            repo.sqlite.delete_database_files()

        proj = repo.rebuild_from_vault()

        secret_stubs_rebuilt = 0
        for relpath, sec_path in _iter_safe_secret_files(vault_root):
            stub = verify_locked_secret_envelope(sec_path.read_bytes(), relpath)
            if sec_path.stem != stub.id:
                raise EnvelopeIntegrityError(
                    f"Secret envelope filename {sec_path.name!r} does not match header id {stub.id!r}"
                )
            repo.sqlite.upsert_secret_stub(stub)
            secret_stubs_rebuilt += 1

        with repo.sqlite.connect() as conn:
            capsules_cnt = int(conn.execute("SELECT COUNT(*) FROM capsules").fetchone()[0])
            nodes_cnt = int(conn.execute("SELECT COUNT(*) FROM memory_nodes").fetchone()[0])
            edges_cnt = int(conn.execute("SELECT COUNT(*) FROM memory_edges").fetchone()[0])
            current_ver = int(conn.execute("PRAGMA user_version").fetchone()[0])

        raw_events_count = (
            len(repo.files.read_state_events()) if config.state_events_path.exists() else 0
        )

    elapsed_ms = (time.perf_counter() - t0) * 1000.0

    return RebuildReport(
        vault_root=vault_root,
        db_path=db_path,
        previous_user_version=previous_version,
        current_user_version=current_ver if current_ver else SCHEMA_USER_VERSION,
        wiped_derived_dir=wipe_derived_dir,
        capsules_rebuilt=capsules_cnt,
        nodes_rebuilt=nodes_cnt,
        edges_rebuilt=edges_cnt,
        events_processed=raw_events_count,
        last_processed_event_id=proj.last_processed_event_id,
        last_processed_event_hash=proj.last_processed_event_hash,
        last_applied_event_id=proj.last_applied_event_id,
        last_applied_event_hash=proj.last_applied_event_hash,
        quarantined_event_ids=proj.quarantined_event_ids,
        quarantined_node_ids=proj.quarantined_node_ids,
        duplicate_event_ids=proj.duplicate_event_ids,
        elapsed_ms=elapsed_ms,
        secret_stubs_rebuilt=secret_stubs_rebuilt,
    )


__all__ = [
    "RebuildError",
    "RebuildReport",
    "UnlockedSecretContext",
    "rebuild_index",
    "rebuild_unlocked_secret_context",
]
