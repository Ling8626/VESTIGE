"""Cross-process Vault lock coordination for Synapse-Core v2.1.2 (Phase 2 / Task 2.1).

Reuses and enforces the Phase 1 lock decisions:
- Re-exports ``VaultFileLock`` and ``VaultLockTimeoutError`` from ``vault_files.py``
  WITHOUT altering ``VaultFileLock``'s strict non-re-entrant OS ``flock()`` contract.
- Provides ``VaultLockManager`` delegating directly to ``VaultFileStore.vault_lock()``
  so ``TransactionalStore``, ``StorageRepository``, and ``VaultFileStore`` share the
  exact same thread-local re-entrancy depth and open file descriptor, enforcing the
  single global lock order:

      VaultFileLock (.synapse/vault.lock) -> SQLite (index.db BEGIN IMMEDIATE)
"""

from __future__ import annotations

import threading
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from synapse_core.config import SynapseConfig
from synapse_core.storage.vault_files import (
    VaultFileError,
    VaultFileLock,
    VaultFileStore,
    VaultLockTimeoutError,
)


class VaultLockNotHeldError(VaultFileError):
    """Raised when a locked-only operation is invoked without holding ``vault.lock``."""


class VaultLockManager:
    """Explicit lock coordinator bound to a single ``VaultFileStore`` instance.

    - Same thread: safely re-entrant via ``VaultFileStore.vault_lock()``, preventing
      BSD/macOS multi-fd ``flock()`` self-deadlock when ``TransactionalStore`` calls
      ``VaultFileStore`` write helpers inside an outer lock scope.
    - Different threads / different OS processes: strictly mutually exclusive via OS
      ``fcntl.flock(LOCK_EX)`` on ``.synapse/vault.lock``.
    """

    def __init__(
        self,
        config: SynapseConfig,
        *,
        file_store: VaultFileStore | None = None,
        prefer_fullfsync: bool = True,
        lock_timeout_sec: float = 10.0,
    ) -> None:
        self._config = config
        self._file_store = (
            file_store
            if file_store is not None
            else VaultFileStore(
                config,
                prefer_fullfsync=prefer_fullfsync,
                lock_timeout_sec=lock_timeout_sec,
            )
        )

    @property
    def config(self) -> SynapseConfig:
        return self._config

    @property
    def lock_path(self) -> Path:
        return self._config.vault_lock_path

    @property
    def file_store(self) -> VaultFileStore:
        return self._file_store

    @property
    def hold_depth(self) -> int:
        """Return current thread's nesting depth on this manager's ``vault.lock``."""
        tid = threading.get_ident()
        with self._file_store._lock_state_guard:
            if self._file_store._lock_owner_tid == tid:
                return self._file_store._lock_depth
            return 0

    @property
    def is_held_by_current_thread(self) -> bool:
        """True iff the calling thread currently holds ``vault.lock`` via this store."""
        return self.hold_depth > 0

    def assert_held_by_current_thread(self) -> None:
        """Structural guard enforcing ``VaultFileLock -> SQLite`` global lock order."""
        if not self.is_held_by_current_thread:
            raise VaultLockNotHeldError(
                f"Global lock order violation: vault.lock ({self.lock_path}) must be held "
                "before opening SQLite write transactions."
            )

    @contextmanager
    def acquire(self) -> Iterator[None]:
        """Acquire ``.synapse/vault.lock`` via the shared ``VaultFileStore.vault_lock()``."""
        with self._file_store.vault_lock():
            yield


__all__ = [
    "VaultFileLock",
    "VaultLockManager",
    "VaultLockNotHeldError",
    "VaultLockTimeoutError",
]
