"""Phase 2 TransactionalStore explicitly composing StorageRepository (Task 2.1).

Implements ``docs/ARCHITECTURE_v2.1.md`` (§1.2, §2.3, §3.2, §4.1) and
``DEVELOPMENT_ROADMAP.md`` Task 2.1:
- Explicit composition over ``StorageRepository`` (zero dynamic hooks, zero Phase 3
  cognitive/ACL/Rigor/Crypto policies, zero premature Task 2.2 startup recovery engine).
- Strict global lock order across all write paths:

      VaultFileLock (.synapse/vault.lock) -> SQLite (index.db BEGIN IMMEDIATE)

- Inside ``vault.lock``:
  0. Verifies ``projection_meta(last_processed_event_id, last_processed_event_hash)``
     is caught up to the tail of ``audit/state_events.jsonl`` (and node file set) before
     performing uniqueness/state pre-checks.
  1. Checks cross-layer ``idempotency_key`` across ``.synapse/tx_journal.jsonl`` and
     SQLite ``write_journal`` (enforcing single-file / single-node deduplication and
     blocking conflicting reuse before touching authoritative files).
  2–5. Executes durable authoritative file / JSONL persistence via ``VaultFileStore``
       with ``auto_commit_file_tx=False`` so ``tx_journal.jsonl`` stops truthfully at
       ``FILE_COMMITTED`` until SQLite Step 6 commits.
  6. Commits derived SQLite state in ONE transaction (predecessor demotion first,
     ``memory_nodes``/``memory_edges``/``memory_fts``/``projection_meta``/``sync_manifest``/
     ``write_journal='COMMITTED'``).
  7. Appends ``COMMITTED`` to ``.synapse/tx_journal.jsonl`` (``flush + F_FULLFSYNC/fsync``).
"""

from __future__ import annotations

import functools
import sqlite3
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Concatenate, ParamSpec, TypeVar

from synapse_core.config import SynapseConfig
from synapse_core.storage.recovery import CrashRecoveryEngine, CrashRecoveryReport
from synapse_core.kernel.models import (
    CapsuleMetadata,
    EdgeType,
    EffectiveStatus,
    FeedbackEvent,
    FeedbackType,
    InitialStatus,
    MemoryEdge,
    MemoryNode,
    SpaceScope,
    StateEvent,
    StateEventType,
    TrustTier,
    generate_ulid,
)
from synapse_core.storage.journal import (
    IdempotencyConflictError,
    IdempotencyMatch,
    TxJournalManager,
    validate_idempotency_key,
)
from synapse_core.storage.locks import VaultLockManager
from synapse_core.storage.repository import (
    DerivedProjection,
    InvalidStateTransitionError,
    NodeNotFoundError,
    StorageRepository,
    VersionConflictError,
    _active_slot_key,
    _supersedes_ancestors,
    validate_state_event_against_projection,
)
from synapse_core.storage.sqlite_store import LexicalSearchHit
from synapse_core.storage.vault_files import (
    FaultHook,
    WriteResult,
    compute_sha256_bytes,
    compute_sha256_file,
    serialize_capsule_yaml,
    serialize_node_markdown,
)


def _utc_now_z() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


@dataclass(frozen=True, slots=True)
class ProjectionCatchUpStatus:
    """Result of verifying and catching up SQLite ``projection_meta`` under ``vault.lock``."""

    was_lagging: bool
    last_processed_event_id: str | None
    last_processed_event_hash: str | None
    last_applied_event_id: str | None
    last_applied_event_hash: str | None


class StartupRecoveryError(RuntimeError):
    """Raised when ``TransactionalStore.open()`` cannot complete clean startup recovery."""

    def __init__(
        self,
        message: str,
        *,
        report: CrashRecoveryReport | None = None,
    ) -> None:
        super().__init__(message)
        self.report = report


_P = ParamSpec("_P")
_R = TypeVar("_R")


def _require_service_ready(
    fn: Callable[Concatenate[TransactionalStore, _P], _R],
) -> Callable[Concatenate[TransactionalStore, _P], _R]:
    """Unified startup-readiness guard for all formal business read/write entrypoints."""

    @functools.wraps(fn)
    def _wrapper(
        self: TransactionalStore,
        *args: _P.args,
        **kwargs: _P.kwargs,
    ) -> _R:
        self._assert_operation_permitted(fn.__name__)
        return fn(self, *args, **kwargs)

    return _wrapper


class TransactionalStore:
    """Phase 2 transactional storage coordinator explicitly wrapping ``StorageRepository``.

    Construction vs formal startup separation (Plan A):
    - ``TransactionalStore(config=...)`` is a **pure, side-effect-free constructor**:
      it does NOT touch the filesystem, create ``.synapse/`` or ``vault.lock``, open
      SQLite, or execute startup recovery. Calling ANY formal business read/write
      method on an unopened instance raises ``StartupRecoveryError``.
    - ``TransactionalStore.open(config=...)`` is the **sole formal runtime startup
      entrypoint**: it validates ``vault_root``, acquires ``vault.lock``, executes
      ``recover_on_startup(raise_on_sqlite_failure=True)``, fails closed on ANY
      unresolved transaction or recovery error (raising ``StartupRecoveryError`` /
      ``RecoveryCommitError`` without returning an unusable instance), initializes the
      derived SQLite schema, and marks ``is_ready_for_service = True``.
    - ``TransactionalStore._create_unopened_for_testing(..., reason=...)`` is an
      explicit test-only harness factory allowing low-level unrecovered I/O in
      isolated unit/SIGKILL tests while keeping ``is_ready_for_service == False``
      so ``assert_ready_for_service()`` still rejects it in formal services.
    """

    def __init__(
        self,
        repository: StorageRepository | None = None,
        *,
        config: SynapseConfig | None = None,
        prefer_fullfsync: bool = True,
        lock_timeout_sec: float = 10.0,
        sqlite_max_retries: int = 3,
        sqlite_retry_backoff_sec: float = 0.02,
    ) -> None:
        if repository is not None and config is not None:
            raise ValueError("Pass either repository or config, not both")
        if sqlite_max_retries < 1:
            raise ValueError("sqlite_max_retries must be >= 1")
        if sqlite_retry_backoff_sec < 0.0:
            raise ValueError("sqlite_retry_backoff_sec must be >= 0.0")
        if repository is None:
            if config is None:
                raise ValueError("Either repository or config must be provided")
            repository = StorageRepository(
                config,
                prefer_fullfsync=prefer_fullfsync,
                lock_timeout_sec=lock_timeout_sec,
            )
        self._repo = repository
        self._sqlite_max_retries = sqlite_max_retries
        self._sqlite_retry_backoff_sec = sqlite_retry_backoff_sec
        self._lock = VaultLockManager(
            repository.config,
            file_store=repository.files,
            prefer_fullfsync=prefer_fullfsync,
            lock_timeout_sec=lock_timeout_sec,
        )
        self._journal = TxJournalManager(
            repository.config,
            file_store=repository.files,
            prefer_fullfsync=prefer_fullfsync,
        )
        self._last_recovery_report: CrashRecoveryReport | None = None
        self._opened_via_startup: bool = False
        self._allow_unopened_for_testing: bool = False
        self._testing_unopened_reason: str | None = None

    @classmethod
    def open(
        cls,
        *,
        config: SynapseConfig | None = None,
        repository: StorageRepository | None = None,
        prefer_fullfsync: bool = True,
        lock_timeout_sec: float = 10.0,
        sqlite_max_retries: int = 3,
        sqlite_retry_backoff_sec: float = 0.02,
    ) -> TransactionalStore:
        """Formal runtime startup entrypoint (fail-closed automatic crash recovery).

        Strictly preserves global lock order ``VaultFileLock -> SQLite BEGIN IMMEDIATE``:
        validates ``vault_root`` before touching ``.synapse/``, acquires ``vault.lock``,
        runs ``recover_on_startup(raise_on_sqlite_failure=True)``, aborts startup if ANY
        unresolved transaction or recovery error remains, initializes the SQLite schema,
        and only returns a service-ready ``TransactionalStore``.
        """
        store = cls(
            repository,
            config=config,
            prefer_fullfsync=prefer_fullfsync,
            lock_timeout_sec=lock_timeout_sec,
            sqlite_max_retries=sqlite_max_retries,
            sqlite_retry_backoff_sec=sqlite_retry_backoff_sec,
        )
        vault_root = store.config.vault_root
        if vault_root.is_symlink():
            raise StartupRecoveryError(
                f"Refusing to open symlink vault_root: {vault_root}"
            )
        if not vault_root.exists() or not vault_root.is_dir():
            raise StartupRecoveryError(
                f"Vault directory does not exist or is not a directory: {vault_root}"
            )

        with store.locks.acquire():
            report = store.recover_on_startup(
                raise_on_sqlite_failure=True,
            )
            if report.unresolved_txs or report.errors:
                raise StartupRecoveryError(
                    f"Startup recovery incomplete; refusing to serve Vault "
                    f"(unresolved_txs={report.unresolved_txs}, errors={report.errors})",
                    report=report,
                )
            store.initialize()
            store._opened_via_startup = True
        return store

    @classmethod
    def _create_unopened_for_testing(
        cls,
        repository: StorageRepository | None = None,
        *,
        config: SynapseConfig | None = None,
        reason: str,
        prefer_fullfsync: bool = True,
        lock_timeout_sec: float = 10.0,
        sqlite_max_retries: int = 3,
        sqlite_retry_backoff_sec: float = 0.02,
    ) -> TransactionalStore:
        """Explicit test-only factory allowing low-level unrecovered I/O in test harnesses.

        - Pure construction with zero disk side effects.
        - Requires a non-empty ``reason`` documenting why formal startup is skipped.
        - Keeps ``is_ready_for_service == False`` so ``assert_ready_for_service()``
          still blocks accidental use in formal production services.
        """
        if not isinstance(reason, str) or not reason.strip():
            raise ValueError(
                "Non-empty 'reason' is required for _create_unopened_for_testing()"
            )
        store = cls(
            repository,
            config=config,
            prefer_fullfsync=prefer_fullfsync,
            lock_timeout_sec=lock_timeout_sec,
            sqlite_max_retries=sqlite_max_retries,
            sqlite_retry_backoff_sec=sqlite_retry_backoff_sec,
        )
        store._allow_unopened_for_testing = True
        store._testing_unopened_reason = reason.strip()
        return store

    @property
    def is_ready_for_service(self) -> bool:
        """True iff this store completed fail-closed startup via ``TransactionalStore.open()``."""
        return self._opened_via_startup

    def assert_ready_for_service(self) -> None:
        """Structural guard preventing formal runtime entrypoints from bypassing ``open()``."""
        if not self._opened_via_startup:
            raise StartupRecoveryError(
                "TransactionalStore was not opened via TransactionalStore.open(); "
                "formal runtime entrypoints must not serve un-recovered instances."
            )

    def _assert_operation_permitted(self, operation_name: str) -> None:
        """Unified Plan A guard invoked by ``@_require_service_ready`` on formal business APIs."""
        if self._opened_via_startup or self._allow_unopened_for_testing:
            return
        raise StartupRecoveryError(
            f"Refusing to execute '{operation_name}' on an unopened TransactionalStore. "
            "Formal runtime entrypoints MUST start via TransactionalStore.open()."
        )

    @property
    def config(self) -> SynapseConfig:
        return self._repo.config

    @property
    def repository(self) -> StorageRepository:
        return self._repo

    @property
    def locks(self) -> VaultLockManager:
        return self._lock

    @property
    def journal(self) -> TxJournalManager:
        return self._journal

    @property
    def sqlite_max_retries(self) -> int:
        return self._sqlite_max_retries

    @property
    def sqlite_retry_backoff_sec(self) -> float:
        return self._sqlite_retry_backoff_sec

    @property
    def last_recovery_report(self) -> CrashRecoveryReport | None:
        return self._last_recovery_report

    def recover_on_startup(
        self,
        *,
        fault_hook: FaultHook | None = None,
        raise_on_sqlite_failure: bool = False,
    ) -> CrashRecoveryReport:
        """Run idempotent startup crash recovery via ``CrashRecoveryEngine`` under ``vault.lock``."""
        engine = CrashRecoveryEngine(
            self,
            sqlite_max_retries=self._sqlite_max_retries,
            sqlite_retry_backoff_sec=self._sqlite_retry_backoff_sec,
        )
        report = engine.recover(
            fault_hook=fault_hook,
            raise_on_sqlite_failure=raise_on_sqlite_failure,
        )
        self._last_recovery_report = report
        return report

    def _retry_sqlite_step6_after_file_committed(
        self,
        *,
        tx_id: str,
        idempotency_key: str | None,
        operation: str,
        file_path: Path,
        file_relpath: str,
        node_id: str | None,
        file_kind: str,
        expected_sha256: str,
        fault_hook: FaultHook | None,
        first_exc: sqlite3.OperationalError,
    ) -> None:
        """Bounded finite retry of Step-6 SQLite commit ONLY (authoritative file already landed)."""
        self._lock.assert_held_by_current_thread()
        last_exc: sqlite3.OperationalError = first_exc
        for _attempt in range(2, self._sqlite_max_retries + 1):
            if self._sqlite_retry_backoff_sec > 0.0:
                time.sleep(self._sqlite_retry_backoff_sec)
            try:
                with self._repo.sqlite.connect() as retry_conn:
                    retry_conn.execute("BEGIN IMMEDIATE")
                    try:
                        if fault_hook is not None:
                            fault_hook("before_sqlite_commit")
                        self._repo._sync_full_projection_in_tx(retry_conn)
                        self._journal.upsert_sync_manifest_in_tx(
                            retry_conn,
                            file_path=file_path,
                            file_relpath=file_relpath,
                            node_id=node_id,
                            file_kind=file_kind,
                            file_sha256=compute_sha256_file(file_path),
                        )
                        self._journal.upsert_write_journal_in_tx(
                            retry_conn,
                            tx_id=tx_id,
                            idempotency_key=idempotency_key,
                            operation=operation,
                            target_relpath=file_relpath,
                            expected_sha256=expected_sha256,
                            status="COMMITTED",
                        )
                        retry_conn.commit()
                        return
                    except Exception:
                        retry_conn.rollback()
                        raise
            except sqlite3.OperationalError as exc:
                last_exc = exc
        raise last_exc

    def initialize(self) -> None:
        """Initialize the disposable SQLite derived index schema under ``vault.lock``."""
        with self._lock.acquire():
            self._repo.sqlite.initialize()

    # --- Internal Catch-Up Helper (caller holds vault.lock + BEGIN IMMEDIATE) ---

    def _ensure_caught_up_strict_in_tx(
        self,
        conn: sqlite3.Connection,
    ) -> tuple[dict[str, MemoryNode], list[tuple[str, StateEvent]], DerivedProjection, bool]:
        """Verify BOTH ``projection_meta`` cursor (ID + hash) AND node ID set match disk."""
        self._lock.assert_held_by_current_thread()
        nodes, raw_events, proj, caught_up = self._repo._ensure_caught_up_in_tx(conn)
        if not caught_up:
            db_ids = {
                str(r[0])
                for r in conn.execute(
                    "SELECT id FROM memory_nodes WHERE privacy_level != 'vault_secret'"
                ).fetchall()
            }
            if db_ids != set(nodes.keys()):
                proj = self._repo._sync_full_projection_in_tx(conn)
                caught_up = True
        return nodes, raw_events, proj, caught_up

    @_require_service_ready
    def verify_and_catch_up_projection(self) -> ProjectionCatchUpStatus:
        """Acquire ``vault.lock``, verify ``projection_meta`` against ``state_events.jsonl``, and catch up if lagging."""
        with self._lock.acquire():
            self._repo.sqlite.initialize()
            with self._repo.sqlite.connect() as conn:
                conn.execute("BEGIN IMMEDIATE")
                try:
                    _nodes, _raw, proj, was_lagging = self._ensure_caught_up_strict_in_tx(conn)
                    conn.commit()
                    return ProjectionCatchUpStatus(
                        was_lagging=was_lagging,
                        last_processed_event_id=proj.last_processed_event_id,
                        last_processed_event_hash=proj.last_processed_event_hash,
                        last_applied_event_id=proj.last_applied_event_id,
                        last_applied_event_hash=proj.last_applied_event_hash,
                    )
                except Exception:
                    conn.rollback()
                    raise

    # --- Unified 7-Step Transactional Write API (§4.1) ---

    @_require_service_ready
    def save_capsule(
        self,
        meta: CapsuleMetadata,
        *,
        idempotency_key: str | None = None,
        fault_hook: FaultHook | None = None,
    ) -> WriteResult:
        """Persist ``capsule.yaml`` and SQLite mirror via the 7-step transactional protocol."""
        key = validate_idempotency_key(idempotency_key)
        payload = serialize_capsule_yaml(meta)
        expected_sha = compute_sha256_bytes(payload)
        target_path = self._repo.files.capsule_metadata_path(meta.capsule_id)
        relpath = target_path.relative_to(self.config.vault_root).as_posix()

        with self._lock.acquire():
            self._repo.sqlite.initialize()
            write_res: WriteResult | None = None
            sqlite_step6_exc: sqlite3.OperationalError | None = None
            with self._repo.sqlite.connect() as conn:
                conn.execute("BEGIN IMMEDIATE")
                try:
                    match: IdempotencyMatch | None = None
                    if key is not None:
                        match = self._journal.lookup_idempotency_key(
                            key, conn=conn, repair_truncated_tail=True
                        )
                        if match is not None:
                            if (
                                match.operation != "write_capsule"
                                or match.target_relpath != relpath
                                or match.expected_sha256 != expected_sha
                            ):
                                raise IdempotencyConflictError(
                                    f"idempotency_key {key!r} already bound to different target or payload"
                                )
                            if (
                                target_path.exists()
                                and not target_path.is_symlink()
                                and compute_sha256_file(target_path) == expected_sha
                            ):
                                if match.sqlite_status != "COMMITTED":
                                    self._upsert_capsule_in_tx(conn, meta)
                                    self._journal.upsert_sync_manifest_in_tx(
                                        conn,
                                        file_path=target_path,
                                        file_relpath=relpath,
                                        node_id=None,
                                        file_kind="capsule",
                                        file_sha256=expected_sha,
                                    )
                                    self._journal.upsert_write_journal_in_tx(
                                        conn,
                                        tx_id=match.tx_id,
                                        idempotency_key=key,
                                        operation="write_capsule",
                                        target_relpath=relpath,
                                        expected_sha256=expected_sha,
                                        status="COMMITTED",
                                    )
                                conn.commit()
                                if match.journal_status != "COMMITTED":
                                    self._journal.mark_committed(
                                        tx_id=match.tx_id,
                                        operation="write_capsule",
                                        target_relpath=relpath,
                                        expected_sha256=expected_sha,
                                        idempotency_key=key,
                                    )
                                return WriteResult(
                                    path=target_path,
                                    relpath=relpath,
                                    sha256=expected_sha,
                                    size_bytes=len(payload),
                                    tx_id=match.tx_id,
                                    idempotent_replay=True,
                                    file_sync=None,
                                    dir_sync=None,
                                    journal_status="COMMITTED",
                                )

                    write_res = self._repo.files.write_capsule_metadata(
                        meta,
                        idempotency_key=key,
                        auto_commit_file_tx=False,
                        fault_hook=fault_hook,
                    )
                    if fault_hook is not None:
                        fault_hook("before_sqlite_commit")

                    self._upsert_capsule_in_tx(conn, meta)
                    self._journal.upsert_sync_manifest_in_tx(
                        conn,
                        file_path=write_res.path,
                        file_relpath=write_res.relpath,
                        node_id=None,
                        file_kind="capsule",
                        file_sha256=write_res.sha256,
                    )
                    self._journal.upsert_write_journal_in_tx(
                        conn,
                        tx_id=write_res.tx_id,
                        idempotency_key=key,
                        operation="write_capsule",
                        target_relpath=write_res.relpath,
                        expected_sha256=write_res.sha256,
                        status="COMMITTED",
                    )
                    conn.commit()
                except sqlite3.OperationalError as exc:
                    conn.rollback()
                    if write_res is None:
                        raise
                    sqlite_step6_exc = exc
                except Exception:
                    conn.rollback()
                    raise

            assert write_res is not None
            if sqlite_step6_exc is not None:
                self._retry_sqlite_step6_after_file_committed(
                    tx_id=write_res.tx_id,
                    idempotency_key=key,
                    operation="write_capsule",
                    file_path=write_res.path,
                    file_relpath=write_res.relpath,
                    node_id=None,
                    file_kind="capsule",
                    expected_sha256=write_res.sha256,
                    fault_hook=fault_hook,
                    first_exc=sqlite_step6_exc,
                )

            if fault_hook is not None:
                fault_hook("after_sqlite_commit_before_journal_committed")

            self._journal.mark_committed(
                tx_id=write_res.tx_id,
                operation="write_capsule",
                target_relpath=write_res.relpath,
                expected_sha256=write_res.sha256,
                idempotency_key=key,
            )
            return WriteResult(
                path=write_res.path,
                relpath=write_res.relpath,
                sha256=write_res.sha256,
                size_bytes=write_res.size_bytes,
                tx_id=write_res.tx_id,
                idempotent_replay=write_res.idempotent_replay,
                file_sync=write_res.file_sync,
                dir_sync=write_res.dir_sync,
                journal_status="COMMITTED",
            )

    def _upsert_capsule_in_tx(self, conn: sqlite3.Connection, meta: CapsuleMetadata) -> None:
        now = _utc_now_z()
        data = meta.model_dump(mode="json")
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
                data["capsule_id"],
                data["schema_version"],
                data["rigor_profile"],
                data["capsule_status"],
                data["frozen_at"],
                data["created_at"],
                now,
            ),
        )

    @_require_service_ready
    def save_node(
        self,
        node: MemoryNode,
        *,
        idempotency_key: str | None = None,
        fault_hook: FaultHook | None = None,
    ) -> WriteResult:
        """Persist an immutable non-secret ``MemoryNode`` via the full §4.1 7-step protocol."""
        key = validate_idempotency_key(idempotency_key)
        payload = serialize_node_markdown(node)
        expected_sha = compute_sha256_bytes(payload)
        target_path = self._repo.files.node_path(node)
        relpath = target_path.relative_to(self.config.vault_root).as_posix()

        with self._lock.acquire():
            self._repo.sqlite.initialize()
            write_res: WriteResult | None = None
            needs_step7_commit = False
            step7_tx_id = ""
            sqlite_step6_exc: sqlite3.OperationalError | None = None

            with self._repo.sqlite.connect() as conn:
                conn.execute("BEGIN IMMEDIATE")
                caught_up = False
                savepoint_started = False
                try:
                    nodes, _raw_events, proj, caught_up = self._ensure_caught_up_strict_in_tx(conn)
                    conn.execute("SAVEPOINT sp_tx_save_node")
                    savepoint_started = True

                    # Step 1a: Cross-layer idempotency check (tx_journal.jsonl + SQLite write_journal)
                    if key is not None:
                        match = self._journal.lookup_idempotency_key(
                            key, conn=conn, repair_truncated_tail=True
                        )
                        if match is not None:
                            if (
                                match.operation != "write_node"
                                or match.target_relpath != relpath
                                or match.expected_sha256 != expected_sha
                            ):
                                raise IdempotencyConflictError(
                                    f"idempotency_key {key!r} already bound to different node or payload"
                                )
                            file_matches = (
                                target_path.exists()
                                and not target_path.is_symlink()
                                and compute_sha256_file(target_path) == expected_sha
                            )
                            if file_matches:
                                if match.sqlite_status != "COMMITTED":
                                    if node.id not in nodes:
                                        self._repo._sync_full_projection_in_tx(conn)
                                    self._journal.upsert_sync_manifest_in_tx(
                                        conn,
                                        file_path=target_path,
                                        file_relpath=relpath,
                                        node_id=node.id,
                                        file_kind="node",
                                        file_sha256=expected_sha,
                                    )
                                    self._journal.upsert_write_journal_in_tx(
                                        conn,
                                        tx_id=match.tx_id,
                                        idempotency_key=key,
                                        operation="write_node",
                                        target_relpath=relpath,
                                        expected_sha256=expected_sha,
                                        status="COMMITTED",
                                    )
                                conn.execute("RELEASE SAVEPOINT sp_tx_save_node")
                                conn.commit()
                                needs_step7_commit = match.journal_status != "COMMITTED"
                                step7_tx_id = match.tx_id
                                write_res = WriteResult(
                                    path=target_path,
                                    relpath=relpath,
                                    sha256=expected_sha,
                                    size_bytes=len(payload),
                                    tx_id=match.tx_id,
                                    idempotent_replay=True,
                                    file_sync=None,
                                    dir_sync=None,
                                    journal_status="COMMITTED",
                                )

                    if write_res is None:
                        # Step 1b: Pre-checks against caught-up authoritative projection
                        if node.supersedes is not None:
                            if node.supersedes not in nodes:
                                raise NodeNotFoundError(
                                    f"Predecessor node {node.supersedes!r} does not exist"
                                )
                            pred_state = proj.nodes[node.supersedes]
                            if pred_state.effective_status == EffectiveStatus.CONFLICT_QUARANTINED:
                                raise VersionConflictError(
                                    f"Cannot create version superseding quarantined node {node.supersedes!r}"
                                )
                            if node.initial_status == InitialStatus.ACTIVE:
                                if (
                                    pred_state.superseded_by is not None
                                    and pred_state.superseded_by != node.id
                                ):
                                    raise VersionConflictError(
                                        f"Predecessor {node.supersedes!r} already has formal successor "
                                        f"{pred_state.superseded_by!r}"
                                    )

                        if node.reverted_from is not None and node.reverted_from not in nodes:
                            raise NodeNotFoundError(
                                f"Rollback target historical node {node.reverted_from!r} does not exist"
                            )

                        if node.initial_status == InitialStatus.ACTIVE:
                            slot = _active_slot_key(node)
                            if slot is not None:
                                for other_id, other_node in nodes.items():
                                    if other_id == node.id or other_id == node.supersedes:
                                        continue
                                    if (
                                        proj.nodes[other_id].effective_status == EffectiveStatus.ACTIVE
                                        and _active_slot_key(other_node) == slot
                                    ):
                                        raise VersionConflictError(
                                            f"Active slot conflict with existing active node {other_id!r}; "
                                            f"specify supersedes={other_id!r} to replace it."
                                        )

                        # Steps 1c–5: Durable authoritative .md write stopping at FILE_COMMITTED
                        write_res = self._repo.files.write_node(
                            node,
                            idempotency_key=key,
                            auto_commit_file_tx=False,
                            fault_hook=fault_hook,
                        )
                        if fault_hook is not None:
                            fault_hook("before_sqlite_commit")

                        # Step 6: Single SQLite atomic commit (demote predecessor FIRST!)
                        if node.initial_status == InitialStatus.ACTIVE and node.supersedes is not None:
                            pred_state = proj.nodes[node.supersedes]
                            if pred_state.effective_status not in (
                                EffectiveStatus.REJECTED,
                                EffectiveStatus.ARCHIVED,
                            ):
                                conn.execute(
                                    """
                                    UPDATE memory_nodes
                                    SET effective_status = 'superseded', superseded_by = ?
                                    WHERE id = ?
                                    """,
                                    (node.id, node.supersedes),
                                )
                            else:
                                conn.execute(
                                    "UPDATE memory_nodes SET superseded_by = ? WHERE id = ?",
                                    (node.id, node.supersedes),
                                )

                        eff_status = (
                            EffectiveStatus.ACTIVE
                            if node.initial_status == InitialStatus.ACTIVE
                            else EffectiveStatus.CANDIDATE
                        )
                        ever_act = 1 if node.initial_status == InitialStatus.ACTIVE else 0
                        self._repo._sql_upsert_node_row(
                            conn,
                            node,
                            effective_status=eff_status,
                            ever_activated=ever_act,
                            superseded_by=None,
                            trust_tier=node.trust_tier,
                            file_relpath=write_res.relpath,
                            file_sha256=write_res.sha256,
                        )
                        for rel in node.relations:
                            if rel.target_id in nodes:
                                self._repo._sql_upsert_edge(
                                    conn,
                                    MemoryEdge(
                                        source_id=node.id,
                                        target_id=rel.target_id,
                                        edge_type=EdgeType(rel.type.value),
                                        weight=rel.weight,
                                        derived=False,
                                    ),
                                )
                        if node.initial_status == InitialStatus.ACTIVE and node.supersedes is not None:
                            self._repo._sql_upsert_edge(
                                conn,
                                MemoryEdge(
                                    source_id=node.supersedes,
                                    target_id=node.id,
                                    edge_type=EdgeType.SUPERSEDED_BY,
                                    weight=1.0,
                                    derived=True,
                                ),
                            )

                        self._journal.upsert_sync_manifest_in_tx(
                            conn,
                            file_path=write_res.path,
                            file_relpath=write_res.relpath,
                            node_id=node.id,
                            file_kind="node",
                            file_sha256=write_res.sha256,
                        )
                        self._journal.upsert_write_journal_in_tx(
                            conn,
                            tx_id=write_res.tx_id,
                            idempotency_key=key,
                            operation="write_node",
                            target_relpath=write_res.relpath,
                            expected_sha256=write_res.sha256,
                            status="COMMITTED",
                        )
                        conn.execute("RELEASE SAVEPOINT sp_tx_save_node")
                        conn.commit()
                        needs_step7_commit = write_res.journal_status != "COMMITTED"
                        step7_tx_id = write_res.tx_id

                except sqlite3.OperationalError as exc:
                    if write_res is not None:
                        conn.rollback()
                        sqlite_step6_exc = exc
                    else:
                        if savepoint_started and caught_up:
                            try:
                                conn.execute("ROLLBACK TO SAVEPOINT sp_tx_save_node")
                                conn.execute("RELEASE SAVEPOINT sp_tx_save_node")
                                conn.commit()
                            except sqlite3.Error:
                                conn.rollback()
                        else:
                            conn.rollback()
                        raise
                except Exception:
                    if savepoint_started and caught_up:
                        conn.execute("ROLLBACK TO SAVEPOINT sp_tx_save_node")
                        conn.execute("RELEASE SAVEPOINT sp_tx_save_node")
                        conn.commit()
                    else:
                        conn.rollback()
                    raise

            assert write_res is not None
            if sqlite_step6_exc is not None:
                self._retry_sqlite_step6_after_file_committed(
                    tx_id=write_res.tx_id,
                    idempotency_key=key,
                    operation="write_node",
                    file_path=write_res.path,
                    file_relpath=write_res.relpath,
                    node_id=node.id,
                    file_kind="node",
                    expected_sha256=write_res.sha256,
                    fault_hook=fault_hook,
                    first_exc=sqlite_step6_exc,
                )
                needs_step7_commit = write_res.journal_status != "COMMITTED"
                step7_tx_id = write_res.tx_id
            if fault_hook is not None and needs_step7_commit:
                fault_hook("after_sqlite_commit_before_journal_committed")

            # Step 7: Finalize tx_journal.jsonl COMMITTED strictly AFTER SQLite commit!
            if needs_step7_commit:
                self._journal.mark_committed(
                    tx_id=step7_tx_id,
                    operation="write_node",
                    target_relpath=write_res.relpath,
                    expected_sha256=write_res.sha256,
                    idempotency_key=key,
                )

            return WriteResult(
                path=write_res.path,
                relpath=write_res.relpath,
                sha256=write_res.sha256,
                size_bytes=write_res.size_bytes,
                tx_id=write_res.tx_id,
                idempotent_replay=write_res.idempotent_replay,
                file_sync=write_res.file_sync,
                dir_sync=write_res.dir_sync,
                journal_status="COMMITTED",
            )

    @_require_service_ready
    def create_rollback_node(
        self,
        *,
        current_head_id: str,
        target_historical_id: str,
        initial_status: InitialStatus = InitialStatus.ACTIVE,
        created_at: str | None = None,
        idempotency_key: str | None = None,
        fault_hook: FaultHook | None = None,
    ) -> tuple[MemoryNode, WriteResult]:
        """Append-only rollback creating a new immutable node under the 7-step protocol."""
        key = validate_idempotency_key(idempotency_key)
        if current_head_id == target_historical_id:
            raise InvalidStateTransitionError(
                "current_head_id and target_historical_id must differ for rollback"
            )
        with self._lock.acquire():
            self._repo.sqlite.initialize()
            with self._repo.sqlite.connect() as conn:
                conn.execute("BEGIN IMMEDIATE")
                try:
                    nodes, _raw, proj, _caught = self._ensure_caught_up_strict_in_tx(conn)
                    if key is not None:
                        match = self._journal.lookup_idempotency_key(
                            key, conn=conn, repair_truncated_tail=True
                        )
                        if match is not None:
                            if match.operation != "write_node":
                                raise IdempotencyConflictError(
                                    f"idempotency_key {key!r} already bound to operation {match.operation!r}"
                                )
                            existing_path = self.config.vault_root / match.target_relpath
                            if existing_path.exists() and not existing_path.is_symlink():
                                existing_node = self._repo.files.read_node(existing_path)
                                if (
                                    existing_node.supersedes == current_head_id
                                    and existing_node.reverted_from == target_historical_id
                                    and existing_node.initial_status == initial_status
                                ):
                                    conn.commit()
                                    res = self.save_node(
                                        existing_node,
                                        idempotency_key=key,
                                        fault_hook=fault_hook,
                                    )
                                    return existing_node, res
                                raise IdempotencyConflictError(
                                    f"idempotency_key {key!r} already bound to a different rollback or node"
                                )
                            if match.journal_status == "PENDING" and match.sqlite_status is None:
                                if match.tmp_relpath is not None:
                                    self._repo.files._safe_unlink_tmp_unlocked(
                                        self.config.vault_root / match.tmp_relpath
                                    )
                                self._journal.mark_aborted(
                                    tx_id=match.tx_id,
                                    operation=match.operation,
                                    target_relpath=match.target_relpath,
                                    expected_sha256=match.expected_sha256,
                                    idempotency_key=key,
                                    event_id=match.event_id,
                                )
                            else:
                                raise IdempotencyConflictError(
                                    f"idempotency_key {key!r} already bound to a different rollback or node"
                                )
                    conn.commit()
                except Exception:
                    conn.rollback()
                    raise

            if current_head_id not in nodes:
                raise NodeNotFoundError(f"Current head node {current_head_id!r} not found")
            if target_historical_id not in nodes:
                raise NodeNotFoundError(f"Historical target node {target_historical_id!r} not found")
            ancestors = _supersedes_ancestors(current_head_id, nodes)
            if target_historical_id not in ancestors:
                raise InvalidStateTransitionError(
                    f"Rollback target {target_historical_id!r} is not an ancestor of {current_head_id!r}"
                )
            if proj.nodes[current_head_id].effective_status == EffectiveStatus.CONFLICT_QUARANTINED:
                raise VersionConflictError(
                    f"Cannot roll back from quarantined node {current_head_id!r}"
                )
            if proj.nodes[target_historical_id].ever_activated != 1:
                raise InvalidStateTransitionError(
                    f"Rollback target {target_historical_id!r} was never formally activated"
                )

            historical = nodes[target_historical_id]
            base_dict = historical.model_dump(mode="json")
            base_dict["id"] = generate_ulid()
            base_dict["supersedes"] = current_head_id
            base_dict["reverted_from"] = target_historical_id
            base_dict["initial_status"] = initial_status.value
            base_dict["created_at"] = created_at or _utc_now_z()
            if (
                initial_status == InitialStatus.CANDIDATE
                and base_dict["trust_tier"] == TrustTier.VERIFIED.value
            ):
                base_dict["trust_tier"] = TrustTier.OBSERVED.value

            rollback_node = MemoryNode.model_validate(base_dict)
            write_res = self.save_node(
                rollback_node,
                idempotency_key=key,
                fault_hook=fault_hook,
            )
            return rollback_node, write_res

    @_require_service_ready
    def append_state_event(
        self,
        event: StateEvent,
        *,
        idempotency_key: str | None = None,
        fault_hook: FaultHook | None = None,
    ) -> StateEvent:
        """Append ``StateEvent`` to ``audit/state_events.jsonl`` and project via full 7-step protocol."""
        key = validate_idempotency_key(idempotency_key)
        state_events_relpath = self.config.state_events_path.relative_to(
            self.config.vault_root
        ).as_posix()

        with self._lock.acquire():
            self._repo.sqlite.initialize()
            committed_event: StateEvent | None = None
            needs_step7_commit = False
            step7_tx_id = ""
            step7_sha = ""
            step7_event_id = ""
            file_written_res: WriteResult | None = None
            file_written_event: StateEvent | None = None
            sqlite_step6_exc: sqlite3.OperationalError | None = None

            with self._repo.sqlite.connect() as conn:
                conn.execute("BEGIN IMMEDIATE")
                caught_up = False
                savepoint_started = False
                try:
                    nodes, raw_events, proj, caught_up = self._ensure_caught_up_strict_in_tx(conn)
                    conn.execute("SAVEPOINT sp_tx_append_event")
                    savepoint_started = True

                    # Step 1a: Cross-layer idempotency_key check
                    if key is not None:
                        match = self._journal.lookup_idempotency_key(
                            key, conn=conn, repair_truncated_tail=True
                        )
                        if match is not None:
                            if (
                                match.operation != "append_state_event"
                                or match.target_relpath != state_events_relpath
                            ):
                                raise IdempotencyConflictError(
                                    f"idempotency_key {key!r} already bound to different operation/target"
                                )
                            found_existing: tuple[str, StateEvent] | None = None
                            for h, ex_ev in raw_events:
                                if (
                                    (match.event_id is not None and ex_ev.event_id == match.event_id)
                                    or h == match.expected_sha256
                                ):
                                    found_existing = (h, ex_ev)
                                    break
                            if found_existing is not None:
                                ex_sha, ex_ev = found_existing
                                candidate_same = (
                                    ex_ev == event
                                    or (
                                        event.prev_event_hash is None
                                        and ex_ev
                                        == event.model_copy(
                                            update={"prev_event_hash": ex_ev.prev_event_hash}
                                        )
                                    )
                                )
                                if not candidate_same:
                                    raise IdempotencyConflictError(
                                        f"idempotency_key {key!r} already bound to different StateEvent"
                                    )
                                if match.sqlite_status != "COMMITTED":
                                    self._journal.upsert_sync_manifest_in_tx(
                                        conn,
                                        file_path=self.config.state_events_path,
                                        file_relpath=state_events_relpath,
                                        node_id=None,
                                        file_kind="state_events",
                                        file_sha256=compute_sha256_file(
                                            self.config.state_events_path
                                        ),
                                    )
                                    self._journal.upsert_write_journal_in_tx(
                                        conn,
                                        tx_id=match.tx_id,
                                        idempotency_key=key,
                                        operation="append_state_event",
                                        target_relpath=state_events_relpath,
                                        expected_sha256=ex_sha,
                                        status="COMMITTED",
                                    )
                                conn.execute("RELEASE SAVEPOINT sp_tx_append_event")
                                conn.commit()
                                committed_event = ex_ev
                                needs_step7_commit = match.journal_status != "COMMITTED"
                                step7_tx_id = match.tx_id
                                step7_sha = ex_sha
                                step7_event_id = ex_ev.event_id
                            elif match.journal_status == "PENDING" and match.sqlite_status is None:
                                self._journal.mark_aborted(
                                    tx_id=match.tx_id,
                                    operation=match.operation,
                                    target_relpath=match.target_relpath,
                                    expected_sha256=match.expected_sha256,
                                    idempotency_key=key,
                                    event_id=match.event_id,
                                )
                            else:
                                raise IdempotencyConflictError(
                                    f"idempotency_key {key!r} references missing StateEvent {match.event_id!r}"
                                )

                    # Step 1a-ii: Direct event_id replay check
                    if committed_event is None:
                        for ex_sha, ex_ev in raw_events:
                            if ex_ev.event_id == event.event_id:
                                if ex_ev == event or (
                                    event.prev_event_hash is None
                                    and ex_ev
                                    == event.model_copy(
                                        update={"prev_event_hash": ex_ev.prev_event_hash}
                                    )
                                ):
                                    conn.execute("RELEASE SAVEPOINT sp_tx_append_event")
                                    conn.commit()
                                    return ex_ev
                                raise VersionConflictError(
                                    f"event_id {event.event_id!r} already exists with different payload"
                                )

                    if committed_event is None:
                        # Step 1b: Validate against caught-up projection via single-source validator
                        # BEFORE appending anything to authoritative audit/state_events.jsonl (D-03).
                        node, st = validate_state_event_against_projection(event, nodes, proj)
                        tid = node.id

                        tail_hash = raw_events[-1][0] if raw_events else None
                        if event.prev_event_hash is None and tail_hash is not None:
                            event = event.model_copy(update={"prev_event_hash": tail_hash})

                        # Steps 1c–5: Append to state_events.jsonl stopping at FILE_COMMITTED
                        write_res = self._repo.files.append_state_event(
                            event,
                            idempotency_key=key,
                            auto_commit_file_tx=False,
                            fault_hook=fault_hook,
                        )
                        file_written_res = write_res
                        file_written_event = event
                        line_sha = write_res.sha256
                        if fault_hook is not None:
                            fault_hook("before_sqlite_commit")

                        # Step 6: Single SQLite atomic commit (demote predecessor FIRST!)
                        if event.event_type == StateEventType.APPROVE:
                            pred = node.supersedes
                            if pred is not None:
                                pred_st = proj.nodes[pred]
                                if pred_st.effective_status not in (
                                    EffectiveStatus.REJECTED,
                                    EffectiveStatus.ARCHIVED,
                                ):
                                    conn.execute(
                                        """
                                        UPDATE memory_nodes
                                        SET effective_status = 'superseded', superseded_by = ?
                                        WHERE id = ?
                                        """,
                                        (tid, pred),
                                    )
                                else:
                                    conn.execute(
                                        "UPDATE memory_nodes SET superseded_by = ? WHERE id = ?",
                                        (tid, pred),
                                    )
                            new_tier = TrustTier.VERIFIED.value
                            conn.execute(
                                """
                                UPDATE memory_nodes
                                SET effective_status = 'active',
                                    ever_activated = 1,
                                    trust_tier = ?
                                WHERE id = ?
                                """,
                                (new_tier, tid),
                            )
                            if pred is not None:
                                self._repo._sql_upsert_edge(
                                    conn,
                                    MemoryEdge(
                                        source_id=pred,
                                        target_id=tid,
                                        edge_type=EdgeType.SUPERSEDED_BY,
                                        weight=1.0,
                                        derived=True,
                                    ),
                                )
                            self._repo._sql_update_projection_meta(
                                conn,
                                last_processed_event_id=event.event_id,
                                last_processed_event_hash=line_sha,
                                last_applied_event_id=event.event_id,
                                last_applied_event_hash=line_sha,
                            )

                        elif event.event_type in (StateEventType.REJECT, StateEventType.ARCHIVE):
                            target_status = (
                                EffectiveStatus.REJECTED.value
                                if event.event_type == StateEventType.REJECT
                                else EffectiveStatus.ARCHIVED.value
                            )
                            conn.execute(
                                "UPDATE memory_nodes SET effective_status = ? WHERE id = ?",
                                (target_status, tid),
                            )
                            self._repo._sql_update_projection_meta(
                                conn,
                                last_processed_event_id=event.event_id,
                                last_processed_event_hash=line_sha,
                                last_applied_event_id=event.event_id,
                                last_applied_event_hash=line_sha,
                            )

                        elif event.event_type == StateEventType.RESOLVE_CONFLICT:
                            self._repo._sync_full_projection_in_tx(conn)

                        self._journal.upsert_sync_manifest_in_tx(
                            conn,
                            file_path=self.config.state_events_path,
                            file_relpath=state_events_relpath,
                            node_id=None,
                            file_kind="state_events",
                            file_sha256=compute_sha256_file(self.config.state_events_path),
                        )
                        self._journal.upsert_write_journal_in_tx(
                            conn,
                            tx_id=write_res.tx_id,
                            idempotency_key=key,
                            operation="append_state_event",
                            target_relpath=state_events_relpath,
                            expected_sha256=line_sha,
                            status="COMMITTED",
                        )
                        conn.execute("RELEASE SAVEPOINT sp_tx_append_event")
                        conn.commit()
                        committed_event = event
                        needs_step7_commit = write_res.journal_status != "COMMITTED"
                        step7_tx_id = write_res.tx_id
                        step7_sha = line_sha
                        step7_event_id = event.event_id

                except sqlite3.OperationalError as exc:
                    if file_written_res is not None and file_written_event is not None:
                        conn.rollback()
                        sqlite_step6_exc = exc
                    else:
                        if savepoint_started and caught_up:
                            try:
                                conn.execute("ROLLBACK TO SAVEPOINT sp_tx_append_event")
                                conn.execute("RELEASE SAVEPOINT sp_tx_append_event")
                                conn.commit()
                            except sqlite3.Error:
                                conn.rollback()
                        else:
                            conn.rollback()
                        raise
                except Exception:
                    if savepoint_started and caught_up:
                        conn.execute("ROLLBACK TO SAVEPOINT sp_tx_append_event")
                        conn.execute("RELEASE SAVEPOINT sp_tx_append_event")
                        conn.commit()
                    else:
                        conn.rollback()
                    raise

            if sqlite_step6_exc is not None:
                assert file_written_res is not None and file_written_event is not None
                self._retry_sqlite_step6_after_file_committed(
                    tx_id=file_written_res.tx_id,
                    idempotency_key=key,
                    operation="append_state_event",
                    file_path=self.config.state_events_path,
                    file_relpath=state_events_relpath,
                    node_id=None,
                    file_kind="state_events",
                    expected_sha256=file_written_res.sha256,
                    fault_hook=fault_hook,
                    first_exc=sqlite_step6_exc,
                )
                committed_event = file_written_event
                needs_step7_commit = file_written_res.journal_status != "COMMITTED"
                step7_tx_id = file_written_res.tx_id
                step7_sha = file_written_res.sha256
                step7_event_id = file_written_event.event_id

            assert committed_event is not None
            if fault_hook is not None and needs_step7_commit:
                fault_hook("after_sqlite_commit_before_journal_committed")

            if needs_step7_commit:
                self._journal.mark_committed(
                    tx_id=step7_tx_id,
                    operation="append_state_event",
                    target_relpath=state_events_relpath,
                    expected_sha256=step7_sha,
                    idempotency_key=key,
                    event_id=step7_event_id,
                )
            return committed_event

    # --- Semantic Idempotent Convenience State Transitions ---

    def _replay_or_append_convenience_event(
        self,
        *,
        event_type: StateEventType,
        target_node_id: str,
        actor: str,
        reason: str | None,
        created_at: str | None,
        idempotency_key: str | None,
        expected_predecessor_id: str | None = None,
        resolved_conflict_event_ids: tuple[str, ...] = (),
        fault_hook: FaultHook | None = None,
    ) -> StateEvent:
        key = validate_idempotency_key(idempotency_key)
        state_events_relpath = self.config.state_events_path.relative_to(
            self.config.vault_root
        ).as_posix()

        with self._lock.acquire():
            self._repo.sqlite.initialize()
            if key is not None:
                with self._repo.sqlite.connect() as conn:
                    conn.execute("BEGIN IMMEDIATE")
                    try:
                        _nodes, raw_events, _proj, _caught = self._ensure_caught_up_strict_in_tx(conn)
                        match = self._journal.lookup_idempotency_key(
                            key, conn=conn, repair_truncated_tail=True
                        )
                        if match is not None:
                            if (
                                match.operation != "append_state_event"
                                or match.target_relpath != state_events_relpath
                            ):
                                raise IdempotencyConflictError(
                                    f"idempotency_key {key!r} already bound to operation {match.operation!r}"
                                )
                            existing: tuple[str, StateEvent] | None = None
                            for h, ex_ev in raw_events:
                                if (
                                    (match.event_id is not None and ex_ev.event_id == match.event_id)
                                    or h == match.expected_sha256
                                ):
                                    existing = (h, ex_ev)
                                    break
                            if existing is None:
                                if match.journal_status == "PENDING" and match.sqlite_status is None:
                                    self._journal.mark_aborted(
                                        tx_id=match.tx_id,
                                        operation=match.operation,
                                        target_relpath=match.target_relpath,
                                        expected_sha256=match.expected_sha256,
                                        idempotency_key=key,
                                        event_id=match.event_id,
                                    )
                                    conn.commit()
                                    break_to_append = True
                                else:
                                    raise IdempotencyConflictError(
                                        f"idempotency_key {key!r} references missing StateEvent {match.event_id!r}"
                                    )
                            else:
                                break_to_append = False
                            if not break_to_append:
                                assert existing is not None
                                ex_sha, ex_ev = existing
                                same_intent = (
                                    ex_ev.event_type == event_type
                                    and ex_ev.target_node_id == target_node_id
                                    and ex_ev.actor == actor
                                    and ex_ev.reason == reason
                                    and ex_ev.expected_predecessor_id == expected_predecessor_id
                                    and tuple(ex_ev.resolved_conflict_event_ids)
                                    == resolved_conflict_event_ids
                                )
                                if not same_intent:
                                    raise IdempotencyConflictError(
                                        f"idempotency_key {key!r} already bound to different transition intent"
                                    )
                                if match.sqlite_status != "COMMITTED":
                                    self._journal.upsert_sync_manifest_in_tx(
                                        conn,
                                        file_path=self.config.state_events_path,
                                        file_relpath=state_events_relpath,
                                        node_id=None,
                                        file_kind="state_events",
                                        file_sha256=compute_sha256_file(self.config.state_events_path),
                                    )
                                    self._journal.upsert_write_journal_in_tx(
                                        conn,
                                        tx_id=match.tx_id,
                                        idempotency_key=key,
                                        operation="append_state_event",
                                        target_relpath=state_events_relpath,
                                        expected_sha256=ex_sha,
                                        status="COMMITTED",
                                    )
                                conn.commit()
                                if match.journal_status != "COMMITTED":
                                    self._journal.mark_committed(
                                        tx_id=match.tx_id,
                                        operation="append_state_event",
                                        target_relpath=state_events_relpath,
                                        expected_sha256=ex_sha,
                                        idempotency_key=key,
                                        event_id=ex_ev.event_id,
                                    )
                                return ex_ev
                        else:
                            conn.commit()
                    except Exception:
                        conn.rollback()
                        raise

            ev = StateEvent(
                event_id=generate_ulid(),
                event_type=event_type,
                target_node_id=target_node_id,
                actor=actor,
                created_at=created_at or _utc_now_z(),
                expected_predecessor_id=expected_predecessor_id,
                resolved_conflict_event_ids=resolved_conflict_event_ids,
                reason=reason,
            )
            return self.append_state_event(ev, idempotency_key=key, fault_hook=fault_hook)

    @_require_service_ready
    def approve_node(
        self,
        node_id: str,
        *,
        actor: str,
        reason: str | None = None,
        created_at: str | None = None,
        idempotency_key: str | None = None,
        fault_hook: FaultHook | None = None,
    ) -> StateEvent:
        with self._lock.acquire():
            nodes, _ = self._repo._scan_authoritative_nodes()
            if node_id not in nodes:
                raise NodeNotFoundError(f"Target node {node_id!r} does not exist")
            return self._replay_or_append_convenience_event(
                event_type=StateEventType.APPROVE,
                target_node_id=node_id,
                actor=actor,
                reason=reason,
                created_at=created_at,
                idempotency_key=idempotency_key,
                expected_predecessor_id=nodes[node_id].supersedes,
                fault_hook=fault_hook,
            )

    @_require_service_ready
    def reject_node(
        self,
        node_id: str,
        *,
        actor: str,
        reason: str | None = None,
        created_at: str | None = None,
        idempotency_key: str | None = None,
        fault_hook: FaultHook | None = None,
    ) -> StateEvent:
        return self._replay_or_append_convenience_event(
            event_type=StateEventType.REJECT,
            target_node_id=node_id,
            actor=actor,
            reason=reason,
            created_at=created_at,
            idempotency_key=idempotency_key,
            fault_hook=fault_hook,
        )

    @_require_service_ready
    def archive_node(
        self,
        node_id: str,
        *,
        actor: str,
        reason: str | None = None,
        created_at: str | None = None,
        idempotency_key: str | None = None,
        fault_hook: FaultHook | None = None,
    ) -> StateEvent:
        return self._replay_or_append_convenience_event(
            event_type=StateEventType.ARCHIVE,
            target_node_id=node_id,
            actor=actor,
            reason=reason,
            created_at=created_at,
            idempotency_key=idempotency_key,
            fault_hook=fault_hook,
        )

    @_require_service_ready
    def resolve_conflict(
        self,
        *,
        winning_node_id: str,
        resolved_conflict_event_ids: Sequence[str],
        actor: str,
        reason: str,
        created_at: str | None = None,
        idempotency_key: str | None = None,
        fault_hook: FaultHook | None = None,
    ) -> StateEvent:
        with self._lock.acquire():
            nodes, _ = self._repo._scan_authoritative_nodes()
            if winning_node_id not in nodes:
                raise NodeNotFoundError(f"Winning node {winning_node_id!r} does not exist")
            return self._replay_or_append_convenience_event(
                event_type=StateEventType.RESOLVE_CONFLICT,
                target_node_id=winning_node_id,
                actor=actor,
                reason=reason,
                created_at=created_at,
                idempotency_key=idempotency_key,
                expected_predecessor_id=nodes[winning_node_id].supersedes,
                resolved_conflict_event_ids=tuple(resolved_conflict_event_ids),
                fault_hook=fault_hook,
            )

    @_require_service_ready
    def append_feedback(
        self,
        event: FeedbackEvent,
        *,
        idempotency_key: str | None = None,
        fault_hook: FaultHook | None = None,
    ) -> WriteResult:
        """Append ``FeedbackEvent`` durably and update LTP + ``sync_manifest`` + ``write_journal``."""
        key = validate_idempotency_key(idempotency_key)
        fb_relpath = self.config.feedback_log_path.relative_to(self.config.vault_root).as_posix()
        line_bytes = (event.model_dump_json() + "\n").encode("utf-8")
        line_sha = compute_sha256_bytes(line_bytes)

        with self._lock.acquire():
            self._repo.sqlite.initialize()
            needs_step7 = False
            write_res_fb: WriteResult | None = None
            sqlite_step6_exc_fb: sqlite3.OperationalError | None = None
            with self._repo.sqlite.connect() as conn:
                conn.execute("BEGIN IMMEDIATE")
                try:
                    fb_match: IdempotencyMatch | None = None
                    if key is not None:
                        fb_match = self._journal.lookup_idempotency_key(
                            key, conn=conn, repair_truncated_tail=True
                        )
                        if fb_match is not None:
                            if (
                                fb_match.operation != "append_feedback_event"
                                or fb_match.target_relpath != fb_relpath
                                or fb_match.expected_sha256 != line_sha
                            ):
                                raise IdempotencyConflictError(
                                    f"idempotency_key {key!r} already bound to different feedback/operation"
                                )
                            if fb_match.is_fully_committed:
                                conn.commit()
                                return WriteResult(
                                    path=self.config.feedback_log_path,
                                    relpath=fb_relpath,
                                    sha256=line_sha,
                                    size_bytes=len(line_bytes),
                                    tx_id=fb_match.tx_id,
                                    idempotent_replay=True,
                                    file_sync=None,
                                    dir_sync=None,
                                    journal_status="COMMITTED",
                                )

                    write_res_fb = self._repo.files.append_feedback_event(
                        event,
                        idempotency_key=key,
                        auto_commit_file_tx=False,
                        fault_hook=fault_hook,
                    )
                    if fault_hook is not None:
                        fault_hook("before_sqlite_commit")

                    if event.feedback_type in (FeedbackType.ACCESS, FeedbackType.ADOPT):
                        if not write_res_fb.idempotent_replay:
                            ts = event.model_dump(mode="json")["created_at"]
                            conn.execute(
                                """
                                UPDATE memory_nodes
                                SET ltp_count = ltp_count + 1,
                                    last_accessed_at = CASE
                                        WHEN last_accessed_at IS NULL OR ? > last_accessed_at THEN ?
                                        ELSE last_accessed_at
                                    END
                                WHERE id = ?
                                """,
                                (ts, ts, event.target_node_id),
                            )
                        elif fb_match is None or fb_match.sqlite_status != "COMMITTED":
                            # Idempotent crash-heal: recompute exact LTP from authoritative feedback.jsonl
                            ltp_map = self._repo._compute_feedback_ltp()
                            cnt, last_ts = ltp_map.get(event.target_node_id, (0, None))
                            conn.execute(
                                """
                                UPDATE memory_nodes
                                SET ltp_count = ?, last_accessed_at = ?
                                WHERE id = ?
                                """,
                                (cnt, last_ts, event.target_node_id),
                            )

                    self._journal.upsert_sync_manifest_in_tx(
                        conn,
                        file_path=self.config.feedback_log_path,
                        file_relpath=fb_relpath,
                        node_id=None,
                        file_kind="feedback",
                        file_sha256=compute_sha256_file(self.config.feedback_log_path),
                    )
                    self._journal.upsert_write_journal_in_tx(
                        conn,
                        tx_id=write_res_fb.tx_id,
                        idempotency_key=key,
                        operation="append_feedback_event",
                        target_relpath=fb_relpath,
                        expected_sha256=write_res_fb.sha256,
                        status="COMMITTED",
                    )
                    conn.commit()
                    needs_step7 = write_res_fb.journal_status != "COMMITTED"
                except sqlite3.OperationalError as exc:
                    conn.rollback()
                    if write_res_fb is None:
                        raise
                    sqlite_step6_exc_fb = exc
                except Exception:
                    conn.rollback()
                    raise

            assert write_res_fb is not None
            if sqlite_step6_exc_fb is not None:
                self._retry_sqlite_step6_after_file_committed(
                    tx_id=write_res_fb.tx_id,
                    idempotency_key=key,
                    operation="append_feedback_event",
                    file_path=self.config.feedback_log_path,
                    file_relpath=fb_relpath,
                    node_id=None,
                    file_kind="feedback",
                    expected_sha256=write_res_fb.sha256,
                    fault_hook=fault_hook,
                    first_exc=sqlite_step6_exc_fb,
                )
                needs_step7 = write_res_fb.journal_status != "COMMITTED"

            if fault_hook is not None and needs_step7:
                fault_hook("after_sqlite_commit_before_journal_committed")

            if needs_step7:
                self._journal.mark_committed(
                    tx_id=write_res_fb.tx_id,
                    operation="append_feedback_event",
                    target_relpath=fb_relpath,
                    expected_sha256=write_res_fb.sha256,
                    idempotency_key=key,
                    event_id=event.event_id,
                )

            return WriteResult(
                path=write_res_fb.path,
                relpath=write_res_fb.relpath,
                sha256=write_res_fb.sha256,
                size_bytes=write_res_fb.size_bytes,
                tx_id=write_res_fb.tx_id,
                idempotent_replay=write_res_fb.idempotent_replay,
                file_sync=write_res_fb.file_sync,
                dir_sync=write_res_fb.dir_sync,
                journal_status="COMMITTED",
            )

    # --- Read Pass-Throughs (delegated to underlying StorageRepository) ---

    @_require_service_ready
    def get_node_record(self, node_id: str) -> dict[str, Any] | None:
        return self._repo.get_node_record(node_id)

    @_require_service_ready
    def list_node_records(self) -> list[dict[str, Any]]:
        return self._repo.list_node_records()

    @_require_service_ready
    def get_projection_meta(self) -> dict[str, Any]:
        return self._repo.sqlite.get_projection_meta()

    @_require_service_ready
    def search_lexical(
        self,
        query: str,
        *,
        limit: int = 5,
        theta_lexical: float = 0.0,
        exact_model_only: bool = False,
    ) -> list[LexicalSearchHit]:
        return self._repo.search_lexical(
            query,
            limit=limit,
            theta_lexical=theta_lexical,
            exact_model_only=exact_model_only,
        )


__all__ = [
    "ProjectionCatchUpStatus",
    "StartupRecoveryError",
    "TransactionalStore",
]
