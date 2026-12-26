"""Disposable SQLite derived index store for Synapse-Core v2.1.2 (Task 1.4A).

Implements ``docs/ARCHITECTURE_v2.1.md`` (§1.3, §2.3, §2.4, §3.2, §4.2 P-01, §4.3, §5.2):
- Strict disposable derived role: lives strictly at ``.synapse/index.db`` and can be
  deleted and deterministically rebuilt from authoritative files at any time.
- Mandatory PRAGMAs on every connection: ``WAL``, ``busy_timeout=5000``,
  ``foreign_keys=ON``, ``secure_delete=ON``, and ``PRAGMA user_version`` tracking.
- All 5 orthogonal partial unique indexes (4 active slot uniqueness + 1 monotonic
  ``ever_activated = 1`` formal successor uniqueness).
- Table A & single-row Table B CHECK constraints, with explicit locked-opaque-stub
  exemption and plaintext-leakage refusal for ``privacy_level = 'vault_secret'``.
- ``BEFORE UPDATE`` guardrail trigger preventing ``ever_activated: 1 -> 0``
  (explicitly documented as a defensive guardrail only — NOT the historical truth
  source, which resides solely in immutable authoritative files + state events).
- ``projection_meta`` tracking ``(last_processed_event_id, last_processed_event_hash)``
  separately from ``(last_applied_event_id, last_applied_event_hash)`` (P-02).
- Three-column FTS5 virtual table (``fts_model_exact``, ``fts_title_tokens``,
  ``fts_body_tokens``) with ``unicode61 tokenchars '_'`` and zero ``vault_secret``
  indexing.

Strict scope boundaries (Task 1.4A):
- No vector / sqlite-vec / ONNX model calls (Task 4.1).
- No AES-GCM or Keychain calls (Task 3.4).
- No Phase 2 TransactionalStore or full Task 1.5 event replay state machine.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from synapse_core.config import SynapseConfig, VaultPathGuard
from synapse_core.kernel.models import (
    CapsuleMetadata,
    EffectiveStatus,
    MemoryEdge,
    MemoryNode,
    PrivacyLevel,
    SecretExposureError,
    is_opaque_capsule_id,
)
from synapse_core.storage.fts_tokenizer import (
    CUSTOM_BM25_WEIGHTS,
    bm25_to_lexical_score,
    build_custom_fts5_query,
    tokenize_document,
)

# Derived SQLite DDL schema version (PRAGMA user_version):
# - v1 (Task 1.4): initial derived schema
# - v2 (Task 1.5/1.6): removed redundant initial_status='candidate' + trust_tier='verified'
#   CHECK so Core Self candidate promotion to (active, verified) succeeds; triggers
#   rebuild-index on any existing v1 index.db.
SCHEMA_USER_VERSION = 2

_WS_CHARS = "' ' || char(9) || char(10) || char(13)"


def _utc_now_z() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


class SqliteStoreError(RuntimeError):
    """Base error for disposable SQLite derived index operations."""


class SchemaVersionMismatchError(SqliteStoreError):
    """Raised when ``.synapse/index.db`` ``PRAGMA user_version`` requires ``rebuild-index``."""


@dataclass(frozen=True, slots=True)
class SecretStubInput:
    """Minimal-exposure locked opaque stub record for ``vault_secret`` (P-01)."""

    id: str
    schema_version: str
    capsule_id: str | None
    public_alias: str
    file_relpath: str
    file_sha256: str
    crypto_header: dict[str, Any] | None = None


@dataclass(frozen=True, slots=True)
class LexicalSearchHit:
    """Single FTS5 lexical search result with fixed global score ``s_lex`` in ``[0, 1)``."""

    node_id: str
    raw_bm25: float
    score: float


# ---------------------------------------------------------------------------
# DDL Definition (verified directly against SQLite 3.50.4)
# ---------------------------------------------------------------------------

_DDL_STATEMENTS: tuple[str, ...] = (
    # 1. Capsules registry (derived projection of capsules/<id>/capsule.yaml)
    f"""
    CREATE TABLE IF NOT EXISTS capsules (
        capsule_id TEXT PRIMARY KEY CHECK (
            length(trim(capsule_id, {_WS_CHARS})) > 0
            AND capsule_id = trim(capsule_id, {_WS_CHARS})
            AND capsule_id != 'core_self'
            AND instr(capsule_id, '/') = 0
            AND instr(capsule_id, '..') = 0
        ),
        schema_version TEXT NOT NULL CHECK (length(trim(schema_version, {_WS_CHARS})) > 0),
        rigor_profile TEXT NOT NULL CHECK (rigor_profile IN ('strict', 'balanced', 'fluid')),
        capsule_status TEXT NOT NULL CHECK (capsule_status IN ('active', 'distilling', 'frozen')),
        frozen_at TEXT,
        created_at TEXT NOT NULL CHECK (length(trim(created_at, {_WS_CHARS})) > 0),
        updated_at TEXT NOT NULL CHECK (length(trim(updated_at, {_WS_CHARS})) > 0),
        CHECK (
            (capsule_status = 'frozen' AND frozen_at IS NOT NULL AND length(trim(frozen_at, {_WS_CHARS})) > 0)
            OR (capsule_status != 'frozen' AND frozen_at IS NULL)
        ),
        CHECK (frozen_at IS NULL OR frozen_at >= created_at)
    )
    """,
    # 2. Memory nodes (non-secret full metadata + vault_secret locked opaque stub exemption)
    f"""
    CREATE TABLE IF NOT EXISTS memory_nodes (
        id TEXT PRIMARY KEY CHECK (
            length(id) = 26
            AND id = trim(id, {_WS_CHARS})
            AND NOT (id GLOB '*[^0-9A-HJKMNP-TV-Z]*')
        ),
        schema_version TEXT NOT NULL CHECK (length(trim(schema_version, {_WS_CHARS})) > 0),
        privacy_level TEXT NOT NULL CHECK (privacy_level IN ('public', 'personal', 'vault_secret')),
        capsule_id TEXT,
        public_alias TEXT CHECK (
            public_alias IS NULL
            OR (
                length(trim(public_alias, {_WS_CHARS})) > 0
                AND public_alias = trim(public_alias, {_WS_CHARS})
            )
        ),
        zone TEXT CHECK (
            zone IS NULL OR zone IN ('working', 'episodic', 'factual', 'preference', 'summary', 'procedural')
        ),
        scope TEXT CHECK (
            scope IS NULL OR scope IN ('core_self', 'capsule', 'entity_sandbox')
        ),
        entity_ref TEXT,
        title TEXT,
        content TEXT,
        binding_scope TEXT CHECK (
            binding_scope IS NULL OR binding_scope IN ('entity_default', 'context_override', 'standalone')
        ),
        slot_key TEXT,
        context_id TEXT,
        initial_status TEXT CHECK (
            initial_status IS NULL OR initial_status IN ('candidate', 'active')
        ),
        effective_status TEXT NOT NULL CHECK (
            effective_status IN (
                'candidate', 'active', 'superseded', 'archived',
                'rejected', 'conflict_quarantined', 'locked_opaque'
            )
        ),
        ever_activated INTEGER NOT NULL DEFAULT 0 CHECK (ever_activated IN (0, 1)),
        supersedes TEXT,
        superseded_by TEXT,
        reverted_from TEXT,
        immune INTEGER CHECK (immune IS NULL OR immune IN (0, 1)),
        trust_tier TEXT CHECK (
            trust_tier IS NULL OR trust_tier IN ('verified', 'observed', 'inferred')
        ),
        provenance_json TEXT,
        modalities_json TEXT,
        context_triggers_json TEXT,
        created_at TEXT,
        ltp_count INTEGER NOT NULL DEFAULT 0 CHECK (ltp_count >= 0),
        last_accessed_at TEXT,
        file_relpath TEXT NOT NULL CHECK (length(trim(file_relpath, {_WS_CHARS})) > 0),
        file_sha256 TEXT NOT NULL CHECK (length(file_sha256) = 64 AND NOT (file_sha256 GLOB '*[^0-9a-f]*')),
        crypto_header_json TEXT,

        -- P-01 Minimal-exposure locked opaque stub vs non-secret node invariants
        CHECK (
            (
                privacy_level = 'vault_secret'
                AND effective_status = 'locked_opaque'
                AND ever_activated = 0
                AND public_alias IS NOT NULL
                AND length(trim(public_alias, {_WS_CHARS})) > 0
                AND (
                    capsule_id IS NULL
                    OR (
                        capsule_id GLOB 'cap_*'
                        AND (
                            (length(capsule_id) BETWEEN 12 AND 68 AND NOT (substr(capsule_id, 5) GLOB '*[^0-9a-f]*'))
                            OR (length(capsule_id) = 30 AND substr(capsule_id, 5, 1) GLOB '[0-7]' AND NOT (substr(capsule_id, 5) GLOB '*[^0-9a-hjkmnp-tv-z]*'))
                        )
                    )
                )
                AND zone IS NULL
                AND scope IS NULL
                AND entity_ref IS NULL
                AND title IS NULL
                AND content IS NULL
                AND binding_scope IS NULL
                AND slot_key IS NULL
                AND context_id IS NULL
                AND initial_status IS NULL
                AND supersedes IS NULL
                AND superseded_by IS NULL
                AND reverted_from IS NULL
                AND immune IS NULL
                AND trust_tier IS NULL
                AND provenance_json IS NULL
                AND context_triggers_json IS NULL
                AND created_at IS NULL
            )
            OR (
                privacy_level != 'vault_secret'
                AND effective_status != 'locked_opaque'
                AND capsule_id IS NOT NULL
                AND length(trim(capsule_id, {_WS_CHARS})) > 0
                AND capsule_id = trim(capsule_id, {_WS_CHARS})
                AND length(capsule_id) <= 64
                AND substr(capsule_id, 1, 1) GLOB '[a-z0-9]'
                AND NOT (capsule_id GLOB '*[^a-z0-9_-]*')
                AND zone IS NOT NULL
                AND scope IS NOT NULL
                AND title IS NOT NULL
                AND length(trim(title, {_WS_CHARS})) > 0
                AND content IS NOT NULL
                AND length(trim(content, {_WS_CHARS})) > 0
                AND binding_scope IS NOT NULL
                AND initial_status IS NOT NULL
                AND immune IS NOT NULL
                AND trust_tier IS NOT NULL
                AND created_at IS NOT NULL
                AND length(trim(created_at, {_WS_CHARS})) > 0

                -- Table A: Space / Scope / Entity invariants
                AND (
                    (scope = 'core_self' AND capsule_id = 'core_self' AND entity_ref IS NULL AND binding_scope != 'context_override')
                    OR (scope = 'capsule' AND capsule_id != 'core_self' AND entity_ref IS NULL)
                    OR (
                        scope = 'entity_sandbox'
                        AND capsule_id != 'core_self'
                        AND entity_ref IS NOT NULL
                        AND entity_ref = trim(entity_ref, {_WS_CHARS})
                        AND instr(entity_ref, ':') > 1
                        AND instr(entity_ref, ':') < length(entity_ref)
                        AND instr(substr(entity_ref, instr(entity_ref, ':') + 1), ':') = 0
                        AND instr(entity_ref, '..') = 0
                        AND instr(entity_ref, '/') = 0
                        AND instr(entity_ref, ' ') = 0
                        AND substr(entity_ref, 1, 1) GLOB '[a-z]'
                        AND NOT (substr(entity_ref, 1, instr(entity_ref, ':') - 1) GLOB '*[^a-z0-9_]*')
                        AND length(substr(entity_ref, 1, instr(entity_ref, ':') - 1)) <= 32
                        AND substr(entity_ref, instr(entity_ref, ':') + 1, 1) GLOB '[a-z0-9]'
                        AND NOT (substr(entity_ref, instr(entity_ref, ':') + 1) GLOB '*[^a-z0-9._-]*')
                        AND length(substr(entity_ref, instr(entity_ref, ':') + 1)) <= 64
                    )
                )

                -- Table A: Slot binding invariants
                AND (
                    (binding_scope = 'standalone' AND slot_key IS NULL AND context_id IS NULL)
                    OR (
                        binding_scope = 'entity_default'
                        AND slot_key IS NOT NULL
                        AND length(trim(slot_key, {_WS_CHARS})) > 0
                        AND slot_key = trim(slot_key, {_WS_CHARS})
                        AND context_id IS NULL
                    )
                    OR (
                        binding_scope = 'context_override'
                        AND slot_key IS NOT NULL
                        AND length(trim(slot_key, {_WS_CHARS})) > 0
                        AND slot_key = trim(slot_key, {_WS_CHARS})
                        AND context_id IS NOT NULL
                        AND length(trim(context_id, {_WS_CHARS})) > 0
                        AND context_id = trim(context_id, {_WS_CHARS})
                    )
                )

                -- Table B single-row global invariants & ever_activated consistency (§2.4 & §3.2)
                -- Note: initial_status='candidate' + trust_tier='verified' is valid ONLY after
                -- formal promotion to effective_status='active' (e.g. Core Self candidate APPROVE).
                AND NOT (effective_status = 'candidate' AND trust_tier = 'verified')
                AND NOT (scope = 'core_self' AND effective_status = 'active' AND trust_tier != 'verified')
                AND NOT (initial_status = 'active' AND ever_activated = 0)
                AND NOT (effective_status = 'active' AND ever_activated = 0)
                AND NOT (effective_status = 'candidate' AND ever_activated = 1)

                -- Self-loop & append-only rollback guards
                AND (supersedes IS NULL OR supersedes != id)
                AND (superseded_by IS NULL OR superseded_by != id)
                AND (reverted_from IS NULL OR (reverted_from != id AND supersedes IS NOT NULL))
            )
        )
    )
    """,
    # 5 Orthogonal Partial Unique Indexes (ARCHITECTURE §3.2 — verbatim semantics)
    """
    CREATE UNIQUE INDEX IF NOT EXISTS idx_unique_active_entity_default
    ON memory_nodes (capsule_id, entity_ref, slot_key)
    WHERE binding_scope = 'entity_default' AND entity_ref IS NOT NULL AND effective_status = 'active'
    """,
    """
    CREATE UNIQUE INDEX IF NOT EXISTS idx_unique_active_capsule_default
    ON memory_nodes (capsule_id, slot_key)
    WHERE binding_scope = 'entity_default' AND entity_ref IS NULL AND effective_status = 'active'
    """,
    """
    CREATE UNIQUE INDEX IF NOT EXISTS idx_unique_active_entity_override
    ON memory_nodes (capsule_id, entity_ref, context_id, slot_key)
    WHERE binding_scope = 'context_override' AND entity_ref IS NOT NULL AND effective_status = 'active'
    """,
    """
    CREATE UNIQUE INDEX IF NOT EXISTS idx_unique_active_capsule_override
    ON memory_nodes (capsule_id, context_id, slot_key)
    WHERE binding_scope = 'context_override' AND entity_ref IS NULL AND effective_status = 'active'
    """,
    """
    CREATE UNIQUE INDEX IF NOT EXISTS idx_unique_effective_successor
    ON memory_nodes (supersedes)
    WHERE supersedes IS NOT NULL AND ever_activated = 1
    """,
    # Monotonic ever_activated guardrail trigger (defensive guardrail ONLY — P-02)
    """
    CREATE TRIGGER IF NOT EXISTS trg_prevent_ever_activated_downgrade
    BEFORE UPDATE OF ever_activated ON memory_nodes
    WHEN OLD.ever_activated = 1 AND NEW.ever_activated = 0
    BEGIN
        SELECT RAISE(ABORT, 'ever_activated is monotonic and cannot transition from 1 to 0');
    END
    """,
    # 3. Four-type strong edges table (derived projection; FK enforces node existence)
    """
    CREATE TABLE IF NOT EXISTS memory_edges (
        source_id TEXT NOT NULL REFERENCES memory_nodes(id) ON DELETE CASCADE,
        target_id TEXT NOT NULL REFERENCES memory_nodes(id) ON DELETE CASCADE,
        edge_type TEXT NOT NULL CHECK (
            edge_type IN ('BELONGS_TO', 'DERIVED_FROM', 'CAUSED_BY', 'SUPERSEDED_BY')
        ),
        weight REAL NOT NULL DEFAULT 1.0 CHECK (weight > 0.0 AND weight <= 1.0),
        derived INTEGER NOT NULL DEFAULT 0 CHECK (derived IN (0, 1)),
        PRIMARY KEY (source_id, target_id, edge_type),
        CHECK (source_id != target_id),
        CHECK (edge_type != 'SUPERSEDED_BY' OR derived = 1)
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_memory_edges_target
    ON memory_edges (target_id, edge_type)
    """,
    # 4. Projection metadata cursor table (P-02: distinguishes processed vs applied events)
    """
    CREATE TABLE IF NOT EXISTS projection_meta (
        singleton_id INTEGER PRIMARY KEY CHECK (singleton_id = 1),
        last_processed_event_id TEXT,
        last_processed_event_hash TEXT CHECK (
            last_processed_event_hash IS NULL
            OR (length(last_processed_event_hash) = 64 AND NOT (last_processed_event_hash GLOB '*[^0-9a-f]*'))
        ),
        last_applied_event_id TEXT,
        last_applied_event_hash TEXT CHECK (
            last_applied_event_hash IS NULL
            OR (length(last_applied_event_hash) = 64 AND NOT (last_applied_event_hash GLOB '*[^0-9a-f]*'))
        ),
        schema_version TEXT NOT NULL DEFAULT '2.1.2',
        updated_at TEXT NOT NULL,
        CHECK ((last_processed_event_id IS NULL) = (last_processed_event_hash IS NULL)),
        CHECK ((last_applied_event_id IS NULL) = (last_applied_event_hash IS NULL))
    )
    """,
    # 5. Derived write_journal mirror
    """
    CREATE TABLE IF NOT EXISTS write_journal (
        tx_id TEXT PRIMARY KEY,
        idempotency_key TEXT UNIQUE,
        operation TEXT NOT NULL,
        target_relpath TEXT NOT NULL,
        expected_sha256 TEXT NOT NULL CHECK (length(expected_sha256) = 64),
        status TEXT NOT NULL CHECK (status IN ('PENDING', 'FILE_COMMITTED', 'COMMITTED', 'ABORTED')),
        updated_at TEXT NOT NULL
    )
    """,
    # 6. File hash reconciliation table (sync_manifest)
    """
    CREATE TABLE IF NOT EXISTS sync_manifest (
        file_relpath TEXT PRIMARY KEY,
        node_id TEXT,
        file_kind TEXT NOT NULL CHECK (
            file_kind IN ('node', 'capsule', 'state_events', 'feedback', 'secret_envelope')
        ),
        file_sha256 TEXT NOT NULL CHECK (length(file_sha256) = 64),
        file_size INTEGER NOT NULL CHECK (file_size >= 0),
        mtime_ns INTEGER NOT NULL,
        synced_at TEXT NOT NULL
    )
    """,
    # 7. Async embedding jobs queue schema stub (Phase 4 vector worker — no vector ops in Task 1.4)
    """
    CREATE TABLE IF NOT EXISTS embedding_jobs (
        job_id TEXT PRIMARY KEY,
        node_id TEXT NOT NULL REFERENCES memory_nodes(id) ON DELETE CASCADE,
        model_gen_id TEXT NOT NULL,
        status TEXT NOT NULL CHECK (status IN ('pending', 'running', 'done', 'failed')),
        attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
        last_error TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    )
    """,
    # 8. Three-column FTS5 virtual table (custom pre-tokenized; vault_secret NEVER inserted)
    """
    CREATE VIRTUAL TABLE IF NOT EXISTS memory_fts USING fts5(
        node_id UNINDEXED,
        fts_model_exact,
        fts_title_tokens,
        fts_body_tokens,
        tokenize = "unicode61 tokenchars '_'"
    )
    """,
)


class SqliteDerivedStore:
    """Disposable derived SQLite + FTS5 index store rooted at ``.synapse/index.db``."""

    def __init__(self, config: SynapseConfig) -> None:
        self._config = config
        self._db_path = VaultPathGuard.assert_safe_write_path(
            config.vault_root, config.index_db_path
        )

    @property
    def db_path(self) -> Path:
        return self._db_path

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        """Open a SQLite connection with mandatory v2.1.2 PRAGMAs applied."""
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self._db_path), timeout=5.0)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA journal_mode = WAL")
            conn.execute("PRAGMA busy_timeout = 5000")
            conn.execute("PRAGMA foreign_keys = ON")
            conn.execute("PRAGMA secure_delete = ON")
            yield conn
        finally:
            conn.close()

    def get_user_version(self) -> int:
        if not self._db_path.exists():
            return 0
        with self.connect() as conn:
            return int(conn.execute("PRAGMA user_version").fetchone()[0])

    def needs_schema_rebuild(self) -> bool:
        ver = self.get_user_version()
        return ver != 0 and ver != SCHEMA_USER_VERSION

    def initialize(self, *, allow_version_mismatch: bool = False) -> None:
        """Create all derived tables, 5 partial unique indexes, trigger, and FTS5 table."""
        with self.connect() as conn:
            current_ver = int(conn.execute("PRAGMA user_version").fetchone()[0])
            if current_ver != 0 and current_ver != SCHEMA_USER_VERSION and not allow_version_mismatch:
                raise SchemaVersionMismatchError(
                    f"Derived index.db PRAGMA user_version={current_ver} != expected {SCHEMA_USER_VERSION}; "
                    f"rebuild-index required."
                )
            for stmt in _DDL_STATEMENTS:
                conn.execute(stmt)
            conn.execute(
                """
                INSERT OR IGNORE INTO projection_meta (
                    singleton_id,
                    last_processed_event_id,
                    last_processed_event_hash,
                    last_applied_event_id,
                    last_applied_event_hash,
                    schema_version,
                    updated_at
                ) VALUES (1, NULL, NULL, NULL, NULL, '2.1.2', ?)
                """,
                (_utc_now_z(),),
            )
            if current_ver == 0:
                conn.execute(f"PRAGMA user_version = {SCHEMA_USER_VERSION}")
            conn.commit()

    def delete_database_files(self) -> None:
        """Delete disposable ``.synapse/index.db`` and ``.synapse/vectors.db`` with sidecars."""
        vectors_db = self._db_path.parent / "vectors.db"
        for base in (self._db_path, vectors_db):
            for suffix in ("", "-wal", "-shm"):
                p = Path(f"{base}{suffix}")
                if p.exists() and not p.is_symlink():
                    p.unlink()

    # --- Derived CRUD operations ---

    def upsert_capsule(self, meta: CapsuleMetadata) -> None:
        now = _utc_now_z()
        data = meta.model_dump(mode="json")
        with self.connect() as conn:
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
            conn.commit()

    def get_capsule(self, capsule_id: str) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT * FROM capsules WHERE capsule_id = ?", (capsule_id,)
            ).fetchone()
            return dict(row) if row is not None else None

    def upsert_node(
        self,
        node: MemoryNode,
        *,
        effective_status: EffectiveStatus,
        ever_activated: int,
        file_relpath: str,
        file_sha256: str,
        superseded_by: str | None = None,
        ltp_count: int = 0,
        last_accessed_at: str | None = None,
    ) -> None:
        """Insert or update a non-secret ``MemoryNode`` in ``memory_nodes`` and ``memory_fts``."""
        if node.privacy_level == PrivacyLevel.VAULT_SECRET:
            raise SecretExposureError(
                "Refusing to index vault_secret MemoryNode via upsert_node; use upsert_secret_stub()."
            )
        d = node.model_dump(mode="json")
        toks = tokenize_document(node.title, node.content)
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO memory_nodes (
                    id, schema_version, privacy_level, capsule_id, public_alias,
                    zone, scope, entity_ref, title, content,
                    binding_scope, slot_key, context_id,
                    initial_status, effective_status, ever_activated,
                    supersedes, superseded_by, reverted_from,
                    immune, trust_tier,
                    provenance_json, modalities_json, context_triggers_json,
                    created_at, ltp_count, last_accessed_at,
                    file_relpath, file_sha256, crypto_header_json
                ) VALUES (
                    ?, ?, ?, ?, ?,
                    ?, ?, ?, ?, ?,
                    ?, ?, ?,
                    ?, ?, ?,
                    ?, ?, ?,
                    ?, ?,
                    ?, ?, ?,
                    ?, ?, ?,
                    ?, ?, NULL
                )
                ON CONFLICT(id) DO UPDATE SET
                    schema_version = excluded.schema_version,
                    privacy_level = excluded.privacy_level,
                    capsule_id = excluded.capsule_id,
                    public_alias = excluded.public_alias,
                    zone = excluded.zone,
                    scope = excluded.scope,
                    entity_ref = excluded.entity_ref,
                    title = excluded.title,
                    content = excluded.content,
                    binding_scope = excluded.binding_scope,
                    slot_key = excluded.slot_key,
                    context_id = excluded.context_id,
                    initial_status = excluded.initial_status,
                    effective_status = excluded.effective_status,
                    ever_activated = excluded.ever_activated,
                    supersedes = excluded.supersedes,
                    superseded_by = excluded.superseded_by,
                    reverted_from = excluded.reverted_from,
                    immune = excluded.immune,
                    trust_tier = excluded.trust_tier,
                    provenance_json = excluded.provenance_json,
                    modalities_json = excluded.modalities_json,
                    context_triggers_json = excluded.context_triggers_json,
                    created_at = excluded.created_at,
                    ltp_count = excluded.ltp_count,
                    last_accessed_at = excluded.last_accessed_at,
                    file_relpath = excluded.file_relpath,
                    file_sha256 = excluded.file_sha256,
                    crypto_header_json = NULL
                """,
                (
                    d["id"],
                    d["schema_version"],
                    d["privacy_level"],
                    d["capsule_id"],
                    d["public_alias"],
                    d["zone"],
                    d["scope"],
                    d["entity_ref"],
                    d["title"],
                    d["content"],
                    d["binding_scope"],
                    d["slot_key"],
                    d["context_id"],
                    d["initial_status"],
                    effective_status.value,
                    int(ever_activated),
                    d["supersedes"],
                    superseded_by,
                    d["reverted_from"],
                    1 if d["immune"] else 0,
                    d["trust_tier"],
                    json.dumps(d["provenance"], ensure_ascii=False) if d["provenance"] is not None else None,
                    json.dumps(d["modalities"], ensure_ascii=False),
                    json.dumps(d["context_triggers"], ensure_ascii=False),
                    d["created_at"],
                    int(ltp_count),
                    last_accessed_at,
                    file_relpath,
                    file_sha256,
                ),
            )
            conn.execute("DELETE FROM memory_fts WHERE node_id = ?", (d["id"],))
            conn.execute(
                """
                INSERT INTO memory_fts (
                    node_id, fts_model_exact, fts_title_tokens, fts_body_tokens
                ) VALUES (?, ?, ?, ?)
                """,
                (
                    d["id"],
                    toks.fts_model_exact,
                    toks.fts_title_tokens,
                    toks.fts_body_tokens,
                ),
            )
            conn.commit()

    def upsert_secret_stub(self, stub: SecretStubInput) -> None:
        """Insert or update a locked opaque ``vault_secret`` stub with ZERO FTS indexing (P-01)."""
        if stub.capsule_id is not None and not is_opaque_capsule_id(stub.capsule_id):
            raise SecretExposureError(
                "Refusing to persist semantic capsule_id in vault_secret locked opaque stub."
            )
        crypto_json = (
            json.dumps(stub.crypto_header, ensure_ascii=False, sort_keys=True)
            if stub.crypto_header is not None
            else None
        )
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO memory_nodes (
                    id, schema_version, privacy_level, capsule_id, public_alias,
                    zone, scope, entity_ref, title, content,
                    binding_scope, slot_key, context_id,
                    initial_status, effective_status, ever_activated,
                    supersedes, superseded_by, reverted_from,
                    immune, trust_tier,
                    provenance_json, modalities_json, context_triggers_json,
                    created_at, ltp_count, last_accessed_at,
                    file_relpath, file_sha256, crypto_header_json
                ) VALUES (
                    ?, ?, 'vault_secret', ?, ?,
                    NULL, NULL, NULL, NULL, NULL,
                    NULL, NULL, NULL,
                    NULL, 'locked_opaque', 0,
                    NULL, NULL, NULL,
                    NULL, NULL,
                    NULL, NULL, NULL,
                    NULL, 0, NULL,
                    ?, ?, ?
                )
                ON CONFLICT(id) DO UPDATE SET
                    schema_version = excluded.schema_version,
                    capsule_id = excluded.capsule_id,
                    public_alias = excluded.public_alias,
                    file_relpath = excluded.file_relpath,
                    file_sha256 = excluded.file_sha256,
                    crypto_header_json = excluded.crypto_header_json
                """,
                (
                    stub.id,
                    stub.schema_version,
                    stub.capsule_id,
                    stub.public_alias,
                    stub.file_relpath,
                    stub.file_sha256,
                    crypto_json,
                ),
            )
            # Belt-and-suspenders: guarantee zero FTS rows for vault_secret.
            conn.execute("DELETE FROM memory_fts WHERE node_id = ?", (stub.id,))
            conn.commit()

    def get_node(self, node_id: str) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT * FROM memory_nodes WHERE id = ?", (node_id,)
            ).fetchone()
            return dict(row) if row is not None else None

    def list_nodes(self) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute("SELECT * FROM memory_nodes ORDER BY id ASC").fetchall()
            return [dict(r) for r in rows]

    def upsert_edge(self, edge: MemoryEdge) -> None:
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO memory_edges (source_id, target_id, edge_type, weight, derived)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(source_id, target_id, edge_type) DO UPDATE SET
                    weight = excluded.weight,
                    derived = excluded.derived
                """,
                (
                    edge.source_id,
                    edge.target_id,
                    edge.edge_type.value,
                    float(edge.weight),
                    1 if edge.derived else 0,
                ),
            )
            conn.commit()

    def get_edges(self, *, source_id: str | None = None) -> list[dict[str, Any]]:
        with self.connect() as conn:
            if source_id is not None:
                rows = conn.execute(
                    "SELECT * FROM memory_edges WHERE source_id = ? ORDER BY source_id, target_id, edge_type",
                    (source_id,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM memory_edges ORDER BY source_id, target_id, edge_type"
                ).fetchall()
            return [dict(r) for r in rows]

    def get_projection_meta(self) -> dict[str, Any]:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT * FROM projection_meta WHERE singleton_id = 1"
            ).fetchone()
            if row is None:
                raise SqliteStoreError("projection_meta not initialized; call initialize() first")
            return dict(row)

    def update_projection_meta(
        self,
        *,
        last_processed_event_id: str | None,
        last_processed_event_hash: str | None,
        last_applied_event_id: str | None,
        last_applied_event_hash: str | None,
    ) -> None:
        with self.connect() as conn:
            conn.execute(
                """
                UPDATE projection_meta
                SET last_processed_event_id = ?,
                    last_processed_event_hash = ?,
                    last_applied_event_id = ?,
                    last_applied_event_hash = ?,
                    updated_at = ?
                WHERE singleton_id = 1
                """,
                (
                    last_processed_event_id,
                    last_processed_event_hash,
                    last_applied_event_id,
                    last_applied_event_hash,
                    _utc_now_z(),
                ),
            )
            conn.commit()

    # --- Lexical FTS5 Search (fixed global s_lex mapping; no dynamic normalization) ---

    def search_fts(
        self,
        query: str,
        *,
        limit: int = 5,
        theta_lexical: float = 0.0,
        exact_model_only: bool = False,
    ) -> list[LexicalSearchHit]:
        """Run lexical FTS5 search with fixed global ``s_lex`` mapping and post-rank ``theta`` filter."""
        fts_expr = build_custom_fts5_query(query, exact_model_only=exact_model_only)
        if fts_expr is None:
            return []
        w0, w1, w2, w3 = CUSTOM_BM25_WEIGHTS
        with self.connect() as conn:
            rows = conn.execute(
                """
                SELECT node_id, bm25(memory_fts, ?, ?, ?, ?) AS raw_bm25
                FROM memory_fts
                WHERE memory_fts MATCH ?
                ORDER BY raw_bm25 ASC, node_id ASC
                """,
                (w0, w1, w2, w3, fts_expr),
            ).fetchall()

        hits: list[LexicalSearchHit] = []
        for row in rows:
            raw_bm25 = float(row["raw_bm25"])
            score = bm25_to_lexical_score(raw_bm25)
            # Architecture §5.2: threshold filter AFTER scoring/ranking, BEFORE Top-K truncation.
            if score >= theta_lexical:
                hits.append(
                    LexicalSearchHit(
                        node_id=str(row["node_id"]),
                        raw_bm25=raw_bm25,
                        score=score,
                    )
                )
                if len(hits) >= limit:
                    break
        return hits

    # --- Full Disposable Rebuild from Authoritative Records ---

    def rebuild_from_records(
        self,
        *,
        capsules: Sequence[CapsuleMetadata],
        nodes: Sequence[tuple[MemoryNode, EffectiveStatus, int, str, str]],
        secret_stubs: Sequence[SecretStubInput],
        edges: Sequence[MemoryEdge],
    ) -> None:
        """Delete existing derived DB files and deterministically rebuild from authoritative records."""
        self.delete_database_files()
        self.initialize()
        for cap in capsules:
            self.upsert_capsule(cap)
        for node, eff_status, ever_act, relpath, sha in nodes:
            self.upsert_node(
                node,
                effective_status=eff_status,
                ever_activated=ever_act,
                file_relpath=relpath,
                file_sha256=sha,
            )
        for stub in secret_stubs:
            self.upsert_secret_stub(stub)
        for edge in edges:
            self.upsert_edge(edge)


__all__ = [
    "LexicalSearchHit",
    "SCHEMA_USER_VERSION",
    "SchemaVersionMismatchError",
    "SecretStubInput",
    "SqliteDerivedStore",
    "SqliteStoreError",
]
