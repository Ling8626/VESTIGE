"""Unit and DDL constraint tests for Task 1.4A: SQLite derived index store.

Verifies real SQLite 3.50.4 file-database behavior strictly inside ``tmp_path``:
- WAL, busy_timeout=5000, foreign_keys=ON, secure_delete=ON, PRAGMA user_version.
- All 5 orthogonal partial unique indexes (ARCHITECTURE §3.2).
- Table A & single-row Table B CHECK constraints + vault_secret locked opaque stub
  exemption & plaintext leakage refusal (P-01).
- ``ever_activated: 1 -> 0`` BEFORE UPDATE guardrail trigger AND explicit proof that
  direct ``DELETE + INSERT`` tampering bypasses a SQLite trigger while rebuilding from
  immutable authoritative records restores ``ever_activated = 1``.
- ``projection_meta`` separation between ``last_processed_event_*`` and
  ``last_applied_event_*`` (P-02).
- Disposable database deletion and full deterministic rebuild consistency.
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

import pytest

from synapse_core.config import SynapseConfig, VaultPathGuard
from synapse_core.kernel.models import (
    CapsuleMetadata,
    CapsuleStatus,
    EffectiveStatus,
    MemoryEdge,
    MemoryNode,
    RigorProfile,
    generate_ulid,
)
from synapse_core.storage.sqlite_store import (
    SCHEMA_USER_VERSION,
    SchemaVersionMismatchError,
    SecretStubInput,
    SqliteDerivedStore,
)
from synapse_core.storage.vault_files import compute_sha256_bytes, serialize_node_markdown

FIXTURE_PATH = Path(__file__).resolve().parents[1] / "fixtures" / "sample_nodes.json"
DUMMY_SHA = "a" * 64
DUMMY_SHA_2 = "b" * 64


def _make_db_store(tmp_path: Path) -> tuple[SynapseConfig, SqliteDerivedStore]:
    code_root = tmp_path / "code"
    vault_root = tmp_path / "vault"
    VaultPathGuard.assert_not_formal_vault(vault_root)
    VaultPathGuard.initialize_vault_skeleton(vault_root)
    cfg = SynapseConfig(vault_root=vault_root, code_root=code_root)
    store = SqliteDerivedStore(cfg)
    store.initialize()
    return cfg, store


def _raw_node_row(**overrides: Any) -> dict[str, Any]:
    row: dict[str, Any] = {
        "id": generate_ulid(),
        "schema_version": "2.1.2",
        "privacy_level": "personal",
        "capsule_id": "cap_alpha_01",
        "public_alias": None,
        "zone": "factual",
        "scope": "entity_sandbox",
        "entity_ref": "entity:partner_a",
        "title": "Sample Node Title",
        "content": "Sample node content body.",
        "binding_scope": "entity_default",
        "slot_key": "spec.delivery",
        "context_id": None,
        "initial_status": "active",
        "effective_status": "active",
        "ever_activated": 1,
        "supersedes": None,
        "superseded_by": None,
        "reverted_from": None,
        "immune": 1,
        "trust_tier": "verified",
        "provenance_json": None,
        "modalities_json": "[]",
        "context_triggers_json": "[]",
        "created_at": "2026-12-11T10:00:00Z",
        "ltp_count": 0,
        "last_accessed_at": None,
        "file_relpath": "capsules/cap_alpha_01/factual/sample.md",
        "file_sha256": DUMMY_SHA,
        "crypto_header_json": None,
    }
    row.update(overrides)
    return row


def _raw_insert_node(conn: sqlite3.Connection, row: dict[str, Any]) -> None:
    cols = list(row.keys())
    placeholders = ", ".join("?" for _ in cols)
    sql = f"INSERT INTO memory_nodes ({', '.join(cols)}) VALUES ({placeholders})"
    conn.execute(sql, [row[c] for c in cols])
    conn.commit()


def _make_node(**overrides: Any) -> MemoryNode:
    data: dict[str, Any] = {
        "id": generate_ulid(),
        "schema_version": "2.1.2",
        "capsule_id": "cap_alpha_01",
        "zone": "factual",
        "scope": "entity_sandbox",
        "entity_ref": "entity:partner_a",
        "title": "默认条款",
        "content": "车型T3-Pro配置2*12S，深圳交货。",
        "binding_scope": "entity_default",
        "slot_key": "spec.terms",
        "context_id": None,
        "initial_status": "active",
        "trust_tier": "verified",
        "created_at": "2026-12-11T10:00:00Z",
        "privacy_level": "personal",
    }
    data.update(overrides)
    return MemoryNode.model_validate(data)


# ---------------------------------------------------------------------------
# 1. Initialization, PRAGMAs, Tables, and PRAGMA user_version
# ---------------------------------------------------------------------------


def test_initialize_pragmas_tables_indexes_triggers_and_user_version(tmp_path: Path) -> None:
    cfg, store = _make_db_store(tmp_path)
    assert cfg.index_db_path.exists()

    with store.connect() as conn:
        assert conn.execute("PRAGMA journal_mode").fetchone()[0].lower() == "wal"
        assert conn.execute("PRAGMA busy_timeout").fetchone()[0] == 5000
        assert conn.execute("PRAGMA foreign_keys").fetchone()[0] == 1
        assert conn.execute("PRAGMA secure_delete").fetchone()[0] == 1
        assert conn.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_USER_VERSION

        tables = {
            r[0]
            for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type IN ('table', 'view')"
            ).fetchall()
        }
        expected_tables = {
            "capsules",
            "memory_nodes",
            "memory_edges",
            "projection_meta",
            "write_journal",
            "sync_manifest",
            "embedding_jobs",
            "memory_fts",
        }
        assert expected_tables.issubset(tables)

        indexes = {
            r[0]
            for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'index'").fetchall()
        }
        expected_indexes = {
            "idx_unique_active_entity_default",
            "idx_unique_active_capsule_default",
            "idx_unique_active_entity_override",
            "idx_unique_active_capsule_override",
            "idx_unique_effective_successor",
        }
        assert expected_indexes.issubset(indexes)

        triggers = {
            r[0]
            for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'trigger'").fetchall()
        }
        assert "trg_prevent_ever_activated_downgrade" in triggers

    # Simulate outdated PRAGMA user_version -> store must detect mismatch and require rebuild
    with store.connect() as conn:
        conn.execute("PRAGMA user_version = 999")
        conn.commit()
    assert store.needs_schema_rebuild() is True
    with pytest.raises(SchemaVersionMismatchError):
        store.initialize(allow_version_mismatch=False)


# ---------------------------------------------------------------------------
# 2. All 5 Orthogonal Partial Unique Indexes (ARCHITECTURE §3.2)
# ---------------------------------------------------------------------------


def test_five_orthogonal_partial_unique_indexes_enforced(tmp_path: Path) -> None:
    _cfg, store = _make_db_store(tmp_path)

    with store.connect() as conn:
        # Index 1: idx_unique_active_entity_default
        _raw_insert_node(
            conn,
            _raw_node_row(
                capsule_id="cap_a",
                scope="entity_sandbox",
                entity_ref="entity:cust_1",
                binding_scope="entity_default",
                slot_key="terms.delivery",
                context_id=None,
                effective_status="active",
                ever_activated=1,
            ),
        )
        # Second active for same (capsule_id, entity_ref, slot_key) -> REJECTED
        with pytest.raises(sqlite3.IntegrityError):
            _raw_insert_node(
                conn,
                _raw_node_row(
                    capsule_id="cap_a",
                    scope="entity_sandbox",
                    entity_ref="entity:cust_1",
                    binding_scope="entity_default",
                    slot_key="terms.delivery",
                    context_id=None,
                    effective_status="active",
                    ever_activated=1,
                ),
            )
        # Candidate / superseded for same slot -> ALLOWED
        _raw_insert_node(
            conn,
            _raw_node_row(
                capsule_id="cap_a",
                scope="entity_sandbox",
                entity_ref="entity:cust_1",
                binding_scope="entity_default",
                slot_key="terms.delivery",
                context_id=None,
                initial_status="candidate",
                effective_status="candidate",
                ever_activated=0,
                trust_tier="observed",
            ),
        )
        # Different entity_ref in same capsule -> ALLOWED
        _raw_insert_node(
            conn,
            _raw_node_row(
                capsule_id="cap_a",
                scope="entity_sandbox",
                entity_ref="entity:cust_2",
                binding_scope="entity_default",
                slot_key="terms.delivery",
                context_id=None,
                effective_status="active",
                ever_activated=1,
            ),
        )

        # Index 2: idx_unique_active_capsule_default (entity_ref IS NULL; capsule & core_self)
        _raw_insert_node(
            conn,
            _raw_node_row(
                capsule_id="cap_a",
                scope="capsule",
                entity_ref=None,
                binding_scope="entity_default",
                slot_key="terms.delivery",
                context_id=None,
                effective_status="active",
                ever_activated=1,
            ),
        )
        with pytest.raises(sqlite3.IntegrityError):
            _raw_insert_node(
                conn,
                _raw_node_row(
                    capsule_id="cap_a",
                    scope="capsule",
                    entity_ref=None,
                    binding_scope="entity_default",
                    slot_key="terms.delivery",
                    context_id=None,
                    effective_status="active",
                    ever_activated=1,
                ),
            )
        # Core Self default slot uniqueness (entity_ref IS NULL)
        _raw_insert_node(
            conn,
            _raw_node_row(
                capsule_id="core_self",
                scope="core_self",
                entity_ref=None,
                binding_scope="entity_default",
                slot_key="style.brief",
                context_id=None,
                effective_status="active",
                ever_activated=1,
                trust_tier="verified",
            ),
        )
        with pytest.raises(sqlite3.IntegrityError):
            _raw_insert_node(
                conn,
                _raw_node_row(
                    capsule_id="core_self",
                    scope="core_self",
                    entity_ref=None,
                    binding_scope="entity_default",
                    slot_key="style.brief",
                    context_id=None,
                    effective_status="active",
                    ever_activated=1,
                    trust_tier="verified",
                ),
            )

        # Index 3: idx_unique_active_entity_override
        _raw_insert_node(
            conn,
            _raw_node_row(
                capsule_id="cap_a",
                scope="entity_sandbox",
                entity_ref="entity:cust_1",
                binding_scope="context_override",
                slot_key="terms.delivery",
                context_id="ctx_order_001",
                effective_status="active",
                ever_activated=1,
            ),
        )
        with pytest.raises(sqlite3.IntegrityError):
            _raw_insert_node(
                conn,
                _raw_node_row(
                    capsule_id="cap_a",
                    scope="entity_sandbox",
                    entity_ref="entity:cust_1",
                    binding_scope="context_override",
                    slot_key="terms.delivery",
                    context_id="ctx_order_001",
                    effective_status="active",
                    ever_activated=1,
                ),
            )
        # Different context_id -> ALLOWED
        _raw_insert_node(
            conn,
            _raw_node_row(
                capsule_id="cap_a",
                scope="entity_sandbox",
                entity_ref="entity:cust_1",
                binding_scope="context_override",
                slot_key="terms.delivery",
                context_id="ctx_order_002",
                effective_status="active",
                ever_activated=1,
            ),
        )

        # Index 4: idx_unique_active_capsule_override (entity_ref IS NULL)
        _raw_insert_node(
            conn,
            _raw_node_row(
                capsule_id="cap_a",
                scope="capsule",
                entity_ref=None,
                binding_scope="context_override",
                slot_key="terms.delivery",
                context_id="ctx_order_001",
                effective_status="active",
                ever_activated=1,
            ),
        )
        with pytest.raises(sqlite3.IntegrityError):
            _raw_insert_node(
                conn,
                _raw_node_row(
                    capsule_id="cap_a",
                    scope="capsule",
                    entity_ref=None,
                    binding_scope="context_override",
                    slot_key="terms.delivery",
                    context_id="ctx_order_001",
                    effective_status="active",
                    ever_activated=1,
                ),
            )
        # Different context_id -> ALLOWED
        _raw_insert_node(
            conn,
            _raw_node_row(
                capsule_id="cap_a",
                scope="capsule",
                entity_ref=None,
                binding_scope="context_override",
                slot_key="terms.delivery",
                context_id="ctx_order_002",
                effective_status="active",
                ever_activated=1,
            ),
        )

        # Index 5: idx_unique_effective_successor (supersedes IS NOT NULL AND ever_activated = 1)
        v1_id = generate_ulid()
        _raw_insert_node(
            conn,
            _raw_node_row(
                id=v1_id,
                capsule_id="cap_v",
                scope="capsule",
                entity_ref=None,
                binding_scope="standalone",
                slot_key=None,
                context_id=None,
                effective_status="superseded",
                ever_activated=1,
            ),
        )
        # Rejected candidate V2_cand (ever_activated = 0) does NOT block formal successor V3
        _raw_insert_node(
            conn,
            _raw_node_row(
                capsule_id="cap_v",
                scope="capsule",
                entity_ref=None,
                binding_scope="standalone",
                slot_key=None,
                context_id=None,
                initial_status="candidate",
                effective_status="rejected",
                ever_activated=0,
                supersedes=v1_id,
                trust_tier="observed",
            ),
        )
        # Formal successor V3 (ever_activated = 1), even if later rejected -> STILL occupies unique slot
        v3_id = generate_ulid()
        _raw_insert_node(
            conn,
            _raw_node_row(
                id=v3_id,
                capsule_id="cap_v",
                scope="capsule",
                entity_ref=None,
                binding_scope="standalone",
                slot_key=None,
                context_id=None,
                initial_status="active",
                effective_status="rejected",
                ever_activated=1,
                supersedes=v1_id,
            ),
        )
        # Second ever_activated=1 successor V4 pointing to same V1 -> REJECTED!
        with pytest.raises(sqlite3.IntegrityError):
            _raw_insert_node(
                conn,
                _raw_node_row(
                    capsule_id="cap_v",
                    scope="capsule",
                    entity_ref=None,
                    binding_scope="standalone",
                    slot_key=None,
                    context_id=None,
                    initial_status="active",
                    effective_status="active",
                    ever_activated=1,
                    supersedes=v1_id,
                ),
            )


# ---------------------------------------------------------------------------
# 3. Table A & Table B Single-Row CHECK Constraints & Secret Stub Exemption
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("label", "overrides"),
    [
        ("core_self_wrong_capsule_id", {"scope": "core_self", "capsule_id": "cap_x", "entity_ref": None}),
        ("core_self_non_null_entity", {"scope": "core_self", "capsule_id": "core_self", "entity_ref": "entity:a"}),
        (
            "core_self_forbids_override",
            {
                "scope": "core_self",
                "capsule_id": "core_self",
                "entity_ref": None,
                "binding_scope": "context_override",
                "slot_key": "k",
                "context_id": "c",
            },
        ),
        (
            "core_self_active_must_be_verified",
            {
                "scope": "core_self",
                "capsule_id": "core_self",
                "entity_ref": None,
                "binding_scope": "standalone",
                "slot_key": None,
                "effective_status": "active",
                "ever_activated": 1,
                "trust_tier": "inferred",
            },
        ),
        ("capsule_forbids_core_self_id", {"scope": "capsule", "capsule_id": "core_self", "entity_ref": None}),
        ("capsule_forbids_entity_ref", {"scope": "capsule", "capsule_id": "cap_a", "entity_ref": "entity:a"}),
        ("sandbox_requires_entity_ref", {"scope": "entity_sandbox", "capsule_id": "cap_a", "entity_ref": None}),
        ("sandbox_forbids_core_self_id", {"scope": "entity_sandbox", "capsule_id": "core_self", "entity_ref": "entity:a"}),
        ("bad_entity_ref_no_colon", {"scope": "entity_sandbox", "entity_ref": "partner_a"}),
        ("bad_entity_ref_upper", {"scope": "entity_sandbox", "entity_ref": "Entity:partner_a"}),
        ("bad_entity_ref_two_colons", {"scope": "entity_sandbox", "entity_ref": "entity:a:b"}),
        ("bad_entity_ref_traversal", {"scope": "entity_sandbox", "entity_ref": "entity:a..b"}),
        ("standalone_with_slot_key", {"binding_scope": "standalone", "slot_key": "k", "context_id": None}),
        ("standalone_with_context_id", {"binding_scope": "standalone", "slot_key": None, "context_id": "c"}),
        ("default_missing_slot_key", {"binding_scope": "entity_default", "slot_key": None, "context_id": None}),
        ("default_whitespace_slot_key", {"binding_scope": "entity_default", "slot_key": " \t\n ", "context_id": None}),
        ("default_with_context_id", {"binding_scope": "entity_default", "slot_key": "k", "context_id": "c"}),
        ("override_missing_context_id", {"binding_scope": "context_override", "slot_key": "k", "context_id": None}),
        ("override_blank_context_id", {"binding_scope": "context_override", "slot_key": "k", "context_id": "   "}),
        (
            "candidate_verified_forbidden",
            {
                "initial_status": "candidate",
                "effective_status": "candidate",
                "ever_activated": 0,
                "trust_tier": "verified",
            },
        ),
        ("active_with_ever_activated_0", {"initial_status": "candidate", "effective_status": "active", "ever_activated": 0}),
        ("candidate_with_ever_activated_1", {"initial_status": "candidate", "effective_status": "candidate", "ever_activated": 1, "trust_tier": "observed"}),
        ("blank_title", {"title": "  \t\n  "}),
        ("blank_content", {"content": ""}),
        ("reverted_without_supersedes", {"supersedes": None, "reverted_from": generate_ulid()}),
        ("non_secret_locked_opaque_forbidden", {"effective_status": "locked_opaque"}),
        (
            "vault_secret_leaking_title",
            {
                "privacy_level": "vault_secret",
                "effective_status": "locked_opaque",
                "ever_activated": 0,
                "capsule_id": "cap_9f3a1c02b8e4",
                "public_alias": "[LOCKED SECRET]",
                "zone": None,
                "scope": None,
                "entity_ref": None,
                "title": "LEAKED_SECRET_TITLE",
                "content": None,
                "binding_scope": None,
                "slot_key": None,
                "context_id": None,
                "initial_status": None,
                "immune": None,
                "trust_tier": None,
                "created_at": None,
            },
        ),
        (
            "vault_secret_leaking_zone",
            {
                "privacy_level": "vault_secret",
                "effective_status": "locked_opaque",
                "ever_activated": 0,
                "capsule_id": "cap_9f3a1c02b8e4",
                "public_alias": "[LOCKED SECRET]",
                "zone": "factual",
                "scope": None,
                "entity_ref": None,
                "title": None,
                "content": None,
                "binding_scope": None,
                "slot_key": None,
                "context_id": None,
                "initial_status": None,
                "immune": None,
                "trust_tier": None,
                "created_at": None,
            },
        ),
        (
            "vault_secret_semantic_capsule_id",
            {
                "privacy_level": "vault_secret",
                "effective_status": "locked_opaque",
                "ever_activated": 0,
                "capsule_id": "cap_secret_clients",
                "public_alias": "[LOCKED SECRET]",
                "zone": None,
                "scope": None,
                "entity_ref": None,
                "title": None,
                "content": None,
                "binding_scope": None,
                "slot_key": None,
                "context_id": None,
                "initial_status": None,
                "immune": None,
                "trust_tier": None,
                "created_at": None,
            },
        ),
    ],
)
def test_sqlite_check_constraints_reject_illegal_rows(
    tmp_path: Path, label: str, overrides: dict[str, Any]
) -> None:
    _cfg, store = _make_db_store(tmp_path)
    with store.connect() as conn:
        with pytest.raises(sqlite3.IntegrityError, match="CHECK constraint failed"):
            _raw_insert_node(conn, _raw_node_row(**overrides))


def test_vault_secret_locked_opaque_stub_accepted_and_excluded_from_fts(tmp_path: Path) -> None:
    _cfg, store = _make_db_store(tmp_path)
    stub = SecretStubInput(
        id=generate_ulid(),
        schema_version="2.1.2",
        capsule_id="cap_9f3a1c02b8e4",
        public_alias="[LOCKED SECRET]",
        file_relpath="capsules/cap_9f3a1c02b8e4/secret_01.md",
        file_sha256=DUMMY_SHA,
        crypto_header={"alg": "HKDF-SHA256+AES-256-GCM", "dek_id": "dek_001"},
    )
    store.upsert_secret_stub(stub)

    # Also test vault_secret with capsule_id=None (when original capsule_id was semantic and encrypted)
    stub_no_cap = SecretStubInput(
        id=generate_ulid(),
        schema_version="2.1.2",
        capsule_id=None,
        public_alias="User-Declared-Public-Label",
        file_relpath="capsules/opaque/secret_02.md",
        file_sha256=DUMMY_SHA_2,
        crypto_header={"alg": "HKDF-SHA256+AES-256-GCM", "dek_id": "dek_001"},
    )
    store.upsert_secret_stub(stub_no_cap)

    row = store.get_node(stub.id)
    assert row is not None
    assert row["privacy_level"] == "vault_secret"
    assert row["effective_status"] == "locked_opaque"
    assert row["title"] is None
    assert row["content"] is None
    assert row["zone"] is None
    assert row["scope"] is None
    assert row["trust_tier"] is None

    with store.connect() as conn:
        fts_count = conn.execute(
            "SELECT COUNT(*) FROM memory_fts WHERE node_id IN (?, ?)",
            (stub.id, stub_no_cap.id),
        ).fetchone()[0]
    assert fts_count == 0


# ---------------------------------------------------------------------------
# 4. ever_activated Trigger Guardrail + Adversarial DELETE+INSERT Bypass Proof
# ---------------------------------------------------------------------------


def test_ever_activated_trigger_blocks_update_downgrade_and_rebuild_defeats_delete_insert_tamper(
    tmp_path: Path,
) -> None:
    _cfg, store = _make_db_store(tmp_path)
    cand_node = _make_node(
        id=generate_ulid(),
        binding_scope="standalone",
        slot_key=None,
        initial_status="candidate",
        trust_tier="observed",
    )
    sha = compute_sha256_bytes(serialize_node_markdown(cand_node))
    rel = f"capsules/{cand_node.capsule_id}/{cand_node.zone.value}/{cand_node.id}.md"

    # Insert as candidate (ever_activated = 0), then promote to active (ever_activated = 1) -> ALLOWED
    store.upsert_node(
        cand_node,
        effective_status=EffectiveStatus.CANDIDATE,
        ever_activated=0,
        file_relpath=rel,
        file_sha256=sha,
    )
    with store.connect() as conn:
        conn.execute(
            "UPDATE memory_nodes SET effective_status = 'active', ever_activated = 1 WHERE id = ?",
            (cand_node.id,),
        )
        conn.commit()

        # Attempt direct SQL downgrade ever_activated: 1 -> 0 -> BLOCKED by BEFORE UPDATE trigger!
        with pytest.raises(sqlite3.IntegrityError, match="monotonic"):
            conn.execute(
                "UPDATE memory_nodes SET effective_status = 'archived', ever_activated = 0 WHERE id = ?",
                (cand_node.id,),
            )

        # Adversarial proof (P-02 honesty): raw SQL DELETE + INSERT CAN bypass BEFORE UPDATE trigger
        # inside disposable SQLite, proving trigger is ONLY a guardrail, not source of truth.
        conn.execute("DELETE FROM memory_nodes WHERE id = ?", (cand_node.id,))
        _raw_insert_node(
            conn,
            _raw_node_row(
                id=cand_node.id,
                capsule_id=cand_node.capsule_id,
                scope=cand_node.scope.value,
                entity_ref=cand_node.entity_ref,
                binding_scope="standalone",
                slot_key=None,
                initial_status="candidate",
                effective_status="archived",
                ever_activated=0,
                trust_tier="observed",
                file_relpath=rel,
                file_sha256=sha,
            ),
        )
        tampered = conn.execute(
            "SELECT ever_activated FROM memory_nodes WHERE id = ?", (cand_node.id,)
        ).fetchone()[0]
        assert tampered == 0

    # Rebuilding derived DB from authoritative node + historical APPROVE fact restores ever_activated = 1!
    store.rebuild_from_records(
        capsules=[],
        nodes=[(cand_node, EffectiveStatus.ARCHIVED, 1, rel, sha)],
        secret_stubs=[],
        edges=[],
    )
    restored = store.get_node(cand_node.id)
    assert restored is not None
    assert restored["ever_activated"] == 1
    assert restored["effective_status"] == "archived"


# ---------------------------------------------------------------------------
# 5. projection_meta Cursors, Edges Foreign Keys, and Full Disposable Rebuild
# ---------------------------------------------------------------------------


def test_projection_meta_processed_vs_applied_cursors_and_edges_fk(tmp_path: Path) -> None:
    _cfg, store = _make_db_store(tmp_path)

    # Normal applied event advances BOTH processed and applied cursors
    ev1 = generate_ulid()
    store.update_projection_meta(
        last_processed_event_id=ev1,
        last_processed_event_hash=DUMMY_SHA,
        last_applied_event_id=ev1,
        last_applied_event_hash=DUMMY_SHA,
    )
    # Quarantined conflict event advances ONLY processed cursor, leaving applied cursor unchanged (P-02)
    ev2 = generate_ulid()
    store.update_projection_meta(
        last_processed_event_id=ev2,
        last_processed_event_hash=DUMMY_SHA_2,
        last_applied_event_id=ev1,
        last_applied_event_hash=DUMMY_SHA,
    )
    meta = store.get_projection_meta()
    assert meta["last_processed_event_id"] == ev2
    assert meta["last_processed_event_hash"] == DUMMY_SHA_2
    assert meta["last_applied_event_id"] == ev1
    assert meta["last_applied_event_hash"] == DUMMY_SHA

    # Half-null cursor violates CHECK constraint
    with store.connect() as conn:
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                "UPDATE projection_meta SET last_processed_event_id = ?, last_processed_event_hash = NULL WHERE singleton_id = 1",
                (generate_ulid(),),
            )

    # Foreign key & edge invariants on memory_edges
    n1 = _make_node(id=generate_ulid(), binding_scope="standalone", slot_key=None)
    n2 = _make_node(id=generate_ulid(), binding_scope="standalone", slot_key=None)
    store.upsert_node(n1, effective_status=EffectiveStatus.ACTIVE, ever_activated=1, file_relpath="capsules/a/1.md", file_sha256=DUMMY_SHA)
    store.upsert_node(n2, effective_status=EffectiveStatus.ACTIVE, ever_activated=1, file_relpath="capsules/a/2.md", file_sha256=DUMMY_SHA_2)

    # Dangling FK target -> REJECTED by PRAGMA foreign_keys = ON
    with pytest.raises(sqlite3.IntegrityError):
        store.upsert_edge(
            MemoryEdge(
                source_id=n1.id,
                target_id=generate_ulid(),
                edge_type="DERIVED_FROM",
                weight=0.9,
                derived=False,
            )
        )
    # Valid edge -> ACCEPTED; deleting source cascades edge
    store.upsert_edge(
        MemoryEdge(
            source_id=n1.id,
            target_id=n2.id,
            edge_type="DERIVED_FROM",
            weight=0.85,
            derived=False,
        )
    )
    assert len(store.get_edges(source_id=n1.id)) == 1
    with store.connect() as conn:
        conn.execute("DELETE FROM memory_nodes WHERE id = ?", (n1.id,))
        conn.commit()
    assert store.get_edges(source_id=n1.id) == []


def test_delete_index_db_and_deterministic_rebuild_from_fixtures(tmp_path: Path) -> None:
    cfg, store = _make_db_store(tmp_path)
    fixture = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    capsules = [CapsuleMetadata.model_validate(c) for c in fixture["capsules"]]
    non_secret_nodes = [
        MemoryNode.model_validate(n)
        for n in fixture["nodes"]
        if n["privacy_level"] != "vault_secret"
    ]
    node_records = []
    for n in non_secret_nodes:
        raw = serialize_node_markdown(n)
        sha = compute_sha256_bytes(raw)
        rel = f"core_self/{n.zone.value}/{n.id}.md" if n.scope.value == "core_self" else f"capsules/{n.capsule_id}/{n.zone.value}/{n.id}.md"
        eff = EffectiveStatus.CANDIDATE if n.initial_status.value == "candidate" else EffectiveStatus.ACTIVE
        ever = 0 if eff == EffectiveStatus.CANDIDATE else 1
        # Sample fixture has node 0004 (active default) and node 0006 (active rollback default)
        # sharing the same slot; simulate 0004 superseded by 0006 in derived projection.
        if n.id == "01JEXX00000000000000000004":
            eff = EffectiveStatus.SUPERSEDED
        node_records.append((n, eff, ever, rel, sha))

    secret_stub = SecretStubInput(
        id="01JEXX00000000000000000007",
        schema_version="2.1.2",
        capsule_id="cap_9f3a1c02b8e4",
        public_alias="[LOCKED SECRET]",
        file_relpath="capsules/cap_9f3a1c02b8e4/factual/01JEXX00000000000000000007.md",
        file_sha256=DUMMY_SHA,
        crypto_header={"alg": "HKDF-SHA256+AES-256-GCM", "dek_id": "dek_1"},
    )
    edges = [MemoryEdge.model_validate(e) for e in fixture["edges"]]

    store.rebuild_from_records(
        capsules=capsules,
        nodes=node_records,
        secret_stubs=[secret_stub],
        edges=edges,
    )
    before_nodes = {r["id"]: r for r in store.list_nodes()}
    before_edges = store.get_edges()
    before_hits = store.search_fts("milestone")
    assert len(before_nodes) == len(non_secret_nodes) + 1
    assert len(before_edges) == len(edges)
    assert any(h.node_id == "01JEXX00000000000000000003" for h in before_hits)

    # Physically wipe .synapse/index.db (-wal/-shm) and rebuild from authoritative inputs
    store.delete_database_files()
    assert not cfg.index_db_path.exists()

    rebuilt_store = SqliteDerivedStore(cfg)
    rebuilt_store.rebuild_from_records(
        capsules=capsules,
        nodes=node_records,
        secret_stubs=[secret_stub],
        edges=edges,
    )
    after_nodes = {r["id"]: r for r in rebuilt_store.list_nodes()}
    after_edges = rebuilt_store.get_edges()
    after_hits = rebuilt_store.search_fts("milestone")

    assert after_nodes == before_nodes
    assert after_edges == before_edges
    assert [(h.node_id, round(h.score, 9)) for h in after_hits] == [
        (h.node_id, round(h.score, 9)) for h in before_hits
    ]


# ---------------------------------------------------------------------------
# 6. Round-2 Red-Team Adversarial Self-Audit Tests (SQLite Store)
# ---------------------------------------------------------------------------


def test_round2_adversarial_capsule_id_check_secret_update_and_fts_sync(tmp_path: Path) -> None:
    _cfg, store = _make_db_store(tmp_path)

    # 1. Raw SQL INSERT with path-traversal or uppercase non-secret capsule_id must be rejected by CHECK
    with store.connect() as conn:
        for bad_cap in ("../escape", "Cap Upper", "cap/sub"):
            with pytest.raises(sqlite3.IntegrityError, match="CHECK constraint failed"):
                _raw_insert_node(
                    conn,
                    _raw_node_row(
                        capsule_id=bad_cap,
                        scope="capsule",
                        entity_ref=None,
                        binding_scope="standalone",
                        slot_key=None,
                    ),
                )

    # 2. Updating a locked vault_secret stub via raw SQL to inject plaintext title must be blocked by CHECK
    stub = SecretStubInput(
        id=generate_ulid(),
        schema_version="2.1.2",
        capsule_id="cap_9f3a1c02b8e4",
        public_alias="[LOCKED SECRET]",
        file_relpath="capsules/cap_9f3a1c02b8e4/s.md",
        file_sha256=DUMMY_SHA,
    )
    store.upsert_secret_stub(stub)
    with store.connect() as conn:
        with pytest.raises(sqlite3.IntegrityError, match="CHECK constraint failed"):
            conn.execute("UPDATE memory_nodes SET title = 'INJECTED_SECRET' WHERE id = ?", (stub.id,))

    # 3. Re-upserting a reconciled node must keep memory_nodes.title/content 100% synced with memory_fts
    nid = generate_ulid()
    n_orig = _make_node(
        id=nid,
        binding_scope="standalone",
        slot_key=None,
        title="旧版标题甲",
        content="旧版正文内容甲",
    )
    n_edited = _make_node(
        id=nid,
        binding_scope="standalone",
        slot_key=None,
        title="修订标题乙",
        content="修订正文内容乙",
    )
    store.upsert_node(
        n_orig,
        effective_status=EffectiveStatus.ACTIVE,
        ever_activated=1,
        file_relpath="capsules/cap_alpha_01/factual/edit.md",
        file_sha256=DUMMY_SHA,
    )
    store.upsert_node(
        n_edited,
        effective_status=EffectiveStatus.ACTIVE,
        ever_activated=1,
        file_relpath="capsules/cap_alpha_01/factual/edit.md",
        file_sha256=DUMMY_SHA_2,
    )
    row = store.get_node(nid)
    assert row is not None
    assert row["title"] == "修订标题乙"
    assert row["content"] == "修订正文内容乙"
    assert [h.node_id for h in store.search_fts("修订标题乙")] == [nid]
    assert store.search_fts("旧版标题甲") == []
