"""Phase 1 Memory Evaluation (Eval-1) & Task 1.6 CLI/Rebuilder test suite.

Locks the Eval-1 100% deterministic gate specified in ``docs/ARCHITECTURE_v2.1.md``
(§1.3, §2.3, §3.2, §5.1, §5.2) and ``DEVELOPMENT_ROADMAP.md`` Task 1.6, PLUS the
four legacy boundary verifications mandated by Project Lead authorization:
1. Legacy v1 SQLite ``index.db`` CHECK upgrade detection via ``PRAGMA user_version``
   and clean reconstruction via ``rebuild-index``.
2. Late-arriving 3rd Git-merged branch after an earlier ``RESOLVE_CONFLICT``
   re-opening the fork cleanly without letting the old resolution silence the new branch
   or deadlock a subsequent complete resolution.
3. Full `.synapse/` deletion + repeatable deterministic rebuild preserving 100% of
   nodes, 4 non-secret strong edge types, ``effective_status``, ``ever_activated``,
   ``superseded_by``, ``reverted_from``, LTP counts, and FTS5 recall with ZERO byte
   modifications to authoritative files.
4. Honest Phase 1 boundary when SQLite index lags behind ``audit/state_events.jsonl``
   (rebuilding resolves lag cleanly; Phase 2 ``TransactionalStore`` crash coordination
   remains explicitly deferred).
"""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest

from synapse_core.config import SynapseConfig, VaultPathGuard
from synapse_core.doctor.rebuilder import RebuildError, RebuildReport, rebuild_index
from synapse_core.interfaces.cli import main as cli_main
from synapse_core.kernel.models import (
    CapsuleMetadata,
    EffectiveStatus,
    FeedbackEvent,
    MemoryNode,
    StateEvent,
    StateEventType,
    generate_ulid,
)
from synapse_core.storage.repository import StorageRepository
from synapse_core.storage.sqlite_store import (
    SCHEMA_USER_VERSION,
    SchemaVersionMismatchError,
    SqliteDerivedStore,
)
from synapse_core.storage.vault_files import (
    VaultFileLock,
    VaultLockTimeoutError,
    compute_sha256_bytes,
    compute_sha256_file,
)

EVAL_FIXTURE_PATH = Path(__file__).resolve().parents[1] / "fixtures" / "eval_phase1.json"
PROJECT_ROOT = Path(__file__).resolve().parents[2]


def _make_vault_config(tmp_path: Path) -> SynapseConfig:
    code_root = tmp_path / "code"
    vault_root = tmp_path / "vault"
    VaultPathGuard.assert_not_formal_vault(vault_root)
    VaultPathGuard.initialize_vault_skeleton(vault_root)
    return SynapseConfig(vault_root=vault_root, code_root=code_root)


def _snapshot_authoritative_hashes(vault_root: Path) -> dict[str, str]:
    """Hash every file outside disposable ``.synapse/`` to prove rebuild is strictly read-only."""
    hashes: dict[str, str] = {}
    for path in sorted(vault_root.rglob("*")):
        if not path.is_file() or path.is_symlink():
            continue
        rel = path.relative_to(vault_root).as_posix()
        if rel == ".synapse" or rel.startswith(".synapse/"):
            continue
        hashes[rel] = compute_sha256_file(path)
    return hashes


def _snapshot_derived_state(repo: StorageRepository, fts_queries: list[str]) -> dict[str, Any]:
    nodes_map = {
        row["id"]: {
            "capsule_id": row["capsule_id"],
            "zone": row["zone"],
            "scope": row["scope"],
            "entity_ref": row["entity_ref"],
            "binding_scope": row["binding_scope"],
            "slot_key": row["slot_key"],
            "context_id": row["context_id"],
            "initial_status": row["initial_status"],
            "effective_status": row["effective_status"],
            "ever_activated": row["ever_activated"],
            "supersedes": row["supersedes"],
            "superseded_by": row["superseded_by"],
            "reverted_from": row["reverted_from"],
            "trust_tier": row["trust_tier"],
            "ltp_count": row["ltp_count"],
            "last_accessed_at": row["last_accessed_at"],
            "file_relpath": row["file_relpath"],
            "file_sha256": row["file_sha256"],
        }
        for row in repo.list_node_records()
    }
    edges = [
        (e["source_id"], e["target_id"], e["edge_type"], round(float(e["weight"]), 6), e["derived"])
        for e in repo.sqlite.get_edges()
    ]
    meta = repo.sqlite.get_projection_meta()
    fts_results = {
        q: [(h.node_id, round(h.score, 9)) for h in repo.search_lexical(q, limit=5)]
        for q in fts_queries
    }
    return {
        "node_count": len(nodes_map),
        "nodes": nodes_map,
        "edges": sorted(edges),
        "projection_meta": {
            "last_processed_event_id": meta["last_processed_event_id"],
            "last_processed_event_hash": meta["last_processed_event_hash"],
            "last_applied_event_id": meta["last_applied_event_id"],
            "last_applied_event_hash": meta["last_applied_event_hash"],
        },
        "fts_results": fts_results,
    }


def _populate_eval_phase1_vault(cfg: SynapseConfig) -> tuple[StorageRepository, dict[str, Any]]:
    data = json.loads(EVAL_FIXTURE_PATH.read_text(encoding="utf-8"))
    repo = StorageRepository(cfg)
    repo.initialize()

    for cap_dict in data["capsules"]:
        repo.save_capsule(CapsuleMetadata.model_validate(cap_dict))

    # Build chronological ingest: nodes in order, applying any state event right after its target exists
    events_by_target: dict[str, list[dict[str, Any]]] = {}
    for ev_dict in data["state_events"]:
        events_by_target.setdefault(ev_dict["target_node_id"], []).append(ev_dict)

    for node_dict in data["nodes"]:
        node = MemoryNode.model_validate(node_dict)
        repo.save_node(node)
        for ev_dict in events_by_target.get(node.id, []):
            repo.append_state_event(StateEvent.model_validate(ev_dict))

    for fb_dict in data["feedback_events"]:
        repo.append_feedback(FeedbackEvent.model_validate(fb_dict))

    return repo, data


# ---------------------------------------------------------------------------
# 1. Eval-1 Fixture Sample Contract Verification (§5.2 & Roadmap Task 1.6)
# ---------------------------------------------------------------------------


def test_eval_phase1_fixture_meets_v212_sample_contract() -> None:
    data = json.loads(EVAL_FIXTURE_PATH.read_text(encoding="utf-8"))
    assert data["dataset_version"] == "1.0.0"
    assert data["schema_version"] == "2.1.2"
    assert data["random_seed"] == 20261211
    assert data["model_gen_id"] is None

    nodes = [MemoryNode.model_validate(n) for n in data["nodes"]]
    assert len(nodes) >= 60

    # Count distinct multi-version chains (nodes with supersedes that were formally activated)
    supersedes_targets = {n.supersedes for n in nodes if n.supersedes is not None}
    rollbacks = [n for n in nodes if n.reverted_from is not None]
    candidates = [n for n in nodes if n.initial_status.value == "candidate"]
    rel_types = {r.type.value for n in nodes for r in n.relations}

    assert len(supersedes_targets) >= 10
    assert len(rollbacks) >= 5
    assert len(candidates) >= 10
    assert rel_types == {"BELONGS_TO", "DERIVED_FROM", "CAUSED_BY"}
    assert data["summary"]["multi_version_chains"] >= 10
    assert data["summary"]["candidate_rejected_archived_branches"] >= 10
    assert data["summary"]["append_only_rollbacks"] >= 5


# ---------------------------------------------------------------------------
# 2. Eval-1 Hard Gate = 100.0%: Wipe Entire .synapse/ -> Rebuild Identical
# ---------------------------------------------------------------------------


def test_eval1_wipe_dot_synapse_and_rebuild_100_percent_identical(tmp_path: Path) -> None:
    cfg = _make_vault_config(tmp_path)
    repo, data = _populate_eval_phase1_vault(cfg)
    fts_queries: list[str] = data["fts_queries"]

    auth_before = _snapshot_authoritative_hashes(cfg.vault_root)
    state_before = _snapshot_derived_state(repo, fts_queries)

    # Verify all 4 non-secret strong edge types exist in derived memory_edges
    edge_types_present = {e[2] for e in state_before["edges"]}
    assert edge_types_present == {"BELONGS_TO", "DERIVED_FROM", "CAUSED_BY", "SUPERSEDED_BY"}
    assert state_before["node_count"] == len(data["nodes"])
    # Verify non-empty FTS hits on every benchmark query
    for q in fts_queries:
        assert len(state_before["fts_results"][q]) >= 1, f"FTS query returned 0 hits: {q}"

    # Verify zero cycles in supersedes / SUPERSEDED_BY graph
    adj = {e[0]: e[1] for e in state_before["edges"] if e[2] == "SUPERSEDED_BY"}
    for start in adj:
        seen: set[str] = set()
        cur: str | None = start
        while cur is not None:
            assert cur not in seen, f"Cycle detected at {cur}"
            seen.add(cur)
            cur = adj.get(cur)

    # Physically delete the ENTIRE disposable .synapse/ directory!
    assert cfg.derived_dir.exists()
    shutil.rmtree(cfg.derived_dir)
    assert not cfg.derived_dir.exists()

    # Rebuild 1 from authoritative disk files ONLY
    rep1 = rebuild_index(cfg)
    assert isinstance(rep1, RebuildReport)
    assert rep1.current_user_version == SCHEMA_USER_VERSION
    assert rep1.nodes_rebuilt == len(data["nodes"])
    assert rep1.capsules_rebuilt == len(data["capsules"])
    assert rep1.quarantined_event_ids == ()
    assert rep1.quarantined_node_ids == ()

    repo_after_1 = StorageRepository(cfg)
    state_after_1 = _snapshot_derived_state(repo_after_1, fts_queries)
    auth_after_1 = _snapshot_authoritative_hashes(cfg.vault_root)

    assert state_after_1 == state_before
    assert auth_after_1 == auth_before

    # Rebuild 2 (idempotent repeatable rebuild) produces byte-level identical projection & auth hashes
    rep2 = rebuild_index(cfg, wipe_derived_dir=True)
    assert rep2.wiped_derived_dir is True
    assert rep2.nodes_rebuilt == rep1.nodes_rebuilt
    state_after_2 = _snapshot_derived_state(StorageRepository(cfg), fts_queries)
    auth_after_2 = _snapshot_authoritative_hashes(cfg.vault_root)

    assert state_after_2 == state_before
    assert auth_after_2 == auth_before


# ---------------------------------------------------------------------------
# 3. rebuild-index CLI End-to-End Subprocess & Error Handling
# ---------------------------------------------------------------------------


def test_rebuild_index_cli_end_to_end_and_error_handling(tmp_path: Path) -> None:
    cfg = _make_vault_config(tmp_path)
    repo, data = _populate_eval_phase1_vault(cfg)
    before = _snapshot_derived_state(repo, data["fts_queries"])
    auth_before = _snapshot_authoritative_hashes(cfg.vault_root)

    # Invoke real CLI subprocess with --wipe-derived --json
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "synapse_core.interfaces.cli",
            "rebuild-index",
            "--vault",
            str(cfg.vault_root),
            "--code-root",
            str(cfg.code_root),
            "--wipe-derived",
            "--json",
        ],
        cwd=str(PROJECT_ROOT),
        capture_output=True,
        text=True,
        timeout=15.0,
        check=False,
    )
    assert proc.returncode == 0, f"CLI failed: stdout={proc.stdout!r} stderr={proc.stderr!r}"
    payload = json.loads(proc.stdout)
    assert payload["nodes_rebuilt"] == len(data["nodes"])
    assert payload["capsules_rebuilt"] == len(data["capsules"])
    assert payload["current_user_version"] == SCHEMA_USER_VERSION
    assert payload["wiped_derived_dir"] is True

    after = _snapshot_derived_state(StorageRepository(cfg), data["fts_queries"])
    assert after == before
    assert _snapshot_authoritative_hashes(cfg.vault_root) == auth_before

    # Non-existent vault path must fail with non-zero exit code without creating anything
    missing = tmp_path / "does_not_exist_vault"
    rc = cli_main(
        [
            "rebuild-index",
            "--vault",
            str(missing),
            "--code-root",
            str(cfg.code_root),
        ]
    )
    assert rc != 0
    assert not missing.exists()


# ---------------------------------------------------------------------------
# 4. Legacy Boundary Audit 1: Old v1 index.db CHECK Detected & Upgraded
# ---------------------------------------------------------------------------


def test_legacy_v1_sqlite_check_detected_via_user_version_and_upgraded_by_rebuild(
    tmp_path: Path,
) -> None:
    """Construct a real legacy v1 index.db containing the old Task 1.4 CHECK
    (`NOT (initial_status = 'candidate' AND trust_tier = 'verified')`), prove that
    `PRAGMA user_version` bump refuses silent stale-DDL reuse and `rebuild_index()`
    recreates index.db at the new schema version so Core Self promotion succeeds.
    """
    assert SCHEMA_USER_VERSION >= 2, "SCHEMA_USER_VERSION must be bumped after DDL CHECK fix"
    cfg = _make_vault_config(tmp_path)

    # Write a real Core Self candidate node + APPROVE event directly to authoritative Vault
    repo_setup = StorageRepository(cfg)
    cs_node = MemoryNode.model_validate(
        {
            "id": generate_ulid(),
            "schema_version": "2.1.2",
            "capsule_id": "core_self",
            "zone": "preference",
            "scope": "core_self",
            "entity_ref": None,
            "title": "跨职业抽象原则",
            "content": "决策前强制列举正反两面证据。",
            "binding_scope": "standalone",
            "slot_key": None,
            "context_id": None,
            "initial_status": "candidate",
            "trust_tier": "inferred",
            "created_at": "2026-12-12T08:00:00Z",
            "privacy_level": "personal",
        }
    )
    write_res = repo_setup.files.write_node(cs_node)
    approve_ev = StateEvent(
        event_id=generate_ulid(),
        event_type=StateEventType.APPROVE,
        target_node_id=cs_node.id,
        actor="human:owner",
        created_at="2026-12-12T08:05:00Z",
        reason="approve Core Self candidate",
    )
    repo_setup.files.append_state_event(approve_ev)

    # Fabricate an old v1 index.db with the OLD blocking CHECK constraint baked in!
    cfg.derived_dir.mkdir(parents=True, exist_ok=True)
    legacy_conn = sqlite3.connect(str(cfg.index_db_path))
    try:
        legacy_conn.execute(
            """
            CREATE TABLE memory_nodes (
                id TEXT PRIMARY KEY,
                initial_status TEXT NOT NULL,
                effective_status TEXT NOT NULL,
                ever_activated INTEGER NOT NULL,
                trust_tier TEXT NOT NULL,
                CHECK (NOT (initial_status = 'candidate' AND trust_tier = 'verified'))
            )
            """
        )
        legacy_conn.execute(
            "INSERT INTO memory_nodes VALUES (?, 'candidate', 'candidate', 0, 'inferred')",
            (cs_node.id,),
        )
        legacy_conn.execute("PRAGMA user_version = 1")
        legacy_conn.commit()

        # Prove the old v1 table genuinely blocks Core Self promotion!
        with pytest.raises(sqlite3.IntegrityError, match="CHECK constraint failed"):
            legacy_conn.execute(
                "UPDATE memory_nodes SET effective_status='active', ever_activated=1, trust_tier='verified' WHERE id = ?",
                (cs_node.id,),
            )
    finally:
        legacy_conn.close()

    # SqliteDerivedStore MUST detect v1 mismatch and refuse silent reuse!
    store = SqliteDerivedStore(cfg)
    assert store.get_user_version() == 1
    assert store.needs_schema_rebuild() is True
    with pytest.raises(SchemaVersionMismatchError):
        store.initialize()

    # rebuild_index() MUST physically replace the v1 DB with fresh v2 DDL and promote cleanly!
    rep = rebuild_index(cfg)
    assert rep.previous_user_version == 1
    assert rep.current_user_version == SCHEMA_USER_VERSION
    assert rep.nodes_rebuilt == 1

    rebuilt_row = StorageRepository(cfg).get_node_record(cs_node.id)
    assert rebuilt_row is not None
    assert (
        rebuilt_row["effective_status"],
        rebuilt_row["ever_activated"],
        rebuilt_row["trust_tier"],
        rebuilt_row["file_sha256"],
    ) == ("active", 1, "verified", write_res.sha256)


# ---------------------------------------------------------------------------
# 5. Legacy Boundary Audit 2: Late-Arriving 3rd Branch After Earlier RESOLVE_CONFLICT
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("res1_prev_mode", ["tail_b1", "ancestor_h0"])
def test_late_arriving_third_branch_reopens_fork_and_resolves_without_deadlock(
    tmp_path: Path,
    res1_prev_mode: str,
) -> None:
    """Verify that after resolving a 2-way fork (A vs B) via E_res1 (and even after a
    post-resolution follow-up E_post), a late-arriving 3rd branch C merged from Git
    re-opens the expanded 3-way fork {A, B, C} cleanly without E_res1 silently overriding C
    and without obsolete E_res1 deadlocking a subsequent complete E_res2 citing {A, B, C}.
    """
    cfg = _make_vault_config(tmp_path)
    repo = StorageRepository(cfg)
    repo.initialize()

    def _node(title: str, *, initial_status: str = "candidate", supersedes: str | None = None, binding_scope: str = "entity_default", slot_key: str | None = "terms.delivery") -> MemoryNode:
        return MemoryNode.model_validate(
            {
                "id": generate_ulid(),
                "schema_version": "2.1.2",
                "capsule_id": "cap_alpha_01",
                "zone": "factual",
                "scope": "entity_sandbox",
                "entity_ref": "entity:partner_a",
                "title": title,
                "content": f"Content for {title}",
                "binding_scope": binding_scope,
                "slot_key": slot_key,
                "context_id": None,
                "initial_status": initial_status,
                "supersedes": supersedes,
                "trust_tier": "verified" if initial_status == "active" else "observed",
                "created_at": "2026-12-12T08:00:00Z",
                "privacy_level": "personal",
            }
        )

    v1 = _node("V1", initial_status="active")
    repo.save_node(v1)
    v2a = _node("V2a", supersedes=v1.id)
    v2b = _node("V2b", supersedes=v1.id)
    v2c = _node("V2c", supersedes=v1.id)
    v2m = _node("V2_merged", supersedes=v1.id)
    v3m = _node("V3_post_res1", supersedes=v2m.id, binding_scope="standalone", slot_key=None)
    for n in (v2a, v2b, v2c, v2m, v3m):
        repo.save_node(n)

    # Initial 2-way fork A vs B (both concurrent from empty log)
    e_a1 = StateEvent(
        event_id=generate_ulid(),
        event_type=StateEventType.APPROVE,
        target_node_id=v2a.id,
        actor="dev:a",
        created_at="2026-12-12T09:00:00Z",
        prev_event_hash=None,
        expected_predecessor_id=v1.id,
    )
    e_b1 = StateEvent(
        event_id=generate_ulid(),
        event_type=StateEventType.APPROVE,
        target_node_id=v2b.id,
        actor="dev:b",
        created_at="2026-12-12T09:01:00Z",
        prev_event_hash=None,
        expected_predecessor_id=v1.id,
    )
    h_b1 = compute_sha256_bytes((e_b1.model_dump_json() + "\n").encode("utf-8"))

    # Earlier resolution E_res1 resolving {A, B} -> V2_merged, followed by E_post approving V3m
    e_res1 = StateEvent(
        event_id=generate_ulid(),
        event_type=StateEventType.RESOLVE_CONFLICT,
        target_node_id=v2m.id,
        actor="human:owner",
        created_at="2026-12-12T09:10:00Z",
        prev_event_hash=h_b1 if res1_prev_mode == "tail_b1" else None,
        expected_predecessor_id=v1.id,
        resolved_conflict_event_ids=(e_a1.event_id, e_b1.event_id),
        reason="Resolve A vs B to V2_merged before C arrived",
    )
    h_res1 = compute_sha256_bytes((e_res1.model_dump_json() + "\n").encode("utf-8"))
    e_post = StateEvent(
        event_id=generate_ulid(),
        event_type=StateEventType.APPROVE,
        target_node_id=v3m.id,
        actor="human:owner",
        created_at="2026-12-12T09:15:00Z",
        prev_event_hash=h_res1,
        expected_predecessor_id=v2m.id,
        reason="Follow-up after E_res1",
    )

    with open(cfg.state_events_path, "ab") as f:
        for ev in (e_a1, e_b1, e_res1, e_post):
            f.write((ev.model_dump_json() + "\n").encode("utf-8"))

    # Before late branch C arrives, E_res1 + E_post are cleanly active
    rep_pre = rebuild_index(cfg)
    assert rep_pre.quarantined_event_ids == ()
    assert repo.get_node_record(v3m.id)["effective_status"] == "active"  # type: ignore[index]

    # NOW late-arriving 3rd offline branch E_C1 merges via Git (prev_event_hash=None, pred=V1)!
    e_c1 = StateEvent(
        event_id=generate_ulid(),
        event_type=StateEventType.APPROVE,
        target_node_id=v2c.id,
        actor="dev:c",
        created_at="2026-12-12T09:02:00Z",
        prev_event_hash=None,
        expected_predecessor_id=v1.id,
    )
    with open(cfg.state_events_path, "ab") as f:
        f.write((e_c1.model_dump_json() + "\n").encode("utf-8"))

    # Rebuild MUST re-identify the expanded 3-way fork {A, B, C} as UNRESOLVED and quarantine
    # invalidated E_res1 + its descendant E_post (V3m MUST NOT stay active!)
    rep_late = rebuild_index(cfg)
    assert {e_a1.event_id, e_b1.event_id, e_c1.event_id, e_res1.event_id, e_post.event_id}.issubset(
        set(rep_late.quarantined_event_ids)
    )
    assert repo.get_node_record(v1.id)["effective_status"] == "active"  # type: ignore[index]
    assert repo.get_node_record(v1.id)["superseded_by"] is None  # type: ignore[index]
    for q_nid in (v2a.id, v2b.id, v2c.id, v3m.id):
        row = repo.get_node_record(q_nid)
        assert row is not None
        assert row["effective_status"] == "conflict_quarantined", f"Node {q_nid} escaped quarantine!"
        assert row["ever_activated"] == 0

    # NOW append a complete E_res2 citing ALL 3 roots (E_A1, E_B1, E_C1) picking V2c!
    # Obsolete E_res1 MUST NOT deadlock E_res2 as a "forked resolution"!
    e_res2 = repo.resolve_conflict(
        winning_node_id=v2c.id,
        resolved_conflict_event_ids=(e_a1.event_id, e_b1.event_id, e_c1.event_id),
        actor="human:owner",
        reason="Final 3-way resolution selecting late branch V2c.",
    )
    assert repo.get_node_record(v1.id)["effective_status"] == "superseded"  # type: ignore[index]
    assert repo.get_node_record(v1.id)["superseded_by"] == v2c.id  # type: ignore[index]
    assert repo.get_node_record(v2c.id)["effective_status"] == "active"  # type: ignore[index]
    assert repo.get_node_record(v2c.id)["ever_activated"] == 1  # type: ignore[index]
    assert repo.get_node_record(v2a.id)["effective_status"] == "rejected"  # type: ignore[index]
    assert repo.get_node_record(v2b.id)["effective_status"] == "rejected"  # type: ignore[index]
    assert repo.sqlite.get_projection_meta()["last_applied_event_id"] == e_res2.event_id

    # Full wipe & rebuild reproduces the exact resolved 3-way state
    rep_final = rebuild_index(cfg, wipe_derived_dir=True)
    assert rep_final.quarantined_event_ids == ()
    assert repo.get_node_record(v2c.id)["effective_status"] == "active"  # type: ignore[index]
    assert repo.get_node_record(v1.id)["superseded_by"] == v2c.id  # type: ignore[index]


# ---------------------------------------------------------------------------
# 6. Legacy Boundary Audit 4: Honest Stale Index Lag Boundary & Recovery
# ---------------------------------------------------------------------------


def test_stale_index_lag_boundary_resolved_deterministically_by_rebuild(tmp_path: Path) -> None:
    """Explicitly verify Phase 1 boundary: if an external append or intermediate crash
    leaves SQLite lagging behind state_events.jsonl, read-only SQLite reflects the lag
    until rebuild_index() (or a write-time catch-up / Phase 2 recovery) runs.
    """
    cfg = _make_vault_config(tmp_path)
    repo = StorageRepository(cfg)
    repo.initialize()

    v1 = MemoryNode.model_validate(
        {
            "id": generate_ulid(),
            "schema_version": "2.1.2",
            "capsule_id": "cap_lag",
            "zone": "factual",
            "scope": "capsule",
            "entity_ref": None,
            "title": "Lag V1",
            "content": "Initial active node",
            "binding_scope": "standalone",
            "slot_key": None,
            "context_id": None,
            "initial_status": "active",
            "trust_tier": "observed",
            "created_at": "2026-12-12T08:00:00Z",
            "privacy_level": "personal",
        }
    )
    repo.save_node(v1)
    v2 = MemoryNode.model_validate(
        {
            "id": generate_ulid(),
            "schema_version": "2.1.2",
            "capsule_id": "cap_lag",
            "zone": "factual",
            "scope": "capsule",
            "entity_ref": None,
            "title": "Lag V2",
            "content": "Candidate promoted externally",
            "binding_scope": "standalone",
            "slot_key": None,
            "context_id": None,
            "initial_status": "candidate",
            "supersedes": v1.id,
            "trust_tier": "observed",
            "created_at": "2026-12-12T08:05:00Z",
            "privacy_level": "personal",
        }
    )
    repo.save_node(v2)

    # Simulate crash after state_events.jsonl append, BEFORE SQLite commit:
    ev = StateEvent(
        event_id=generate_ulid(),
        event_type=StateEventType.APPROVE,
        target_node_id=v2.id,
        actor="human:owner",
        created_at="2026-12-12T08:10:00Z",
        expected_predecessor_id=v1.id,
        reason="external or pre-SQLite-crash approve",
    )
    repo.files.append_state_event(ev)
    auth_before = _snapshot_authoritative_hashes(cfg.vault_root)

    # Honest Phase 1 behavior: stale SQLite still shows V2 as candidate until rebuild
    assert repo.get_node_record(v2.id)["effective_status"] == "candidate"  # type: ignore[index]
    assert repo.sqlite.get_projection_meta()["last_processed_event_id"] is None

    # rebuild_index() closes the lag deterministically with ZERO authoritative file mutation
    rep = rebuild_index(cfg)
    assert rep.last_processed_event_id == ev.event_id
    assert rep.last_applied_event_id == ev.event_id
    assert repo.get_node_record(v1.id)["effective_status"] == "superseded"  # type: ignore[index]
    assert repo.get_node_record(v2.id)["effective_status"] == "active"  # type: ignore[index]
    assert repo.get_node_record(v2.id)["ever_activated"] == 1  # type: ignore[index]
    assert _snapshot_authoritative_hashes(cfg.vault_root) == auth_before


# ---------------------------------------------------------------------------
# 7. Round-2 Adversarial Self-Audit Tests (Symlink Wipe, Lock Race, Corrupt DB, Merge Order)
# ---------------------------------------------------------------------------


def test_adversarial_symlink_derived_dir_cannot_wipe_authoritative_data(tmp_path: Path) -> None:
    """P0/P1 adversarial attack: if .synapse is a symlink pointing to core_self (inside vault_root),
    or index.db is a symlink pointing to an authoritative .md file, rebuild_index MUST refuse
    with RebuildError and preserve authoritative files 100% intact.
    """
    cfg = _make_vault_config(tmp_path)
    repo = StorageRepository(cfg)
    repo.initialize()
    node = MemoryNode.model_validate(
        {
            "id": generate_ulid(),
            "schema_version": "2.1.2",
            "capsule_id": "core_self",
            "zone": "factual",
            "scope": "core_self",
            "entity_ref": None,
            "title": "Critical Core Identity",
            "content": "Must never be wiped via symlink redirection.",
            "binding_scope": "standalone",
            "slot_key": None,
            "context_id": None,
            "initial_status": "active",
            "trust_tier": "verified",
            "created_at": "2026-12-12T08:00:00Z",
            "privacy_level": "personal",
        }
    )
    res = repo.save_node(node)
    md_path = res.path
    expected_sha = compute_sha256_file(md_path)

    # Attack 1: replace .synapse/ with a symlink pointing inside vault_root to core_self/
    shutil.rmtree(cfg.derived_dir)
    cfg.derived_dir.symlink_to(cfg.core_self_dir, target_is_directory=True)

    with pytest.raises(RebuildError):
        rebuild_index(cfg, wipe_derived_dir=True)
    with pytest.raises(RebuildError):
        rebuild_index(cfg, wipe_derived_dir=False)

    assert md_path.exists(), "Authoritative core_self file was destroyed via .synapse symlink!"
    assert compute_sha256_file(md_path) == expected_sha

    # Attack 2: real .synapse/, but index.db is a symlink pointing to the authoritative .md file
    cfg.derived_dir.unlink()
    cfg.derived_dir.mkdir()
    cfg.index_db_path.symlink_to(md_path)

    with pytest.raises(RebuildError):
        rebuild_index(cfg, wipe_derived_dir=False)
    with pytest.raises(RebuildError):
        rebuild_index(cfg, wipe_derived_dir=True)

    assert md_path.exists()
    assert compute_sha256_file(md_path) == expected_sha


def test_adversarial_cli_refuses_symlink_vault_path(tmp_path: Path) -> None:
    """Adversarial attack: passing a symlink --vault path to CLI must fail non-zero without writing."""
    cfg = _make_vault_config(tmp_path)
    symlink_vault = tmp_path / "vault_symlink"
    symlink_vault.symlink_to(cfg.vault_root, target_is_directory=True)

    rc = cli_main(["rebuild-index", "--vault", str(symlink_vault), "--code-root", str(cfg.code_root)])
    assert rc == 1
    assert not cfg.index_db_path.exists()


def test_adversarial_rebuild_respects_vault_lock_serialization(tmp_path: Path) -> None:
    """Adversarial concurrency test: rebuild_index MUST acquire vault.lock before deleting
    index.db or rebuilding, so an active writer holding vault.lock blocks rebuild cleanly.
    """
    cfg = _make_vault_config(tmp_path)
    repo = StorageRepository(cfg)
    repo.initialize()
    node = MemoryNode.model_validate(
        {
            "id": generate_ulid(),
            "schema_version": "2.1.2",
            "capsule_id": "cap_lock",
            "zone": "factual",
            "scope": "capsule",
            "entity_ref": None,
            "title": "Locked Node",
            "content": "Existing index must not be deleted while vault.lock is held.",
            "binding_scope": "standalone",
            "slot_key": None,
            "context_id": None,
            "initial_status": "active",
            "trust_tier": "observed",
            "created_at": "2026-12-12T08:00:00Z",
            "privacy_level": "personal",
        }
    )
    repo.save_node(node)
    db_sha_before = compute_sha256_file(cfg.index_db_path)

    with VaultFileLock(cfg.vault_lock_path, timeout_sec=1.0):
        with pytest.raises(VaultLockTimeoutError):
            rebuild_index(cfg, wipe_derived_dir=True, lock_timeout_sec=0.1)
        assert cfg.index_db_path.exists(), "index.db was deleted while another writer held vault.lock!"
        assert compute_sha256_file(cfg.index_db_path) == db_sha_before

    # Once writer releases vault.lock, rebuild succeeds cleanly
    rep = rebuild_index(cfg, wipe_derived_dir=True, lock_timeout_sec=1.0)
    assert rep.nodes_rebuilt == 1
    assert rep.current_user_version == SCHEMA_USER_VERSION


def test_adversarial_corrupted_index_db_rebuilt_cleanly(tmp_path: Path) -> None:
    """Corrupted non-SQLite bytes in .synapse/index.db must not crash rebuild_index."""
    cfg = _make_vault_config(tmp_path)
    repo = StorageRepository(cfg)
    repo.initialize()
    node = MemoryNode.model_validate(
        {
            "id": generate_ulid(),
            "schema_version": "2.1.2",
            "capsule_id": "cap_corrupt",
            "zone": "factual",
            "scope": "capsule",
            "entity_ref": None,
            "title": "Corrupt Recovery T3-Pro",
            "content": "Authoritative markdown survives index.db corruption.",
            "binding_scope": "standalone",
            "slot_key": None,
            "context_id": None,
            "initial_status": "active",
            "trust_tier": "observed",
            "created_at": "2026-12-12T08:00:00Z",
            "privacy_level": "personal",
        }
    )
    repo.save_node(node)
    auth_before = _snapshot_authoritative_hashes(cfg.vault_root)

    # Corrupt index.db with arbitrary non-SQLite garbage bytes
    cfg.index_db_path.write_bytes(b"NOT_A_SQLITE_DB_CORRUPT_HEADER\x00\xff" * 64)

    rep = rebuild_index(cfg)
    assert rep.previous_user_version == 0
    assert rep.current_user_version == SCHEMA_USER_VERSION
    assert rep.nodes_rebuilt == 1
    assert repo.get_node_record(node.id)["effective_status"] == "active"  # type: ignore[index]
    hits = repo.search_lexical("T3-Pro", limit=5)
    assert [h.node_id for h in hits] == [node.id]
    assert _snapshot_authoritative_hashes(cfg.vault_root) == auth_before


def test_adversarial_late_third_branch_git_merge_order_independent(tmp_path: Path) -> None:
    """Git merge line order of a late-arriving 3rd branch MUST NOT change quarantine outcome."""

    def _run_permutation(sub_name: str, order_fn) -> tuple[dict[str, tuple[str, int, str | None]], tuple[str, ...], tuple[str, ...]]:
        sub_tmp = tmp_path / sub_name
        sub_tmp.mkdir()
        cfg = _make_vault_config(sub_tmp)
        repo = StorageRepository(cfg)
        repo.initialize()

        def _mk(nid: str, title: str, *, initial: str, supersedes: str | None = None) -> MemoryNode:
            return MemoryNode.model_validate(
                {
                    "id": nid,
                    "schema_version": "2.1.2",
                    "capsule_id": "cap_perm",
                    "zone": "factual",
                    "scope": "entity_sandbox",
                    "entity_ref": "client:perm_co",
                    "title": title,
                    "content": f"Payload {title}",
                    "binding_scope": "entity_default",
                    "slot_key": "incoterms",
                    "context_id": None,
                    "initial_status": initial,
                    "supersedes": supersedes,
                    "trust_tier": "observed",
                    "created_at": "2026-12-12T08:00:00Z",
                    "privacy_level": "personal",
                }
            )

        v1 = _mk("01PERM00000000000000000001", "V1", initial="active")
        v2a = _mk("01PERM00000000000000000002", "V2a", initial="candidate", supersedes=v1.id)
        v2b = _mk("01PERM00000000000000000003", "V2b", initial="candidate", supersedes=v1.id)
        v2c = _mk("01PERM00000000000000000004", "V2c", initial="candidate", supersedes=v1.id)
        v3m = _mk("01PERM00000000000000000005", "V3m", initial="candidate", supersedes=v2a.id)
        for n in (v1, v2a, v2b, v2c, v3m):
            repo.save_node(n)

        e_a1 = StateEvent(
            event_id="01PERMEV000000000000000001",
            event_type=StateEventType.APPROVE,
            target_node_id=v2a.id,
            actor="dev:a",
            created_at="2026-12-12T09:00:00Z",
            prev_event_hash=None,
            expected_predecessor_id=v1.id,
        )
        e_b1 = StateEvent(
            event_id="01PERMEV000000000000000002",
            event_type=StateEventType.APPROVE,
            target_node_id=v2b.id,
            actor="dev:b",
            created_at="2026-12-12T09:01:00Z",
            prev_event_hash=None,
            expected_predecessor_id=v1.id,
        )
        e_c1 = StateEvent(
            event_id="01PERMEV000000000000000003",
            event_type=StateEventType.APPROVE,
            target_node_id=v2c.id,
            actor="dev:c",
            created_at="2026-12-12T09:02:00Z",
            prev_event_hash=None,
            expected_predecessor_id=v1.id,
        )
        e_res1 = StateEvent(
            event_id="01PERMEV000000000000000004",
            event_type=StateEventType.RESOLVE_CONFLICT,
            target_node_id=v2a.id,
            actor="human:owner",
            created_at="2026-12-12T10:00:00Z",
            prev_event_hash=None,
            expected_predecessor_id=v1.id,
            resolved_conflict_event_ids=(e_a1.event_id, e_b1.event_id),
            reason="Partial resolution before C arrived",
        )
        res1_line = (e_res1.model_dump_json() + "\n").encode("utf-8")
        e_post = StateEvent(
            event_id="01PERMEV000000000000000005",
            event_type=StateEventType.APPROVE,
            target_node_id=v3m.id,
            actor="human:owner",
            created_at="2026-12-12T11:00:00Z",
            prev_event_hash=compute_sha256_bytes(res1_line),
            expected_predecessor_id=v2a.id,
        )
        ordered = order_fn(e_a1, e_b1, e_c1, e_res1, e_post)
        cfg.audit_dir.mkdir(parents=True, exist_ok=True)
        cfg.state_events_path.write_bytes(
            b"".join((ev.model_dump_json() + "\n").encode("utf-8") for ev in ordered)
        )
        rep = rebuild_index(cfg)
        state = {
            row["id"]: (row["effective_status"], int(row["ever_activated"]), row["superseded_by"])
            for row in repo.list_node_records()
        }
        return state, rep.quarantined_event_ids, rep.quarantined_node_ids

    out_tail = _run_permutation("tail", lambda a, b, c, r, p: [a, b, r, p, c])
    out_head = _run_permutation("head", lambda a, b, c, r, p: [c, a, b, r, p])
    out_mid = _run_permutation("mid", lambda a, b, c, r, p: [a, c, b, r, p])

    assert out_tail == out_head == out_mid
    state, q_events, q_nodes = out_tail
    assert state["01PERM00000000000000000001"] == ("active", 1, None)
    for nid in (
        "01PERM00000000000000000002",
        "01PERM00000000000000000003",
        "01PERM00000000000000000004",
        "01PERM00000000000000000005",
    ):
        assert state[nid] == ("conflict_quarantined", 0, None)
    assert len(q_events) == 5
    assert len(q_nodes) == 4


# ---------------------------------------------------------------------------
# 8. Phase 1 Pre-Closeout Audit: Global Lock Order (vault.lock -> SQLite)
# ---------------------------------------------------------------------------


def _wait_for_marker(marker: Path, *, timeout_sec: float = 10.0) -> None:
    deadline = time.monotonic() + timeout_sec
    while time.monotonic() < deadline:
        if marker.exists():
            return
        time.sleep(0.01)
    raise AssertionError(f"Timed out waiting for subprocess marker: {marker}")


@pytest.mark.parametrize("mode", ["rebuild_then_writer_abba", "writer_then_rebuild_orphan"])
def test_multiprocess_deterministic_abba_deadlock_and_orphan_inode_probes(
    tmp_path: Path,
    mode: str,
) -> None:
    """Deterministic two-subprocess lock-order probes proving:
    1) ``rebuild_then_writer_abba``: Process B holds vault.lock & deletes index.db before
       rebuilding while Process A executes normal version writes (save_node + approve_node).
       Opposite lock orders cause a real AB-BA deadlock here; unified ``vault.lock -> SQLite``
       serializes cleanly with exit codes (0, 0).
    2) ``writer_then_rebuild_orphan``: Process A enters save_node while Process B launches
       rebuild-index concurrently. Opposite lock orders allow B to unlink index.db while A
       holds BEGIN IMMEDIATE on the old inode, causing silent lost projection; unified
       ``vault.lock -> SQLite`` serializes cleanly so live index.db contains V2 100%.
    """
    cfg = _make_vault_config(tmp_path)
    repo = StorageRepository(cfg)
    repo.initialize()

    v1 = MemoryNode.model_validate(
        {
            "id": "01K0CK00000000000000000001",
            "schema_version": "2.1.2",
            "capsule_id": "cap_lock_order",
            "zone": "factual",
            "scope": "entity_sandbox",
            "entity_ref": "client:lock_co",
            "title": "Lock Order Baseline V1",
            "content": "Baseline terms FOB Shanghai model LK-100.",
            "binding_scope": "entity_default",
            "slot_key": "incoterms",
            "context_id": None,
            "initial_status": "active",
            "trust_tier": "observed",
            "created_at": "2026-12-14T08:00:00Z",
            "privacy_level": "personal",
        }
    )
    res_v1 = repo.save_node(v1)
    v1_sha_before = compute_sha256_file(res_v1.path)

    marker = tmp_path / f"marker_{mode}.flag"
    env = dict(os.environ)
    env["PYTHONPATH"] = str(PROJECT_ROOT)

    if mode == "rebuild_then_writer_abba":
        # Process B: rebuild_index with deliberate pause right between deleting index.db
        # and entering rebuild_from_vault() so Process A deterministically arrives in-window.
        rebuild_script = (
            "import time\n"
            "from pathlib import Path\n"
            "from synapse_core.config import SynapseConfig\n"
            "from synapse_core.doctor.rebuilder import rebuild_index\n"
            "from synapse_core.storage.repository import StorageRepository\n"
            f"cfg = SynapseConfig(vault_root=Path({str(cfg.vault_root)!r}), code_root=Path({str(cfg.code_root)!r}))\n"
            f"marker = Path({str(marker)!r})\n"
            "orig = StorageRepository.rebuild_from_vault\n"
            "def _delayed(self):\n"
            "    marker.write_text('ready', encoding='utf-8')\n"
            "    time.sleep(0.35)\n"
            "    return orig(self)\n"
            "StorageRepository.rebuild_from_vault = _delayed\n"
            "rep = rebuild_index(cfg, wipe_derived_dir=False, lock_timeout_sec=4.0)\n"
            "print(f'REBUILD_OK nodes={rep.nodes_rebuilt} ver={rep.current_user_version}')\n"
        )
        writer_script = (
            "from pathlib import Path\n"
            "from synapse_core.config import SynapseConfig\n"
            "from synapse_core.kernel.models import MemoryNode\n"
            "from synapse_core.storage.repository import StorageRepository\n"
            f"cfg = SynapseConfig(vault_root=Path({str(cfg.vault_root)!r}), code_root=Path({str(cfg.code_root)!r}))\n"
            "repo = StorageRepository(cfg, lock_timeout_sec=4.0)\n"
            "v2 = MemoryNode.model_validate({\n"
            "    'id': '01K0CK00000000000000000002',\n"
            "    'schema_version': '2.1.2',\n"
            "    'capsule_id': 'cap_lock_order',\n"
            "    'zone': 'factual',\n"
            "    'scope': 'entity_sandbox',\n"
            "    'entity_ref': 'client:lock_co',\n"
            "    'title': 'Lock Order Promoted V2',\n"
            "    'content': 'Updated terms DDP Hamburg model LK-200.',\n"
            "    'binding_scope': 'entity_default',\n"
            "    'slot_key': 'incoterms',\n"
            "    'context_id': None,\n"
            "    'initial_status': 'candidate',\n"
            "    'supersedes': '01K0CK00000000000000000001',\n"
            "    'trust_tier': 'observed',\n"
            "    'created_at': '2026-12-14T08:05:00Z',\n"
            "    'privacy_level': 'personal',\n"
            "})\n"
            "repo.save_node(v2)\n"
            "repo.approve_node(v2.id, actor='human:owner', reason='concurrent lock-order probe')\n"
            "print('WRITER_OK')\n"
        )
        t0 = time.perf_counter()
        proc_b = subprocess.Popen(
            [sys.executable, "-c", rebuild_script],
            cwd=str(PROJECT_ROOT),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            _wait_for_marker(marker, timeout_sec=8.0)
            proc_a = subprocess.Popen(
                [sys.executable, "-c", writer_script],
                cwd=str(PROJECT_ROOT),
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                out_b, err_b = proc_b.communicate(timeout=15.0)
                out_a, err_a = proc_a.communicate(timeout=15.0)
            except subprocess.TimeoutExpired:
                proc_a.kill()
                proc_b.kill()
                pytest.fail("Deadlock / timeout expired in rebuild_then_writer_abba")
        finally:
            if proc_b.poll() is None:
                proc_b.kill()
        elapsed = time.perf_counter() - t0
        assert proc_b.returncode == 0, f"Rebuild failed rc={proc_b.returncode}: {err_b}"
        assert proc_a.returncode == 0, f"Writer failed rc={proc_a.returncode}: {err_a}"
        assert "REBUILD_OK" in out_b
        assert "WRITER_OK" in out_a
        assert elapsed < 10.0

    else:
        # Process A: save_node(V2 active) with deliberate pause right before write_node()
        # so Process B deterministically launches rebuild_index mid-transaction.
        writer_script = (
            "import time\n"
            "from pathlib import Path\n"
            "from synapse_core.config import SynapseConfig\n"
            "from synapse_core.kernel.models import MemoryNode\n"
            "from synapse_core.storage.repository import StorageRepository\n"
            "from synapse_core.storage.vault_files import VaultFileStore\n"
            f"cfg = SynapseConfig(vault_root=Path({str(cfg.vault_root)!r}), code_root=Path({str(cfg.code_root)!r}))\n"
            f"marker = Path({str(marker)!r})\n"
            "orig_write = VaultFileStore.write_node\n"
            "def _delayed_write(self, *args, **kwargs):\n"
            "    marker.write_text('ready', encoding='utf-8')\n"
            "    time.sleep(0.35)\n"
            "    return orig_write(self, *args, **kwargs)\n"
            "VaultFileStore.write_node = _delayed_write\n"
            "repo = StorageRepository(cfg, lock_timeout_sec=4.0)\n"
            "v2 = MemoryNode.model_validate({\n"
            "    'id': '01K0CK00000000000000000002',\n"
            "    'schema_version': '2.1.2',\n"
            "    'capsule_id': 'cap_lock_order',\n"
            "    'zone': 'factual',\n"
            "    'scope': 'entity_sandbox',\n"
            "    'entity_ref': 'client:lock_co',\n"
            "    'title': 'Lock Order Promoted V2',\n"
            "    'content': 'Updated terms DDP Hamburg model LK-200.',\n"
            "    'binding_scope': 'entity_default',\n"
            "    'slot_key': 'incoterms',\n"
            "    'context_id': None,\n"
            "    'initial_status': 'active',\n"
            "    'supersedes': '01K0CK00000000000000000001',\n"
            "    'trust_tier': 'observed',\n"
            "    'created_at': '2026-12-14T08:05:00Z',\n"
            "    'privacy_level': 'personal',\n"
            "})\n"
            "repo.save_node(v2)\n"
            "print('WRITER_OK')\n"
        )
        rebuild_script = (
            "from pathlib import Path\n"
            "from synapse_core.config import SynapseConfig\n"
            "from synapse_core.doctor.rebuilder import rebuild_index\n"
            f"cfg = SynapseConfig(vault_root=Path({str(cfg.vault_root)!r}), code_root=Path({str(cfg.code_root)!r}))\n"
            "rep = rebuild_index(cfg, wipe_derived_dir=True, lock_timeout_sec=4.0)\n"
            "print(f'REBUILD_OK nodes={rep.nodes_rebuilt} ver={rep.current_user_version}')\n"
        )
        t0 = time.perf_counter()
        proc_a = subprocess.Popen(
            [sys.executable, "-c", writer_script],
            cwd=str(PROJECT_ROOT),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            _wait_for_marker(marker, timeout_sec=8.0)
            proc_b = subprocess.Popen(
                [sys.executable, "-c", rebuild_script],
                cwd=str(PROJECT_ROOT),
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                out_a, err_a = proc_a.communicate(timeout=15.0)
                out_b, err_b = proc_b.communicate(timeout=15.0)
            except subprocess.TimeoutExpired:
                proc_a.kill()
                proc_b.kill()
                pytest.fail("Deadlock / timeout expired in writer_then_rebuild_orphan")
        finally:
            if proc_a.poll() is None:
                proc_a.kill()
        elapsed = time.perf_counter() - t0
        assert proc_a.returncode == 0, f"Writer failed rc={proc_a.returncode}: {err_a}"
        assert proc_b.returncode == 0, f"Rebuild failed rc={proc_b.returncode}: {err_b}"
        assert "WRITER_OK" in out_a
        assert "REBUILD_OK" in out_b
        assert elapsed < 10.0

    # Authoritative V1 file MUST remain byte-for-byte unchanged
    assert compute_sha256_file(res_v1.path) == v1_sha_before

    # Live index.db MUST be 100% complete (zero orphan-inode lost projection!)
    verify_repo = StorageRepository(cfg)
    r1 = verify_repo.get_node_record("01K0CK00000000000000000001")
    r2 = verify_repo.get_node_record("01K0CK00000000000000000002")
    assert r1 is not None and r2 is not None, "Live index.db lost V2 projection (orphan inode bug)!"
    assert r1["effective_status"] == "superseded"
    assert r1["superseded_by"] == "01K0CK00000000000000000002"
    assert r2["effective_status"] == "active"
    assert r2["ever_activated"] == 1
    hits = verify_repo.search_lexical("LK-200", limit=5)
    assert [h.node_id for h in hits] == ["01K0CK00000000000000000002"]


@pytest.mark.parametrize("start_order", ["writer_first", "rebuild_first"])
def test_multiprocess_concurrent_version_write_and_rebuild_both_start_orders(
    tmp_path: Path,
    start_order: str,
) -> None:
    """Uninstrumented real two-subprocess stress test:
    Process A performs a full 4-version lifecycle (save candidate + approve x2 + append-only rollback),
    while Process B runs repeated ``rebuild-index`` CLI invocations concurrently.
    Swaps startup order (writer_first vs rebuild_first) and verifies:
    - zero deadlock / zero timeout / both exit 0
    - baseline & newly created authoritative files keep identical SHA-256
    - live derived index.db is 100% complete and matches a subsequent clean rebuild.
    """
    cfg = _make_vault_config(tmp_path)
    repo = StorageRepository(cfg)
    repo.initialize()

    v1 = MemoryNode.model_validate(
        {
            "id": "01RACE00000000000000000001",
            "schema_version": "2.1.2",
            "capsule_id": "cap_race",
            "zone": "factual",
            "scope": "entity_sandbox",
            "entity_ref": "client:race_co",
            "title": "Race Chain V1",
            "content": "Initial spec RC-100 FOB Shenzhen.",
            "binding_scope": "entity_default",
            "slot_key": "incoterms",
            "context_id": None,
            "initial_status": "active",
            "trust_tier": "observed",
            "created_at": "2026-12-14T09:00:00Z",
            "privacy_level": "personal",
        }
    )
    res_v1 = repo.save_node(v1)
    v1_sha_before = compute_sha256_file(res_v1.path)

    writer_script = (
        "from pathlib import Path\n"
        "from synapse_core.config import SynapseConfig\n"
        "from synapse_core.kernel.models import MemoryNode\n"
        "from synapse_core.storage.repository import StorageRepository\n"
        f"cfg = SynapseConfig(vault_root=Path({str(cfg.vault_root)!r}), code_root=Path({str(cfg.code_root)!r}))\n"
        "repo = StorageRepository(cfg, lock_timeout_sec=10.0)\n"
        "def _cand(nid, pred, title, model_tok):\n"
        "    return MemoryNode.model_validate({\n"
        "        'id': nid,\n"
        "        'schema_version': '2.1.2',\n"
        "        'capsule_id': 'cap_race',\n"
        "        'zone': 'factual',\n"
        "        'scope': 'entity_sandbox',\n"
        "        'entity_ref': 'client:race_co',\n"
        "        'title': title,\n"
        "        'content': f'Updated spec {model_tok} DDP Berlin.',\n"
        "        'binding_scope': 'entity_default',\n"
        "        'slot_key': 'incoterms',\n"
        "        'context_id': None,\n"
        "        'initial_status': 'candidate',\n"
        "        'supersedes': pred,\n"
        "        'trust_tier': 'observed',\n"
        "        'created_at': '2026-12-14T09:05:00Z',\n"
        "        'privacy_level': 'personal',\n"
        "    })\n"
        "v2 = _cand('01RACE00000000000000000002', '01RACE00000000000000000001', 'Race V2', 'RC-200')\n"
        "repo.save_node(v2)\n"
        "repo.approve_node(v2.id, actor='human:owner', reason='step 1')\n"
        "v3 = _cand('01RACE00000000000000000003', v2.id, 'Race V3', 'RC-300')\n"
        "repo.save_node(v3)\n"
        "repo.approve_node(v3.id, actor='human:owner', reason='step 2')\n"
        "rb_node, _ = repo.create_rollback_node(\n"
        "    current_head_id=v3.id,\n"
        "    target_historical_id='01RACE00000000000000000001',\n"
        ")\n"
        "print(f'WRITER_DONE:{rb_node.id}')\n"
    )
    rebuild_script = (
        "import json\n"
        "from synapse_core.interfaces.cli import main as cli_main\n"
        "for wipe in (False, True, False):\n"
        f"    argv = ['rebuild-index', '--vault', {str(cfg.vault_root)!r}, '--code-root', {str(cfg.code_root)!r}, '--json']\n"
        "    if wipe:\n"
        "        argv.append('--wipe-derived')\n"
        "    rc = cli_main(argv)\n"
        "    if rc != 0:\n"
        "        raise SystemExit(rc)\n"
        "print('REBUILD_LOOP_DONE')\n"
    )

    env = dict(os.environ)
    env["PYTHONPATH"] = str(PROJECT_ROOT)
    cmd_a = [sys.executable, "-c", writer_script]
    cmd_b = [sys.executable, "-c", rebuild_script]

    t0 = time.perf_counter()
    if start_order == "writer_first":
        proc_a = subprocess.Popen(cmd_a, cwd=str(PROJECT_ROOT), env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        proc_b = subprocess.Popen(cmd_b, cwd=str(PROJECT_ROOT), env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    else:
        proc_b = subprocess.Popen(cmd_b, cwd=str(PROJECT_ROOT), env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        proc_a = subprocess.Popen(cmd_a, cwd=str(PROJECT_ROOT), env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

    try:
        out_a, err_a = proc_a.communicate(timeout=25.0)
        out_b, err_b = proc_b.communicate(timeout=25.0)
    except subprocess.TimeoutExpired:
        proc_a.kill()
        proc_b.kill()
        pytest.fail(f"Deadlock / timeout expired in {start_order}")
    elapsed = time.perf_counter() - t0

    assert proc_a.returncode == 0, f"[{start_order}] Writer failed rc={proc_a.returncode}: {err_a}"
    assert proc_b.returncode == 0, f"[{start_order}] Rebuild failed rc={proc_b.returncode}: {err_b}"
    assert "REBUILD_LOOP_DONE" in out_b
    assert elapsed < 20.0

    rb_id = ""
    for line in out_a.splitlines():
        if line.startswith("WRITER_DONE:"):
            rb_id = line.split(":", 1)[1].strip()
    assert rb_id, f"Missing rollback node id in writer stdout: {out_a!r}"

    # Verify baseline authoritative file SHA-256 unchanged
    assert compute_sha256_file(res_v1.path) == v1_sha_before
    auth_after_race = _snapshot_authoritative_hashes(cfg.vault_root)

    # Verify live derived index.db is ALREADY 100% complete before any follow-up rebuild
    verify_repo = StorageRepository(cfg)
    live_snap = _snapshot_derived_state(verify_repo, ["RC-100", "RC-200", "RC-300"])
    assert len(verify_repo.list_node_records()) == 4
    assert verify_repo.get_node_record("01RACE00000000000000000001")["effective_status"] == "superseded"  # type: ignore[index]
    assert verify_repo.get_node_record("01RACE00000000000000000002")["effective_status"] == "superseded"  # type: ignore[index]
    assert verify_repo.get_node_record("01RACE00000000000000000003")["effective_status"] == "superseded"  # type: ignore[index]
    rb_row = verify_repo.get_node_record(rb_id)
    assert rb_row is not None
    assert rb_row["effective_status"] == "active"
    assert rb_row["ever_activated"] == 1
    assert rb_row["reverted_from"] == "01RACE00000000000000000001"
    assert rb_row["supersedes"] == "01RACE00000000000000000003"

    # Follow-up clean rebuild produces 100% identical state & zero authoritative file mutation
    rebuild_index(cfg, wipe_derived_dir=True)
    assert _snapshot_authoritative_hashes(cfg.vault_root) == auth_after_race
    assert _snapshot_derived_state(verify_repo, ["RC-100", "RC-200", "RC-300"]) == live_snap
