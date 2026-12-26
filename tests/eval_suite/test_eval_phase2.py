"""Phase 2 Memory Evaluation (Eval-2) & Task 2.5 Vault Snapshot Backup/Restore suite.

Locks the Eval-2 100% deterministic gate specified in ``docs/ARCHITECTURE_v2.1.md``
(§1.3, §4.2, §5.1, §5.2) and ``DEVELOPMENT_ROADMAP.md`` Task 2.5:
- Authoritative-only snapshot archive (excludes disposable ``.synapse/``, ``backups/``,
  legacy ``frozen_capsules/``, and temporary files).
- Lossless restore into clean directory + SHA-256 verification + automatic
  ``rebuild-index`` + ``Memory Doctor`` zero errors + post-restore ``active_dek_id``
  rotation hook.
- Eval-2 >= 20 fault injection cases (100% recovery), >= 20 idempotency replay &
  conflict cases (100% accuracy), and >= 50 node backup/restore parity (100%).
"""

from __future__ import annotations

import io
import json
import sqlite3
import tarfile
from pathlib import Path
from typing import Any

import pytest

from synapse_core.config import SynapseConfig, VaultPathGuard
from synapse_core.doctor.health_check import run_health_check
from synapse_core.kernel.models import (
    BindingScope,
    CapsuleMetadata,
    CapsuleStatus,
    FeedbackEvent,
    FeedbackType,
    InitialStatus,
    MemoryNode,
    PrivacyLevel,
    RigorProfile,
    SpaceScope,
    StateEvent,
    StateEventType,
    TrustTier,
    Zone,
    generate_ulid,
)
from synapse_core.storage.backup import (
    BackupError,
    BackupIntegrityError,
    create_vault_snapshot,
    restore_vault_snapshot,
    verify_vault_snapshot,
)
from synapse_core.storage.recovery import RecoveryCommitError
from synapse_core.storage.repository import StorageRepository
from synapse_core.storage.transactional_store import TransactionalStore
from synapse_core.storage.vault_files import (
    FaultInjectionError,
    IdempotencyConflictError,
    compute_sha256_file,
)

EVAL2_FIXTURE_PATH = Path(__file__).resolve().parents[1] / "fixtures" / "eval_phase2.json"


def _load_fixture() -> dict[str, Any]:
    return json.loads(EVAL2_FIXTURE_PATH.read_text(encoding="utf-8"))


def _make_clean_cfg(tmp_path: Path, name: str = "vault") -> SynapseConfig:
    vault_root = tmp_path / name
    VaultPathGuard.assert_not_formal_vault(vault_root)
    VaultPathGuard.initialize_vault_skeleton(vault_root)
    return SynapseConfig(vault_root=vault_root, code_root=tmp_path / f"code_{name}")


def _hash_authoritative_tree(vault_root: Path) -> dict[str, str]:
    excluded = {".synapse", "backups", "frozen_capsules"}
    hashes: dict[str, str] = {}
    for p in sorted(vault_root.rglob("*")):
        if not p.is_file() or p.is_symlink():
            continue
        rel = p.relative_to(vault_root).as_posix()
        top = rel.split("/", 1)[0]
        if top in excluded or p.name.startswith(".") or p.name.endswith(".tmp"):
            continue
        hashes[rel] = compute_sha256_file(p)
    return hashes


def _snapshot_db_and_fts(cfg: SynapseConfig, fts_queries: list[str]) -> dict[str, Any]:
    repo = StorageRepository(cfg)
    nodes = {
        r["id"]: (
            r["capsule_id"],
            r["zone"],
            r["scope"],
            r["entity_ref"],
            r["effective_status"],
            r["ever_activated"],
            r["superseded_by"],
            r["reverted_from"],
            r["trust_tier"],
            r["ltp_count"],
            r["file_sha256"],
        )
        for r in repo.list_node_records()
    }
    with repo.sqlite.connect() as conn:
        caps = {
            r["capsule_id"]: (r["rigor_profile"], r["capsule_status"], r["frozen_at"])
            for r in conn.execute("SELECT capsule_id, rigor_profile, capsule_status, frozen_at FROM capsules")
        }
        edges = sorted(
            (r["source_id"], r["target_id"], r["edge_type"], round(float(r["weight"]), 4), int(r["derived"]))
            for r in conn.execute("SELECT source_id, target_id, edge_type, weight, derived FROM memory_edges")
        )
        pmeta = dict(
            conn.execute(
                "SELECT last_processed_event_id, last_processed_event_hash, "
                "last_applied_event_id, last_applied_event_hash FROM projection_meta WHERE singleton_id = 1"
            ).fetchone()
        )
    fts = {
        q: [h.node_id for h in repo.search_lexical(q, limit=5)]
        for q in fts_queries
    }
    return {"capsules": caps, "nodes": nodes, "edges": edges, "projection_meta": pmeta, "fts": fts}


def test_eval_phase2_fixture_meets_v212_sample_contract() -> None:
    fx = _load_fixture()
    assert fx["dataset_version"] == "1.0.0"
    assert fx["schema_version"] == "2.1.2"
    assert fx["random_seed"] == 20261211
    assert fx["model_gen_id"] is None

    assert len(fx["fault_injection_cases"]) >= 20
    assert len(fx["idempotency_cases"]) >= 20
    corpus = fx["backup_restore_corpus"]
    assert len(corpus["nodes"]) >= 50

    for c in corpus["capsules"]:
        CapsuleMetadata.model_validate(c)
    for n in corpus["nodes"]:
        MemoryNode.model_validate(n)
    for e in corpus["state_events"]:
        StateEvent.model_validate(e)
    for fb in corpus["feedback_events"]:
        FeedbackEvent.model_validate(fb)


def test_eval2_backup_excludes_derived_verifies_and_restores_56_nodes_doctor_zero_errors(
    tmp_path: Path,
) -> None:
    fx = _load_fixture()
    corpus = fx["backup_restore_corpus"]

    src_cfg = _make_clean_cfg(tmp_path, "src_vault")
    (src_cfg.vault_root / "frozen_capsules").mkdir(exist_ok=True)
    # Write authoritative local docs & assets referenced by strict nodes & modalities
    for rel, text in corpus["local_docs"].items():
        p = src_cfg.vault_root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    for rel, text in corpus["local_assets"].items():
        p = src_cfg.vault_root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")

    store = TransactionalStore.open(config=src_cfg)
    for c in corpus["capsules"]:
        store.save_capsule(CapsuleMetadata.model_validate(c))
    # Replay nodes and state_events in chronological order so candidate APPROVE precedes rollback
    timeline: list[tuple[str, int, str, dict[str, Any]]] = []
    for i, n in enumerate(corpus["nodes"]):
        timeline.append((n["created_at"], 0, "node", n))
    for i, e in enumerate(corpus["state_events"]):
        timeline.append((e["created_at"], 1, "event", e))
    timeline.sort(key=lambda item: (item[0], item[1]))
    for _ts, _ord, kind, item in timeline:
        if kind == "node":
            store.save_node(MemoryNode.model_validate(item))
        else:
            store.append_state_event(StateEvent.model_validate(item))
    for fb in corpus["feedback_events"]:
        store.append_feedback(FeedbackEvent.model_validate(fb))

    # Source Vault must be 100% healthy before snapshot
    src_doctor = run_health_check(src_cfg)
    assert src_doctor.healthy is True, [f.to_dict() for f in src_doctor.findings]
    src_hashes = _hash_authoritative_tree(src_cfg.vault_root)
    src_state = _snapshot_db_and_fts(src_cfg, corpus["fts_queries"])

    # Create snapshot archive
    snap_rep = create_vault_snapshot(src_cfg)
    assert snap_rep.archive_path.exists()
    assert snap_rep.file_count == len(src_hashes)

    # Archive must EXCLUDE .synapse/, backups/, and frozen_capsules/
    with tarfile.open(snap_rep.archive_path, "r:gz") as tf:
        names = tf.getnames()
    assert "backup_manifest.json" in names
    assert not any(
        n == ".synapse" or n.startswith(".synapse/") or n.startswith("backups/") or n.startswith("frozen_capsules/")
        for n in names
    )

    # Standalone verification passes
    ver_rep = verify_vault_snapshot(snap_rep.archive_path)
    assert ver_rep.verified is True
    assert ver_rep.file_count == snap_rep.file_count

    # Restore into brand-new clean directory with post-restore active_dek_id rotation hook
    hook_calls: list[Path] = []

    def _mock_rotate_dek(restored_cfg: SynapseConfig) -> str:
        hook_calls.append(restored_cfg.vault_root)
        return "dek_post_restore_002"

    dst_vault = tmp_path / "restored_vault"
    restore_rep = restore_vault_snapshot(
        snap_rep.archive_path,
        dst_vault,
        code_root=tmp_path / "code_dst",
        rebuild=True,
        run_doctor=True,
        post_restore_rotate_dek=_mock_rotate_dek,
    )
    assert restore_rep.files_restored == snap_rep.file_count
    assert restore_rep.dek_rotation_triggered is True
    assert restore_rep.new_active_dek_id == "dek_post_restore_002"
    assert restore_rep.dek_rotation_status == "rotated"
    assert hook_calls == [dst_vault.resolve()]
    assert restore_rep.doctor_error_count == 0
    assert restore_rep.doctor_warning_count == 0
    assert restore_rep.doctor_healthy is True

    # Independent Memory Doctor + byte-for-byte authoritative hash + derived state/FTS5 parity = 100%
    dst_cfg = SynapseConfig(vault_root=dst_vault, code_root=tmp_path / "code_dst")
    dst_doctor = run_health_check(dst_cfg)
    assert dst_doctor.healthy is True, [f.to_dict() for f in dst_doctor.findings]
    assert _hash_authoritative_tree(dst_cfg.vault_root) == src_hashes
    assert _snapshot_db_and_fts(dst_cfg, corpus["fts_queries"]) == src_state


def test_eval2_backup_security_integrity_and_manual_dek_rotation_notice(tmp_path: Path) -> None:
    src_cfg = _make_clean_cfg(tmp_path, "sec_src")
    store = TransactionalStore.open(config=src_cfg)
    store.save_capsule(
        CapsuleMetadata(
            capsule_id="cap_sec",
            rigor_profile=RigorProfile.BALANCED,
            created_at="2026-12-01T00:00:00Z",
        )
    )
    # Place a vault_keys.json to test manual DEK rotation notice when no hook is supplied
    (src_cfg.vault_root / "vault_keys.json").write_text('{"active_dek_id": "dek_001"}\n', encoding="utf-8")
    snap = create_vault_snapshot(src_cfg)

    # 1. Restore without hook when vault_keys.json present -> rotation_required_manual
    dst_manual = tmp_path / "dst_manual"
    rep_manual = restore_vault_snapshot(snap.archive_path, dst_manual, code_root=tmp_path / "c1")
    assert rep_manual.dek_rotation_triggered is False
    assert rep_manual.dek_rotation_status == "rotation_required_manual"
    assert rep_manual.doctor_error_count == 0

    # 2. Refuses restoring into existing non-empty directory
    non_empty = tmp_path / "existing_non_empty"
    non_empty.mkdir()
    (non_empty / "keep.txt").write_text("user data", encoding="utf-8")
    with pytest.raises(Exception):
        restore_vault_snapshot(snap.archive_path, non_empty, code_root=tmp_path / "c2")
    assert (non_empty / "keep.txt").read_text(encoding="utf-8") == "user data"

    # 3. Malicious path traversal archive rejected
    bad_tar = tmp_path / "evil_traversal.tar.gz"
    manifest = {
        "backup_format_version": "1.0.0",
        "schema_version": "2.1.2",
        "created_at": "2026-12-14T00:00:00Z",
        "file_count": 1,
        "files": [{"relpath": "../escape.txt", "sha256": "0" * 64, "size_bytes": 4}],
    }
    with tarfile.open(bad_tar, "w:gz") as tf:
        mbytes = json.dumps(manifest).encode("utf-8")
        ti = tarfile.TarInfo("backup_manifest.json")
        ti.size = len(mbytes)
        tf.addfile(ti, io.BytesIO(mbytes))
        ti2 = tarfile.TarInfo("../escape.txt")
        ti2.size = 4
        tf.addfile(ti2, io.BytesIO(b"evil"))
    with pytest.raises(BackupIntegrityError):
        verify_vault_snapshot(bad_tar)

    # 4. Tampered file inside archive fails SHA-256 verification
    tampered_tar = tmp_path / "tampered.tar.gz"
    with tarfile.open(snap.archive_path, "r:gz") as src_tf, tarfile.open(tampered_tar, "w:gz") as dst_tf:
        for member in src_tf.getmembers():
            raw = src_tf.extractfile(member).read()
            if member.name == "vault_keys.json":
                raw = b'{"active_dek_id": "TAMPERED"}\n'
            info = tarfile.TarInfo(member.name)
            info.size = len(raw)
            dst_tf.addfile(info, io.BytesIO(raw))
    with pytest.raises(BackupIntegrityError):
        restore_vault_snapshot(tampered_tar, tmp_path / "dst_tampered", code_root=tmp_path / "c3")


def test_eval2_all_22_fault_injection_cases_100_percent_recovery(tmp_path: Path) -> None:
    fx = _load_fixture()
    cases = fx["fault_injection_cases"]
    assert len(cases) >= 20

    passed = 0
    for case in cases:
        cid = case["case_id"]
        cfg = _make_clean_cfg(tmp_path, f"fi_{cid}")
        store = TransactionalStore.open(config=cfg)
        store.save_capsule(
            CapsuleMetadata(
                capsule_id="cap_fi",
                rigor_profile=RigorProfile.BALANCED,
                created_at="2026-12-01T00:00:00Z",
            )
        )
        base_node = MemoryNode(
            id=generate_ulid(),
            capsule_id="cap_fi",
            zone=Zone.FACTUAL,
            scope=SpaceScope.ENTITY_SANDBOX,
            entity_ref="org:fi_unit",
            title=f"Base {cid}",
            content="Base active version",
            binding_scope=BindingScope.ENTITY_DEFAULT,
            slot_key="fi.slot",
            initial_status=InitialStatus.ACTIVE,
            trust_tier=TrustTier.VERIFIED,
            created_at="2026-12-02T00:00:00Z",
            privacy_level=PrivacyLevel.PERSONAL,
        )
        store.save_node(base_node)

        cand_node = MemoryNode(
            id=generate_ulid(),
            capsule_id="cap_fi",
            zone=Zone.FACTUAL,
            scope=SpaceScope.ENTITY_SANDBOX,
            entity_ref="org:fi_unit",
            title=f"Cand {cid}",
            content="Candidate version",
            binding_scope=BindingScope.ENTITY_DEFAULT,
            slot_key="fi.slot",
            initial_status=InitialStatus.CANDIDATE,
            supersedes=base_node.id,
            trust_tier=TrustTier.OBSERVED,
            created_at="2026-12-03T00:00:00Z",
            privacy_level=PrivacyLevel.PERSONAL,
        )
        store.save_node(cand_node)

        stage = case["fault_stage"]
        op = case["operation"]
        cat = case["category"]
        fail_limit = int(case.get("fail_count", 1))
        attempts = {"n": 0}

        def _hook(curr_stage: str) -> None:
            if curr_stage != stage:
                return
            attempts["n"] += 1
            if cat in ("sqlite_transient_retry", "sqlite_retry_exhausted_then_restart"):
                if attempts["n"] <= fail_limit:
                    raise sqlite3.OperationalError(f"injected transient sqlite error #{attempts['n']}")
            else:
                raise FaultInjectionError(f"injected crash at {curr_stage}")

        op_store = TransactionalStore._create_unopened_for_testing(
            config=cfg,
            sqlite_max_retries=3,
            sqlite_retry_backoff_sec=0.0,
            reason=f"eval2 fault injection {cid}",
        )

        new_node = MemoryNode(
            id=generate_ulid(),
            capsule_id="cap_fi",
            zone=Zone.FACTUAL,
            scope=SpaceScope.ENTITY_SANDBOX if op == "save_node_overwrite" else SpaceScope.CAPSULE,
            entity_ref="org:fi_unit" if op == "save_node_overwrite" else None,
            title=f"Op node {cid}",
            content=f"Payload for {cid}",
            binding_scope=BindingScope.ENTITY_DEFAULT if op == "save_node_overwrite" else BindingScope.STANDALONE,
            slot_key="fi.slot" if op == "save_node_overwrite" else None,
            initial_status=InitialStatus.ACTIVE,
            supersedes=base_node.id if op == "save_node_overwrite" else None,
            trust_tier=TrustTier.VERIFIED,
            created_at="2026-12-04T00:00:00Z",
            privacy_level=PrivacyLevel.PERSONAL,
        )

        def _run_op() -> None:
            if op in ("save_node", "save_node_overwrite"):
                op_store.save_node(new_node, idempotency_key=f"k-{cid}", fault_hook=_hook)
            elif op == "save_capsule":
                op_store.save_capsule(
                    CapsuleMetadata(
                        capsule_id="cap_fi2",
                        rigor_profile=RigorProfile.FLUID,
                        created_at="2026-12-04T00:00:00Z",
                    ),
                    idempotency_key=f"k-{cid}",
                    fault_hook=_hook,
                )
            elif op in ("append_state_event", "append_state_event_approve"):
                op_store.approve_node(
                    cand_node.id,
                    actor="eval_human",
                    idempotency_key=f"k-{cid}",
                    fault_hook=_hook,
                )
            elif op == "append_state_event_archive":
                op_store.archive_node(
                    base_node.id,
                    actor="eval_human",
                    idempotency_key=f"k-{cid}",
                    fault_hook=_hook,
                )
            elif op == "append_feedback":
                op_store.append_feedback(
                    FeedbackEvent(
                        event_id=generate_ulid(),
                        target_node_id=base_node.id,
                        feedback_type=FeedbackType.ACCESS,
                        actor="eval_runner",
                        created_at="2026-12-04T01:00:00Z",
                    ),
                    idempotency_key=f"k-{cid}",
                    fault_hook=_hook,
                )
            else:
                raise AssertionError(f"Unknown op {op}")

        if cat == "sqlite_transient_retry":
            _run_op()
            assert attempts["n"] == fail_limit + 1
        elif cat == "sqlite_retry_exhausted_then_restart":
            with pytest.raises((sqlite3.OperationalError, RecoveryCommitError)):
                _run_op()
        else:
            with pytest.raises(FaultInjectionError):
                _run_op()

        # Restart with TransactionalStore.open() -> automatic crash recovery
        recovered = TransactionalStore.open(config=cfg)
        assert recovered.is_ready_for_service is True

        # Verify zero leftover .tmp files, clean Memory Doctor, and expected committed/aborted outcome
        tmp_leftovers = [p for p in cfg.vault_root.rglob("*.tmp")]
        assert tmp_leftovers == [], f"{cid} left tmp files: {tmp_leftovers}"

        doc_rep = run_health_check(cfg)
        assert doc_rep.error_count == 0, f"{cid} doctor errors: {[f.to_dict() for f in doc_rep.findings]}"

        exp_state = case["expected_final_state"]
        if exp_state == "ABORTED":
            if op == "save_node":
                assert recovered.get_node_record(new_node.id) is None
            elif op == "save_capsule":
                assert not (cfg.capsules_dir / "cap_fi2" / "capsule.yaml").exists()
            elif op == "append_state_event":
                assert recovered.get_node_record(cand_node.id)["effective_status"] == "candidate"
        else:
            if op in ("save_node", "save_node_overwrite"):
                rec = recovered.get_node_record(new_node.id)
                assert rec is not None and rec["effective_status"] == "active"
            elif op == "save_capsule":
                assert (cfg.capsules_dir / "cap_fi2" / "capsule.yaml").exists()
            elif op == "append_state_event_approve":
                assert recovered.get_node_record(cand_node.id)["effective_status"] == "active"
                assert recovered.get_node_record(base_node.id)["effective_status"] == "superseded"
            elif op == "append_state_event_archive":
                assert recovered.get_node_record(base_node.id)["effective_status"] == "archived"
            elif op == "append_feedback":
                assert recovered.get_node_record(base_node.id)["ltp_count"] == 1
        passed += 1

    assert passed == len(cases)


def test_eval2_all_22_idempotency_cases_100_percent_dedup_and_conflict_guard(tmp_path: Path) -> None:
    fx = _load_fixture()
    cases = fx["idempotency_cases"]
    assert len(cases) >= 20

    cfg = _make_clean_cfg(tmp_path, "idem_vault")
    store = TransactionalStore.open(config=cfg)
    cap_main = CapsuleMetadata(
        capsule_id="cap_idem",
        rigor_profile=RigorProfile.BALANCED,
        created_at="2026-12-01T00:00:00Z",
    )
    store.save_capsule(cap_main)

    # Pre-create deterministic targets for replay & conflict scenarios
    refs: dict[str, Any] = {}
    passed = 0

    for case in cases:
        op = case["operation"]
        key = case["idempotency_key"]
        reps = int(case["repeat_count"])
        expect_conflict = bool(case["expect_conflict"])

        if expect_conflict:
            with pytest.raises(IdempotencyConflictError):
                if op == "save_node_conflict":
                    other = MemoryNode(
                        id=generate_ulid(), capsule_id="cap_idem", zone=Zone.FACTUAL, scope=SpaceScope.CAPSULE,
                        title="Conflicting node", content="Different payload",
                        initial_status=InitialStatus.ACTIVE, trust_tier=TrustTier.VERIFIED,
                        created_at="2026-12-03T00:00:00Z", privacy_level=PrivacyLevel.PERSONAL,
                    )
                    store.save_node(other, idempotency_key=key)
                elif op == "save_capsule_conflict":
                    orig_cap = refs[key]
                    alt_cap = CapsuleMetadata(
                        capsule_id=orig_cap.capsule_id, rigor_profile=RigorProfile.STRICT,
                        created_at="2026-12-02T00:00:00Z",
                    )
                    store.save_capsule(alt_cap, idempotency_key=key)
                elif op == "append_state_event_conflict":
                    store.reject_node(refs["idem-cand-01"].id, actor="human", idempotency_key=key)
                elif op == "append_feedback_conflict":
                    store.append_feedback(
                        FeedbackEvent(
                            event_id=generate_ulid(),
                            target_node_id=refs["idem-node-02"].id,
                            feedback_type=FeedbackType.ADOPT,
                            actor="other_actor",
                            created_at="2026-12-03T00:00:00Z",
                        ),
                        idempotency_key=key,
                    )
                else:
                    raise AssertionError(f"Unhandled conflict case {case}")

        elif op == "save_capsule":
            cid = f"cap_{key.replace('-', '_')}"
            meta = CapsuleMetadata(capsule_id=cid, rigor_profile=RigorProfile.FLUID, created_at="2026-12-02T00:00:00Z")
            refs[key] = meta
            for _ in range(reps):
                store.save_capsule(meta, idempotency_key=key)
            assert (cfg.capsules_dir / cid / "capsule.yaml").exists()

        elif op == "save_node_standalone":
            node = MemoryNode(
                id=generate_ulid(), capsule_id="cap_idem", zone=Zone.FACTUAL, scope=SpaceScope.CAPSULE,
                title=f"Standalone {key}", content=f"Body {key}",
                initial_status=InitialStatus.ACTIVE, trust_tier=TrustTier.VERIFIED,
                created_at="2026-12-02T01:00:00Z", privacy_level=PrivacyLevel.PERSONAL,
            )
            refs[key] = node
            for _ in range(reps):
                store.save_node(node, idempotency_key=key)
            assert store.get_node_record(node.id) is not None

        elif op == "save_node_default":
            node = MemoryNode(
                id=generate_ulid(), capsule_id="cap_idem", zone=Zone.FACTUAL, scope=SpaceScope.ENTITY_SANDBOX,
                entity_ref="org:idem_e1", binding_scope=BindingScope.ENTITY_DEFAULT, slot_key="idem.s1",
                title="Default V1", content="Default body V1",
                initial_status=InitialStatus.ACTIVE, trust_tier=TrustTier.VERIFIED,
                created_at="2026-12-02T02:00:00Z", privacy_level=PrivacyLevel.PERSONAL,
            )
            refs["default_v1"] = node
            for _ in range(reps):
                store.save_node(node, idempotency_key=key)
            assert store.get_node_record(node.id)["effective_status"] == "active"

        elif op == "save_node_override":
            node = MemoryNode(
                id=generate_ulid(), capsule_id="cap_idem", zone=Zone.FACTUAL, scope=SpaceScope.ENTITY_SANDBOX,
                entity_ref="org:idem_e1", binding_scope=BindingScope.CONTEXT_OVERRIDE,
                slot_key="idem.s1", context_id="task:ctx_1",
                title="Override 1", content="Override body",
                initial_status=InitialStatus.ACTIVE, trust_tier=TrustTier.VERIFIED,
                created_at="2026-12-02T02:30:00Z", privacy_level=PrivacyLevel.PERSONAL,
            )
            for _ in range(reps):
                store.save_node(node, idempotency_key=key)
            assert store.get_node_record(node.id)["effective_status"] == "active"

        elif op == "save_node_candidate":
            node = MemoryNode(
                id=generate_ulid(), capsule_id="cap_idem", zone=Zone.FACTUAL, scope=SpaceScope.CAPSULE,
                title=f"Candidate {key}", content=f"Cand body {key}",
                initial_status=InitialStatus.CANDIDATE, trust_tier=TrustTier.OBSERVED,
                created_at="2026-12-02T03:00:00Z", privacy_level=PrivacyLevel.PERSONAL,
            )
            refs[key] = node
            for _ in range(reps):
                store.save_node(node, idempotency_key=key)
            assert store.get_node_record(node.id)["effective_status"] == "candidate"

        elif op == "save_node_supersede":
            v1 = refs["default_v1"]
            v2 = MemoryNode(
                id=generate_ulid(), capsule_id="cap_idem", zone=Zone.FACTUAL, scope=SpaceScope.ENTITY_SANDBOX,
                entity_ref="org:idem_e1", binding_scope=BindingScope.ENTITY_DEFAULT, slot_key="idem.s1",
                title="Default V2", content="Default body V2",
                initial_status=InitialStatus.ACTIVE, supersedes=v1.id, trust_tier=TrustTier.VERIFIED,
                created_at="2026-12-02T04:00:00Z", privacy_level=PrivacyLevel.PERSONAL,
            )
            refs["default_v2"] = v2
            for _ in range(reps):
                store.save_node(v2, idempotency_key=key)
            assert store.get_node_record(v2.id)["effective_status"] == "active"
            assert store.get_node_record(v1.id)["effective_status"] == "superseded"

        elif op == "create_rollback_node":
            v1, v2 = refs["default_v1"], refs["default_v2"]
            rb_ids: set[str] = set()
            for _ in range(reps):
                rb, _wres = store.create_rollback_node(
                    current_head_id=v2.id,
                    target_historical_id=v1.id,
                    created_at="2026-12-02T05:00:00Z",
                    idempotency_key=key,
                )
                rb_ids.add(rb.id)
            assert len(rb_ids) == 1
            rb_id = next(iter(rb_ids))
            assert store.get_node_record(rb_id)["effective_status"] == "active"
            assert store.get_node_record(rb_id)["reverted_from"] == v1.id

        elif op == "approve_node":
            cand = refs["idem-cand-01"]
            for _ in range(reps):
                store.approve_node(cand.id, actor="human", idempotency_key=key)
            assert store.get_node_record(cand.id)["effective_status"] == "active"

        elif op == "reject_node":
            cand = refs["idem-cand-02"]
            for _ in range(reps):
                store.reject_node(cand.id, actor="human", idempotency_key=key)
            assert store.get_node_record(cand.id)["effective_status"] == "rejected"

        elif op == "archive_node":
            cand = refs["idem-cand-03"]
            for _ in range(reps):
                store.archive_node(cand.id, actor="human", idempotency_key=key)
            assert store.get_node_record(cand.id)["effective_status"] == "archived"

        elif op.startswith("append_feedback_"):
            ftype_name = op.removeprefix("append_feedback_")
            target = refs["idem-node-01"]
            before_ltp = store.get_node_record(target.id)["ltp_count"]
            fb = FeedbackEvent(
                event_id=generate_ulid(),
                target_node_id=target.id,
                feedback_type=FeedbackType(ftype_name),
                actor="eval_runner",
                created_at="2026-12-02T06:00:00Z",
            )
            for _ in range(reps):
                store.append_feedback(fb, idempotency_key=key)
            after_ltp = store.get_node_record(target.id)["ltp_count"]
            expected_delta = 1 if ftype_name in ("access", "adopt") else 0
            assert after_ltp == before_ltp + expected_delta

        else:
            raise AssertionError(f"Unhandled idempotency case {case}")

        passed += 1

    assert passed == len(cases)
    doc_rep = run_health_check(cfg)
    assert doc_rep.error_count == 0, [f.to_dict() for f in doc_rep.findings]
