"""Unit tests for Task 2.4 — Memory Doctor six health checks, PRAGMA user_version, and CLI."""

from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from synapse_core.config import SynapseConfig, VaultPathGuard
from synapse_core.doctor.health_check import (
    DoctorCheckCode,
    DoctorError,
    DoctorSeverity,
    run_health_check,
)
from synapse_core.doctor.rebuilder import rebuild_index
from synapse_core.interfaces.cli import main as cli_main
from synapse_core.kernel.models import (
    BindingScope,
    CapsuleMetadata,
    CapsuleStatus,
    InitialStatus,
    MemoryNode,
    ModalityAttachment,
    ModalityType,
    PrivacyLevel,
    Provenance,
    RigorProfile,
    SpaceScope,
    StateEvent,
    StateEventType,
    TrustTier,
    Zone,
    generate_ulid,
)
from synapse_core.storage.sqlite_store import SCHEMA_USER_VERSION
from synapse_core.storage.transactional_store import TransactionalStore
from synapse_core.storage.vault_files import (
    compute_sha256_bytes,
    compute_sha256_file,
    serialize_node_markdown,
)


def _utc_iso(offset_hours: float = 0.0) -> str:
    dt = datetime.now(timezone.utc) + timedelta(hours=offset_hours)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _make_vault(tmp_path: Path, name: str = "vault") -> tuple[SynapseConfig, TransactionalStore]:
    vault_root = tmp_path / name
    VaultPathGuard.initialize_vault_skeleton(vault_root)
    cfg = SynapseConfig(vault_root=vault_root)
    store = TransactionalStore.open(config=cfg)
    return cfg, store


def _make_capsule(
    capsule_id: str = "cap_work",
    rigor: RigorProfile = RigorProfile.BALANCED,
    status: CapsuleStatus = CapsuleStatus.ACTIVE,
) -> CapsuleMetadata:
    now = _utc_iso(-10)
    return CapsuleMetadata(
        capsule_id=capsule_id,
        rigor_profile=rigor,
        capsule_status=status,
        frozen_at=now if status == CapsuleStatus.FROZEN else None,
        created_at=now,
    )


def _make_node(
    *,
    capsule_id: str = "cap_work",
    zone: Zone = Zone.FACTUAL,
    scope: SpaceScope = SpaceScope.CAPSULE,
    entity_ref: str | None = None,
    title: str = "Sample node",
    content: str = "Sample body text.",
    binding_scope: BindingScope = BindingScope.STANDALONE,
    slot_key: str | None = None,
    context_id: str | None = None,
    initial_status: InitialStatus = InitialStatus.ACTIVE,
    supersedes: str | None = None,
    reverted_from: str | None = None,
    trust_tier: TrustTier = TrustTier.VERIFIED,
    provenance: Provenance | None = None,
    modalities: tuple[ModalityAttachment, ...] = (),
    node_id: str | None = None,
) -> MemoryNode:
    return MemoryNode(
        id=node_id or generate_ulid(),
        capsule_id=capsule_id,
        zone=zone,
        scope=scope,
        entity_ref=entity_ref,
        title=title,
        content=content,
        binding_scope=binding_scope,
        slot_key=slot_key,
        context_id=context_id,
        initial_status=initial_status,
        supersedes=supersedes,
        reverted_from=reverted_from,
        trust_tier=trust_tier,
        provenance=provenance,
        modalities=modalities,
        created_at=_utc_iso(-5),
        privacy_level=PrivacyLevel.PERSONAL,
    )


def _write_raw_node_file(cfg: SynapseConfig, node: MemoryNode) -> Path:
    if node.scope == SpaceScope.CORE_SELF:
        rel = Path("core_self") / node.zone.value / f"{node.id}.md"
    else:
        rel = Path("capsules") / node.capsule_id / node.zone.value / f"{node.id}.md"
    full = cfg.vault_root / rel
    full.parent.mkdir(parents=True, exist_ok=True)
    full.write_bytes(serialize_node_markdown(node))
    return full


def test_healthy_vault_and_post_rebuild_empty_sync_manifest_zero_findings(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg, store = _make_vault(tmp_path)
    store.save_capsule(_make_capsule("cap_strict", RigorProfile.STRICT))

    src_doc = cfg.vault_root / "docs" / "spec.txt"
    src_doc.parent.mkdir(parents=True, exist_ok=True)
    src_doc.write_text("authoritative spec content", encoding="utf-8")
    src_sha = compute_sha256_file(src_doc)

    att_file = cfg.vault_root / "assets" / "diagram.png"
    att_file.parent.mkdir(parents=True, exist_ok=True)
    att_bytes = b"\x89PNG\r\n\x1a\nvalid-attachment"
    att_file.write_bytes(att_bytes)

    node = _make_node(
        capsule_id="cap_strict",
        zone=Zone.FACTUAL,
        title="Verified strict fact",
        content="All references valid.",
        provenance=Provenance(
            source_type="document",
            source_id="docs/spec.txt",
            locator="L1-L5",
            content_hash=src_sha,
            captured_at=_utc_iso(-4),
            verified_by="human",
        ),
        modalities=(
            ModalityAttachment(
                modality=ModalityType.IMAGE,
                uri="assets/diagram.png",
                mime_type="image/png",
                sha256=compute_sha256_bytes(att_bytes),
                size_bytes=len(att_bytes),
                encrypted=False,
            ),
        ),
    )
    store.save_node(node)

    # 1. Healthy right after transactional write
    report = run_health_check(cfg)
    assert report.healthy is True
    assert report.error_count == 0
    assert report.warning_count == 0
    assert report.schema_user_version == SCHEMA_USER_VERSION
    assert report.nodes_scanned == 1

    # 2. Healthy right after rebuild-index (which leaves sync_manifest empty — Task 2.5 parity)
    rebuild_index(cfg, wipe_derived_dir=True)
    report_after_rebuild = run_health_check(cfg)
    assert report_after_rebuild.healthy is True
    assert report_after_rebuild.error_count == 0
    assert report_after_rebuild.warning_count == 0

    # 3. CLI returns exit 0 and valid JSON
    rc = cli_main(["doctor", "--vault", str(cfg.vault_root), "--json"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["healthy"] is True
    assert payload["error_count"] == 0
    assert payload["findings"] == []


def test_schema_user_version_missing_legacy_and_corrupt_db(tmp_path: Path) -> None:
    # Case A: missing index.db (must NOT create .synapse/ or index.db)
    vault_a = tmp_path / "vault_missing_db"
    VaultPathGuard.initialize_vault_skeleton(vault_a)
    cfg_a = SynapseConfig(vault_root=vault_a)
    rep_a = run_health_check(cfg_a)
    assert not rep_a.healthy
    assert any(
        f.check == DoctorCheckCode.SCHEMA_VERSION and f.code == "index_db_missing"
        for f in rep_a.findings
    )
    assert not cfg_a.derived_dir.exists()

    # Case B: legacy PRAGMA user_version = 1
    cfg_b, _ = _make_vault(tmp_path, "vault_legacy_v1")
    with sqlite3.connect(str(cfg_b.index_db_path)) as conn:
        conn.execute("PRAGMA user_version = 1")
        conn.commit()
    rep_b = run_health_check(cfg_b)
    assert not rep_b.healthy
    assert rep_b.schema_user_version == 1
    assert any(
        f.check == DoctorCheckCode.SCHEMA_VERSION
        and f.code == "schema_version_mismatch"
        and f.details.get("actual") == 1
        and f.details.get("expected") == SCHEMA_USER_VERSION
        for f in rep_b.findings
    )

    # Case C: corrupt non-SQLite bytes in index.db
    cfg_c, _ = _make_vault(tmp_path, "vault_corrupt_db")
    cfg_c.index_db_path.write_bytes(b"NOT A SQLITE DATABASE")
    rep_c = run_health_check(cfg_c)
    assert not rep_c.healthy
    assert any(
        f.check == DoctorCheckCode.SCHEMA_VERSION and f.code == "index_db_corrupt"
        for f in rep_c.findings
    )


def test_check1_hash_desync_modified_added_deleted_capsule_and_unfinished_journal(
    tmp_path: Path,
) -> None:
    cfg, store = _make_vault(tmp_path)
    store.save_capsule(_make_capsule("cap_work", RigorProfile.BALANCED))

    n_mod = _make_node(title="Will be modified externally", content="v1 text")
    n_del = _make_node(title="Will be deleted externally", content="delete me")
    store.save_node(n_mod)
    store.save_node(n_del)

    # 1a. External edit to n_mod
    mod_path = cfg.vault_root / f"capsules/cap_work/factual/{n_mod.id}.md"
    mod_path.write_text(mod_path.read_text(encoding="utf-8") + "\nexternal tamper", encoding="utf-8")

    # 1b. External delete of n_del
    del_path = cfg.vault_root / f"capsules/cap_work/factual/{n_del.id}.md"
    del_path.unlink()

    # 1c. External added untracked node
    n_add = _make_node(title="Externally dropped node", content="not in sqlite")
    _write_raw_node_file(cfg, n_add)

    # 1c-2. External capsule.yaml rigor_profile change vs SQLite
    cap_yaml = cfg.vault_root / "capsules/cap_work/capsule.yaml"
    cap_yaml.write_text(
        cap_yaml.read_text(encoding="utf-8").replace("rigor_profile: balanced", "rigor_profile: strict"),
        encoding="utf-8",
    )

    # 1d. Unfinished tx_journal record (doctor must report it WITHOUT modifying journal)
    journal_line = json.dumps(
        {
            "tx_id": generate_ulid(),
            "state": "PENDING",
            "operation": "save_node",
            "target_relpath": f"capsules/cap_work/factual/{n_add.id}.md",
            "expected_sha256": "0" * 64,
        }
    )
    with cfg.tx_journal_path.open("a", encoding="utf-8") as fh:
        fh.write(journal_line + "\n")
    journal_before = cfg.tx_journal_path.read_bytes()

    report = run_health_check(cfg)
    desync = [f for f in report.findings if f.check == DoctorCheckCode.HASH_DESYNC]
    by_code = {(f.code, f.node_id, f.file_relpath) for f in desync}

    assert ("hash_mismatch", n_mod.id, f"capsules/cap_work/factual/{n_mod.id}.md") in by_code
    assert ("missing_on_disk", n_del.id, f"capsules/cap_work/factual/{n_del.id}.md") in by_code
    assert ("missing_in_index", n_add.id, f"capsules/cap_work/factual/{n_add.id}.md") in by_code
    assert ("capsule_metadata_desync", None, "capsules/cap_work/capsule.yaml") in by_code
    assert any(f.code == "unfinished_tx_journal" and f.file_relpath == ".synapse/tx_journal.jsonl" for f in desync)
    # Doctor must be strictly read-only on tx_journal.jsonl
    assert cfg.tx_journal_path.read_bytes() == journal_before


def test_check2_version_chain_anomalies_duplicate_slot_fork_cycle_dangling_and_sqlite_drift(
    tmp_path: Path,
) -> None:
    cfg, store = _make_vault(tmp_path)
    store.save_capsule(_make_capsule("cap_work", RigorProfile.BALANCED))

    # 2a. Duplicate static active nodes in same entity_default slot (externally dropped)
    slot_a = _make_node(
        scope=SpaceScope.ENTITY_SANDBOX,
        entity_ref="org:acme",
        binding_scope=BindingScope.ENTITY_DEFAULT,
        slot_key="terms",
        title="Slot active A",
    )
    slot_b = _make_node(
        scope=SpaceScope.ENTITY_SANDBOX,
        entity_ref="org:acme",
        binding_scope=BindingScope.ENTITY_DEFAULT,
        slot_key="terms",
        title="Slot active B",
    )
    store.save_node(slot_a)
    _write_raw_node_file(cfg, slot_b)

    # 2b. Dangling supersedes target
    missing_parent = generate_ulid()
    dangling = _make_node(
        title="Dangling child",
        supersedes=missing_parent,
        initial_status=InitialStatus.CANDIDATE,
        trust_tier=TrustTier.OBSERVED,
    )
    _write_raw_node_file(cfg, dangling)

    # 2c. Supersedes cycle A <-> B
    cyc_a_id = generate_ulid()
    cyc_b_id = generate_ulid()
    cyc_a = _make_node(
        node_id=cyc_a_id,
        title="Cycle A",
        supersedes=cyc_b_id,
        initial_status=InitialStatus.CANDIDATE,
        trust_tier=TrustTier.OBSERVED,
    )
    cyc_b = _make_node(
        node_id=cyc_b_id,
        title="Cycle B",
        supersedes=cyc_a_id,
        initial_status=InitialStatus.CANDIDATE,
        trust_tier=TrustTier.OBSERVED,
    )
    _write_raw_node_file(cfg, cyc_a)
    _write_raw_node_file(cfg, cyc_b)

    # 2d. Cross-device fork quarantine in state_events.jsonl (separate clean vault so cycle doesn't abort projection)
    cfg_fork, store_fork = _make_vault(tmp_path, "vault_fork")
    store_fork.save_capsule(_make_capsule("cap_work", RigorProfile.BALANCED))
    v1 = _make_node(
        scope=SpaceScope.ENTITY_SANDBOX,
        entity_ref="org:beta",
        binding_scope=BindingScope.ENTITY_DEFAULT,
        slot_key="mode",
        title="V1",
    )
    v2a = _make_node(
        scope=SpaceScope.ENTITY_SANDBOX,
        entity_ref="org:beta",
        binding_scope=BindingScope.ENTITY_DEFAULT,
        slot_key="mode",
        supersedes=v1.id,
        initial_status=InitialStatus.CANDIDATE,
        trust_tier=TrustTier.OBSERVED,
        title="V2a",
    )
    v2b = _make_node(
        scope=SpaceScope.ENTITY_SANDBOX,
        entity_ref="org:beta",
        binding_scope=BindingScope.ENTITY_DEFAULT,
        slot_key="mode",
        supersedes=v1.id,
        initial_status=InitialStatus.CANDIDATE,
        trust_tier=TrustTier.OBSERVED,
        title="V2b",
    )
    store_fork.save_node(v1)
    store_fork.save_node(v2a)
    store_fork.save_node(v2b)

    ev_a = StateEvent(
        event_id=generate_ulid(),
        event_type=StateEventType.APPROVE,
        target_node_id=v2a.id,
        expected_predecessor_id=v1.id,
        prev_event_hash=None,
        actor="device_a",
        created_at=_utc_iso(-2),
    )
    ev_b = StateEvent(
        event_id=generate_ulid(),
        event_type=StateEventType.APPROVE,
        target_node_id=v2b.id,
        expected_predecessor_id=v1.id,
        prev_event_hash=None,
        actor="device_b",
        created_at=_utc_iso(-1),
    )
    cfg_fork.state_events_path.parent.mkdir(parents=True, exist_ok=True)
    cfg_fork.state_events_path.write_text(
        ev_a.model_dump_json() + "\n" + ev_b.model_dump_json() + "\n",
        encoding="utf-8",
    )

    # 2e. Also tamper SQLite effective_status of v1 to simulate derived drift
    with sqlite3.connect(str(cfg_fork.index_db_path)) as conn:
        conn.execute("UPDATE memory_nodes SET effective_status = 'archived' WHERE id = ?", (v1.id,))
        conn.commit()

    rep = run_health_check(cfg)
    vc = [f for f in rep.findings if f.check == DoctorCheckCode.VERSION_CHAIN_ANOMALY]
    vc_pairs = {(f.code, f.node_id) for f in vc}
    assert ("duplicate_active_slot", slot_a.id) in vc_pairs
    assert ("duplicate_active_slot", slot_b.id) in vc_pairs
    assert ("dangling_supersedes", dangling.id) in vc_pairs
    assert ("supersedes_cycle", cyc_a.id) in vc_pairs
    assert ("supersedes_cycle", cyc_b.id) in vc_pairs

    rep_fork = run_health_check(cfg_fork)
    vc_fork = [f for f in rep_fork.findings if f.check == DoctorCheckCode.VERSION_CHAIN_ANOMALY]
    fork_pairs = {(f.code, f.node_id) for f in vc_fork}
    assert ("conflict_quarantined", v2a.id) in fork_pairs
    assert ("conflict_quarantined", v2b.id) in fork_pairs
    assert ("derived_version_drift", v1.id) in fork_pairs


def test_check3_strict_capsule_missing_provenance_no_false_positives(tmp_path: Path) -> None:
    cfg, store = _make_vault(tmp_path)
    store.save_capsule(_make_capsule("cap_strict", RigorProfile.STRICT))
    store.save_capsule(_make_capsule("cap_balanced", RigorProfile.BALANCED))

    bad_factual = _make_node(
        capsule_id="cap_strict", zone=Zone.FACTUAL, title="Bare strict fact", provenance=None
    )
    bad_proc = _make_node(
        capsule_id="cap_strict", zone=Zone.PROCEDURAL, title="Bare strict SOP", provenance=None
    )
    ok_episodic = _make_node(
        capsule_id="cap_strict", zone=Zone.EPISODIC, title="Strict episodic", provenance=None
    )
    ok_balanced = _make_node(
        capsule_id="cap_balanced", zone=Zone.FACTUAL, title="Balanced fact", provenance=None
    )
    for n in (bad_factual, bad_proc, ok_episodic, ok_balanced):
        store.save_node(n)

    rep = run_health_check(cfg)
    strict_hits = [f for f in rep.findings if f.check == DoctorCheckCode.STRICT_MISSING_PROVENANCE]
    hit_ids = {f.node_id for f in strict_hits}
    assert hit_ids == {bad_factual.id, bad_proc.id}
    for f in strict_hits:
        assert f.file_relpath is not None and f.node_id in f.file_relpath


def test_check4_and_check5_broken_links_and_content_hash_or_attachment_drift(tmp_path: Path) -> None:
    cfg, store = _make_vault(tmp_path)
    store.save_capsule(_make_capsule("cap_work", RigorProfile.BALANCED))

    # Existing doc that will drift after capture
    drift_doc = cfg.vault_root / "docs" / "terms.md"
    drift_doc.parent.mkdir(parents=True, exist_ok=True)
    drift_doc.write_text("original content", encoding="utf-8")
    orig_doc_sha = compute_sha256_file(drift_doc)

    # Existing attachment that will be tampered
    att_ok = cfg.vault_root / "assets" / "photo.png"
    att_ok.parent.mkdir(parents=True, exist_ok=True)
    att_orig = b"original-image-bytes"
    att_ok.write_bytes(att_orig)

    # Node with broken local provenance + broken local attachment
    n_broken = _make_node(
        title="Broken refs",
        provenance=Provenance(
            source_type="document",
            source_id="docs/deleted_source.md",
            content_hash="a" * 64,
            captured_at=_utc_iso(-3),
        ),
        modalities=(
            ModalityAttachment(
                modality=ModalityType.DOCUMENT,
                uri="assets/missing.pdf",
                mime_type="application/pdf",
                sha256="b" * 64,
                size_bytes=123,
                encrypted=False,
            ),
        ),
    )

    # Node with valid local source & attachment (then mutated on disk!)
    n_drift = _make_node(
        title="Drifted source and tampered attachment",
        provenance=Provenance(
            source_type="document",
            source_id="docs/terms.md",
            content_hash=orig_doc_sha,
            captured_at=_utc_iso(-3),
        ),
        modalities=(
            ModalityAttachment(
                modality=ModalityType.IMAGE,
                uri="assets/photo.png",
                mime_type="image/png",
                sha256=compute_sha256_bytes(att_orig),
                size_bytes=len(att_orig),
                encrypted=False,
            ),
        ),
    )

    # Node with remote HTTP provenance & remote URI (must NOT false-positive)
    n_remote = _make_node(
        title="Remote refs",
        provenance=Provenance(
            source_type="conversation",
            source_id="https://example.com/docs/1",
            captured_at=_utc_iso(-3),
        ),
        modalities=(
            ModalityAttachment(
                modality=ModalityType.IMAGE,
                uri="https://example.com/img.png",
                mime_type="image/png",
                sha256="c" * 64,
                encrypted=False,
            ),
        ),
    )

    # Node with file:// URI referencing missing local document
    missing_abs = tmp_path / "external_missing.md"
    n_file_uri = _make_node(
        title="Broken file URI",
        provenance=Provenance(
            source_type="document",
            source_id=missing_abs.as_uri(),
            captured_at=_utc_iso(-3),
        ),
    )

    for n in (n_broken, n_drift, n_remote, n_file_uri):
        store.save_node(n)

    # Now mutate source doc & attachment to simulate drift / tamper
    drift_doc.write_text("modified source content!", encoding="utf-8")
    att_ok.write_bytes(b"tampered-image-bytes-longer")

    rep = run_health_check(cfg)
    broken = [f for f in rep.findings if f.check == DoctorCheckCode.BROKEN_LOCAL_REFERENCE]
    drifted = [f for f in rep.findings if f.check == DoctorCheckCode.SOURCE_CONTENT_HASH_DRIFT]

    assert {(f.code, f.node_id) for f in broken} == {
        ("broken_provenance_link", n_broken.id),
        ("broken_attachment_link", n_broken.id),
        ("broken_provenance_link", n_file_uri.id),
    }
    assert {(f.code, f.node_id) for f in drifted} == {
        ("provenance_hash_drift", n_drift.id),
        ("attachment_hash_drift", n_drift.id),
    }
    assert all(f.node_id != n_remote.id for f in rep.findings)


def test_check6_review_inbox_backlog_stale_count_and_corrupt_yaml(tmp_path: Path) -> None:
    cfg, _ = _make_vault(tmp_path)
    inbox = cfg.review_inbox_dir
    inbox.mkdir(parents=True, exist_ok=True)

    stale_nid = generate_ulid()
    (inbox / "item_stale.yaml").write_text(
        f"node_id: {stale_nid}\ncreated_at: '{_utc_iso(-120)}'\nreason: stale conflict\n",
        encoding="utf-8",
    )
    for i in range(5):
        nid = generate_ulid()
        (inbox / f"item_recent_{i}.yaml").write_text(
            f"node_id: {nid}\ncreated_at: '{_utc_iso(-1)}'\nreason: recent\n",
            encoding="utf-8",
        )
    (inbox / "broken.yaml").write_text(":::not_valid_yaml: [unclosed\n", encoding="utf-8")

    rep = run_health_check(cfg, max_inbox_items=5, max_inbox_age_hours=72.0)
    inbox_findings = [f for f in rep.findings if f.check == DoctorCheckCode.REVIEW_INBOX_BACKLOG]
    codes = {f.code for f in inbox_findings}

    assert "review_inbox_stale_item" in codes
    assert "review_inbox_count_exceeded" in codes
    assert "review_inbox_corrupt_yaml" in codes

    stale_hit = next(f for f in inbox_findings if f.code == "review_inbox_stale_item")
    assert stale_hit.node_id == stale_nid
    assert stale_hit.file_relpath == "review_inbox/item_stale.yaml"
    assert stale_hit.severity == DoctorSeverity.WARNING

    corrupt_hit = next(f for f in inbox_findings if f.code == "review_inbox_corrupt_yaml")
    assert corrupt_hit.file_relpath == "review_inbox/broken.yaml"
    assert corrupt_hit.severity == DoctorSeverity.ERROR

    # Warning-only inbox: default CLI returns 0, --strict returns 1
    (inbox / "broken.yaml").unlink()
    assert cli_main(["doctor", "--vault", str(cfg.vault_root)]) == 0
    assert cli_main(["doctor", "--vault", str(cfg.vault_root), "--strict"]) == 1


def test_all_six_defects_combined_100_percent_detection_and_cli_zero_ml_imports(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Acceptance gate: all 6 synthetic defect classes 100% detected with exact file & node ID."""
    cfg, store = _make_vault(tmp_path)
    store.save_capsule(_make_capsule("cap_strict", RigorProfile.STRICT))

    # Defect 5 setup: source doc that will drift
    src = cfg.vault_root / "docs" / "contract.md"
    src.parent.mkdir(parents=True, exist_ok=True)
    src.write_text("v1 contract", encoding="utf-8")
    src_sha = compute_sha256_file(src)

    # Defect 1: modified node
    n1 = _make_node(
        capsule_id="cap_strict",
        zone=Zone.EPISODIC,
        title="Will desync",
    )
    # Defect 2: duplicate active slot
    n2a = _make_node(
        capsule_id="cap_strict",
        zone=Zone.EPISODIC,
        scope=SpaceScope.ENTITY_SANDBOX,
        entity_ref="org:one",
        binding_scope=BindingScope.ENTITY_DEFAULT,
        slot_key="status",
        title="Slot dup A",
    )
    n2b = _make_node(
        capsule_id="cap_strict",
        zone=Zone.EPISODIC,
        scope=SpaceScope.ENTITY_SANDBOX,
        entity_ref="org:one",
        binding_scope=BindingScope.ENTITY_DEFAULT,
        slot_key="status",
        title="Slot dup B",
    )
    # Defect 3: Strict factual without provenance
    n3 = _make_node(
        capsule_id="cap_strict",
        zone=Zone.FACTUAL,
        title="Strict missing provenance",
        provenance=None,
    )
    # Defect 4: Broken local reference
    n4 = _make_node(
        capsule_id="cap_strict",
        zone=Zone.EPISODIC,
        title="Broken local doc",
        provenance=Provenance(
            source_type="document",
            source_id="docs/missing_file.md",
            captured_at=_utc_iso(-2),
        ),
    )
    # Defect 5: Content hash drift
    n5 = _make_node(
        capsule_id="cap_strict",
        zone=Zone.FACTUAL,
        title="Drifted doc fact",
        provenance=Provenance(
            source_type="document",
            source_id="docs/contract.md",
            content_hash=src_sha,
            captured_at=_utc_iso(-2),
        ),
    )
    for n in (n1, n2a, n3, n4, n5):
        store.save_node(n)

    # Trigger defects 1, 2, 5, 6
    p1 = cfg.vault_root / f"capsules/cap_strict/episodic/{n1.id}.md"
    p1.write_text(p1.read_text(encoding="utf-8") + "\ntampered", encoding="utf-8")
    _write_raw_node_file(cfg, n2b)
    src.write_text("v2 contract silently changed", encoding="utf-8")
    n6_id = generate_ulid()
    (cfg.review_inbox_dir / "pending_old.yaml").write_text(
        f"node_id: {n6_id}\ncreated_at: '{_utc_iso(-100)}'\n", encoding="utf-8"
    )

    rc = cli_main(["doctor", "--vault", str(cfg.vault_root), "--json"])
    assert rc == 1
    out = json.loads(capsys.readouterr().out)
    found_checks = {f["check"] for f in out["findings"]}
    expected_six = {
        DoctorCheckCode.HASH_DESYNC.value,
        DoctorCheckCode.VERSION_CHAIN_ANOMALY.value,
        DoctorCheckCode.STRICT_MISSING_PROVENANCE.value,
        DoctorCheckCode.BROKEN_LOCAL_REFERENCE.value,
        DoctorCheckCode.SOURCE_CONTENT_HASH_DRIFT.value,
        DoctorCheckCode.REVIEW_INBOX_BACKLOG.value,
    }
    assert expected_six.issubset(found_checks)

    # Exact node_id + file_relpath localization for every single defect
    def _has_exact(check: DoctorCheckCode, nid: str) -> bool:
        return any(
            f["check"] == check.value and f["node_id"] == nid and bool(f["file_relpath"])
            for f in out["findings"]
        )

    assert _has_exact(DoctorCheckCode.HASH_DESYNC, n1.id)
    assert _has_exact(DoctorCheckCode.VERSION_CHAIN_ANOMALY, n2a.id)
    assert _has_exact(DoctorCheckCode.VERSION_CHAIN_ANOMALY, n2b.id)
    assert _has_exact(DoctorCheckCode.STRICT_MISSING_PROVENANCE, n3.id)
    assert _has_exact(DoctorCheckCode.BROKEN_LOCAL_REFERENCE, n4.id)
    assert _has_exact(DoctorCheckCode.SOURCE_CONTENT_HASH_DRIFT, n5.id)
    assert _has_exact(DoctorCheckCode.REVIEW_INBOX_BACKLOG, n6_id)

    # Zero heavy ML/vector cold-load check on CLI doctor
    proc = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import sys; from synapse_core.interfaces.cli import main; "
                f"rc = main(['doctor', '--vault', {str(cfg.vault_root)!r}, '--json']); "
                "heavy = [m for m in ('onnxruntime','torch','transformers','numpy','scipy','sqlite_vec') if m in sys.modules]; "
                "assert not heavy, f'heavy imports loaded: {heavy}'; "
                "assert rc == 1"
            ),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr


def test_doctor_refuses_symlink_vault_and_preserves_legacy_frozen_empty(tmp_path: Path) -> None:
    real_vault = tmp_path / "real_vault"
    VaultPathGuard.initialize_vault_skeleton(real_vault)
    (real_vault / "frozen_capsules").mkdir()
    link_vault = tmp_path / "link_vault"
    os.symlink(real_vault, link_vault)

    rc = cli_main(["doctor", "--vault", str(link_vault)])
    assert rc == 1
    assert list((real_vault / "frozen_capsules").iterdir()) == []

    # Direct call with missing directory raises DoctorError cleanly
    missing_cfg = SynapseConfig(vault_root=tmp_path / "does_not_exist")
    with pytest.raises(DoctorError):
        run_health_check(missing_cfg)


def test_doctor_handles_mixed_capsule_and_entity_slots_without_type_error(tmp_path: Path) -> None:
    """Regression: same capsule mixing entity_ref=None and entity_ref='org:...' slots must not raise TypeError."""
    cfg, store = _make_vault(tmp_path, "mixed_slots")
    store.save_capsule(
        CapsuleMetadata(
            capsule_id="cap_mix",
            rigor_profile=RigorProfile.BALANCED,
            capsule_status=CapsuleStatus.ACTIVE,
            created_at="2026-12-14T00:00:00Z",
        )
    )
    cap_slot = MemoryNode(
        id=generate_ulid(),
        capsule_id="cap_mix",
        zone=Zone.FACTUAL,
        scope=SpaceScope.CAPSULE,
        entity_ref=None,
        binding_scope=BindingScope.ENTITY_DEFAULT,
        slot_key="default_currency",
        title="Capsule default",
        content="USD",
        created_at="2026-12-14T01:00:00Z",
    )
    ent_slot = MemoryNode(
        id=generate_ulid(),
        capsule_id="cap_mix",
        zone=Zone.FACTUAL,
        scope=SpaceScope.ENTITY_SANDBOX,
        entity_ref="org:nordic",
        binding_scope=BindingScope.ENTITY_DEFAULT,
        slot_key="incoterms",
        title="Entity default",
        content="DDP",
        created_at="2026-12-14T01:01:00Z",
    )
    store.save_node(cap_slot)
    store.save_node(ent_slot)

    report = run_health_check(cfg)
    assert report.healthy is True
    assert report.error_count == 0



def test_doctor_scans_vault_secrets_and_detects_secret_envelope_tamper(tmp_path: Path) -> None:
    """Commit 1b regression: Doctor scans vault_secrets/*.md for healthy reconciliation and hash_mismatch detection."""
    from synapse_core.kernel.models import PrivacyLevel
    from synapse_core.storage.crypto import (
        InMemoryKeychainBackend,
        VaultKeyManager,
        encrypt_secret_node,
        verify_locked_secret_envelope,
        write_secret_envelope_file,
    )

    cfg, store = _make_vault(tmp_path, "doctor_vault_secrets")
    store.save_capsule(
        CapsuleMetadata(
            capsule_id="cap_sec",
            rigor_profile=RigorProfile.BALANCED,
            capsule_status=CapsuleStatus.ACTIVE,
            created_at="2026-12-25T00:00:00Z",
        )
    )
    km = VaultKeyManager(cfg, keychain=InMemoryKeychainBackend())
    km.initialize_vault_keys()
    sess = km.unlock_with_keychain()
    sec_node = MemoryNode(
        id=generate_ulid(),
        capsule_id="cap_sec",
        zone=Zone.FACTUAL,
        scope=SpaceScope.CAPSULE,
        title="Doctor Secret Check",
        content="SECRET_DOCTOR_CHECK_PAYLOAD_101",
        privacy_level=PrivacyLevel.VAULT_SECRET,
        created_at="2026-12-25T00:01:00Z",
    )
    env = encrypt_secret_node(sec_node, sess)
    env_path = write_secret_envelope_file(cfg, env)
    store.repository.sqlite.upsert_secret_stub(
        verify_locked_secret_envelope(env.raw_bytes, f"vault_secrets/{sec_node.id}.md")
    )

    # 1. Healthy Vault with preserved vault_secret stub must pass Doctor cleanly
    rep_ok = run_health_check(cfg)
    assert rep_ok.healthy is True, f"Expected healthy=True, findings={rep_ok.findings}"
    assert rep_ok.error_count == 0

    # 2. Tampering with vault_secrets/<id>.md body must trigger hash_mismatch (never silently ignored)
    env_path.write_bytes(env.raw_bytes + b"\n# tampered\n")
    rep_bad = run_health_check(cfg)
    assert rep_bad.healthy is False
    assert any(
        f.code == "hash_mismatch" and f.node_id == sec_node.id
        for f in rep_bad.findings
    ), f"Expected hash_mismatch for {sec_node.id}, got {rep_bad.findings}"
