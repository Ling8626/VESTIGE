"""Phase 2 / Task 2.3 tests: Repository state-machine replay hardening & SyncReconciler.

All tests run exclusively inside pytest's ``tmp_path`` and never touch the formal
``Memory-Vault`` directory.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from synapse_core.config import SynapseConfig, VaultPathGuard
from synapse_core.kernel.models import (
    EffectiveStatus,
    MemoryNode,
    StateEvent,
    StateEventType,
    generate_ulid,
)
from synapse_core.storage.repository import (
    StorageRepository,
    VersionConflictError,
    VersionDerivationError,
    derive_version_projection,
)
from synapse_core.storage.vault_files import compute_sha256_bytes


def _make_vault_config(tmp_path: Path) -> SynapseConfig:
    code_root = tmp_path / "code"
    vault_root = tmp_path / "vault"
    VaultPathGuard.assert_not_formal_vault(vault_root)
    VaultPathGuard.initialize_vault_skeleton(vault_root)
    return SynapseConfig(vault_root=vault_root, code_root=code_root)


def _make_node(
    *,
    node_id: str | None = None,
    capsule_id: str = "cap_sync",
    zone: str = "factual",
    scope: str = "entity_sandbox",
    entity_ref: str | None = "client:acme",
    title: str = "Sync Node",
    content: str = "Incoterms FOB Shenzhen model SYNC-100.",
    binding_scope: str = "entity_default",
    slot_key: str | None = "incoterms",
    context_id: str | None = None,
    initial_status: str = "active",
    supersedes: str | None = None,
    reverted_from: str | None = None,
    trust_tier: str = "observed",
    privacy_level: str = "personal",
    relations: list[dict[str, object]] | None = None,
    created_at: str = "2026-12-14T14:00:00Z",
) -> MemoryNode:
    return MemoryNode.model_validate(
        {
            "id": node_id or generate_ulid(),
            "schema_version": "2.1.2",
            "capsule_id": capsule_id,
            "zone": zone,
            "scope": scope,
            "entity_ref": entity_ref,
            "title": title,
            "content": content,
            "binding_scope": binding_scope,
            "slot_key": slot_key,
            "context_id": context_id,
            "initial_status": initial_status,
            "supersedes": supersedes,
            "reverted_from": reverted_from,
            "trust_tier": trust_tier,
            "privacy_level": privacy_level,
            "relations": relations or [],
            "created_at": created_at,
        }
    )


def _ev_pair(ev: StateEvent) -> tuple[str, StateEvent]:
    line_bytes = (ev.model_dump_json() + "\n").encode("utf-8")
    return compute_sha256_bytes(line_bytes), ev


# ---------------------------------------------------------------------------
# Part A: Repository State-Machine Replay & Write Validation Hardening
# ---------------------------------------------------------------------------


def test_repo_derive_rejects_mismatched_and_missing_expected_predecessor_id() -> None:
    """derive_version_projection() MUST reject APPROVE events whose expected_predecessor_id
    mismatches node.supersedes OR whose predecessor / reverted_from target does not exist,
    keeping the target node at candidate (ever_activated=0) and recording rejected_event_ids.
    """
    v1 = _make_node(title="V1", content="Base V1", initial_status="active")
    v_other = _make_node(
        title="Other",
        content="Other slot",
        entity_ref="client:other",
        initial_status="active",
    )
    v2 = _make_node(
        title="V2",
        content="Supersedes V1",
        initial_status="candidate",
        supersedes=v1.id,
        created_at="2026-12-14T14:05:00Z",
    )
    v3_no_sup = _make_node(
        title="V3",
        content="No supersedes",
        binding_scope="standalone",
        slot_key=None,
        initial_status="candidate",
        supersedes=None,
        created_at="2026-12-14T14:06:00Z",
    )
    missing_id = generate_ulid()
    v4_missing_sup = _make_node(
        title="V4",
        content="Dangling supersedes",
        entity_ref="client:missing_sup",
        initial_status="candidate",
        supersedes=missing_id,
        created_at="2026-12-14T14:07:00Z",
    )
    v5_missing_rev = _make_node(
        title="V5",
        content="Dangling reverted_from",
        entity_ref="client:acme",
        initial_status="candidate",
        supersedes=v1.id,
        reverted_from=missing_id,
        created_at="2026-12-14T14:08:00Z",
    )

    nodes = {n.id: n for n in (v1, v_other, v2, v3_no_sup, v4_missing_sup, v5_missing_rev)}

    e_wrong_pred = StateEvent(
        event_id=generate_ulid(),
        event_type=StateEventType.APPROVE,
        target_node_id=v2.id,
        actor="human:owner",
        created_at="2026-12-14T14:10:00Z",
        expected_predecessor_id=v_other.id,  # Mismatch: v2.supersedes is v1.id!
        reason="wrong pred",
    )
    h1, _ = _ev_pair(e_wrong_pred)

    e_nonexistent_pred = StateEvent(
        event_id=generate_ulid(),
        event_type=StateEventType.APPROVE,
        target_node_id=v2.id,
        actor="human:owner",
        created_at="2026-12-14T14:11:00Z",
        prev_event_hash=h1,
        expected_predecessor_id=missing_id,  # Non-existent & mismatched!
        reason="missing pred",
    )
    h2, _ = _ev_pair(e_nonexistent_pred)

    e_extra_pred_on_none = StateEvent(
        event_id=generate_ulid(),
        event_type=StateEventType.APPROVE,
        target_node_id=v3_no_sup.id,
        actor="human:owner",
        created_at="2026-12-14T14:12:00Z",
        prev_event_hash=h2,
        expected_predecessor_id=v1.id,  # Mismatch: v3.supersedes is None!
        reason="unexpected pred",
    )
    h3, _ = _ev_pair(e_extra_pred_on_none)

    e_dangling_sup = StateEvent(
        event_id=generate_ulid(),
        event_type=StateEventType.APPROVE,
        target_node_id=v4_missing_sup.id,
        actor="human:owner",
        created_at="2026-12-14T14:13:00Z",
        prev_event_hash=h3,
        expected_predecessor_id=missing_id,  # Matches v4.supersedes, but missing_id not in nodes!
        reason="dangling sup",
    )
    h4, _ = _ev_pair(e_dangling_sup)

    e_dangling_rev = StateEvent(
        event_id=generate_ulid(),
        event_type=StateEventType.APPROVE,
        target_node_id=v5_missing_rev.id,
        actor="human:owner",
        created_at="2026-12-14T14:14:00Z",
        prev_event_hash=h4,
        expected_predecessor_id=v1.id,  # v5.reverted_from does not exist in nodes!
        reason="dangling rev",
    )

    raw_events = [
        _ev_pair(e_wrong_pred),
        _ev_pair(e_nonexistent_pred),
        _ev_pair(e_extra_pred_on_none),
        _ev_pair(e_dangling_sup),
        _ev_pair(e_dangling_rev),
    ]
    proj = derive_version_projection(nodes, raw_events)

    assert proj.nodes[v1.id].effective_status == EffectiveStatus.ACTIVE
    assert proj.nodes[v1.id].superseded_by is None
    for cand in (v2, v3_no_sup, v4_missing_sup, v5_missing_rev):
        assert proj.nodes[cand.id].effective_status == EffectiveStatus.CANDIDATE
        assert proj.nodes[cand.id].ever_activated == 0

    assert set(proj.rejected_event_ids) == {
        e_wrong_pred.event_id,
        e_nonexistent_pred.event_id,
        e_extra_pred_on_none.event_id,
        e_dangling_sup.event_id,
        e_dangling_rev.event_id,
    }
    assert proj.last_applied_event_id is None


def test_repo_derive_rejects_linear_active_slot_collision_and_handles_slot_release() -> None:
    """Linear (non-concurrent) APPROVE on an already-occupied active slot MUST be rejected
    (ever_activated=0, recorded in rejected_event_ids), and once the slot is released via
    ARCHIVE/REJECT or cross-slot supersession, a subsequent APPROVE legally acquires the slot.
    """
    c1 = _make_node(
        title="Slot Cand 1",
        content="FOB",
        slot_key="incoterms",
        initial_status="candidate",
        created_at="2026-12-14T14:00:00Z",
    )
    c2 = _make_node(
        title="Slot Cand 2",
        content="CIF",
        slot_key="incoterms",
        initial_status="candidate",
        created_at="2026-12-14T14:01:00Z",
    )
    # Also test cross-slot supersession releasing old slot: v_old(slot=payment) -> v_new(standalone)
    v_old = _make_node(
        title="Payment Old",
        content="Net30",
        slot_key="payment",
        initial_status="active",
        created_at="2026-12-14T14:00:00Z",
    )
    v_new_standalone = _make_node(
        title="Payment Replaced Standalone",
        content="Retired payment rule",
        binding_scope="standalone",
        slot_key=None,
        initial_status="candidate",
        supersedes=v_old.id,
        created_at="2026-12-14T14:02:00Z",
    )
    c_new_payment = _make_node(
        title="Payment New",
        content="Net60",
        slot_key="payment",
        initial_status="candidate",
        created_at="2026-12-14T14:03:00Z",
    )
    nodes = {n.id: n for n in (c1, c2, v_old, v_new_standalone, c_new_payment)}

    e1 = StateEvent(
        event_id=generate_ulid(),
        event_type=StateEventType.APPROVE,
        target_node_id=c1.id,
        actor="human:owner",
        created_at="2026-12-14T14:05:00Z",
    )
    h1, _ = _ev_pair(e1)

    # Linear second APPROVE on same slot 'incoterms' while c1 is still active -> REJECTED!
    e2_collide = StateEvent(
        event_id=generate_ulid(),
        event_type=StateEventType.APPROVE,
        target_node_id=c2.id,
        actor="human:owner",
        created_at="2026-12-14T14:06:00Z",
        prev_event_hash=h1,
    )
    h2, _ = _ev_pair(e2_collide)

    proj_before_release = derive_version_projection(nodes, [_ev_pair(e1), _ev_pair(e2_collide)])
    assert proj_before_release.nodes[c1.id].effective_status == EffectiveStatus.ACTIVE
    assert proj_before_release.nodes[c1.id].ever_activated == 1
    assert proj_before_release.nodes[c2.id].effective_status == EffectiveStatus.CANDIDATE
    assert proj_before_release.nodes[c2.id].ever_activated == 0
    assert e2_collide.event_id in proj_before_release.rejected_event_ids
    assert proj_before_release.last_applied_event_id == e1.event_id

    # Release slot 'incoterms' via ARCHIVE(c1), then approve c2 -> SUCCEEDS!
    e3_arch = StateEvent(
        event_id=generate_ulid(),
        event_type=StateEventType.ARCHIVE,
        target_node_id=c1.id,
        actor="human:owner",
        created_at="2026-12-14T14:07:00Z",
        prev_event_hash=h2,
    )
    h3, _ = _ev_pair(e3_arch)

    e4_c2_ok = StateEvent(
        event_id=generate_ulid(),
        event_type=StateEventType.APPROVE,
        target_node_id=c2.id,
        actor="human:owner",
        created_at="2026-12-14T14:08:00Z",
        prev_event_hash=h3,
    )
    h4, _ = _ev_pair(e4_c2_ok)

    # Cross-slot supersession frees 'payment' slot so c_new_payment can legally activate!
    e5_sup = StateEvent(
        event_id=generate_ulid(),
        event_type=StateEventType.APPROVE,
        target_node_id=v_new_standalone.id,
        actor="human:owner",
        created_at="2026-12-14T14:09:00Z",
        prev_event_hash=h4,
        expected_predecessor_id=v_old.id,
    )
    h5, _ = _ev_pair(e5_sup)

    e6_pay_ok = StateEvent(
        event_id=generate_ulid(),
        event_type=StateEventType.APPROVE,
        target_node_id=c_new_payment.id,
        actor="human:owner",
        created_at="2026-12-14T14:10:00Z",
        prev_event_hash=h5,
    )

    proj_after = derive_version_projection(
        nodes,
        [
            _ev_pair(e1),
            _ev_pair(e2_collide),
            _ev_pair(e3_arch),
            _ev_pair(e4_c2_ok),
            _ev_pair(e5_sup),
            _ev_pair(e6_pay_ok),
        ],
    )
    assert proj_after.nodes[c1.id].effective_status == EffectiveStatus.ARCHIVED
    assert proj_after.nodes[c1.id].ever_activated == 1
    assert proj_after.nodes[c2.id].effective_status == EffectiveStatus.ACTIVE
    assert proj_after.nodes[c2.id].ever_activated == 1
    assert proj_after.nodes[v_old.id].effective_status == EffectiveStatus.SUPERSEDED
    assert proj_after.nodes[v_new_standalone.id].effective_status == EffectiveStatus.ACTIVE
    assert proj_after.nodes[c_new_payment.id].effective_status == EffectiveStatus.ACTIVE
    assert proj_after.rejected_event_ids == (e2_collide.event_id,)


def test_repo_derive_reports_rejected_events_duplicates_and_deterministic_replay() -> None:
    """Missing target, APPROVE on initial active node, unmatched RESOLVE_CONFLICT are all
    recorded in rejected_event_ids without corrupting projection; identical duplicate event_id
    is idempotent, conflicting duplicate raises VersionDerivationError.
    """
    v1 = _make_node(title="Active Root", content="Root", initial_status="active")
    c_cand = _make_node(
        title="Cand",
        content="Cand",
        binding_scope="standalone",
        slot_key=None,
        initial_status="candidate",
        created_at="2026-12-14T14:01:00Z",
    )
    nodes = {v1.id: v1, c_cand.id: c_cand}

    e_missing_target = StateEvent(
        event_id=generate_ulid(),
        event_type=StateEventType.APPROVE,
        target_node_id=generate_ulid(),
        actor="human:owner",
        created_at="2026-12-14T14:05:00Z",
    )
    e_approve_active = StateEvent(
        event_id=generate_ulid(),
        event_type=StateEventType.APPROVE,
        target_node_id=v1.id,
        actor="human:owner",
        created_at="2026-12-14T14:06:00Z",
    )
    e_bad_resolve = StateEvent(
        event_id=generate_ulid(),
        event_type=StateEventType.RESOLVE_CONFLICT,
        target_node_id=c_cand.id,
        actor="human:owner",
        created_at="2026-12-14T14:07:00Z",
        resolved_conflict_event_ids=(generate_ulid(),),
        reason="non-existent fork",
    )
    e_valid_approve = StateEvent(
        event_id=generate_ulid(),
        event_type=StateEventType.APPROVE,
        target_node_id=c_cand.id,
        actor="human:owner",
        created_at="2026-12-14T14:08:00Z",
    )

    raw = [
        _ev_pair(e_missing_target),
        _ev_pair(e_approve_active),
        _ev_pair(e_bad_resolve),
        _ev_pair(e_valid_approve),
        _ev_pair(e_valid_approve),  # Identical duplicate -> idempotent!
    ]
    p1 = derive_version_projection(nodes, raw)
    p2 = derive_version_projection(nodes, raw)
    assert p1 == p2
    assert set(p1.rejected_event_ids) == {
        e_missing_target.event_id,
        e_approve_active.event_id,
        e_bad_resolve.event_id,
    }
    assert p1.duplicate_event_ids == (e_valid_approve.event_id,)
    assert p1.nodes[c_cand.id].effective_status == EffectiveStatus.ACTIVE
    assert p1.nodes[c_cand.id].ever_activated == 1

    # Conflicting duplicate event_id with tampered payload MUST raise VersionDerivationError
    tampered = e_valid_approve.model_copy(update={"reason": "tampered payload"})
    with pytest.raises(VersionDerivationError, match="Conflicting duplicate event_id"):
        derive_version_projection(nodes, [_ev_pair(e_valid_approve), _ev_pair(tampered)])


def test_repo_append_state_event_rejects_mismatched_expected_predecessor_id(
    tmp_path: Path,
) -> None:
    """StorageRepository.append_state_event() MUST reject expected_predecessor_id != node.supersedes
    BEFORE writing to audit/state_events.jsonl, leaving candidate untouched (ever_activated=0).
    """
    cfg = _make_vault_config(tmp_path)
    repo = StorageRepository(cfg)
    repo.initialize()

    v1 = _make_node(title="App V1", content="Base", initial_status="active")
    v_other = _make_node(
        title="App Other",
        content="Other",
        entity_ref="client:other",
        initial_status="active",
    )
    v2 = _make_node(
        title="App V2",
        content="Cand",
        initial_status="candidate",
        supersedes=v1.id,
        created_at="2026-12-14T14:05:00Z",
    )
    repo.save_node(v1)
    repo.save_node(v_other)
    repo.save_node(v2)

    bad_ev = StateEvent(
        event_id=generate_ulid(),
        event_type=StateEventType.APPROVE,
        target_node_id=v2.id,
        actor="human:owner",
        created_at="2026-12-14T14:10:00Z",
        expected_predecessor_id=v_other.id,  # Mismatch: v2.supersedes == v1.id!
        reason="wrong predecessor",
    )
    with pytest.raises(VersionConflictError, match="expected_predecessor_id"):
        repo.append_state_event(bad_ev)

    assert repo.files.read_state_events() == []
    rec = repo.get_node_record(v2.id)
    assert rec is not None
    assert rec["effective_status"] == "candidate"
    assert rec["ever_activated"] == 0


# ---------------------------------------------------------------------------
# Part B: SyncReconciler 16-Scenario Matrix (Task 2.3)
# ---------------------------------------------------------------------------


def _write_external_node(vault_root: Path, node: MemoryNode) -> Path:
    """Write a node Markdown file externally (bypassing TransactionalStore)."""
    from synapse_core.storage.vault_files import serialize_node_markdown

    if node.scope.value == "core_self":
        path = vault_root / "core_self" / node.zone.value / f"{node.id}.md"
    else:
        path = vault_root / "capsules" / node.capsule_id / node.zone.value / f"{node.id}.md"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(serialize_node_markdown(node))
    return path


def _write_external_capsule(vault_root: Path, meta) -> Path:
    from synapse_core.storage.vault_files import serialize_capsule_yaml

    path = vault_root / "capsules" / meta.capsule_id / "capsule.yaml"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(serialize_capsule_yaml(meta))
    return path


def test_reconciler_plan_a_guard_and_idempotent_baseline(tmp_path: Path) -> None:
    """Scenario 1: SyncReconciler enforces Plan A (rejects unopened & test-factory stores)
    and repeated reconcile() calls on a clean Vault are strictly idempotent.
    """
    from synapse_core.storage.sync_reconciler import SyncReconciler
    from synapse_core.storage.transactional_store import (
        StartupRecoveryError,
        TransactionalStore,
    )

    cfg = _make_vault_config(tmp_path)
    opened = TransactionalStore.open(config=cfg)
    v1 = _make_node(title="Baseline V1", content="Initial active record")
    opened.save_node(v1, idempotency_key="s1-v1")

    unopened = TransactionalStore(config=cfg)
    with pytest.raises(StartupRecoveryError):
        SyncReconciler(unopened)

    test_factory = TransactionalStore._create_unopened_for_testing(
        config=cfg, reason="must_still_fail_sync_reconciler_guard"
    )
    with pytest.raises(StartupRecoveryError):
        SyncReconciler(test_factory)

    rec = SyncReconciler(opened)
    r1 = rec.reconcile()
    assert r1.dry_run is False
    assert r1.added_files == ()
    assert r1.modified_files == ()
    assert r1.deleted_files == ()
    assert r1.quarantined_files == ()
    assert len(r1.unchanged_files) == 1
    assert r1.fts_updated_node_ids == ()
    assert r1.fts_deleted_node_ids == ()

    r2 = rec.reconcile()
    assert r2.unchanged_files == r1.unchanged_files
    assert r2.added_files == ()
    assert r2.modified_files == ()
    assert r2.deleted_files == ()
    assert r2.quarantined_files == ()


def test_reconciler_external_add_valid_md_and_capsule_yaml(tmp_path: Path) -> None:
    """Scenario 2: externally added valid .md node (with relations & model code) and
    capsule.yaml are incrementally synced into memory_nodes, capsules, memory_fts,
    memory_edges, and sync_manifest.
    """
    from synapse_core.kernel.models import CapsuleMetadata, RigorProfile
    from synapse_core.storage.sync_reconciler import SyncReconciler
    from synapse_core.storage.transactional_store import TransactionalStore
    from synapse_core.storage.vault_files import compute_sha256_file

    cfg = _make_vault_config(tmp_path)
    store = TransactionalStore.open(config=cfg)
    v_base = _make_node(
        title="Existing Base",
        content="Base reference node",
        binding_scope="standalone",
        slot_key=None,
    )
    store.save_node(v_base, idempotency_key="s2-base")

    # External additions bypassing Synapse
    ext_cap = CapsuleMetadata(
        capsule_id="cap_ext",
        schema_version="2.1.2",
        rigor_profile=RigorProfile.BALANCED,
        created_at="2026-12-14T14:00:00Z",
    )
    cap_path = _write_external_capsule(cfg.vault_root, ext_cap)
    ext_node = _make_node(
        capsule_id="cap_ext",
        entity_ref="client:external_co",
        title="External Trade Note",
        content="Shipping model XR-900Pro via Shenzhen port.",
        relations=[{"type": "DERIVED_FROM", "target_id": v_base.id, "weight": 0.9}],
        created_at="2026-12-14T14:05:00Z",
    )
    node_path = _write_external_node(cfg.vault_root, ext_node)

    rep = SyncReconciler(store).reconcile()
    assert rep.quarantined_files == ()
    assert "capsules/cap_ext/capsule.yaml" in rep.added_files
    rel_node = node_path.relative_to(cfg.vault_root).as_posix()
    assert rel_node in rep.added_files
    assert ext_node.id in rep.fts_updated_node_ids

    assert store.repository.sqlite.get_capsule("cap_ext")["rigor_profile"] == "balanced"  # type: ignore[index]
    rec = store.get_node_record(ext_node.id)
    assert rec is not None
    assert rec["effective_status"] == "active"
    assert rec["ever_activated"] == 1
    assert rec["file_sha256"] == compute_sha256_file(node_path)
    assert [h.node_id for h in store.search_lexical("XR-900Pro", limit=5)] == [ext_node.id]
    edges = store.repository.sqlite.get_edges(source_id=ext_node.id)
    assert any(e["target_id"] == v_base.id and e["edge_type"] == "DERIVED_FROM" for e in edges)

    with store.repository.sqlite.connect() as conn:
        sm = {
            r["file_relpath"]: r["file_sha256"]
            for r in conn.execute("SELECT file_relpath, file_sha256 FROM sync_manifest").fetchall()
        }
    assert sm["capsules/cap_ext/capsule.yaml"] == compute_sha256_file(cap_path)
    assert sm[rel_node] == compute_sha256_file(node_path)


def test_reconciler_external_content_edit_same_size_same_mtime_preserves_embedding_jobs_and_status(
    tmp_path: Path,
) -> None:
    """Scenario 3: external content edit (even with IDENTICAL byte size AND restored mtime_ns!)
    is detected via full SHA-256, updates memory_nodes + memory_fts + outgoing edges + sync_manifest
    via true in-place UPDATE (preserving effective_status, ever_activated, ltp_count, and
    embedding_jobs rows without ON DELETE CASCADE!).
    """
    import os

    from synapse_core.kernel.models import FeedbackEvent, FeedbackType
    from synapse_core.storage.sync_reconciler import SyncReconciler
    from synapse_core.storage.transactional_store import TransactionalStore
    from synapse_core.storage.vault_files import compute_sha256_file

    cfg = _make_vault_config(tmp_path)
    store = TransactionalStore.open(config=cfg)
    target_rel = _make_node(
        title="Rel Target",
        content="Target node",
        binding_scope="standalone",
        slot_key=None,
    )
    store.save_node(target_rel, idempotency_key="s3-target")

    v1 = _make_node(
        title="Shipping Terms",
        content="Port ALPHA111 delivery.",
        entity_ref="client:edit_co",
        initial_status="active",
    )
    res_v1 = store.save_node(v1, idempotency_key="s3-v1")
    store.append_feedback(
        FeedbackEvent(
            event_id=generate_ulid(),
            target_node_id=v1.id,
            feedback_type=FeedbackType.ACCESS,
            actor="agent:reader",
            created_at="2026-12-14T14:10:00Z",
        ),
        idempotency_key="s3-fb",
    )
    # Seed an embedding_jobs row referencing v1.id to prove in-place UPDATE never triggers CASCADE!
    with store.repository.sqlite.connect() as conn:
        conn.execute(
            """
            INSERT INTO embedding_jobs (job_id, node_id, model_gen_id, status, attempts, created_at, updated_at)
            VALUES ('job-s3-1', ?, 'bge-m3-v1', 'done', 1, '2026-12-14T14:10:00Z', '2026-12-14T14:10:00Z')
            """,
            (v1.id,),
        )
        conn.commit()

    # Edit file externally keeping EXACT same byte length AND exact same (atime_ns, mtime_ns)!
    orig_stat = res_v1.path.stat()
    orig_bytes = res_v1.path.read_bytes()
    edited_bytes = orig_bytes.replace(b"ALPHA111", b"OMEGA999")
    assert len(edited_bytes) == len(orig_bytes)
    res_v1.path.write_bytes(edited_bytes)
    os.utime(res_v1.path, ns=(orig_stat.st_atime_ns, orig_stat.st_mtime_ns))
    assert res_v1.path.stat().st_size == orig_stat.st_size
    assert res_v1.path.stat().st_mtime_ns == orig_stat.st_mtime_ns

    rep = SyncReconciler(store).reconcile()
    assert rep.quarantined_files == ()
    assert rep.modified_files == (res_v1.relpath,)
    assert rep.fts_updated_node_ids == (v1.id,)

    # Old token gone, new token searchable!
    assert store.search_lexical("ALPHA111", limit=5) == []
    assert [h.node_id for h in store.search_lexical("OMEGA999", limit=5)] == [v1.id]

    # Derived status, ever_activated, ltp_count, and embedding_jobs all preserved!
    rec = store.get_node_record(v1.id)
    assert rec is not None
    assert rec["effective_status"] == "active"
    assert rec["ever_activated"] == 1
    assert rec["ltp_count"] == 1
    assert rec["file_sha256"] == compute_sha256_file(res_v1.path)
    with store.repository.sqlite.connect() as conn:
        jobs = conn.execute("SELECT job_id FROM embedding_jobs WHERE node_id = ?", (v1.id,)).fetchall()
    assert [r["job_id"] for r in jobs] == ["job-s3-1"]


def test_reconciler_blocks_immutable_version_field_edits_on_activated_and_candidate_nodes(
    tmp_path: Path,
) -> None:
    """Scenario 13: external edits mutating ANY immutable identity/version-topology field
    (initial_status, supersedes, reverted_from, scope, capsule_id, entity_ref, slot_key,
    privacy_level, created_at) on tracked nodes (BOTH ever_activated=1 AND candidate) MUST
    be rejected at the application layer with reason_code='immutable_version_tampered',
    preserving SQLite rows, embedding_jobs, and stale sync_manifest hashes.
    """
    from synapse_core.storage.sync_reconciler import SyncReconciler
    from synapse_core.storage.transactional_store import TransactionalStore
    from synapse_core.storage.vault_files import serialize_node_markdown

    cfg = _make_vault_config(tmp_path)
    store = TransactionalStore.open(config=cfg)

    v1 = _make_node(
        title="Activated V1",
        content="Immutable active body",
        entity_ref="client:imm_a",
        slot_key="terms",
        initial_status="active",
    )
    res_v1 = store.save_node(v1, idempotency_key="s13-v1")

    v2 = _make_node(
        title="Activated V2",
        content="Supersedes V1",
        entity_ref="client:imm_a",
        slot_key="terms",
        initial_status="active",
        supersedes=v1.id,
        created_at="2026-12-14T14:05:00Z",
    )
    res_v2 = store.save_node(v2, idempotency_key="s13-v2")

    cand = _make_node(
        title="Unactivated Candidate",
        content="Draft waiting for APPROVE",
        entity_ref="client:imm_b",
        slot_key="draft_slot",
        initial_status="candidate",
        created_at="2026-12-14T14:06:00Z",
    )
    res_cand = store.save_node(cand, idempotency_key="s13-cand")

    with store.repository.sqlite.connect() as conn:
        conn.execute(
            """
            INSERT INTO embedding_jobs (job_id, node_id, model_gen_id, status, attempts, created_at, updated_at)
            VALUES ('job-s13-v2', ?, 'bge-m3-v1', 'done', 1, '2026-12-14T14:07:00Z', '2026-12-14T14:07:00Z')
            """,
            (v2.id,),
        )
        conn.commit()

    # Tamper 1: downgrade active V1 initial_status active -> candidate (ever_activated 1->0 attempt!)
    v1_tampered = v1.model_copy(update={"initial_status": "candidate"})
    res_v1.path.write_bytes(serialize_node_markdown(v1_tampered))

    # Tamper 2: rewrite supersedes & slot_key on activated V2 (does NOT touch ever_activated,
    # proving application-layer lock rather than relying only on SQLite trigger!)
    v2_tampered = v2.model_copy(update={"supersedes": None, "slot_key": "tampered_slot"})
    res_v2.path.write_bytes(serialize_node_markdown(v2_tampered))

    # Tamper 3: try to self-activate unactivated candidate via initial_status candidate -> active!
    cand_tampered = cand.model_copy(update={"initial_status": "active"})
    res_cand.path.write_bytes(serialize_node_markdown(cand_tampered))

    rep = SyncReconciler(store).reconcile()
    q_by_path = {q.file_relpath: q for q in rep.quarantined_files}
    assert q_by_path[res_v1.relpath].reason_code == "immutable_version_tampered"
    assert q_by_path[res_v2.relpath].reason_code == "immutable_version_tampered"
    assert q_by_path[res_cand.relpath].reason_code == "immutable_version_tampered"
    assert rep.modified_files == ()

    # Original SQLite records, version chain, candidate status, and embedding_jobs remain intact!
    assert store.get_node_record(v1.id)["effective_status"] == "superseded"  # type: ignore[index]
    assert store.get_node_record(v1.id)["ever_activated"] == 1  # type: ignore[index]
    assert store.get_node_record(v2.id)["supersedes"] == v1.id  # type: ignore[index]
    assert store.get_node_record(v2.id)["slot_key"] == "terms"  # type: ignore[index]
    assert store.get_node_record(cand.id)["effective_status"] == "candidate"  # type: ignore[index]
    assert store.get_node_record(cand.id)["ever_activated"] == 0  # type: ignore[index]
    with store.repository.sqlite.connect() as conn:
        jobs = conn.execute("SELECT job_id FROM embedding_jobs WHERE node_id = ?", (v2.id,)).fetchall()
    assert [r["job_id"] for r in jobs] == ["job-s13-v2"]


def test_reconciler_safe_delete_unreferenced_candidate_and_empty_capsule(tmp_path: Path) -> None:
    """Scenario 4: externally deleting an unreferenced ever_activated=0 candidate .md and
    an empty 0-node capsule.yaml cleanly removes memory_nodes, memory_fts, embedding_jobs,
    capsules, and sync_manifest rows.
    """
    from synapse_core.kernel.models import CapsuleMetadata, RigorProfile
    from synapse_core.storage.sync_reconciler import SyncReconciler
    from synapse_core.storage.transactional_store import TransactionalStore

    cfg = _make_vault_config(tmp_path)
    store = TransactionalStore.open(config=cfg)

    empty_cap = CapsuleMetadata(
        capsule_id="cap_empty_del",
        schema_version="2.1.2",
        rigor_profile=RigorProfile.FLUID,
        created_at="2026-12-14T14:00:00Z",
    )
    cap_res = store.save_capsule(empty_cap, idempotency_key="s4-cap")

    draft = _make_node(
        title="Disposable Draft",
        content="Unique token DELTOKEN777 to vanish.",
        binding_scope="standalone",
        slot_key=None,
        initial_status="candidate",
    )
    draft_res = store.save_node(draft, idempotency_key="s4-draft")
    assert [h.node_id for h in store.search_lexical("DELTOKEN777", limit=5)] == [draft.id]

    # Externally delete both files
    draft_res.path.unlink()
    cap_res.path.unlink()

    rep = SyncReconciler(store).reconcile()
    assert rep.quarantined_files == ()
    assert set(rep.deleted_files) == {draft_res.relpath, cap_res.relpath}
    assert rep.fts_deleted_node_ids == (draft.id,)
    assert store.get_node_record(draft.id) is None
    assert store.search_lexical("DELTOKEN777", limit=5) == []
    assert store.repository.sqlite.get_capsule("cap_empty_del") is None
    with store.repository.sqlite.connect() as conn:
        sm = conn.execute("SELECT file_relpath FROM sync_manifest").fetchall()
    assert sm == []


def test_reconciler_blocks_deletion_of_ever_activated_referenced_nodes_and_nonempty_capsules(
    tmp_path: Path,
) -> None:
    """Scenario 14: deletion protection hard rules:
    1) ANY ever_activated=1 node (even standalone with empty OR corrupt state_events.jsonl!)
       MUST NOT be deleted -> quarantined as missing_activated_node;
    2) V1 referenced by V2.supersedes -> blocked;
    3) V2 (ever_activated=1 formal successor of V1) -> blocked (V1 NEVER resurrects!);
    4) Unactivated candidate targeted by surviving node's relations[] -> blocked;
    5) Unactivated candidate targeted by state_events.jsonl (e.g. REJECT) -> blocked;
    6) Non-empty frozen/strict capsule.yaml -> blocked (governance metadata preserved!).
    """
    from synapse_core.kernel.models import CapsuleMetadata, CapsuleStatus, RigorProfile
    from synapse_core.storage.sync_reconciler import SyncReconciler
    from synapse_core.storage.transactional_store import TransactionalStore

    cfg = _make_vault_config(tmp_path)
    store = TransactionalStore.open(config=cfg)

    cap_frozen = CapsuleMetadata(
        capsule_id="cap_prot",
        schema_version="2.1.2",
        rigor_profile=RigorProfile.STRICT,
        capsule_status=CapsuleStatus.FROZEN,
        frozen_at="2026-12-14T14:01:00Z",
        created_at="2026-12-14T14:00:00Z",
    )
    cap_res = store.save_capsule(cap_frozen, idempotency_key="s14-cap")

    # 1) Standalone ever_activated=1 node (no successors, no relations, no state_events)
    standalone_act = _make_node(
        capsule_id="cap_prot",
        title="Standalone Activated",
        content="Historical standalone active fact",
        binding_scope="standalone",
        slot_key=None,
        initial_status="active",
    )
    res_standalone = store.save_node(standalone_act, idempotency_key="s14-sa")

    # 2 & 3) Version chain V1 -> V2 (both ever_activated=1)
    v1 = _make_node(
        capsule_id="cap_prot",
        entity_ref="client:del_chain",
        title="Chain V1",
        content="Old chain V1",
        initial_status="active",
    )
    res_v1 = store.save_node(v1, idempotency_key="s14-v1")
    v2 = _make_node(
        capsule_id="cap_prot",
        entity_ref="client:del_chain",
        title="Chain V2",
        content="Formal successor V2",
        initial_status="active",
        supersedes=v1.id,
        created_at="2026-12-14T14:05:00Z",
    )
    res_v2 = store.save_node(v2, idempotency_key="s14-v2")

    # 4) Unactivated candidate referenced by surviving node's relations[]
    cand_rel_target = _make_node(
        capsule_id="cap_prot",
        title="Cand Target",
        content="Referenced by incoming relation",
        binding_scope="standalone",
        slot_key=None,
        initial_status="candidate",
        created_at="2026-12-14T14:06:00Z",
    )
    res_cand_rel = store.save_node(cand_rel_target, idempotency_key="s14-cand-rel")
    survivor = _make_node(
        capsule_id="cap_prot",
        title="Surviving Referrer",
        content="Points to cand_rel_target",
        binding_scope="standalone",
        slot_key=None,
        initial_status="active",
        relations=[{"type": "DERIVED_FROM", "target_id": cand_rel_target.id, "weight": 1.0}],
        created_at="2026-12-14T14:07:00Z",
    )
    store.save_node(survivor, idempotency_key="s14-surv")

    # 5) Unactivated candidate targeted by REJECT event in state_events.jsonl (ever_activated=0)
    cand_ev = _make_node(
        capsule_id="cap_prot",
        title="Rejected Cand",
        content="Targeted by REJECT event",
        binding_scope="standalone",
        slot_key=None,
        initial_status="candidate",
        created_at="2026-12-14T14:08:00Z",
    )
    res_cand_ev = store.save_node(cand_ev, idempotency_key="s14-cand-ev")
    store.reject_node(cand_ev.id, actor="human:owner", reason="rejected draft", idempotency_key="s14-rej")

    # Externally delete all 6 protected files!
    res_standalone.path.unlink()
    res_v1.path.unlink()
    res_v2.path.unlink()
    res_cand_rel.path.unlink()
    res_cand_ev.path.unlink()
    cap_res.path.unlink()

    rep = SyncReconciler(store).reconcile()
    assert rep.deleted_files == ()
    q_by_path = {q.file_relpath: q for q in rep.quarantined_files}
    assert q_by_path[res_standalone.relpath].reason_code == "missing_activated_node"
    assert q_by_path[res_v1.relpath].reason_code == "missing_activated_node"
    assert q_by_path[res_v2.relpath].reason_code == "missing_activated_node"
    assert q_by_path[res_cand_rel.relpath].reason_code == "missing_referenced_node_incoming_relation"
    assert q_by_path[res_cand_ev.relpath].reason_code == "missing_referenced_node_state_event"
    assert q_by_path[cap_res.relpath].reason_code == "missing_referenced_capsule"

    # ALL protected SQLite rows, V1=superseded (NEVER resurrected!), incoming edge, and frozen capsule stay intact!
    assert store.get_node_record(standalone_act.id) is not None
    assert store.get_node_record(v1.id)["effective_status"] == "superseded"  # type: ignore[index]
    assert store.get_node_record(v2.id)["effective_status"] == "active"  # type: ignore[index]
    assert store.get_node_record(cand_rel_target.id) is not None
    assert len(store.repository.sqlite.get_edges(source_id=survivor.id)) == 1
    assert store.get_node_record(cand_ev.id) is not None
    cap_row = store.repository.sqlite.get_capsule("cap_prot")
    assert cap_row is not None and cap_row["capsule_status"] == "frozen"

    # Even if state_events.jsonl is ALSO externally corrupted, standalone_act (ever_activated=1) STILL stays protected!
    cfg.state_events_path.write_bytes(b'{"corrupt_event": [bad\n')
    rep2 = SyncReconciler(store).reconcile()
    q2 = {q.file_relpath: q for q in rep2.quarantined_files}
    assert q2[res_standalone.relpath].reason_code == "missing_activated_node"
    assert q2["audit/state_events.jsonl"].reason_code == "corrupt_jsonl"
    assert store.get_node_record(standalone_act.id) is not None


def test_reconciler_quarantines_corrupt_yaml_without_crashing_and_recovers_once_fixed(
    tmp_path: Path,
) -> None:
    """Scenario 5: corrupt new .md, corrupt existing .md (bad YAML / non-UTF8 / missing delimiters /
    content-in-frontmatter), and corrupt capsule.yaml are quarantined without touching disk or
    crashing valid sibling files; fixing the YAML restores sync on the next reconcile().
    """
    from synapse_core.storage.sync_reconciler import SyncReconciler
    from synapse_core.storage.transactional_store import TransactionalStore
    from synapse_core.storage.vault_files import compute_sha256_file, serialize_node_markdown

    cfg = _make_vault_config(tmp_path)
    store = TransactionalStore.open(config=cfg)
    v_good = _make_node(
        title="Existing Good",
        content="Good searchable token GOODKEEP11",
        binding_scope="standalone",
        slot_key=None,
    )
    res_good = store.save_node(v_good, idempotency_key="s5-good")

    # 1) Corrupt previously synced valid node file
    bad_yaml_bytes = b"---\nid: [unterminated\n---\nBroken body"
    res_good.path.write_bytes(bad_yaml_bytes)
    bad_good_sha = compute_sha256_file(res_good.path)

    # 2) New corrupt files: non-UTF8, missing '---', content in frontmatter, bad capsule.yaml
    p_nonutf8 = cfg.capsules_dir / "cap_sync" / "factual" / "bad_utf8.md"
    p_nonutf8.write_bytes(b"\xff\xfe\x00broken")
    p_nodelim = cfg.capsules_dir / "cap_sync" / "factual" / "no_delim.md"
    p_nodelim.write_text("plain markdown without frontmatter", encoding="utf-8")
    p_bad_cap = cfg.capsules_dir / "cap_bad" / "capsule.yaml"
    p_bad_cap.parent.mkdir(parents=True, exist_ok=True)
    p_bad_cap.write_text("capsule_id: [broken\n", encoding="utf-8")

    # 3) One valid sibling addition in the EXACT same reconcile batch!
    v_new_ok = _make_node(
        title="Valid Sibling",
        content="Valid sibling token SIBLINGOK88",
        binding_scope="standalone",
        slot_key=None,
        created_at="2026-12-14T14:05:00Z",
    )
    p_new_ok = _write_external_node(cfg.vault_root, v_new_ok)

    rep1 = SyncReconciler(store).reconcile()
    # Valid sibling succeeded!
    assert p_new_ok.relative_to(cfg.vault_root).as_posix() in rep1.added_files
    assert [h.node_id for h in store.search_lexical("SIBLINGOK88", limit=5)] == [v_new_ok.id]

    # All 4 corrupt files quarantined; existing good node retains last-known-good SQLite row; disk untouched!
    q_paths = {q.file_relpath for q in rep1.quarantined_files}
    assert {
        res_good.relpath,
        p_nonutf8.relative_to(cfg.vault_root).as_posix(),
        p_nodelim.relative_to(cfg.vault_root).as_posix(),
        "capsules/cap_bad/capsule.yaml",
    }.issubset(q_paths)
    assert compute_sha256_file(res_good.path) == bad_good_sha  # Never modified user's file!
    assert store.get_node_record(v_good.id) is not None
    assert [h.node_id for h in store.search_lexical("GOODKEEP11", limit=5)] == [v_good.id]

    # Running reconcile() again continues alerting on corrupt files (persistent alert via stale manifest!)
    rep2 = SyncReconciler(store).reconcile()
    assert res_good.relpath in {q.file_relpath for q in rep2.quarantined_files}

    # Fix v_good's YAML with updated valid body -> next reconcile() heals seamlessly!
    v_fixed = v_good.model_copy(update={"content": "Repaired content token FIXEDOK99"})
    res_good.path.write_bytes(serialize_node_markdown(v_fixed))
    rep3 = SyncReconciler(store).reconcile()
    assert res_good.relpath in rep3.modified_files
    assert res_good.relpath not in {q.file_relpath for q in rep3.quarantined_files}
    assert [h.node_id for h in store.search_lexical("FIXEDOK99", limit=5)] == [v_good.id]


def test_reconciler_external_state_events_and_feedback_sync_and_corrupt_jsonl_quarantine(
    tmp_path: Path,
) -> None:
    """Scenario 6: external state_events.jsonl (valid APPROVE + cross-device fork quarantine)
    and external feedback.jsonl (append + delete resetting LTP) sync accurately; corrupt JSONL
    is quarantined without crashing valid node sync.
    """
    from synapse_core.kernel.models import FeedbackEvent, FeedbackType
    from synapse_core.storage.sync_reconciler import SyncReconciler
    from synapse_core.storage.transactional_store import TransactionalStore

    cfg = _make_vault_config(tmp_path)
    store = TransactionalStore.open(config=cfg)

    v1 = _make_node(title="EvSync V1", content="Base", initial_status="active")
    v2 = _make_node(
        title="EvSync V2",
        content="Cand to approve externally",
        initial_status="candidate",
        supersedes=v1.id,
        created_at="2026-12-14T14:05:00Z",
    )
    store.save_node(v1, idempotency_key="s6-v1")
    store.save_node(v2, idempotency_key="s6-v2")

    # Externally append valid APPROVE(v2) to audit/state_events.jsonl and 2 ACCESS events to feedback.jsonl
    ev_approve = StateEvent(
        event_id=generate_ulid(),
        event_type=StateEventType.APPROVE,
        target_node_id=v2.id,
        actor="human:owner",
        created_at="2026-12-14T14:10:00Z",
        expected_predecessor_id=v1.id,
        reason="external git pull approve",
    )
    cfg.audit_dir.mkdir(parents=True, exist_ok=True)
    cfg.state_events_path.write_bytes((ev_approve.model_dump_json() + "\n").encode("utf-8"))

    fb1 = FeedbackEvent(
        event_id=generate_ulid(),
        target_node_id=v2.id,
        feedback_type=FeedbackType.ACCESS,
        actor="agent:r",
        created_at="2026-12-14T14:11:00Z",
    )
    fb2 = FeedbackEvent(
        event_id=generate_ulid(),
        target_node_id=v2.id,
        feedback_type=FeedbackType.ADOPT,
        actor="agent:r",
        created_at="2026-12-14T14:12:00Z",
    )
    cfg.feedback_log_path.write_bytes(
        (fb1.model_dump_json() + "\n" + fb2.model_dump_json() + "\n").encode("utf-8")
    )

    rep1 = SyncReconciler(store).reconcile()
    assert rep1.quarantined_files == ()
    assert rep1.version_recomputed is True
    assert store.get_node_record(v1.id)["effective_status"] == "superseded"  # type: ignore[index]
    assert store.get_node_record(v2.id)["effective_status"] == "active"  # type: ignore[index]
    assert store.get_node_record(v2.id)["ever_activated"] == 1  # type: ignore[index]
    assert store.get_node_record(v2.id)["ltp_count"] == 2  # type: ignore[index]
    assert store.get_projection_meta()["last_applied_event_id"] == ev_approve.event_id

    # Externally delete feedback.jsonl -> LTP resets cleanly to 0!
    cfg.feedback_log_path.unlink()
    rep2 = SyncReconciler(store).reconcile()
    assert "audit/feedback.jsonl" in rep2.deleted_files
    assert store.get_node_record(v2.id)["ltp_count"] == 0  # type: ignore[index]

    # Externally append truncated/corrupt JSONL line to feedback.jsonl -> quarantined, valid node still syncs!
    cfg.feedback_log_path.write_bytes(b'{"event_id":"TORN_NO_NEWLINE')
    v_ok = _make_node(
        title="Still Syncs",
        content="Valid node alongside corrupt feedback",
        binding_scope="standalone",
        slot_key=None,
        created_at="2026-12-14T14:15:00Z",
    )
    _write_external_node(cfg.vault_root, v_ok)
    rep3 = SyncReconciler(store).reconcile()
    assert any(q.file_relpath == "audit/feedback.jsonl" and q.reason_code == "corrupt_jsonl" for q in rep3.quarantined_files)
    assert store.get_node_record(v_ok.id) is not None


def test_reconciler_bootstraps_empty_sync_manifest_after_rebuild_index(tmp_path: Path) -> None:
    """Scenario 7: after rebuild_index() (which leaves sync_manifest empty), first reconcile()
    bootstraps all existing valid files (including Core Self active verified nodes!) into
    sync_manifest without false quarantine; second reconcile() is 100% unchanged.
    """
    from synapse_core.doctor.rebuilder import rebuild_index
    from synapse_core.storage.sync_reconciler import SyncReconciler
    from synapse_core.storage.transactional_store import TransactionalStore

    cfg = _make_vault_config(tmp_path)
    store = TransactionalStore.open(config=cfg)
    cs_cand = _make_node(
        capsule_id="core_self",
        scope="core_self",
        entity_ref=None,
        zone="preference",
        binding_scope="standalone",
        slot_key=None,
        title="Core Principle",
        content="Verify both sides of evidence.",
        initial_status="candidate",
        trust_tier="observed",
    )
    store.save_node(cs_cand, idempotency_key="s7-cs")
    store.approve_node(cs_cand.id, actor="human:owner", reason="promote", idempotency_key="s7-app")

    v1 = _make_node(title="Cap Node", content="Capsule memory")
    store.save_node(v1, idempotency_key="s7-v1")

    rebuild_index(cfg, wipe_derived_dir=False)
    reopened = TransactionalStore.open(config=cfg)
    with reopened.repository.sqlite.connect() as conn:
        assert conn.execute("SELECT COUNT(*) FROM sync_manifest").fetchone()[0] == 0

    rep1 = SyncReconciler(reopened).reconcile()
    assert rep1.quarantined_files == ()
    assert len(rep1.manifest_bootstrapped_files) == 3  # cs_cand, v1, state_events.jsonl
    assert rep1.added_files == ()
    assert rep1.modified_files == ()

    rep2 = SyncReconciler(reopened).reconcile()
    assert rep2.manifest_bootstrapped_files == ()
    assert len(rep2.unchanged_files) == 3
    assert rep2.quarantined_files == ()


def test_reconciler_isolates_duplicate_node_id_path_mismatch_cycle_and_slot_conflict(
    tmp_path: Path,
) -> None:
    """Scenario 8: duplicate node.id (Finder copy), cross-capsule path_metadata_mismatch,
    external supersedes cycle, active slot conflict, and missing predecessor are each isolated
    without crashing the DB or corrupting valid nodes.
    """
    from synapse_core.storage.sync_reconciler import SyncReconciler
    from synapse_core.storage.transactional_store import TransactionalStore
    from synapse_core.storage.vault_files import serialize_node_markdown

    cfg = _make_vault_config(tmp_path)
    store = TransactionalStore.open(config=cfg)
    v1 = _make_node(
        capsule_id="cap_sync",
        entity_ref="client:conf",
        slot_key="incoterms",
        title="Existing Active",
        content="DDP",
        initial_status="active",
    )
    res_v1 = store.save_node(v1, idempotency_key="s8-v1")

    # 1) Finder duplicate copy of v1.md in same folder (exact same node.id!)
    p_dup = res_v1.path.parent / f"{v1.id}_copy.md"
    p_dup.write_bytes(res_v1.path.read_bytes())

    # 2) Path/metadata mismatch: YAML says cap_other, placed under capsules/cap_sync/factual/
    n_wrong_dir = _make_node(
        capsule_id="cap_other",
        entity_ref="client:wrong",
        title="Wrong Dir",
        content="Misplaced file",
        binding_scope="standalone",
        slot_key=None,
    )
    p_wrong_dir = cfg.capsules_dir / "cap_sync" / "factual" / f"{n_wrong_dir.id}.md"
    p_wrong_dir.write_bytes(serialize_node_markdown(n_wrong_dir))

    # 3) External supersedes cycle (A <-> B)
    id_a, id_b = generate_ulid(), generate_ulid()
    n_a = _make_node(
        node_id=id_a,
        entity_ref="client:cyc",
        title="Cycle A",
        content="A",
        supersedes=id_b,
        initial_status="candidate",
    )
    n_b = _make_node(
        node_id=id_b,
        entity_ref="client:cyc",
        title="Cycle B",
        content="B",
        supersedes=id_a,
        initial_status="candidate",
    )
    p_a = _write_external_node(cfg.vault_root, n_a)
    p_b = _write_external_node(cfg.vault_root, n_b)

    # 4) Active slot conflict (same slot as v1, supersedes=None)
    n_slot_clash = _make_node(
        capsule_id="cap_sync",
        entity_ref="client:conf",
        slot_key="incoterms",
        title="Slot Clash",
        content="FOB clash",
        initial_status="active",
        supersedes=None,
    )
    p_clash = _write_external_node(cfg.vault_root, n_slot_clash)

    # 5) Missing predecessor
    n_miss_pred = _make_node(
        capsule_id="cap_sync",
        entity_ref="client:miss",
        title="Missing Pred",
        content="Dangling supersedes",
        initial_status="active",
        supersedes=generate_ulid(),
    )
    p_miss = _write_external_node(cfg.vault_root, n_miss_pred)

    # 6) Valid new node in same batch MUST still succeed!
    n_ok = _make_node(
        capsule_id="cap_sync",
        title="Clean Survivor",
        content="Valid token CLEANBATCH55",
        binding_scope="standalone",
        slot_key=None,
    )
    p_ok = _write_external_node(cfg.vault_root, n_ok)

    rep = SyncReconciler(store).reconcile()
    q_by_path = {q.file_relpath: q for q in rep.quarantined_files}
    assert q_by_path[p_dup.relative_to(cfg.vault_root).as_posix()].reason_code == "duplicate_node_id"
    assert q_by_path[p_wrong_dir.relative_to(cfg.vault_root).as_posix()].reason_code == "path_metadata_mismatch"
    assert q_by_path[p_a.relative_to(cfg.vault_root).as_posix()].reason_code == "version_cycle"
    assert q_by_path[p_b.relative_to(cfg.vault_root).as_posix()].reason_code == "version_cycle"
    assert q_by_path[p_clash.relative_to(cfg.vault_root).as_posix()].reason_code == "slot_conflict"
    assert q_by_path[p_miss.relative_to(cfg.vault_root).as_posix()].reason_code == "missing_predecessor"

    assert p_ok.relative_to(cfg.vault_root).as_posix() in rep.added_files
    assert store.get_node_record(v1.id)["effective_status"] == "active"  # type: ignore[index]
    assert store.get_node_record(n_ok.id) is not None
    assert store.get_node_record(n_slot_clash.id) is None
    assert store.get_node_record(n_miss_pred.id) is None


def test_reconciler_blocks_unapproved_active_additions_and_validates_event_failure_scenarios(
    tmp_path: Path,
) -> None:
    """Scenario 16A:
    - External new core_self .md with initial_status='active' (even with trust_tier='verified'
      and a forged APPROVE event!) is UNCONDITIONALLY blocked (unapproved_core_self_activation);
    - External new strict-capsule active entity_default/procedural/supersedes -> blocked;
    - External new .md in frozen/distilling capsule -> blocked;
    - External new core_self candidate paired with invalid events (wrong target, mismatched
      expected_predecessor_id, linear slot conflict, corrupt state_events.jsonl) NEVER becomes
      active or ever_activated=1; paired with valid APPROVE -> cleanly promotes to (active, verified).
    """
    from synapse_core.kernel.models import CapsuleMetadata, CapsuleStatus, RigorProfile
    from synapse_core.storage.sync_reconciler import SyncReconciler
    from synapse_core.storage.transactional_store import TransactionalStore

    cfg = _make_vault_config(tmp_path)
    store = TransactionalStore.open(config=cfg)

    store.save_capsule(
        CapsuleMetadata(
            capsule_id="cap_strict",
            schema_version="2.1.2",
            rigor_profile=RigorProfile.STRICT,
            created_at="2026-12-14T14:00:00Z",
        ),
        idempotency_key="s16-strict",
    )
    store.save_capsule(
        CapsuleMetadata(
            capsule_id="cap_frozen",
            schema_version="2.1.2",
            rigor_profile=RigorProfile.BALANCED,
            capsule_status=CapsuleStatus.FROZEN,
            frozen_at="2026-12-14T14:01:00Z",
            created_at="2026-12-14T14:00:00Z",
        ),
        idempotency_key="s16-frozen",
    )
    store.save_capsule(
        CapsuleMetadata(
            capsule_id="cap_distill",
            schema_version="2.1.2",
            rigor_profile=RigorProfile.BALANCED,
            capsule_status=CapsuleStatus.DISTILLING,
            created_at="2026-12-14T14:00:00Z",
        ),
        idempotency_key="s16-distill",
    )

    # 1) External new core_self active node (trying to self-verify + fake APPROVE!)
    cs_active = _make_node(
        capsule_id="core_self",
        scope="core_self",
        entity_ref=None,
        zone="preference",
        binding_scope="standalone",
        slot_key=None,
        title="Sneaky Core Active",
        content="Attempt to bypass Core Self approval gate",
        initial_status="active",
        trust_tier="verified",
    )
    p_cs_active = _write_external_node(cfg.vault_root, cs_active)

    # 2) External new strict entity_default active node
    strict_active = _make_node(
        capsule_id="cap_strict",
        entity_ref="client:s",
        slot_key="terms",
        title="Sneaky Strict Active",
        content="Bypass strict approval",
        initial_status="active",
        trust_tier="verified",
    )
    p_strict_active = _write_external_node(cfg.vault_root, strict_active)

    # 3) External new files in frozen & distilling capsules
    n_frozen = _make_node(
        capsule_id="cap_frozen",
        title="Write to Frozen",
        content="Blocked",
        binding_scope="standalone",
        slot_key=None,
    )
    p_frozen = _write_external_node(cfg.vault_root, n_frozen)
    n_distill = _make_node(
        capsule_id="cap_distill",
        title="Write to Distilling",
        content="Blocked",
        binding_scope="standalone",
        slot_key=None,
    )
    p_distill = _write_external_node(cfg.vault_root, n_distill)

    # 4) External new valid core_self candidate + INVALID APPROVE (mismatched expected_predecessor_id!)
    cs_cand = _make_node(
        capsule_id="core_self",
        scope="core_self",
        entity_ref=None,
        zone="preference",
        binding_scope="entity_default",
        slot_key="decision.style",
        title="Legit Core Candidate",
        content="Must stay candidate when APPROVE has wrong predecessor",
        initial_status="candidate",
        trust_tier="observed",
    )
    p_cs_cand = _write_external_node(cfg.vault_root, cs_cand)

    bad_approve = StateEvent(
        event_id=generate_ulid(),
        event_type=StateEventType.APPROVE,
        target_node_id=cs_cand.id,
        actor="human:owner",
        created_at="2026-12-14T14:10:00Z",
        expected_predecessor_id=generate_ulid(),  # Mismatch: cs_cand.supersedes is None!
        reason="bad pred approve",
    )
    wrong_target_approve = StateEvent(
        event_id=generate_ulid(),
        event_type=StateEventType.APPROVE,
        target_node_id=generate_ulid(),  # Target does not exist!
        actor="human:owner",
        created_at="2026-12-14T14:11:00Z",
        reason="wrong target",
    )
    cfg.audit_dir.mkdir(parents=True, exist_ok=True)
    cfg.state_events_path.write_bytes(
        (bad_approve.model_dump_json() + "\n" + wrong_target_approve.model_dump_json() + "\n").encode("utf-8")
    )

    rep1 = SyncReconciler(store).reconcile()
    q_by_path = {q.file_relpath: q for q in rep1.quarantined_files}
    assert q_by_path[p_cs_active.relative_to(cfg.vault_root).as_posix()].reason_code == "unapproved_core_self_activation"
    assert q_by_path[p_strict_active.relative_to(cfg.vault_root).as_posix()].reason_code == "unapproved_strict_activation"
    assert q_by_path[p_frozen.relative_to(cfg.vault_root).as_posix()].reason_code == "readonly_capsule_write_blocked"
    assert q_by_path[p_distill.relative_to(cfg.vault_root).as_posix()].reason_code == "readonly_capsule_write_blocked"

    # Blocked nodes are NOT in SQLite
    for blocked_id in (cs_active.id, strict_active.id, n_frozen.id, n_distill.id):
        assert store.get_node_record(blocked_id) is None

    # Legit candidate synced ONLY as candidate (ever_activated=0) because both events were rejected!
    assert p_cs_cand.relative_to(cfg.vault_root).as_posix() in rep1.added_files
    assert set(rep1.rejected_event_ids) == {bad_approve.event_id, wrong_target_approve.event_id}
    cs_rec = store.get_node_record(cs_cand.id)
    assert cs_rec is not None
    assert cs_rec["effective_status"] == "candidate"
    assert cs_rec["ever_activated"] == 0

    # Now append a genuine valid APPROVE event (expected_predecessor_id=None matching cs_cand.supersedes)
    good_approve = StateEvent(
        event_id=generate_ulid(),
        event_type=StateEventType.APPROVE,
        target_node_id=cs_cand.id,
        actor="human:owner",
        created_at="2026-12-14T14:15:00Z",
        expected_predecessor_id=None,
        reason="legit human approval",
    )
    with cfg.state_events_path.open("ab") as fh:
        fh.write((good_approve.model_dump_json() + "\n").encode("utf-8"))

    rep2 = SyncReconciler(store).reconcile()
    cs_rec2 = store.get_node_record(cs_cand.id)
    assert cs_rec2 is not None
    assert cs_rec2["effective_status"] == "active"
    assert cs_rec2["ever_activated"] == 1
    assert cs_rec2["trust_tier"] == "verified"
    assert good_approve.event_id not in rep2.rejected_event_ids


def test_reconciler_security_boundaries_frozen_dir_vault_secret_and_multilevel_parent_symlinks(
    tmp_path: Path,
) -> None:
    """Scenario 9 + 16B:
    - Ignores legacy frozen_capsules/, .DS_Store, and managed .*.tmp files;
    - Refuses plaintext/corrupt vault_secret with <REDACTED> message and 0 FTS/node rows;
    - Rejects symlink directories at EVERY level (core_self/, capsules/<cap>/,
      capsules/<cap>/factual/, audit/) via dir_fd O_DIRECTORY|O_NOFOLLOW without reading
      any external files outside vault_root.
    """
    from synapse_core.storage.sync_reconciler import SyncReconciler
    from synapse_core.storage.transactional_store import TransactionalStore
    from synapse_core.storage.vault_files import serialize_node_markdown

    cfg = _make_vault_config(tmp_path / "main")
    store = TransactionalStore.open(config=cfg)

    # Plant an external directory outside vault_root containing valid .md files
    outside = tmp_path / "outside_secret_dir"
    outside.mkdir()
    outside_node = _make_node(
        capsule_id="cap_sym",
        title="Outside Escape Node",
        content="MUST_NEVER_BE_INDEXED_OUTSIDE999",
        binding_scope="standalone",
        slot_key=None,
    )
    (outside / f"{outside_node.id}.md").write_bytes(serialize_node_markdown(outside_node))
    outside_cs = _make_node(
        capsule_id="core_self",
        scope="core_self",
        entity_ref=None,
        zone="preference",
        binding_scope="standalone",
        slot_key=None,
        title="Outside Core",
        content="OUTSIDE_CORE_ESCAPE888",
        initial_status="candidate",
        trust_tier="observed",
    )
    (outside / f"{outside_cs.id}.md").write_bytes(serialize_node_markdown(outside_cs))

    # 1) Plant legacy frozen_capsules/ entry, .DS_Store, and .*.tmp (must be ignored!)
    (cfg.vault_root / "frozen_capsules").mkdir(exist_ok=True)
    (cfg.vault_root / ".DS_Store").write_bytes(b"finder")
    tmp_ignored = cfg.capsules_dir / "cap_ok" / "factual" / ".ignored.01TEST.1.tmp"
    tmp_ignored.parent.mkdir(parents=True, exist_ok=True)
    tmp_ignored.write_bytes(b"temp")

    # 2) Plant plaintext vault_secret .md (must be quarantined & <REDACTED> with 0 FTS rows!)
    secret_path = cfg.capsules_dir / "cap_ok" / "factual" / f"{generate_ulid()}.md"
    secret_path.write_text(
        "---\n"
        f"id: {generate_ulid()}\n"
        "schema_version: '2.1.2'\n"
        "capsule_id: cap_ok\n"
        "zone: factual\n"
        "scope: capsule\n"
        "title: TopSecretAPIKey\n"
        "privacy_level: vault_secret\n"
        "created_at: '2026-12-14T14:00:00Z'\n"
        "---\n"
        "SUPER_SECRET_TOKEN_XYZ123\n",
        encoding="utf-8",
    )

    # 3) Multi-level parent directory symlinks:
    #    a) Replace core_self/ itself with symlink -> outside
    cfg.core_self_dir.rmdir()
    cfg.core_self_dir.symlink_to(outside, target_is_directory=True)
    #    b) Capsule dir symlink: capsules/cap_sym_link -> outside
    (cfg.capsules_dir / "cap_sym_link").symlink_to(outside, target_is_directory=True)
    #    c) Zone subdir symlink: capsules/cap_sym/factual -> outside
    (cfg.capsules_dir / "cap_sym").mkdir(parents=True, exist_ok=True)
    (cfg.capsules_dir / "cap_sym" / "factual").symlink_to(outside, target_is_directory=True)
    #    d) Replace audit/ with symlink -> outside
    cfg.audit_dir.rmdir()
    cfg.audit_dir.symlink_to(outside, target_is_directory=True)

    # 4) One legitimate node inside capsules/cap_ok/factual/ MUST still reconcile cleanly!
    valid_node = _make_node(
        capsule_id="cap_ok",
        title="Inside Safe",
        content="SAFE_INSIDE_TOKEN777",
        binding_scope="standalone",
        slot_key=None,
    )
    _write_external_node(cfg.vault_root, valid_node)

    rep = SyncReconciler(store).reconcile()
    q_by_path = {q.file_relpath: q for q in rep.quarantined_files}

    # All 4 parent symlink dirs rejected without indexing a single external byte!
    for sym_rel in ("core_self", "capsules/cap_sym_link", "capsules/cap_sym/factual", "audit"):
        assert q_by_path[sym_rel].reason_code == "symlink_rejected"
    assert store.get_node_record(outside_node.id) is None
    assert store.get_node_record(outside_cs.id) is None
    assert store.search_lexical("MUST_NEVER_BE_INDEXED_OUTSIDE999", limit=5) == []
    assert store.search_lexical("OUTSIDE_CORE_ESCAPE888", limit=5) == []

    # vault_secret rejected, message redacted, zero FTS leakage!
    sec_q = q_by_path[secret_path.relative_to(cfg.vault_root).as_posix()]
    assert sec_q.reason_code == "secret_plaintext_rejected"
    assert "SUPER_SECRET_TOKEN_XYZ123" not in sec_q.message
    assert "TopSecretAPIKey" not in sec_q.message
    assert "<REDACTED>" in sec_q.message
    assert store.search_lexical("SUPER_SECRET_TOKEN_XYZ123", limit=5) == []

    # Legitimate sibling node synced cleanly!
    assert [h.node_id for h in store.search_lexical("SAFE_INSIDE_TOKEN777", limit=5)] == [valid_node.id]


def test_reconciler_fail_closed_on_unfinished_tx_journal_and_post_recovery_reconcile(
    tmp_path: Path,
) -> None:
    """Scenario 10: if tx_journal.jsonl has an unfinished FILE_COMMITTED tx (real SIGKILL),
    both reconcile() and inspect() fail closed with UnfinishedTransactionError without altering
    tx_journal.jsonl; after TransactionalStore.open() heals the crash, reconcile() seamlessly
    syncs subsequent external manual edits.
    """
    import os
    import signal
    import subprocess
    import sys
    import time

    from synapse_core.storage.sync_reconciler import (
        SyncReconciler,
        UnfinishedTransactionError,
    )
    from synapse_core.storage.transactional_store import TransactionalStore
    from synapse_core.storage.vault_files import compute_sha256_file

    project_root = Path(__file__).resolve().parents[2]
    cfg = _make_vault_config(tmp_path)
    store = TransactionalStore.open(config=cfg)
    v1 = _make_node(title="Crash Base", content="Base", initial_status="active")
    store.save_node(v1, idempotency_key="s10-v1")

    v2 = _make_node(
        title="Crash V2",
        content="Interrupted before SQLite",
        initial_status="candidate",
        supersedes=v1.id,
        created_at="2026-12-14T14:05:00Z",
    )
    marker = tmp_path / "s10_sigkill.flag"
    child = (
        "import time\n"
        "from pathlib import Path\n"
        "from synapse_core.config import SynapseConfig\n"
        "from synapse_core.kernel.models import MemoryNode\n"
        "from synapse_core.storage.transactional_store import TransactionalStore\n"
        f"cfg = SynapseConfig(vault_root=Path({str(cfg.vault_root)!r}), code_root=Path({str(cfg.code_root)!r}))\n"
        f"marker = Path({str(marker)!r})\n"
        "def _hook(stage: str) -> None:\n"
        "    if stage == 'before_sqlite_commit':\n"
        "        marker.write_text(stage, encoding='utf-8')\n"
        "        while True: time.sleep(0.5)\n"
        "s = TransactionalStore._create_unopened_for_testing(config=cfg, reason='s10_sigkill')\n"
        f"s.save_node(MemoryNode.model_validate_json({v2.model_dump_json()!r}), idempotency_key='s10-v2', fault_hook=_hook)\n"
    )
    env = dict(os.environ)
    env["PYTHONPATH"] = str(project_root)
    proc = subprocess.Popen([sys.executable, "-c", child], cwd=str(project_root), env=env)
    try:
        deadline = time.monotonic() + 10.0
        while not marker.exists() and time.monotonic() < deadline:
            time.sleep(0.01)
        assert marker.exists()
        os.kill(proc.pid, signal.SIGKILL)
        proc.wait(timeout=10.0)
    finally:
        if proc.poll() is None:
            os.kill(proc.pid, signal.SIGKILL)
            proc.wait(timeout=5.0)
    assert proc.returncode == -signal.SIGKILL

    journal_sha_before = compute_sha256_file(cfg.tx_journal_path)
    rec = SyncReconciler(store)
    with pytest.raises(UnfinishedTransactionError) as exc_info:
        rec.reconcile()
    assert len(exc_info.value.incomplete_txs) == 1
    with pytest.raises(UnfinishedTransactionError):
        rec.inspect()
    # tx_journal.jsonl was NOT touched!
    assert compute_sha256_file(cfg.tx_journal_path) == journal_sha_before

    # Heal via Task 2.2 formal open(), then add external file and reconcile cleanly!
    healed = TransactionalStore.open(config=cfg)
    assert healed.get_node_record(v2.id) is not None
    ext = _make_node(
        title="Post-Recovery External",
        content="Synced after recovery POSTREC77",
        binding_scope="standalone",
        slot_key=None,
        created_at="2026-12-14T14:10:00Z",
    )
    _write_external_node(cfg.vault_root, ext)
    rep = SyncReconciler(healed).reconcile()
    assert rep.quarantined_files == ()
    assert [h.node_id for h in healed.search_lexical("POSTREC77", limit=5)] == [ext.id]


def test_reconciler_inspect_and_dry_run_strictly_readonly_even_with_dirty_state_and_legacy_v1_db(
    tmp_path: Path,
) -> None:
    """Scenario 11: inspect() and reconcile(dry_run=True) use SQLite URI ?mode=ro +
    PRAGMA query_only=ON (never calling sqlite.initialize()), leaving index.db, sync_manifest,
    orphan .*.tmp, and authoritative files 100% unmodified; legacy user_version=1 raises
    SchemaVersionMismatchError with zero writes.
    """
    import sqlite3

    from synapse_core.storage.sqlite_store import SchemaVersionMismatchError
    from synapse_core.storage.sync_reconciler import SyncReconciler
    from synapse_core.storage.transactional_store import TransactionalStore
    from synapse_core.storage.vault_files import compute_sha256_file

    cfg = _make_vault_config(tmp_path / "ro_case")
    store = TransactionalStore.open(config=cfg)
    v1 = _make_node(
        title="RO Base",
        content="Base content",
        binding_scope="standalone",
        slot_key=None,
    )
    res_v1 = store.save_node(v1, idempotency_key="s11-v1")

    # Add external valid file, corrupt file, and orphan .*.tmp
    v_ext = _make_node(
        title="Preview Added",
        content="Dry run preview only DRYTOKEN99",
        binding_scope="standalone",
        slot_key=None,
        created_at="2026-12-14T14:05:00Z",
    )
    p_ext = _write_external_node(cfg.vault_root, v_ext)
    p_bad = cfg.capsules_dir / "cap_sync" / "factual" / "corrupt_ro.md"
    p_bad.write_text("broken yaml without delimiters", encoding="utf-8")
    orphan_tmp = res_v1.path.parent / ".orphan.ro.tmp"
    orphan_tmp.write_bytes(b"must-stay-untouched")

    nodes_before = store.list_node_records()
    with store.repository.sqlite.connect() as conn:
        sm_before = [dict(r) for r in conn.execute("SELECT * FROM sync_manifest ORDER BY file_relpath").fetchall()]
    journal_sha_before = compute_sha256_file(cfg.tx_journal_path)
    v1_sha_before = compute_sha256_file(res_v1.path)

    rec = SyncReconciler(store)
    rep_inspect = rec.inspect()
    rep_dry = rec.reconcile(dry_run=True)

    for rep in (rep_inspect, rep_dry):
        assert rep.dry_run is True
        assert p_ext.relative_to(cfg.vault_root).as_posix() in rep.added_files
        assert p_bad.relative_to(cfg.vault_root).as_posix() in {q.file_relpath for q in rep.quarantined_files}

    # Verify ZERO mutations across SQLite, sync_manifest, journal, orphan tmp, and authoritative files!
    assert store.list_node_records() == nodes_before
    assert store.search_lexical("DRYTOKEN99", limit=5) == []
    with store.repository.sqlite.connect() as conn:
        sm_after = [dict(r) for r in conn.execute("SELECT * FROM sync_manifest ORDER BY file_relpath").fetchall()]
    assert sm_after == sm_before
    assert compute_sha256_file(cfg.tx_journal_path) == journal_sha_before
    assert compute_sha256_file(res_v1.path) == v1_sha_before
    assert orphan_tmp.exists()

    # Legacy user_version=1 SQLite DB -> inspect() raises SchemaVersionMismatchError read-only!
    conn_v1 = sqlite3.connect(str(cfg.index_db_path))
    try:
        conn_v1.execute("PRAGMA user_version = 1")
        conn_v1.commit()
    finally:
        conn_v1.close()
    with pytest.raises(SchemaVersionMismatchError):
        rec.inspect()
    # Verify user_version remained strictly 1
    conn_chk = sqlite3.connect(f"file:{cfg.index_db_path}?mode=ro", uri=True)
    try:
        assert int(conn_chk.execute("PRAGMA user_version").fetchone()[0]) == 1
    finally:
        conn_chk.close()


def test_reconciler_single_fd_toctou_detection_retry_and_quarantine(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Scenario 15: single-FD read verifies fstat before/after + post-read lstat inode:
    - Transient mid-read external replacement retries once and indexes a 100% consistent
      (sha256, content, size, mtime_ns) snapshot;
    - Persistent concurrent modification quarantines as 'concurrent_external_modification'
      without writing mismatched hash + content into SQLite.
    """
    import synapse_core.storage.sync_reconciler as sr_mod
    from synapse_core.storage.sync_reconciler import SyncReconciler
    from synapse_core.storage.transactional_store import TransactionalStore
    from synapse_core.storage.vault_files import compute_sha256_file, serialize_node_markdown

    cfg = _make_vault_config(tmp_path)
    store = TransactionalStore.open(config=cfg)

    # Case A: transient os.replace mid-read -> retry 1 succeeds with new consistent snapshot!
    n_v1 = _make_node(
        title="TOCTOU Node",
        content="Version A content",
        binding_scope="standalone",
        slot_key=None,
    )
    p_node = _write_external_node(cfg.vault_root, n_v1)
    n_v2_content = n_v1.model_copy(update={"content": "Version B atomic replace TOCTOUB88"})

    orig_lstat_post = sr_mod._lstat_post_read
    swapped_once = False

    def _swap_once(name: str, dir_fd: int):
        nonlocal swapped_once
        if name == p_node.name and not swapped_once:
            swapped_once = True
            # Atomically replace file with a brand-new inode right before post-read lstat!
            tmp_swap = p_node.parent / ".ext_swap_temp"
            tmp_swap.write_bytes(serialize_node_markdown(n_v2_content))
            tmp_swap.replace(p_node)
        return orig_lstat_post(name, dir_fd)

    with monkeypatch.context() as mp:
        mp.setattr(sr_mod, "_lstat_post_read", _swap_once)
        rep_a = SyncReconciler(store).reconcile()

    assert swapped_once is True
    assert rep_a.quarantined_files == ()
    rec_a = store.get_node_record(n_v1.id)
    assert rec_a is not None
    assert "TOCTOUB88" in rec_a["content"]
    assert rec_a["file_sha256"] == compute_sha256_file(p_node)
    assert [h.node_id for h in store.search_lexical("TOCTOUB88", limit=5)] == [n_v1.id]

    # Case B: persistent mid-read fstat instability -> quarantined, never writes mismatched data!
    n_busy = _make_node(
        title="Busy Node",
        content="Never index torn snapshot",
        binding_scope="standalone",
        slot_key=None,
        created_at="2026-12-14T14:05:00Z",
    )
    p_busy = _write_external_node(cfg.vault_root, n_busy)

    orig_fstat_after = sr_mod._fstat_after_read

    class _FakeChangedStat:
        def __init__(self, real):
            self.st_size = real.st_size + 1
            self.st_mtime_ns = real.st_mtime_ns + 1000
            self.st_dev = real.st_dev
            self.st_ino = real.st_ino

    def _always_changed_fstat(fd: int, relpath: str):
        real = orig_fstat_after(fd, relpath)
        if relpath == p_busy.relative_to(cfg.vault_root).as_posix():
            return _FakeChangedStat(real)
        return real

    with monkeypatch.context() as mp:
        mp.setattr(sr_mod, "_fstat_after_read", _always_changed_fstat)
        rep_b = SyncReconciler(store).reconcile()

    q_b = {q.file_relpath: q for q in rep_b.quarantined_files}
    assert q_b[p_busy.relative_to(cfg.vault_root).as_posix()].reason_code == "concurrent_external_modification"
    assert store.get_node_record(n_busy.id) is None


def test_reconciler_multiprocess_concurrency_global_lock_order_no_deadlock(
    tmp_path: Path,
) -> None:
    """Scenario 12: two real OS subprocesses concurrently execute SyncReconciler.reconcile()
    and TransactionalStore.save_node() — strictly obeying VaultFileLock -> SQLite BEGIN IMMEDIATE,
    zero deadlock, exit codes (0, 0), intact authoritative SHA-256 and complete derived index.
    """
    import os
    import subprocess
    import sys

    from synapse_core.storage.transactional_store import TransactionalStore
    from synapse_core.storage.vault_files import compute_sha256_file

    project_root = Path(__file__).resolve().parents[2]
    cfg = _make_vault_config(tmp_path)
    store = TransactionalStore.open(config=cfg)
    v1 = _make_node(title="MP Base", content="Immutable MP base")
    res_v1 = store.save_node(v1, idempotency_key="s12-v1")
    v1_sha = compute_sha256_file(res_v1.path)

    # Plant 5 external valid files for the reconciler process
    ext_ids: list[str] = []
    for idx in range(5):
        n = _make_node(
            title=f"MP External {idx}",
            content=f"External batch item MPEXT{idx}",
            binding_scope="standalone",
            slot_key=None,
            created_at=f"2026-12-14T14:0{idx}:00Z",
        )
        _write_external_node(cfg.vault_root, n)
        ext_ids.append(n.id)

    writer_nodes = [
        _make_node(
            title=f"MP Writer {idx}",
            content=f"Writer batch item MPWR{idx}",
            binding_scope="standalone",
            slot_key=None,
            created_at=f"2026-12-14T14:1{idx}:00Z",
        )
        for idx in range(3)
    ]

    reconciler_script = (
        "from pathlib import Path\n"
        "from synapse_core.config import SynapseConfig\n"
        "from synapse_core.storage.sync_reconciler import SyncReconciler\n"
        "from synapse_core.storage.transactional_store import TransactionalStore\n"
        f"cfg = SynapseConfig(vault_root=Path({str(cfg.vault_root)!r}), code_root=Path({str(cfg.code_root)!r}))\n"
        "store = TransactionalStore.open(config=cfg, lock_timeout_sec=10.0)\n"
        "for _ in range(2):\n"
        "    rep = SyncReconciler(store).reconcile()\n"
        "    assert rep.quarantined_files == (), f'Unexpected quarantine: {rep.quarantined_files}'\n"
        "print('RECONCILE_OK')\n"
    )
    writer_script = (
        "from pathlib import Path\n"
        "from synapse_core.config import SynapseConfig\n"
        "from synapse_core.kernel.models import MemoryNode\n"
        "from synapse_core.storage.transactional_store import TransactionalStore\n"
        f"cfg = SynapseConfig(vault_root=Path({str(cfg.vault_root)!r}), code_root=Path({str(cfg.code_root)!r}))\n"
        "store = TransactionalStore.open(config=cfg, lock_timeout_sec=10.0)\n"
        f"payloads = {[n.model_dump_json() for n in writer_nodes]!r}\n"
        "for i, p in enumerate(payloads):\n"
        "    store.save_node(MemoryNode.model_validate_json(p), idempotency_key=f'mp-w-{i}')\n"
        "print('WRITER_OK')\n"
    )
    env = dict(os.environ)
    env["PYTHONPATH"] = str(project_root)

    pa = subprocess.Popen(
        [sys.executable, "-c", reconciler_script],
        cwd=str(project_root),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    pb = subprocess.Popen(
        [sys.executable, "-c", writer_script],
        cwd=str(project_root),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    out_a, err_a = pa.communicate(timeout=20.0)
    out_b, err_b = pb.communicate(timeout=20.0)
    assert pa.returncode == 0, f"Reconciler failed rc={pa.returncode}: {err_a}"
    assert pb.returncode == 0, f"Writer failed rc={pb.returncode}: {err_b}"
    assert "RECONCILE_OK" in out_a and "WRITER_OK" in out_b

    assert compute_sha256_file(res_v1.path) == v1_sha
    final_store = TransactionalStore.open(config=cfg)
    for nid in [v1.id, *ext_ids, *(n.id for n in writer_nodes)]:
        assert final_store.get_node_record(nid) is not None


# ---------------------------------------------------------------------------
# Round-2 Autonomous Adversarial Self-Audit Tests
# ---------------------------------------------------------------------------


def test_round2_adversarial_active_addition_cannot_hijack_approved_candidate_slot_and_corrupt_events_preserve_promoted_nodes(
    tmp_path: Path,
) -> None:
    """Adversarial Attacks A & B:
    - Attack A: existing candidate C1 was promoted to active (ever_activated=1) via APPROVE;
      dropping a new initial_status='active' file in the same slot MUST be quarantined as
      'slot_conflict' without hijacking C1 or crashing trg_prevent_ever_activated_downgrade!
    - Attack B: existing Core Self candidate CS1 was promoted to (active, verified, ever_activated=1);
      when audit/state_events.jsonl is externally corrupted in the same batch as a content edit
      on CS1 + a new valid standalone node, CS1 MUST keep (active, verified, ever_activated=1)
      with updated body/FTS and the new valid node MUST sync cleanly without crashing!
    """
    from synapse_core.storage.sync_reconciler import SyncReconciler
    from synapse_core.storage.transactional_store import TransactionalStore
    from synapse_core.storage.vault_files import serialize_node_markdown

    cfg = _make_vault_config(tmp_path)
    store = TransactionalStore.open(config=cfg)

    # Seed approved candidate C1 owning slot (cap_sync, client:hijack, incoterms)
    c1 = _make_node(
        entity_ref="client:hijack",
        slot_key="incoterms",
        title="Approved C1",
        content="Legitimately approved slot owner",
        initial_status="candidate",
    )
    store.save_node(c1, idempotency_key="r2-c1")
    store.approve_node(c1.id, actor="human:owner", reason="approve c1", idempotency_key="r2-app-c1")

    # Seed promoted Core Self candidate CS1 -> (active, verified, ever_activated=1)
    cs1 = _make_node(
        capsule_id="core_self",
        scope="core_self",
        entity_ref=None,
        zone="preference",
        binding_scope="standalone",
        slot_key=None,
        title="Core Self Promoted",
        content="Original CS1 body",
        initial_status="candidate",
        trust_tier="observed",
    )
    res_cs1 = store.save_node(cs1, idempotency_key="r2-cs1")
    store.approve_node(cs1.id, actor="human:owner", reason="promote cs1", idempotency_key="r2-app-cs1")

    # Attack A: drop a new initial_status='active' file trying to hijack C1's active slot!
    n_hijack = _make_node(
        entity_ref="client:hijack",
        slot_key="incoterms",
        title="Slot Hijacker",
        content="Attempt to steal approved candidate slot",
        initial_status="active",
        supersedes=None,
        created_at="2026-12-14T14:20:00Z",
    )
    p_hijack = _write_external_node(cfg.vault_root, n_hijack)

    rep_a = SyncReconciler(store).reconcile()
    q_a = {q.file_relpath: q for q in rep_a.quarantined_files}
    assert q_a[p_hijack.relative_to(cfg.vault_root).as_posix()].reason_code == "slot_conflict"
    assert store.get_node_record(n_hijack.id) is None
    assert store.get_node_record(c1.id)["effective_status"] == "active"  # type: ignore[index]
    assert store.get_node_record(c1.id)["ever_activated"] == 1  # type: ignore[index]
    p_hijack.unlink()

    # Attack B (Q1-Strict): corrupt state_events.jsonl + edit CS1 body + add standalone node in same batch!
    # Under Q1-Strict, CS1's verified content edit succeeds (preserving active/verified/ever_activated=1),
    # while ALL newly added .md nodes (including candidate) are quarantined as state_events_untrusted
    # until audit/state_events.jsonl is repaired!
    orig_events_bytes = cfg.state_events_path.read_bytes()
    cfg.state_events_path.write_bytes(b'{"corrupt": [broken\n')
    cs1_edited = cs1.model_copy(update={"content": "Updated CS1 body token CS1EDITED77"})
    res_cs1.path.write_bytes(serialize_node_markdown(cs1_edited))

    n_valid = _make_node(
        title="Valid Alongside Corrupt Events",
        content="Standalone token VALIDCORR88",
        binding_scope="standalone",
        slot_key=None,
        initial_status="candidate",
        created_at="2026-12-14T14:25:00Z",
    )
    p_valid = _write_external_node(cfg.vault_root, n_valid)

    rep_b = SyncReconciler(store).reconcile()
    q_b = {q.file_relpath: q for q in rep_b.quarantined_files}
    assert q_b["audit/state_events.jsonl"].reason_code == "corrupt_jsonl"
    assert q_b[p_valid.relative_to(cfg.vault_root).as_posix()].reason_code == "state_events_untrusted"
    assert res_cs1.relpath in rep_b.modified_files
    assert store.get_node_record(n_valid.id) is None

    cs1_rec = store.get_node_record(cs1.id)
    assert cs1_rec is not None
    assert cs1_rec["effective_status"] == "active"
    assert cs1_rec["ever_activated"] == 1
    assert cs1_rec["trust_tier"] == "verified"
    assert [h.node_id for h in store.search_lexical("CS1EDITED77", limit=5)] == [cs1.id]
    assert store.get_node_record(c1.id)["effective_status"] == "active"  # type: ignore[index]

    # Repair state_events.jsonl back to exact original bytes -> n_valid syncs cleanly!
    cfg.state_events_path.write_bytes(orig_events_bytes)
    rep_b2 = SyncReconciler(store).reconcile()
    assert rep_b2.quarantined_files == ()
    assert p_valid.relative_to(cfg.vault_root).as_posix() in rep_b2.added_files
    assert store.get_node_record(n_valid.id)["effective_status"] == "candidate"  # type: ignore[index]


def test_round2_adversarial_dotted_symlink_dir_and_tampered_sqlite_missing_row_single_fd_recovery(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Adversarial Attacks C & D:
    - Attack C: symlink directory with a dot in its name (e.g. 'dir.v1') inside capsules/ MUST
      still be reported as symlink_rejected (never silently skipped);
    - Attack D: if a memory_nodes row was externally deleted from SQLite while sync_manifest
      still holds its matching sha256, SyncReconciler MUST heal the row cleanly via single-FD
      dir_fd read (without falling back to path-based Path.read_bytes()).
    """
    from synapse_core.storage.sync_reconciler import SyncReconciler
    from synapse_core.storage.transactional_store import TransactionalStore

    cfg = _make_vault_config(tmp_path / "r2_cd")
    store = TransactionalStore.open(config=cfg)

    v1 = _make_node(
        title="Self Healing Node",
        content="Token SELFHEAL42 must come back",
        binding_scope="standalone",
        slot_key=None,
    )
    store.save_node(v1, idempotency_key="r2-v1")
    # Populate sync_manifest with v1's exact sha256 first!
    SyncReconciler(store).reconcile()

    # Attack C: symlink directory containing a dot in its name!
    outside = tmp_path / "outside_dotted"
    outside.mkdir()
    dotted_sym = cfg.capsules_dir / "cap_sync" / "dir.v1"
    dotted_sym.symlink_to(outside, target_is_directory=True)

    # Attack D: externally delete v1 from memory_nodes & memory_fts while leaving sync_manifest intact!
    with store.repository.sqlite.connect() as conn:
        conn.execute("DELETE FROM memory_nodes WHERE id = ?", (v1.id,))
        conn.execute("DELETE FROM memory_fts WHERE node_id = ?", (v1.id,))
        conn.commit()
    assert store.get_node_record(v1.id) is None

    def _forbid_path_read_bytes(self: Path) -> bytes:
        raise AssertionError(f"SyncReconciler must not fall back to Path.read_bytes({self})")

    monkeypatch.setattr(Path, "read_bytes", _forbid_path_read_bytes)

    rep = SyncReconciler(store).reconcile()
    q_by_path = {q.file_relpath: q for q in rep.quarantined_files}
    assert q_by_path["capsules/cap_sync/dir.v1"].reason_code == "symlink_rejected"
    assert store.get_node_record(v1.id) is not None
    assert [h.node_id for h in store.search_lexical("SELFHEAL42", limit=5)] == [v1.id]


# ---------------------------------------------------------------------------
# Task 2.3 Closeout TDD Counterexample Tests (SYNAPSE-HO-20261214-T2.3-CLOSEOUT-START-01)
# ---------------------------------------------------------------------------


def _canonical_db_snapshot(db_path: Path) -> dict[str, Any]:
    """Extract canonical derived projection state for three-way consistency assertions."""
    import sqlite3

    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    try:
        nodes = [
            {
                "id": r["id"],
                "scope": r["scope"],
                "capsule_id": r["capsule_id"],
                "zone": r["zone"],
                "title": r["title"],
                "content": r["content"],
                "initial_status": r["initial_status"],
                "effective_status": r["effective_status"],
                "ever_activated": r["ever_activated"],
                "supersedes": r["supersedes"],
                "superseded_by": r["superseded_by"],
                "reverted_from": r["reverted_from"],
                "trust_tier": r["trust_tier"],
                "ltp_count": r["ltp_count"],
                "last_accessed_at": r["last_accessed_at"],
                "file_relpath": r["file_relpath"],
                "file_sha256": r["file_sha256"],
            }
            for r in conn.execute("SELECT * FROM memory_nodes ORDER BY id").fetchall()
        ]
        edges = [
            (r["source_id"], r["target_id"], r["edge_type"], round(float(r["weight"]), 6), r["derived"])
            for r in conn.execute(
                "SELECT source_id, target_id, edge_type, weight, derived "
                "FROM memory_edges ORDER BY source_id, target_id, edge_type"
            ).fetchall()
        ]
        capsules = [
            (r["capsule_id"], r["rigor_profile"], r["capsule_status"], r["frozen_at"])
            for r in conn.execute(
                "SELECT capsule_id, rigor_profile, capsule_status, frozen_at "
                "FROM capsules ORDER BY capsule_id"
            ).fetchall()
        ]
        pm_row = conn.execute(
            "SELECT last_processed_event_id, last_processed_event_hash, "
            "last_applied_event_id, last_applied_event_hash "
            "FROM projection_meta WHERE singleton_id = 1"
        ).fetchone()
        pm = dict(pm_row) if pm_row is not None else None
        return {"nodes": nodes, "edges": edges, "capsules": capsules, "projection_meta": pm}
    finally:
        conn.close()


def test_closeout_q1_strict_corrupt_state_events_exact_byte_restore_phase_b_conflict_and_core_self_zone(
    tmp_path: Path,
) -> None:
    """Closeout Q1-Strict (D-01, D-02, Phase B conflicting_duplicate_event_id, core_self zone lock):
    1) D-01: While state_events.jsonl is corrupt, dropping active N2 superseding a conflict_quarantined
       node MUST be quarantined (state_events_untrusted), NEVER writing ever_activated=1 or mutating
       c_a.superseded_by; after repairing state_events.jsonl, reconcile() recovers cleanly without
       hitting trg_prevent_ever_activated_downgrade.
    2) D-02: If state_events.jsonl (hash H_good) already contained APPROVE(c_later) before c_later.md
       arrived, then state_events.jsonl is corrupted while c_later.md is added, restoring the EXACT
       original H_good bytes MUST still replay H_good, activate c_later, and update projection_meta
       to match rebuild_index() 100%.
    3) Phase B precheck: conflicting_duplicate_event_id in state_events.jsonl MUST flip
       state_events_valid=False BEFORE Phase E (additions) and Phase F (deletions).
    4) core_self/<zone>/<id>.md path zone mismatch and in-place zone edit MUST be rejected.
    """
    from synapse_core.doctor.rebuilder import rebuild_index
    from synapse_core.kernel.models import CapsuleMetadata, FeedbackEvent, FeedbackType, RigorProfile
    from synapse_core.storage.sync_reconciler import SyncReconciler
    from synapse_core.storage.transactional_store import TransactionalStore
    from synapse_core.storage.vault_files import serialize_capsule_yaml, serialize_node_markdown

    # --- Subcase 1: D-01 + capsule.yaml & feedback.jsonl allowed during corruption ---
    cfg1 = _make_vault_config(tmp_path / "q1_d01")
    st1 = TransactionalStore.open(config=cfg1)
    v1 = _make_node(title="V1", content="Base V1", initial_status="active")
    st1.save_node(v1, idempotency_key="q1-v1")
    c_a = _make_node(
        title="CA",
        content="Branch A",
        initial_status="candidate",
        supersedes=v1.id,
        created_at="2026-12-14T15:01:00Z",
    )
    c_b = _make_node(
        title="CB",
        content="Branch B",
        initial_status="candidate",
        supersedes=v1.id,
        created_at="2026-12-14T15:02:00Z",
    )
    st1.save_node(c_a, idempotency_key="q1-ca")
    st1.save_node(c_b, idempotency_key="q1-cb")
    ev_a = StateEvent(
        event_id=generate_ulid(),
        event_type=StateEventType.APPROVE,
        target_node_id=c_a.id,
        expected_predecessor_id=v1.id,
        actor="human:a",
        reason="fork a",
        prev_event_hash=None,
        created_at="2026-12-14T15:03:00Z",
    )
    ev_b = StateEvent(
        event_id=generate_ulid(),
        event_type=StateEventType.APPROVE,
        target_node_id=c_b.id,
        expected_predecessor_id=v1.id,
        actor="human:b",
        reason="fork b",
        prev_event_hash=None,
        created_at="2026-12-14T15:03:01Z",
    )
    cfg1.audit_dir.mkdir(parents=True, exist_ok=True)
    good_fork_bytes = (ev_a.model_dump_json() + "\n" + ev_b.model_dump_json() + "\n").encode("utf-8")
    cfg1.state_events_path.write_bytes(good_fork_bytes)
    SyncReconciler(st1).reconcile()
    assert st1.get_node_record(c_a.id)["effective_status"] == "conflict_quarantined"  # type: ignore[index]

    # Corrupt state_events.jsonl + drop N2 superseding quarantined c_a + update capsule.yaml & feedback.jsonl
    cfg1.state_events_path.write_bytes(b"{broken_json\n")
    n2 = _make_node(
        title="N2",
        content="Attempt to supersede quarantined c_a during corruption",
        initial_status="active",
        supersedes=c_a.id,
        binding_scope="standalone",
        slot_key=None,
        created_at="2026-12-14T15:04:00Z",
    )
    p_n2 = _write_external_node(cfg1.vault_root, n2)
    cap_updated = CapsuleMetadata(
        capsule_id="cap_sync",
        schema_version="2.1.2",
        rigor_profile=RigorProfile.STRICT,
        created_at="2026-12-14T14:00:00Z",
    )
    (cfg1.capsules_dir / "cap_sync" / "capsule.yaml").write_bytes(serialize_capsule_yaml(cap_updated))
    fb = FeedbackEvent(
        event_id=generate_ulid(),
        target_node_id=v1.id,
        feedback_type=FeedbackType.ACCESS,
        actor="agent:r",
        created_at="2026-12-14T15:04:30Z",
    )
    cfg1.feedback_log_path.write_bytes((fb.model_dump_json() + "\n").encode("utf-8"))

    rep_corrupt = SyncReconciler(st1).reconcile()
    q_c = {q.file_relpath: q for q in rep_corrupt.quarantined_files}
    assert q_c["audit/state_events.jsonl"].reason_code == "corrupt_jsonl"
    assert q_c[p_n2.relative_to(cfg1.vault_root).as_posix()].reason_code == "state_events_untrusted"
    assert st1.get_node_record(n2.id) is None
    assert st1.get_node_record(c_a.id)["superseded_by"] is None  # type: ignore[index]
    # Verified capsule.yaml and feedback.jsonl updates still succeeded during corruption!
    assert st1.repository.sqlite.get_capsule("cap_sync")["rigor_profile"] == "strict"  # type: ignore[index]
    assert st1.get_node_record(v1.id)["ltp_count"] == 1  # type: ignore[index]

    # Repair state_events.jsonl -> reconcile() MUST succeed (no trigger crash!) and quarantine N2 cleanly
    cfg1.state_events_path.write_bytes(good_fork_bytes)
    rep_repaired = SyncReconciler(st1).reconcile()
    assert st1.get_node_record(n2.id) is None
    assert st1.get_node_record(c_a.id)["effective_status"] == "conflict_quarantined"  # type: ignore[index]
    assert p_n2.relative_to(cfg1.vault_root).as_posix() in {q.file_relpath for q in rep_repaired.quarantined_files}

    # --- Subcase 2: D-02 exact prior-byte H_good restore replays & matches rebuild_index() ---
    cfg2 = _make_vault_config(tmp_path / "q1_d02")
    st2 = TransactionalStore.open(config=cfg2)
    c_later = _make_node(
        title="Later Candidate",
        content="Arrives during corruption LATEROK99",
        initial_status="candidate",
        binding_scope="standalone",
        slot_key=None,
    )
    ev_later = StateEvent(
        event_id=generate_ulid(),
        event_type=StateEventType.APPROVE,
        target_node_id=c_later.id,
        actor="human:owner",
        reason="pre-existing approve",
        prev_event_hash=None,
        created_at="2026-12-14T15:03:00Z",
    )
    cfg2.audit_dir.mkdir(parents=True, exist_ok=True)
    h_good_bytes = (ev_later.model_dump_json() + "\n").encode("utf-8")
    cfg2.state_events_path.write_bytes(h_good_bytes)
    SyncReconciler(st2).reconcile()  # Records H_good in sync_manifest

    # Corrupt log + add c_later.md -> Q1-Strict defers c_later
    cfg2.state_events_path.write_bytes(b"{bad\n")
    p_later = _write_external_node(cfg2.vault_root, c_later)
    rep_d02_bad = SyncReconciler(st2).reconcile()
    assert st2.get_node_record(c_later.id) is None
    assert p_later.relative_to(cfg2.vault_root).as_posix() in {q.file_relpath for q in rep_d02_bad.quarantined_files}

    # Restore EXACT original H_good bytes -> c_later enters and gets activated, matching rebuild_index()!
    cfg2.state_events_path.write_bytes(h_good_bytes)
    rep_d02_ok = SyncReconciler(st2).reconcile()
    assert rep_d02_ok.quarantined_files == ()
    assert rep_d02_ok.version_recomputed is True
    assert st2.get_node_record(c_later.id)["effective_status"] == "active"  # type: ignore[index]
    assert st2.get_node_record(c_later.id)["ever_activated"] == 1  # type: ignore[index]
    assert st2.get_projection_meta()["last_applied_event_id"] == ev_later.event_id

    snap_reconciled = _canonical_db_snapshot(cfg2.index_db_path)
    rebuild_index(cfg2)
    snap_rebuilt = _canonical_db_snapshot(cfg2.index_db_path)
    assert snap_reconciled == snap_rebuilt

    # --- Subcase 3: Phase B conflicting_duplicate_event_id precheck blocks additions AND deletions ---
    cfg3 = _make_vault_config(tmp_path / "q1_phase_b")
    st3 = TransactionalStore.open(config=cfg3)
    d_cand = _make_node(
        title="Existing Draft",
        content="Must not be deleted when state_events has conflicting duplicate event_id",
        initial_status="candidate",
        binding_scope="standalone",
        slot_key=None,
    )
    res_d = st3.save_node(d_cand, idempotency_key="pb-d")
    SyncReconciler(st3).reconcile()

    dup_eid = generate_ulid()
    e_dup1 = StateEvent(
        event_id=dup_eid,
        event_type=StateEventType.APPROVE,
        target_node_id=d_cand.id,
        actor="human:a",
        reason="v1",
        created_at="2026-12-14T15:10:00Z",
    )
    e_dup2 = StateEvent(
        event_id=dup_eid,
        event_type=StateEventType.REJECT,
        target_node_id=d_cand.id,
        actor="human:b",
        reason="conflicting payload",
        created_at="2026-12-14T15:10:01Z",
    )
    cfg3.audit_dir.mkdir(parents=True, exist_ok=True)
    cfg3.state_events_path.write_bytes(
        (e_dup1.model_dump_json() + "\n" + e_dup2.model_dump_json() + "\n").encode("utf-8")
    )
    # Simultaneously delete d_cand.md and drop a new candidate n_pb.md!
    res_d.path.unlink()
    n_pb = _make_node(
        title="New During DupConflict",
        content="Blocked in Phase E because Phase B flagged conflict",
        initial_status="candidate",
        binding_scope="standalone",
        slot_key=None,
        created_at="2026-12-14T15:11:00Z",
    )
    p_pb = _write_external_node(cfg3.vault_root, n_pb)
    rep_pb = SyncReconciler(st3).reconcile()
    q_pb = {q.file_relpath: q for q in rep_pb.quarantined_files}
    assert q_pb["audit/state_events.jsonl"].reason_code == "conflicting_duplicate_event_id"
    assert q_pb[p_pb.relative_to(cfg3.vault_root).as_posix()].reason_code == "state_events_untrusted"
    assert q_pb[res_d.relpath].reason_code == "state_events_untrusted"
    assert st3.get_node_record(d_cand.id) is not None  # Protected from deletion!
    assert st3.get_node_record(n_pb.id) is None  # Blocked from addition!

    # --- Subcase 4: core_self/<zone>/<id>.md path zone match & immutable zone lock ---
    cfg4 = _make_vault_config(tmp_path / "q1_cs_zone")
    st4 = TransactionalStore.open(config=cfg4)
    cs_n = _make_node(
        capsule_id="core_self",
        scope="core_self",
        entity_ref=None,
        zone="preference",
        binding_scope="standalone",
        slot_key=None,
        title="Core Pref",
        content="Always check evidence",
        initial_status="candidate",
        trust_tier="observed",
    )
    res_cs = st4.save_node(cs_n, idempotency_key="cs-z1")
    SyncReconciler(st4).reconcile()

    # Mutate zone in-place inside core_self/preference/<id>.md to factual -> rejected!
    cs_bad_zone = cs_n.model_copy(update={"zone": "factual"})
    res_cs.path.write_bytes(serialize_node_markdown(cs_bad_zone))
    # Also drop a brand-new core_self node into mismatched directory core_self/factual/ declaring zone=preference!
    cs_misplaced = _make_node(
        capsule_id="core_self",
        scope="core_self",
        entity_ref=None,
        zone="preference",
        binding_scope="standalone",
        slot_key=None,
        title="Misplaced Core",
        content="Wrong folder",
        initial_status="candidate",
        trust_tier="observed",
    )
    p_mis = cfg4.core_self_dir / "factual" / f"{cs_misplaced.id}.md"
    p_mis.parent.mkdir(parents=True, exist_ok=True)
    p_mis.write_bytes(serialize_node_markdown(cs_misplaced))

    rep_cs = SyncReconciler(st4).reconcile()
    q_cs = {q.file_relpath: q for q in rep_cs.quarantined_files}
    assert q_cs[res_cs.relpath].reason_code == "path_metadata_mismatch"
    assert q_cs[p_mis.relative_to(cfg4.vault_root).as_posix()].reason_code == "path_metadata_mismatch"
    assert st4.get_node_record(cs_n.id)["zone"] == "preference"  # type: ignore[index]
    assert st4.get_node_record(cs_misplaced.id) is None


def test_closeout_d03_transactional_store_rejects_mismatched_predecessor_before_authoritative_write(
    tmp_path: Path,
) -> None:
    """Closeout D-03: TransactionalStore.append_state_event() shares repository's pure validator
    and rejects mismatched expected_predecessor_id for BOTH APPROVE and RESOLVE_CONFLICT BEFORE
    writing any line to authoritative audit/state_events.jsonl; online, reconciler, and rebuild
    projections remain 100% identical.
    """
    from synapse_core.doctor.rebuilder import rebuild_index
    from synapse_core.storage.repository import VersionConflictError
    from synapse_core.storage.sync_reconciler import SyncReconciler
    from synapse_core.storage.transactional_store import TransactionalStore
    from synapse_core.storage.vault_files import compute_sha256_file

    cfg = _make_vault_config(tmp_path)
    store = TransactionalStore.open(config=cfg)

    unrelated = _make_node(
        title="Unrelated Active",
        content="Must never be demoted by mismatched APPROVE",
        binding_scope="standalone",
        slot_key=None,
        initial_status="active",
    )
    store.save_node(unrelated, idempotency_key="d03-unrel")

    cand = _make_node(
        title="Standalone Cand",
        content="Supersedes is None",
        binding_scope="standalone",
        slot_key=None,
        initial_status="candidate",
        supersedes=None,
    )
    store.save_node(cand, idempotency_key="d03-cand")

    # 1) Mismatched APPROVE (expected_predecessor_id != cand.supersedes) -> rejected BEFORE file write!
    bad_approve = StateEvent(
        event_id=generate_ulid(),
        event_type=StateEventType.APPROVE,
        target_node_id=cand.id,
        expected_predecessor_id=unrelated.id,
        actor="human:owner",
        reason="mismatched pred",
        created_at="2026-12-14T15:20:00Z",
    )
    with pytest.raises(VersionConflictError, match="expected_predecessor_id"):
        store.append_state_event(bad_approve, idempotency_key="d03-bad-app")

    assert not cfg.state_events_path.exists()
    assert store.get_node_record(unrelated.id)["effective_status"] == "active"  # type: ignore[index]
    assert store.get_node_record(cand.id)["effective_status"] == "candidate"  # type: ignore[index]
    assert store.get_node_record(cand.id)["ever_activated"] == 0  # type: ignore[index]

    # 2) Mismatched RESOLVE_CONFLICT -> also rejected BEFORE appending to audit/state_events.jsonl!
    v1 = _make_node(title="Fork Base", content="V1", initial_status="active")
    store.save_node(v1, idempotency_key="d03-v1")
    fa = _make_node(title="FA", content="FA", initial_status="candidate", supersedes=v1.id, created_at="2026-12-14T15:21:00Z")
    fb = _make_node(title="FB", content="FB", initial_status="candidate", supersedes=v1.id, created_at="2026-12-14T15:22:00Z")
    store.save_node(fa, idempotency_key="d03-fa")
    store.save_node(fb, idempotency_key="d03-fb")
    ea = StateEvent(
        event_id=generate_ulid(),
        event_type=StateEventType.APPROVE,
        target_node_id=fa.id,
        expected_predecessor_id=v1.id,
        actor="human:a",
        reason="a",
        prev_event_hash=None,
        created_at="2026-12-14T15:23:00Z",
    )
    eb = StateEvent(
        event_id=generate_ulid(),
        event_type=StateEventType.APPROVE,
        target_node_id=fb.id,
        expected_predecessor_id=v1.id,
        actor="human:b",
        reason="b",
        prev_event_hash=None,
        created_at="2026-12-14T15:23:01Z",
    )
    cfg.audit_dir.mkdir(parents=True, exist_ok=True)
    cfg.state_events_path.write_bytes((ea.model_dump_json() + "\n" + eb.model_dump_json() + "\n").encode("utf-8"))
    SyncReconciler(store).reconcile()
    events_sha_before = compute_sha256_file(cfg.state_events_path)

    bad_resolve = StateEvent(
        event_id=generate_ulid(),
        event_type=StateEventType.RESOLVE_CONFLICT,
        target_node_id=fa.id,
        expected_predecessor_id=unrelated.id,  # Wrong! fa.supersedes == v1.id
        resolved_conflict_event_ids=(ea.event_id, eb.event_id),
        actor="human:owner",
        reason="bad pred resolve",
        created_at="2026-12-14T15:24:00Z",
    )
    with pytest.raises(VersionConflictError, match="expected_predecessor_id"):
        store.append_state_event(bad_resolve, idempotency_key="d03-bad-res")

    # Authoritative state_events.jsonl byte-for-byte untouched!
    assert compute_sha256_file(cfg.state_events_path) == events_sha_before

    # Three-way consistency: online/reconciler == rebuild_index!
    snap_before_rebuild = _canonical_db_snapshot(cfg.index_db_path)
    rebuild_index(cfg)
    snap_after_rebuild = _canonical_db_snapshot(cfg.index_db_path)
    assert snap_before_rebuild == snap_after_rebuild


def test_closeout_d04_d05_multinode_reference_closure_cascade_delete_and_sqlite_rollback(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Closeout D-04 & D-05 + Derived Cascade + Mid-Write Rollback:
    1) D-04: Multi-hop disappearance chain C(ever_activated=1) -> B(candidate, supersedes=A) -> A(candidate)
       plus C's outgoing relation edge to A: deleting A.md, B.md, C.md together MUST protect ALL THREE
       via fixed-point reference closure, leaving zero dangling supersedes and preserving all edges!
    2) Safe delete of a truly unreferenced ever_activated=0 candidate D with BOTH outgoing memory_edges
       and an embedding_jobs row MUST atomically remove memory_nodes, memory_fts, memory_edges,
       embedding_jobs, and sync_manifest!
    3) D-05: Deleting a rejected candidate while state_events.jsonl is corrupt MUST be blocked (Q1-Strict).
    4) Exception mid-Phase H MUST roll back the entire SQLite transaction with zero partial deletes.
    """
    import sqlite3

    from synapse_core.storage.sync_reconciler import SyncReconciler
    from synapse_core.storage.transactional_store import TransactionalStore

    cfg = _make_vault_config(tmp_path)
    store = TransactionalStore.open(config=cfg)

    node_a = _make_node(title="Chain A", content="Cand root A", initial_status="candidate", binding_scope="standalone", slot_key=None)
    res_a = store.save_node(node_a, idempotency_key="d04-a")
    node_r = _make_node(title="Rel Target R", content="Cand relation target R", initial_status="candidate", binding_scope="standalone", slot_key=None, created_at="2026-12-14T15:00:30Z")
    res_r = store.save_node(node_r, idempotency_key="d04-r")
    node_b = _make_node(
        title="Chain B",
        content="Cand mid B",
        initial_status="candidate",
        binding_scope="standalone",
        slot_key=None,
        supersedes=node_a.id,
        created_at="2026-12-14T15:01:00Z",
    )
    res_b = store.save_node(node_b, idempotency_key="d04-b")
    node_c = _make_node(
        title="Chain C",
        content="Active head C",
        initial_status="active",
        binding_scope="standalone",
        slot_key=None,
        supersedes=node_b.id,
        relations=[{"type": "DERIVED_FROM", "target_id": node_r.id, "weight": 0.9}],
        created_at="2026-12-14T15:02:00Z",
    )
    res_c = store.save_node(node_c, idempotency_key="d04-c")

    # Truly disposable candidate D with outgoing edge + embedding_jobs row
    node_d = _make_node(
        title="Disposable D",
        content="Disposable token DISPD88",
        initial_status="candidate",
        binding_scope="standalone",
        slot_key=None,
        relations=[{"type": "BELONGS_TO", "target_id": node_c.id, "weight": 0.8}],
        created_at="2026-12-14T15:03:00Z",
    )
    res_d = store.save_node(node_d, idempotency_key="d04-d")
    with store.repository.sqlite.connect() as conn:
        conn.execute(
            "INSERT INTO embedding_jobs (job_id, node_id, model_gen_id, status, attempts, created_at, updated_at) "
            "VALUES ('job-disp-d', ?, 'bge-m3-v1', 'pending', 0, '2026-12-14T15:03:00Z', '2026-12-14T15:03:00Z')",
            (node_d.id,),
        )
        conn.commit()

    # Rejected candidate E for D-05
    node_e = _make_node(title="Rejected E", content="Will be rejected", initial_status="candidate", binding_scope="standalone", slot_key=None, created_at="2026-12-14T15:04:00Z")
    res_e = store.save_node(node_e, idempotency_key="d04-e")
    store.reject_node(node_e.id, actor="human:owner", reason="no", idempotency_key="d04-rej-e")

    SyncReconciler(store).reconcile()

    # Delete A, R, B, C, AND D simultaneously!
    res_a.path.unlink()
    res_r.path.unlink()
    res_b.path.unlink()
    res_c.path.unlink()
    res_d.path.unlink()

    rep = SyncReconciler(store).reconcile()
    q_by_path = {q.file_relpath: q for q in rep.quarantined_files}
    assert q_by_path[res_c.relpath].reason_code == "missing_activated_node"
    assert q_by_path[res_b.relpath].reason_code == "missing_referenced_node_version_chain"
    assert q_by_path[res_a.relpath].reason_code == "missing_referenced_node_version_chain"
    assert q_by_path[res_r.relpath].reason_code == "missing_referenced_node_incoming_relation"
    assert rep.deleted_files == (res_d.relpath,)

    # A, R, B, C and C's outgoing edge to R all preserved!
    assert store.get_node_record(node_a.id) is not None
    assert store.get_node_record(node_r.id) is not None
    assert store.get_node_record(node_b.id) is not None
    assert store.get_node_record(node_c.id) is not None
    with store.repository.sqlite.connect() as conn:
        c_edges = conn.execute("SELECT target_id FROM memory_edges WHERE source_id = ? AND derived = 0", (node_c.id,)).fetchall()
        assert [r["target_id"] for r in c_edges] == [node_r.id]
        # D completely cleaned across ALL derived tables!
        assert conn.execute("SELECT COUNT(*) FROM memory_nodes WHERE id = ?", (node_d.id,)).fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM memory_fts WHERE node_id = ?", (node_d.id,)).fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM memory_edges WHERE source_id = ? OR target_id = ?", (node_d.id, node_d.id)).fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM embedding_jobs WHERE node_id = ?", (node_d.id,)).fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM sync_manifest WHERE file_relpath = ?", (res_d.relpath,)).fetchone()[0] == 0

    # D-05: corrupt state_events.jsonl AND delete rejected E -> E MUST NOT be deleted!
    orig_ev = cfg.state_events_path.read_bytes()
    cfg.state_events_path.write_bytes(b"{corrupt\n")
    res_e.path.unlink()
    rep_d05 = SyncReconciler(store).reconcile()
    q_d05 = {q.file_relpath: q for q in rep_d05.quarantined_files}
    assert q_d05[res_e.relpath].reason_code == "state_events_untrusted"
    assert store.get_node_record(node_e.id) is not None
    cfg.state_events_path.write_bytes(orig_ev)

    # Mid-Phase H SQLite failure rollback test: save F & G, reconcile baseline, then delete F.md + edit G.md
    # in the SAME batch and inject OperationalError mid-Phase H AFTER DELETE FROM memory_nodes!
    node_f = _make_node(title="Rollback F", content="Token ROLLBACKF55", initial_status="candidate", binding_scope="standalone", slot_key=None, created_at="2026-12-14T15:05:00Z")
    res_f = store.save_node(node_f, idempotency_key="d04-f")
    with store.repository.sqlite.connect() as conn:
        conn.execute(
            "INSERT INTO embedding_jobs (job_id, node_id, model_gen_id, status, attempts, created_at, updated_at) "
            "VALUES ('job-rb-f', ?, 'bge-m3-v1', 'pending', 0, '2026-12-14T15:05:00Z', '2026-12-14T15:05:00Z')",
            (node_f.id,),
        )
        conn.commit()
    node_g = _make_node(title="Trigger G", content="Body G1", initial_status="candidate", binding_scope="standalone", slot_key=None, created_at="2026-12-14T15:06:00Z")
    res_g = store.save_node(node_g, idempotency_key="d04-g")
    SyncReconciler(store).reconcile()

    import synapse_core.storage.sync_reconciler as sr_mod
    from synapse_core.storage.vault_files import serialize_node_markdown

    orig_upsert_sm = sr_mod._upsert_sync_manifest_row
    res_f.path.unlink()
    res_g.path.write_bytes(serialize_node_markdown(node_g.model_copy(update={"content": "Body G2"})))

    def _boom(*args: Any, **kwargs: Any) -> None:
        raise sqlite3.OperationalError("injected mid-Phase-H disk I/O failure")

    monkeypatch.setattr(sr_mod, "_upsert_sync_manifest_row", _boom)
    with pytest.raises(sqlite3.OperationalError, match="injected mid-Phase-H"):
        SyncReconciler(store).reconcile()
    monkeypatch.setattr(sr_mod, "_upsert_sync_manifest_row", orig_upsert_sm)

    # Full atomic rollback: node_f (and its FTS/embedding_job/manifest) AND node_g old body all intact!
    assert store.get_node_record(node_f.id) is not None
    assert [h.node_id for h in store.search_lexical("ROLLBACKF55", limit=5)] == [node_f.id]
    with store.repository.sqlite.connect() as conn:
        assert conn.execute("SELECT COUNT(*) FROM embedding_jobs WHERE node_id = ?", (node_f.id,)).fetchone()[0] == 1
        assert conn.execute("SELECT COUNT(*) FROM sync_manifest WHERE file_relpath = ?", (res_f.relpath,)).fetchone()[0] == 1
    assert store.get_node_record(node_g.id)["content"] == "Body G1"  # type: ignore[index]


def test_closeout_q3_inspect_rejects_missing_or_symlink_vault_lock_and_reads_live_wal(
    tmp_path: Path,
) -> None:
    """Closeout Q3 (D-06): inspect()/reconcile(dry_run=True) refuses missing or symlink
    .synapse/vault.lock without auto-creating it, preserves WAL latest visibility via ?mode=ro,
    and guarantees zero logical mutation of authoritative files, SQLite tables, sync_manifest,
    tx_journal.jsonl, or orphan .tmp files.
    """
    from synapse_core.storage.sync_reconciler import SyncReconcileError, SyncReconciler
    from synapse_core.storage.transactional_store import TransactionalStore

    cfg = _make_vault_config(tmp_path / "q3_ro")
    store = TransactionalStore.open(config=cfg)
    v1 = _make_node(title="WAL Visible", content="Base WAL", binding_scope="standalone", slot_key=None)
    store.save_node(v1, idempotency_key="q3-v1")
    SyncReconciler(store).reconcile()

    # 1) Uncheckpointed WAL write stays visible to inspect() via ?mode=ro!
    # Keep a read snapshot open so SQLite cannot auto-checkpoint -wal frames into index.db.
    import sqlite3

    wal_holder = sqlite3.connect(f"file:{cfg.index_db_path}?mode=ro", uri=True)
    try:
        wal_holder.execute("BEGIN")
        wal_holder.execute("SELECT COUNT(*) FROM memory_nodes").fetchone()
        v2 = _make_node(
            title="WAL Uncheckpointed",
            content="Uncheckpointed frame",
            binding_scope="standalone",
            slot_key=None,
            created_at="2026-12-14T15:10:00Z",
        )
        res_v2 = store.save_node(v2, idempotency_key="q3-v2")
        wal_file = Path(f"{cfg.index_db_path}-wal")
        assert wal_file.exists() and wal_file.stat().st_size > 0
        rep_wal = SyncReconciler(store).inspect()
        # v2 committed ONLY in -wal is visible via ?mode=ro (seen as unchanged, NOT stale added_files!)
        assert res_v2.relpath in rep_wal.unchanged_files
        assert res_v2.relpath not in rep_wal.added_files
    finally:
        wal_holder.close()

    # 2) Missing vault.lock -> inspect() & reconcile(dry_run=True) MUST fail-closed without creating it!
    cfg.vault_lock_path.unlink()
    assert not cfg.vault_lock_path.exists()
    with pytest.raises(SyncReconcileError, match="vault.lock"):
        SyncReconciler(store).inspect()
    assert not cfg.vault_lock_path.exists()
    with pytest.raises(SyncReconcileError, match="vault.lock"):
        SyncReconciler(store).reconcile(dry_run=True)
    assert not cfg.vault_lock_path.exists()

    # 3) Symlink vault.lock -> rejected!
    outside_lock = tmp_path / "outside.lock"
    outside_lock.write_text("", encoding="utf-8")
    cfg.vault_lock_path.symlink_to(outside_lock)
    with pytest.raises(SyncReconcileError, match="symlink"):
        SyncReconciler(store).inspect()


def test_closeout_q4_vault_secret_no_false_positive_full_sanitization_and_stub_bootstrap_kind(
    tmp_path: Path,
) -> None:
    """Closeout Q4 (D-07, D-08a, D-08b):
    1) D-07: Normal personal/public node whose body/title mentions 'vault_secret' syncs cleanly!
    2) D-08a: Crafted YAML Unicode-escaped vault_secret ('vault_\\u0073ecret'), broken YAML with
       secret token, Pydantic-invalid node with secret token, broken capsule.yaml with secret token,
       broken state_events.jsonl with secret token, and broken feedback.jsonl with secret token MUST
       ALL be quarantined with ZERO raw secret token leakage in QuarantinedFile.message or report JSON!
    3) D-08b: Bootstrapping an existing locked_opaque vault_secret stub row into empty sync_manifest
       records file_kind == 'secret_envelope' (never 'node').
    """
    import json as _json

    from synapse_core.storage.sqlite_store import SecretStubInput
    from synapse_core.storage.sync_reconciler import SyncReconciler
    from synapse_core.storage.transactional_store import TransactionalStore
    from synapse_core.storage.vault_files import compute_sha256_bytes

    cfg = _make_vault_config(tmp_path / "q4_priv")
    store = TransactionalStore.open(config=cfg)

    # 1) D-07: legitimate personal note mentioning 'vault_secret' in title & body
    doc = _make_node(
        title="Policy about vault_secret handling",
        content="Never commit plaintext vault_secret credentials; token POLICYOK44",
        privacy_level="personal",
        binding_scope="standalone",
        slot_key=None,
    )
    p_doc = _write_external_node(cfg.vault_root, doc)
    rep1 = SyncReconciler(store).reconcile()
    assert rep1.quarantined_files == ()
    assert p_doc.relative_to(cfg.vault_root).as_posix() in rep1.added_files
    assert [h.node_id for h in store.search_lexical("POLICYOK44", limit=5)] == [doc.id]

    # 2) D-08b: locked_opaque vault_secret stub already in SQLite (e.g. post rebuild-index) ->
    # bootstrap into empty sync_manifest MUST set file_kind == 'secret_envelope'!
    stub_id = generate_ulid()
    stub_rel = f"capsules/cap_0123456789abcdef/factual/{stub_id}.md"
    stub_path = cfg.vault_root / stub_rel
    stub_path.parent.mkdir(parents=True, exist_ok=True)
    stub_raw = b'---\nid: ' + stub_id.encode() + b'\nprivacy_level: vault_secret\n---\nCIPHERTEXT_BLOB\n'
    stub_sha = compute_sha256_bytes(stub_raw)
    stub_path.write_bytes(stub_raw)
    store.repository.sqlite.upsert_secret_stub(
        SecretStubInput(
            id=stub_id,
            schema_version="2.1.2",
            capsule_id="cap_0123456789abcdef",
            public_alias="[LOCKED SECRET]",
            file_relpath=stub_rel,
            file_sha256=stub_sha,
            crypto_header={"alg": "AES-256-GCM"},
        )
    )
    rep_stub = SyncReconciler(store).reconcile()
    assert stub_rel in rep_stub.manifest_bootstrapped_files
    with store.repository.sqlite.connect() as conn:
        sm_stub = conn.execute(
            "SELECT file_kind, node_id, file_sha256 FROM sync_manifest WHERE file_relpath = ?",
            (stub_rel,),
        ).fetchone()
    assert sm_stub is not None
    assert sm_stub["file_kind"] == "secret_envelope"
    assert sm_stub["node_id"] == stub_id
    assert sm_stub["file_sha256"] == stub_sha

    # 3) D-08a: All 4 exception paths + YAML Unicode-escaped vault_secret MUST leak ZERO secret tokens!
    secrets = (
        "SECRET_UNICODE_YAML_111",
        "SECRET_UNICODE_VALID_222",
        "SECRET_PYDANTIC_333",
        "SECRET_CAPSULE_444",
        "SECRET_EVENT_555",
        "SECRET_FEEDBACK_666",
    )
    # 3a) Unicode-escaped vault_secret + broken YAML syntax
    p_u_bad = cfg.capsules_dir / "cap_sync" / "factual" / f"{generate_ulid()}.md"
    p_u_bad.parent.mkdir(parents=True, exist_ok=True)
    p_u_bad.write_bytes(
        b'---\nprivacy_level: "vault_\\u0073ecret"\ntitle: [SECRET_UNICODE_YAML_111\n---\nbody\n'
    )
    # 3b) Unicode-escaped vault_secret + valid YAML
    p_u_ok = cfg.capsules_dir / "cap_sync" / "factual" / f"{generate_ulid()}.md"
    p_u_ok.write_bytes(
        (
            f"---\nid: {generate_ulid()}\nschema_version: '2.1.2'\n"
            'privacy_level: "vault_\\u0073ecret"\n'
            "capsule_id: cap_sync\nzone: factual\nscope: capsule\n"
            "title: SECRET_UNICODE_VALID_222\nbinding_scope: standalone\n"
            "initial_status: active\ntrust_tier: observed\n"
            "created_at: '2026-12-14T15:00:00Z'\n---\nSECRET_UNICODE_VALID_222\n"
        ).encode("utf-8")
    )
    # 3c) Valid YAML failing Pydantic contract with sensitive value
    p_pyd = cfg.capsules_dir / "cap_sync" / "factual" / f"{generate_ulid()}.md"
    p_pyd.write_bytes(
        b"---\nid: NOT_A_ULID_SECRET_PYDANTIC_333\nprivacy_level: personal\n---\nSECRET_PYDANTIC_333\n"
    )
    # 3d) Corrupt capsule.yaml with sensitive token
    p_cap_bad = cfg.capsules_dir / "cap_bad_q4" / "capsule.yaml"
    p_cap_bad.parent.mkdir(parents=True, exist_ok=True)
    p_cap_bad.write_bytes(b"capsule_id: [SECRET_CAPSULE_444\n")
    # 3e) Corrupt state_events.jsonl & feedback.jsonl with sensitive tokens
    cfg.audit_dir.mkdir(parents=True, exist_ok=True)
    cfg.state_events_path.write_bytes(b'{"event_id": "BAD_SECRET_EVENT_555"}\n')
    cfg.feedback_log_path.write_bytes(b'{"event_id": "BAD_SECRET_FEEDBACK_666"}\n')

    rep_leak = SyncReconciler(store).reconcile()
    q_leak = {q.file_relpath: q for q in rep_leak.quarantined_files}
    assert q_leak[p_u_ok.relative_to(cfg.vault_root).as_posix()].reason_code == "secret_plaintext_rejected"
    assert q_leak[p_u_bad.relative_to(cfg.vault_root).as_posix()].reason_code == "corrupt_yaml"
    assert q_leak[p_pyd.relative_to(cfg.vault_root).as_posix()].reason_code == "corrupt_yaml"
    assert q_leak["capsules/cap_bad_q4/capsule.yaml"].reason_code == "corrupt_yaml"
    assert q_leak["audit/state_events.jsonl"].reason_code == "corrupt_jsonl"
    assert q_leak["audit/feedback.jsonl"].reason_code == "corrupt_jsonl"

    serialized_report = _json.dumps(rep_leak.to_dict(), ensure_ascii=False)
    for secret in secrets:
        assert secret not in serialized_report, f"Leaked {secret!r} into report: {serialized_report}"
        assert store.search_lexical(secret, limit=5) == []


def test_closeout_three_way_projection_consistency_online_reconciler_and_rebuild_index(
    tmp_path: Path,
) -> None:
    """Closeout 3-layer acceptance: Online TransactionalStore writes + external SyncReconciler
    sync (add, edit, safe delete, fork + RESOLVE_CONFLICT, feedback) + clean rebuild_index()
    MUST produce 100% identical canonical derived projections (memory_nodes, memory_edges,
    capsules, projection_meta, and FTS5 hits).
    """
    from synapse_core.doctor.rebuilder import rebuild_index
    from synapse_core.kernel.models import FeedbackEvent, FeedbackType
    from synapse_core.storage.sync_reconciler import SyncReconciler
    from synapse_core.storage.transactional_store import TransactionalStore
    from synapse_core.storage.vault_files import serialize_node_markdown

    cfg = _make_vault_config(tmp_path / "three_way")
    store = TransactionalStore.open(config=cfg)

    # Online writes: active V1 -> candidate V2 -> approve V2 -> append-only rollback V3 -> feedback
    v1 = _make_node(title="Terms V1", content="DDP Shenzhen", initial_status="active")
    store.save_node(v1, idempotency_key="3w-v1")
    v2 = _make_node(
        title="Terms V2",
        content="FOB Shanghai",
        initial_status="candidate",
        supersedes=v1.id,
        created_at="2026-12-14T15:01:00Z",
    )
    store.save_node(v2, idempotency_key="3w-v2")
    store.approve_node(v2.id, actor="human:owner", reason="approve v2", idempotency_key="3w-app-v2")
    v3, _ = store.create_rollback_node(
        current_head_id=v2.id,
        target_historical_id=v1.id,
        created_at="2026-12-14T15:02:00Z",
        idempotency_key="3w-rb-v3",
    )
    store.append_feedback(
        FeedbackEvent(
            event_id=generate_ulid(),
            target_node_id=v3.id,
            feedback_type=FeedbackType.ADOPT,
            actor="agent:r",
            created_at="2026-12-14T15:03:00Z",
        ),
        idempotency_key="3w-fb1",
    )
    # Disposable candidate to be deleted externally
    disp = _make_node(title="Temp", content="Gone soon", initial_status="candidate", binding_scope="standalone", slot_key=None, created_at="2026-12-14T15:03:30Z")
    res_disp = store.save_node(disp, idempotency_key="3w-disp")

    # Online projection snapshot vs fresh reconcile()
    SyncReconciler(store).reconcile()
    snap_online = _canonical_db_snapshot(cfg.index_db_path)

    # External edit on standalone node + external new candidate + external deletion of disp
    ext_s = _make_node(
        title="External Note",
        content="Unique three way token THREEWAY99",
        binding_scope="standalone",
        slot_key=None,
        relations=[{"type": "BELONGS_TO", "target_id": v3.id, "weight": 0.7}],
        created_at="2026-12-14T15:04:00Z",
    )
    p_ext = _write_external_node(cfg.vault_root, ext_s)
    res_disp.path.unlink()
    rep = SyncReconciler(store).reconcile()
    assert rep.quarantined_files == ()
    assert p_ext.relative_to(cfg.vault_root).as_posix() in rep.added_files
    assert res_disp.relpath in rep.deleted_files

    # External content edit on ext_s
    p_ext.write_bytes(serialize_node_markdown(ext_s.model_copy(update={"content": "Updated token THREEWAY100"})))
    rep2 = SyncReconciler(store).reconcile()
    assert rep2.quarantined_files == ()
    snap_reconciled = _canonical_db_snapshot(cfg.index_db_path)
    fts_reconciled = [h.node_id for h in store.search_lexical("THREEWAY100", limit=5)]
    assert fts_reconciled == [ext_s.id]
    assert snap_online != snap_reconciled  # Confirms external sync actually advanced state

    # Clean rebuild_index() -> MUST match SyncReconciler 100% across all tables + FTS!
    rebuild_index(cfg)
    snap_rebuilt = _canonical_db_snapshot(cfg.index_db_path)
    store_after = TransactionalStore.open(config=cfg)
    fts_rebuilt = [h.node_id for h in store_after.search_lexical("THREEWAY100", limit=5)]

    assert snap_reconciled == snap_rebuilt
    assert fts_reconciled == fts_rebuilt


# ---------------------------------------------------------------------------
# Task 2.3 Final Patch Tests (SYNAPSE-HO-20261214-T2.3-CLOSEOUT-FINAL-PATCH-START-01)
# ---------------------------------------------------------------------------


def test_final_patch_d04_ondemand_authoritative_reread_transitive_closure_zero_idle_reread_and_fail_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Final Patch D-04:
    1) Transitive reference closure with tampered/wiped SQLite memory_edges:
       - Unchanged S.md authoritatively references missing candidate B (SQLite edge deleted!);
       - Missing candidate B supersedes missing candidate A (transitive 2-hop!);
       - Missing ever_activated=1 C supersedes missing candidate A2 (SQLite historical fallback!);
       - Truly unreferenced disposable missing candidate D IS deleted;
       BOTH inspect() and reconcile() MUST protect B, A, C, A2 and delete ONLY D!
    2) Zero extra authoritative re-reads when no deletable candidate exists.
    3) All 4 re-read failure modes (SHA-256 drift, file disappeared, symlink swap, parse failure)
       MUST Fail-Closed ALL tentative deletions in the batch without deleting D_fc!
    """
    import synapse_core.storage.sync_reconciler as sr_mod
    from synapse_core.storage.sync_reconciler import SyncReconciler
    from synapse_core.storage.transactional_store import TransactionalStore
    from synapse_core.storage.vault_files import serialize_node_markdown

    # --- Subcase 1: Full transitive closure with wiped SQLite edge + zero idle re-read ---
    cfg = _make_vault_config(tmp_path / "fp_d04")
    store = TransactionalStore.open(config=cfg)

    node_a = _make_node(
        title="Root A",
        content="Transitive root A",
        initial_status="candidate",
        binding_scope="standalone",
        slot_key=None,
    )
    res_a = store.save_node(node_a, idempotency_key="fp-a")
    node_b = _make_node(
        title="Mid B",
        content="Supersedes A",
        initial_status="candidate",
        binding_scope="standalone",
        slot_key=None,
        supersedes=node_a.id,
        created_at="2026-12-14T16:01:00Z",
    )
    res_b = store.save_node(node_b, idempotency_key="fp-b")
    node_s = _make_node(
        title="Unchanged Authoritative S",
        content="Points to B in authoritative YAML",
        initial_status="active",
        binding_scope="standalone",
        slot_key=None,
        relations=[{"type": "BELONGS_TO", "target_id": node_b.id, "weight": 0.9}],
        created_at="2026-12-14T16:02:00Z",
    )
    store.save_node(node_s, idempotency_key="fp-s")

    # Vanished ever_activated=1 C -> vanished candidate A2 (SQLite historical fallback)
    node_a2 = _make_node(
        title="Pred A2",
        content="Predecessor of C",
        initial_status="candidate",
        binding_scope="standalone",
        slot_key=None,
        created_at="2026-12-14T16:02:30Z",
    )
    res_a2 = store.save_node(node_a2, idempotency_key="fp-a2")
    node_c = _make_node(
        title="Active C",
        content="Protected historical C",
        initial_status="active",
        binding_scope="standalone",
        slot_key=None,
        supersedes=node_a2.id,
        created_at="2026-12-14T16:03:00Z",
    )
    res_c = store.save_node(node_c, idempotency_key="fp-c")

    # Truly unreferenced disposable D
    node_d = _make_node(
        title="Disposable D",
        content="Safe to delete",
        initial_status="candidate",
        binding_scope="standalone",
        slot_key=None,
        created_at="2026-12-14T16:04:00Z",
    )
    res_d = store.save_node(node_d, idempotency_key="fp-d")
    SyncReconciler(store).reconcile()

    # Subcase 2: Zero extra authoritative re-reads when no deletable candidate exists!
    assert hasattr(sr_mod, "_reread_authoritative_node_refs_dir_fd")
    reread_calls = 0
    orig_reread = sr_mod._reread_authoritative_node_refs_dir_fd

    def _counting_reread(*args: Any, **kwargs: Any) -> Any:
        nonlocal reread_calls
        reread_calls += 1
        return orig_reread(*args, **kwargs)

    monkeypatch.setattr(sr_mod, "_reread_authoritative_node_refs_dir_fd", _counting_reread)
    SyncReconciler(store).inspect()
    SyncReconciler(store).reconcile()
    assert reread_calls == 0

    # Now tamper SQLite: wipe ALL derived memory_edges for unchanged S!
    with store.repository.sqlite.connect() as conn:
        conn.execute("DELETE FROM memory_edges WHERE source_id = ?", (node_s.id,))
        conn.commit()

    # Delete B, A, C, A2, AND D simultaneously!
    res_b.path.unlink()
    res_a.path.unlink()
    res_c.path.unlink()
    res_a2.path.unlink()
    res_d.path.unlink()

    # inspect() and reconcile() MUST produce the exact same deletion & protection closure!
    rep_inspect = SyncReconciler(store).inspect()
    assert reread_calls > 0
    q_ins = {q.file_relpath: q for q in rep_inspect.quarantined_files}
    assert q_ins[res_b.relpath].reason_code == "missing_referenced_node_incoming_relation"
    assert q_ins[res_a.relpath].reason_code == "missing_referenced_node_version_chain"
    assert q_ins[res_c.relpath].reason_code == "missing_activated_node"
    assert q_ins[res_a2.relpath].reason_code == "missing_referenced_node_version_chain"
    assert rep_inspect.deleted_files == (res_d.relpath,)

    rep_rec = SyncReconciler(store).reconcile()
    q_rec = {q.file_relpath: q for q in rep_rec.quarantined_files}
    assert q_rec[res_b.relpath].reason_code == "missing_referenced_node_incoming_relation"
    assert q_rec[res_a.relpath].reason_code == "missing_referenced_node_version_chain"
    assert q_rec[res_c.relpath].reason_code == "missing_activated_node"
    assert q_rec[res_a2.relpath].reason_code == "missing_referenced_node_version_chain"
    assert rep_rec.deleted_files == (res_d.relpath,)

    assert store.get_node_record(node_b.id) is not None
    assert store.get_node_record(node_a.id) is not None
    assert store.get_node_record(node_c.id) is not None
    assert store.get_node_record(node_a2.id) is not None
    assert store.get_node_record(node_d.id) is None

    # --- Subcase 3: All 4 Fail-Closed triggers on Phase F re-read failure ---
    monkeypatch.setattr(sr_mod, "_reread_authoritative_node_refs_dir_fd", orig_reread)
    outside_target = tmp_path / "outside_fc.md"
    outside_target.write_text("outside", encoding="utf-8")

    for mode in ("sha_drift", "disappeared", "symlink_swap", "parse_error"):
        cfg_fc = _make_vault_config(tmp_path / f"fc_{mode}")
        st_fc = TransactionalStore.open(config=cfg_fc)
        s_fc = _make_node(
            title=f"Anchor {mode}",
            content="Unchanged anchor node",
            initial_status="active",
            binding_scope="standalone",
            slot_key=None,
        )
        res_s_fc = st_fc.save_node(s_fc, idempotency_key=f"fc-s-{mode}")
        d_fc = _make_node(
            title=f"Disp {mode}",
            content="Would be deleted if anchor verified",
            initial_status="candidate",
            binding_scope="standalone",
            slot_key=None,
            created_at="2026-12-14T16:10:00Z",
        )
        res_d_fc = st_fc.save_node(d_fc, idempotency_key=f"fc-d-{mode}")
        SyncReconciler(st_fc).reconcile()

        # Delete disposable candidate D_fc so Phase F triggers on-demand re-read of S_fc!
        res_d_fc.path.unlink()

        def _inject_before_reread(
            vault_root: Path,
            relpath: str,
            expected_sha256: str,
            expected_node_id: str,
            _mode: str = mode,
            _s_path: Path = res_s_fc.path,
            _s_node: MemoryNode = s_fc,
        ) -> Any:
            if relpath == res_s_fc.relpath:
                if _mode == "sha_drift":
                    _s_path.write_bytes(
                        serialize_node_markdown(_s_node.model_copy(update={"content": "Drifted mid-reconcile"}))
                    )
                elif _mode == "disappeared":
                    _s_path.unlink()
                elif _mode == "symlink_swap":
                    _s_path.unlink()
                    _s_path.symlink_to(outside_target)
                elif _mode == "parse_error":
                    # Inject corrupt parse outcome with matching SHA via mocked _parse_node_sanitized
                    orig_p = sr_mod._parse_node_sanitized
                    try:
                        sr_mod._parse_node_sanitized = lambda _raw: (  # type: ignore[assignment]
                            None,
                            "corrupt_yaml",
                            "Injected authoritative re-read parse failure (details redacted)",
                        )
                        return orig_reread(vault_root, relpath, expected_sha256, expected_node_id)
                    finally:
                        sr_mod._parse_node_sanitized = orig_p  # type: ignore[assignment]
            return orig_reread(vault_root, relpath, expected_sha256, expected_node_id)

        monkeypatch.setattr(sr_mod, "_reread_authoritative_node_refs_dir_fd", _inject_before_reread)
        rep_fc = SyncReconciler(st_fc).reconcile()
        monkeypatch.setattr(sr_mod, "_reread_authoritative_node_refs_dir_fd", orig_reread)

        q_fc = {q.file_relpath: q for q in rep_fc.quarantined_files}
        assert rep_fc.deleted_files == (), f"mode={mode} must Fail-Closed all deletions"
        assert st_fc.get_node_record(d_fc.id) is not None, f"mode={mode} wrongfully deleted D_fc"
        assert q_fc[res_d_fc.relpath].reason_code == "authoritative_reference_check_incomplete"
        assert res_s_fc.relpath in q_fc
        assert res_s_fc.relpath not in rep_fc.unchanged_files
        if mode == "symlink_swap":
            assert q_fc[res_s_fc.relpath].reason_code == "symlink_rejected"
        elif mode == "parse_error":
            assert q_fc[res_s_fc.relpath].reason_code == "corrupt_yaml"
        else:
            assert q_fc[res_s_fc.relpath].reason_code == "concurrent_external_modification"


def test_final_patch_q1_h_good_exact_restore_mid_commit_exception_and_real_sigkill_idempotent_recovery(
    tmp_path: Path,
) -> None:
    """Final Patch Q1 combined recovery regression:
    1) Pre-existing state_events.jsonl (H_good) containing APPROVE(c_later) recorded in sync_manifest;
    2) state_events.jsonl corrupted while c_later.md arrives -> Q1-Strict defers c_later;
    3) Restore exact original H_good bytes;
    4) First reconcile() throws mid-commit OperationalError right before commit -> clean rollback;
    5) Real child subprocess executes reconcile() after H_good restore and is killed with SIGKILL
       immediately before conn.commit() -> clean rollback + OS flock release;
    6) Restart via TransactionalStore.open() and run reconcile() -> c_later cleanly promoted to
       (active, ever_activated=1), and ALL derived tables + FTS5 match rebuild_index() 100%!
    """
    import os
    import signal
    import sqlite3
    import subprocess
    import sys
    import time

    from synapse_core.doctor.rebuilder import rebuild_index
    from synapse_core.storage.sync_reconciler import SyncReconciler
    from synapse_core.storage.transactional_store import TransactionalStore

    cfg = _make_vault_config(tmp_path / "fp_q1_kill")
    store = TransactionalStore.open(config=cfg)

    c_later = _make_node(
        title="Combined Recovery Target",
        content="Unique token HGOODSIGKILL99",
        initial_status="candidate",
        binding_scope="standalone",
        slot_key=None,
    )
    ev_later = StateEvent(
        event_id=generate_ulid(),
        event_type=StateEventType.APPROVE,
        target_node_id=c_later.id,
        actor="human:owner",
        reason="pre-existing approve before corruption",
        prev_event_hash=None,
        created_at="2026-12-14T16:15:00Z",
    )
    cfg.audit_dir.mkdir(parents=True, exist_ok=True)
    h_good_bytes = (ev_later.model_dump_json() + "\n").encode("utf-8")
    cfg.state_events_path.write_bytes(h_good_bytes)
    SyncReconciler(store).reconcile()

    # Step 2: corrupt state_events.jsonl + drop c_later.md -> deferred under Q1-Strict
    cfg.state_events_path.write_bytes(b"{corrupt_tail\n")
    _write_external_node(cfg.vault_root, c_later)
    rep_bad = SyncReconciler(store).reconcile()
    assert store.get_node_record(c_later.id) is None
    assert any(q.reason_code == "state_events_untrusted" for q in rep_bad.quarantined_files)

    # Step 3: restore exact original H_good bytes
    cfg.state_events_path.write_bytes(h_good_bytes)

    # Step 4: Mid-commit OperationalError right at projection_meta update (after c_later insert!)
    orig_pm = store.repository._sql_update_projection_meta

    def _boom_pm(*args: Any, **kwargs: Any) -> None:
        raise sqlite3.OperationalError("simulated pre-commit I/O crash")

    store.repository._sql_update_projection_meta = _boom_pm  # type: ignore[method-assign]
    try:
        with pytest.raises(sqlite3.OperationalError, match="simulated pre-commit"):
            SyncReconciler(store).reconcile()
    finally:
        store.repository._sql_update_projection_meta = orig_pm  # type: ignore[method-assign]
    assert store.get_node_record(c_later.id) is None

    # Step 5: Real child subprocess SIGKILL immediately before conn.commit()!
    marker = tmp_path / "q1_pre_commit_marker"
    worker_script = f"""
import time
from pathlib import Path
from synapse_core.config import SynapseConfig
from synapse_core.storage.sync_reconciler import SyncReconciler
from synapse_core.storage.transactional_store import TransactionalStore

cfg = SynapseConfig(
    code_root=Path({str(cfg.code_root)!r}),
    vault_root=Path({str(cfg.vault_root)!r}),
)
st = TransactionalStore.open(config=cfg)
orig_pm = st.repository._sql_update_projection_meta
def _pause_before_commit(*a, **kw):
    orig_pm(*a, **kw)
    Path({str(marker)!r}).write_text("reached_pre_commit", encoding="utf-8")
    time.sleep(30)
st.repository._sql_update_projection_meta = _pause_before_commit
SyncReconciler(st).reconcile()
"""
    proc = subprocess.Popen(
        [sys.executable, "-c", worker_script],
        cwd=str(Path(__file__).resolve().parents[2]),
    )
    try:
        deadline = time.monotonic() + 10.0
        while not marker.exists() and time.monotonic() < deadline:
            time.sleep(0.01)
        assert marker.exists(), "Child process did not reach pre-commit pause marker"
        os.kill(proc.pid, signal.SIGKILL)
        proc.wait(timeout=10.0)
    finally:
        if proc.poll() is None:
            os.kill(proc.pid, signal.SIGKILL)
            proc.wait(timeout=5.0)
    assert proc.returncode == -signal.SIGKILL

    # Step 6: Restart via TransactionalStore.open(), verify clean rollback, then run reconcile()!
    restarted = TransactionalStore.open(config=cfg)
    assert restarted.get_node_record(c_later.id) is None

    rep_recovered = SyncReconciler(restarted).reconcile()
    assert rep_recovered.quarantined_files == ()
    assert rep_recovered.version_recomputed is True
    rec_row = restarted.get_node_record(c_later.id)
    assert rec_row is not None
    assert rec_row["effective_status"] == "active"
    assert rec_row["ever_activated"] == 1
    assert restarted.get_projection_meta()["last_applied_event_id"] == ev_later.event_id

    snap_reconciled = _canonical_db_snapshot(cfg.index_db_path)
    fts_reconciled = [h.node_id for h in restarted.search_lexical("HGOODSIGKILL99", limit=5)]
    assert fts_reconciled == [c_later.id]

    rebuild_index(cfg)
    snap_rebuilt = _canonical_db_snapshot(cfg.index_db_path)
    post_rebuild = TransactionalStore.open(config=cfg)
    fts_rebuilt = [h.node_id for h in post_rebuild.search_lexical("HGOODSIGKILL99", limit=5)]

    assert snap_reconciled == snap_rebuilt
    assert fts_reconciled == fts_rebuilt




