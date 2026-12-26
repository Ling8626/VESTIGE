"""Phase 6 / Task 6.3: Multi-Agent Concurrency & Lossless Cross-Generation Vector Migration Eval.

Verifies ``DEVELOPMENT_ROADMAP.md`` Task 6.3 and ``docs/ARCHITECTURE_v2.1.md``
(§1.1 D-4, §1.3, §2.3, §4.1, §4.2):
1. Real multi-process (``spawn``) independent concurrent writes by multiple Callers
   (executor + reviewer) via ``.synapse/vault.lock`` -> zero deadlock, zero lost writes,
   zero ``SIGBUS``, ``Memory Doctor`` reports ``healthy=True``.
2. Real multi-process (``spawn``) contention on the same predecessor ``V1`` and same active
   slot (direct supersede + competing candidate ``APPROVE`` + empty-slot race) -> 100% single
   winner (``idx_unique_effective_successor`` & slot uniqueness), acyclic chain, zero silent
   corruption, ``rebuild-index`` invariant, ``Memory Doctor`` reports ``healthy=True``.
3. Bidirectional cross-generation vector migration (384d ``multilingual-e5-small-onnx-int8-v1``
   <-> 1024d ``bge-m3-onnx-int8-v1``) via ``VectorModelMigrator`` with live concurrent
   multi-process read/Doctor traffic -> 100.0% bit-identical recursive SHA-256 across ALL
   authoritative directories/files, 0 ``vault_secret`` vectors, valid hybrid search hits after
   every switch, zero deadlock / zero ``SIGBUS``.
4. Strict ``CallerGuard`` authorization on ``VectorModelMigrator`` (blocking ``None``, forged,
   read-only, and scoped-capsule callers), code hygiene (<= 150 lines/func, zero ``fault_hook``),
   and CLI short-command zero-cold-load check.
"""

from __future__ import annotations

import ast
import hashlib
import multiprocessing
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest
import yaml

from synapse_core.config import SynapseConfig, VaultPathGuard
from synapse_core.consolidation.embed_worker import AsyncEmbeddingWorker
from synapse_core.consolidation.model_migrator import (
    ModelMigrationError,
    ModelMigrationReport,
    VectorModelMigrator,
)
from synapse_core.doctor.health_check import run_health_check
from synapse_core.interfaces.sdk import MemoryOS
from synapse_core.kernel.conflict import ReviewDecision
from synapse_core.kernel.memory_kernel import MemoryKernel
from synapse_core.kernel.models import (
    BindingScope,
    CapsuleMetadata,
    CapsuleStatus,
    InitialStatus,
    MemoryNode,
    PrivacyLevel,
    Provenance,
    RigorProfile,
    SpaceScope,
    TrustTier,
    Zone,
    generate_ulid,
)
from synapse_core.kernel.rigor import WriteSource
from synapse_core.kernel.security import (
    CallerAuthError,
    CallerGuard,
    CallerPermissionError,
    CallerProfile,
    CallerRegistry,
    hash_caller_token,
)
from synapse_core.retrieval.hybrid_search import HybridSearchEngine, ScoringConfig
from synapse_core.doctor.rebuilder import rebuild_index
from synapse_core.storage.crypto import (
    InMemoryKeychainBackend,
    VaultKeyManager,
)
from synapse_core.storage.embedder import (
    MODEL_SPECS,
    HashEmbeddingProvider,
    HotSwappableEmbedder,
    ModelProfile,
    SqliteVecStore,
)
from synapse_core.storage.locks import VaultFileLock
from synapse_core.storage.repository import InvalidStateTransitionError, VersionConflictError
from synapse_core.storage.transactional_store import TransactionalStore

_OWNER_TOKEN = "t63-owner-secret-token-001"
_EXEC_TOKEN = "t63-executor-agent-token-002"
_REVIEWER_TOKEN = "t63-reviewer-agent-token-003"
_RO_TOKEN = "t63-readonly-agent-token-004"
_SCOPED_TOKEN = "t63-scoped-agent-token-005"

_AUTHORITATIVE_ENTRIES: tuple[str, ...] = (
    "core_self",
    "capsules",
    "vault_secrets",
    "audit",
    "review_inbox",
    "vault.yaml",
    "vault_keys.json",
)


# ---------------------------------------------------------------------------
# Helpers (top-level so ``spawn`` workers stay cleanly picklable)
# ---------------------------------------------------------------------------


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(65536):
            h.update(chunk)
    return h.hexdigest()


def _snapshot_authoritative_hashes(vault_root: Path) -> dict[str, str]:
    """Compute deterministic relative-path -> SHA-256 map across ALL authoritative paths."""
    snapshot: dict[str, str] = {}
    for entry in _AUTHORITATIVE_ENTRIES:
        target = vault_root / entry
        if not target.exists():
            continue
        if target.is_file():
            snapshot[entry] = _sha256_file(target)
        elif target.is_dir():
            for child in sorted(target.rglob("*"), key=lambda p: p.as_posix()):
                if child.is_file():
                    rel = child.relative_to(vault_root).as_posix()
                    snapshot[rel] = _sha256_file(child)
    return snapshot


def _write_vault_yaml(vault_root: Path) -> None:
    payload = {
        "schema_version": "2.1.2",
        "caller_profiles": [
            {
                "profile_id": "owner_human",
                "allowed_capsules": ["*"],
                "max_privacy_level": "vault_secret",
                "allow_write": True,
                "allow_frozen_read": True,
                "allow_secret_unlock": True,
                "is_human": True,
                "token_sha256": hash_caller_token(_OWNER_TOKEN),
            },
            {
                "profile_id": "executor_agent",
                "allowed_capsules": ["*"],
                "max_privacy_level": "personal",
                "allow_write": True,
                "allow_frozen_read": False,
                "allow_secret_unlock": False,
                "is_human": False,
                "token_sha256": hash_caller_token(_EXEC_TOKEN),
            },
            {
                "profile_id": "reviewer_agent",
                "allowed_capsules": ["*"],
                "max_privacy_level": "personal",
                "allow_write": True,
                "allow_frozen_read": True,
                "allow_secret_unlock": False,
                "is_human": False,
                "token_sha256": hash_caller_token(_REVIEWER_TOKEN),
            },
            {
                "profile_id": "readonly_observer",
                "allowed_capsules": ["*"],
                "max_privacy_level": "personal",
                "allow_write": False,
                "allow_frozen_read": False,
                "allow_secret_unlock": False,
                "is_human": False,
                "token_sha256": hash_caller_token(_RO_TOKEN),
            },
            {
                "profile_id": "scoped_writer",
                "allowed_capsules": ["cap_trade"],
                "max_privacy_level": "personal",
                "allow_write": True,
                "allow_frozen_read": False,
                "allow_secret_unlock": False,
                "is_human": False,
                "token_sha256": hash_caller_token(_SCOPED_TOKEN),
            },
        ],
    }
    (vault_root / "vault.yaml").write_text(
        yaml.safe_dump(payload, sort_keys=False, allow_unicode=True),
        encoding="utf-8",
    )


def _init_temp_vault(tmp_path: Path, name: str) -> SynapseConfig:
    vault_root = tmp_path / name
    VaultPathGuard.assert_not_formal_vault(vault_root)
    VaultPathGuard.initialize_vault_skeleton(vault_root)
    _write_vault_yaml(vault_root)
    return SynapseConfig(vault_root=vault_root)


def _make_node(
    *,
    capsule_id: str,
    title: str,
    content: str,
    zone: Zone = Zone.EPISODIC,
    scope: SpaceScope = SpaceScope.CAPSULE,
    entity_ref: str | None = None,
    binding_scope: BindingScope = BindingScope.STANDALONE,
    slot_key: str | None = None,
    initial_status: InitialStatus = InitialStatus.ACTIVE,
    trust_tier: TrustTier = TrustTier.OBSERVED,
    privacy_level: PrivacyLevel = PrivacyLevel.PERSONAL,
    supersedes: str | None = None,
    provenance: Provenance | None = None,
    immune: bool = False,
    created_at: str = "2026-12-25T10:00:00Z",
) -> MemoryNode:
    return MemoryNode(
        id=generate_ulid(),
        schema_version="2.1.2",
        capsule_id=capsule_id,
        scope=scope,
        entity_ref=entity_ref,
        zone=zone,
        title=title,
        content=content,
        binding_scope=binding_scope,
        slot_key=slot_key,
        initial_status=initial_status,
        trust_tier=trust_tier,
        privacy_level=privacy_level,
        supersedes=supersedes,
        provenance=provenance,
        immune=immune,
        created_at=created_at,
    )


# ---------------------------------------------------------------------------
# Top-level ``spawn`` multiprocessing workers
# ---------------------------------------------------------------------------


def _worker_independent_writes(
    vault_root_str: str,
    token: str,
    capsule_id: str,
    prefix: str,
    count: int,
    barrier: Any,
    out_queue: Any,
) -> None:
    try:
        os_sdk = MemoryOS.open(Path(vault_root_str), caller_token=token)
        barrier.wait(timeout=20.0)
        written_ids: list[str] = []
        for idx in range(count):
            is_slot = (idx % 2) == 0
            node = _make_node(
                capsule_id=capsule_id,
                scope=SpaceScope.ENTITY_SANDBOX if is_slot else SpaceScope.CAPSULE,
                entity_ref=f"org:{prefix}_client_{idx}" if is_slot else None,
                zone=Zone.FACTUAL if is_slot else Zone.EPISODIC,
                title=f"{prefix} record {idx}",
                content=f"Concurrent multi-agent memory {prefix} item {idx} model M3_H_{idx}.",
                binding_scope=BindingScope.ENTITY_DEFAULT if is_slot else BindingScope.STANDALONE,
                slot_key=f"rule_{prefix}_{idx}" if is_slot else None,
                initial_status=InitialStatus.ACTIVE,
                trust_tier=TrustTier.OBSERVED,
                created_at=f"2026-12-25T10:00:{idx:02d}Z",
            )
            res = os_sdk.retain(node, idempotency_key=f"idem-{prefix}-{idx}")
            written_ids.append(res.node.id)
            if idx % 3 == 0:
                _ = os_sdk.recall(f"{prefix} record", limit=5)
        out_queue.put({"prefix": prefix, "ok": True, "written_ids": written_ids, "error": None})
    except Exception as exc:  # pragma: no cover - surfaced to parent assertion
        out_queue.put({"prefix": prefix, "ok": False, "written_ids": [], "error": repr(exc)})


def _worker_supersede_contender(
    vault_root_str: str,
    token: str,
    capsule_id: str,
    predecessor_id: str,
    entity_ref: str,
    slot_key: str,
    label: str,
    barrier: Any,
    out_queue: Any,
) -> None:
    try:
        os_sdk = MemoryOS.open(Path(vault_root_str), caller_token=token)
        node = _make_node(
            capsule_id=capsule_id,
            scope=SpaceScope.ENTITY_SANDBOX,
            entity_ref=entity_ref,
            zone=Zone.FACTUAL,
            title=f"Supersede by {label}",
            content=f"Updated term negotiated by {label}.",
            binding_scope=BindingScope.ENTITY_DEFAULT,
            slot_key=slot_key,
            initial_status=InitialStatus.ACTIVE,
            trust_tier=TrustTier.OBSERVED,
            supersedes=predecessor_id,
            created_at="2026-12-25T11:00:00Z",
        )
        barrier.wait(timeout=20.0)
        res = os_sdk.retain(node, idempotency_key=f"supersede-{label}-{node.id}")
        out_queue.put({"label": label, "status": "won", "node_id": res.node.id, "error": None})
    except VersionConflictError as exc:
        out_queue.put({"label": label, "status": "rejected", "node_id": None, "error": repr(exc)})
    except Exception as exc:  # pragma: no cover - surfaced to parent assertion
        out_queue.put({"label": label, "status": "error", "node_id": None, "error": repr(exc)})


def _worker_approve_contender(
    vault_root_str: str,
    review_id: str,
    actor: str,
    label: str,
    barrier: Any,
    out_queue: Any,
) -> None:
    try:
        cfg = SynapseConfig(vault_root=Path(vault_root_str))
        store = TransactionalStore.open(config=cfg)
        kernel = MemoryKernel(store, require_caller=False)
        barrier.wait(timeout=20.0)
        adj = kernel.adjudicate_review(
            review_id,
            decision=ReviewDecision.APPROVE_OVERRIDE,
            actor=actor,
            reason=f"Concurrent approval race by {label}",
            idempotency_key=f"approve-race-{label}-{review_id}",
        )
        out_queue.put(
            {
                "label": label,
                "status": "won",
                "activated_node_id": adj.activated_node_id,
                "error": None,
            }
        )
    except (VersionConflictError, InvalidStateTransitionError) as exc:
        out_queue.put(
            {
                "label": label,
                "status": "rejected",
                "activated_node_id": None,
                "error": repr(exc),
            }
        )
    except Exception as exc:  # pragma: no cover - surfaced to parent assertion
        out_queue.put(
            {"label": label, "status": "error", "activated_node_id": None, "error": repr(exc)}
        )


def _worker_empty_slot_contender(
    vault_root_str: str,
    token: str,
    capsule_id: str,
    entity_ref: str,
    slot_key: str,
    label: str,
    barrier: Any,
    out_queue: Any,
) -> None:
    try:
        os_sdk = MemoryOS.open(Path(vault_root_str), caller_token=token)
        node = _make_node(
            capsule_id=capsule_id,
            scope=SpaceScope.ENTITY_SANDBOX,
            entity_ref=entity_ref,
            zone=Zone.FACTUAL,
            title=f"Initial slot claim by {label}",
            content=f"Shipping policy set by {label}.",
            binding_scope=BindingScope.ENTITY_DEFAULT,
            slot_key=slot_key,
            initial_status=InitialStatus.ACTIVE,
            trust_tier=TrustTier.OBSERVED,
            created_at="2026-12-25T11:10:00Z",
        )
        barrier.wait(timeout=20.0)
        # Exercise direct TransactionalStore save_node race through kernel.store
        # so both processes attempt to claim the exact same empty active slot concurrently.
        res = os_sdk._store.save_node(node, idempotency_key=f"slot-race-{label}-{node.id}")
        out_queue.put({"label": label, "status": "won", "node_id": node.id, "sha": res.sha256, "error": None})
    except VersionConflictError as exc:
        out_queue.put({"label": label, "status": "rejected", "node_id": None, "error": repr(exc)})
    except Exception as exc:  # pragma: no cover - surfaced to parent assertion
        out_queue.put({"label": label, "status": "error", "node_id": None, "error": repr(exc)})


def _worker_concurrent_reader_during_migration(
    vault_root_str: str,
    token: str,
    ready_event: Any,
    stop_event: Any,
    out_queue: Any,
) -> None:
    read_cycles = 0
    doctor_cycles = 0
    doctor_unhealthy = 0
    unexpected_errors: list[str] = []
    try:
        cfg = SynapseConfig(vault_root=Path(vault_root_str))
        embedder = HotSwappableEmbedder(
            HashEmbeddingProvider(MODEL_SPECS[ModelProfile.LIGHTWEIGHT_MULTILINGUAL])
        )
        vec_store = SqliteVecStore(cfg)
        scoring = ScoringConfig(
            scoring_config_version="v2.1.2-t63-eval",
            dataset_version="t63-synth-1.0.0",
            model_gen_id=None,
            theta_hybrid=0.0,
        )
        os_sdk = MemoryOS.open(
            cfg.vault_root,
            caller_token=token,
            embedder=embedder,
            vec_store=vec_store,
            scoring_config=scoring,
        )
        ready_event.set()
        queries = (
            "精密激光焊接 M3_H_10 工艺参数",
            "cross-border customs clearance SOP",
            "核心方法论 长期复盘",
        )
        idx = 0
        post_stop_deadline: float | None = None
        while True:
            q = queries[idx % len(queries)]
            try:
                resp = os_sdk.recall(q, limit=5)
                if len(resp.results) < 1:
                    if len(unexpected_errors) < 20:
                        unexpected_errors.append(f"recall[{idx}]: empty results for {q!r}")
                else:
                    read_cycles += 1
            except Exception as exc:
                if len(unexpected_errors) < 20:
                    unexpected_errors.append(f"recall[{idx}]: {type(exc).__name__}: {exc}")

            if idx % 2 == 0:
                try:
                    doc = run_health_check(cfg)
                    doctor_cycles += 1
                    if not doc.healthy:
                        doctor_unhealthy += 1
                        if len(unexpected_errors) < 20:
                            unexpected_errors.append(
                                f"doctor[{idx}]: unhealthy findings={len(doc.findings)}"
                            )
                except Exception as exc:
                    if len(unexpected_errors) < 20:
                        unexpected_errors.append(f"doctor[{idx}]: {type(exc).__name__}: {exc}")
            idx += 1
            if stop_event.is_set():
                if read_cycles >= 3 and doctor_cycles >= 2:
                    break
                if post_stop_deadline is None:
                    post_stop_deadline = time.monotonic() + 5.0
                elif time.monotonic() >= post_stop_deadline:
                    break
            time.sleep(0.01)
    except Exception as exc:  # pragma: no cover
        unexpected_errors.append(f"fatal: {type(exc).__name__}: {exc}")
    finally:
        ready_event.set()
        out_queue.put(
            {
                "read_cycles": read_cycles,
                "doctor_cycles": doctor_cycles,
                "doctor_unhealthy": doctor_unhealthy,
                "unexpected_errors": unexpected_errors,
            }
        )


# ---------------------------------------------------------------------------
# Test 1: Multi-process independent concurrent writes via vault.lock
# ---------------------------------------------------------------------------


def test_multiprocess_independent_concurrent_writes_zero_deadlock_and_doctor_healthy(
    tmp_path: Path,
) -> None:
    cfg = _init_temp_vault(tmp_path, "vault_mp_independent")
    owner = MemoryOS.open(cfg.vault_root, caller_token=_OWNER_TOKEN)
    owner.register_capsule("cap_exec_ops", rigor_profile=RigorProfile.FLUID)
    owner.register_capsule("cap_review_log", rigor_profile=RigorProfile.BALANCED)

    ctx = multiprocessing.get_context("spawn")
    barrier = ctx.Barrier(2)
    q = ctx.Queue()

    p_exec = ctx.Process(
        target=_worker_independent_writes,
        args=(str(cfg.vault_root), _EXEC_TOKEN, "cap_exec_ops", "exec", 12, barrier, q),
    )
    p_rev = ctx.Process(
        target=_worker_independent_writes,
        args=(str(cfg.vault_root), _REVIEWER_TOKEN, "cap_review_log", "rev", 12, barrier, q),
    )
    p_exec.start()
    p_rev.start()
    p_exec.join(timeout=60.0)
    p_rev.join(timeout=60.0)

    for proc in (p_exec, p_rev):
        if proc.is_alive():
            proc.kill()
            proc.join(timeout=5.0)
            pytest.fail(f"Worker process {proc.pid} timed out (possible deadlock)")
        assert proc.exitcode == 0, f"Worker exited abnormally with code {proc.exitcode}"

    results = [q.get(timeout=5.0), q.get(timeout=5.0)]
    for res in results:
        assert res["ok"] is True, f"Worker {res['prefix']} failed: {res['error']}"
        assert len(res["written_ids"]) == 12

    all_ids = {nid for res in results for nid in res["written_ids"]}
    assert len(all_ids) == 24

    store = TransactionalStore.open(config=cfg)
    with store.repository.sqlite.connect() as conn:
        db_ids = {
            str(r["id"])
            for r in conn.execute(
                "SELECT id FROM memory_nodes WHERE effective_status = 'active'"
            ).fetchall()
        }
    assert db_ids == all_ids

    doctor = run_health_check(cfg)
    assert doctor.healthy is True
    assert doctor.error_count == 0
    assert doctor.warning_count == 0

    rebuilt = rebuild_index(cfg, wipe_derived_dir=True)
    assert rebuilt.nodes_rebuilt == 24
    doctor_after = run_health_check(cfg)
    assert doctor_after.healthy is True
    assert doctor_after.error_count == 0


# ---------------------------------------------------------------------------
# Test 2: Multi-process contention on same predecessor & same active slot
# ---------------------------------------------------------------------------


def test_multiprocess_same_predecessor_and_slot_contention_enforces_single_winner(
    tmp_path: Path,
) -> None:
    cfg = _init_temp_vault(tmp_path, "vault_mp_contention")
    owner = MemoryOS.open(cfg.vault_root, caller_token=_OWNER_TOKEN)
    owner.register_capsule("cap_fluid_slot", rigor_profile=RigorProfile.FLUID)
    owner.register_capsule("cap_strict_slot", rigor_profile=RigorProfile.STRICT)

    # Seed V1 in Fluid capsule for direct supersede contention
    v1 = _make_node(
        capsule_id="cap_fluid_slot",
        scope=SpaceScope.ENTITY_SANDBOX,
        entity_ref="org:acme",
        zone=Zone.FACTUAL,
        title="ACME payment term V1",
        content="Initial payment term NET-30.",
        binding_scope=BindingScope.ENTITY_DEFAULT,
        slot_key="payment_term",
        initial_status=InitialStatus.ACTIVE,
        trust_tier=TrustTier.VERIFIED,
    )
    owner.retain(v1, source=WriteSource.HUMAN, human_confirmed=True)

    # Seed S1 + two competing review candidates in Strict capsule for APPROVE contention
    prov = Provenance(
        source_type="contract",
        source_id="contract-beta-2026",
        locator="contracts/beta-2026.pdf",
        captured_at="2026-12-25T10:00:00Z",
    )
    s1 = _make_node(
        capsule_id="cap_strict_slot",
        scope=SpaceScope.ENTITY_SANDBOX,
        entity_ref="org:beta",
        zone=Zone.FACTUAL,
        title="Beta tax rule S1",
        content="Original tax policy 13%.",
        binding_scope=BindingScope.ENTITY_DEFAULT,
        slot_key="tax_policy",
        initial_status=InitialStatus.ACTIVE,
        trust_tier=TrustTier.VERIFIED,
        provenance=prov,
    )
    owner.retain(s1, source=WriteSource.HUMAN, human_confirmed=True)

    exec_sdk = MemoryOS.open(cfg.vault_root, caller_token=_EXEC_TOKEN)
    cand_a = _make_node(
        capsule_id="cap_strict_slot",
        scope=SpaceScope.ENTITY_SANDBOX,
        entity_ref="org:beta",
        zone=Zone.FACTUAL,
        title="Beta tax rule candidate A",
        content="Proposed tax policy 9% (option A).",
        binding_scope=BindingScope.ENTITY_DEFAULT,
        slot_key="tax_policy",
        initial_status=InitialStatus.CANDIDATE,
        trust_tier=TrustTier.OBSERVED,
        supersedes=s1.id,
        provenance=prov,
        created_at="2026-12-25T10:05:00Z",
    )
    cand_b = _make_node(
        capsule_id="cap_strict_slot",
        scope=SpaceScope.ENTITY_SANDBOX,
        entity_ref="org:beta",
        zone=Zone.FACTUAL,
        title="Beta tax rule candidate B",
        content="Proposed tax policy 6% (option B).",
        binding_scope=BindingScope.ENTITY_DEFAULT,
        slot_key="tax_policy",
        initial_status=InitialStatus.CANDIDATE,
        trust_tier=TrustTier.OBSERVED,
        supersedes=s1.id,
        provenance=prov,
        created_at="2026-12-25T10:06:00Z",
    )
    res_a = exec_sdk.retain(cand_a)
    res_b = exec_sdk.retain(cand_b)
    assert res_a.review_item is not None and res_b.review_item is not None

    ctx = multiprocessing.get_context("spawn")

    # Part A: Simultaneous active supersede of V1
    b1 = ctx.Barrier(2)
    q1 = ctx.Queue()
    pa1 = ctx.Process(
        target=_worker_supersede_contender,
        args=(
            str(cfg.vault_root),
            _EXEC_TOKEN,
            "cap_fluid_slot",
            v1.id,
            "org:acme",
            "payment_term",
            "exec_contender",
            b1,
            q1,
        ),
    )
    pa2 = ctx.Process(
        target=_worker_supersede_contender,
        args=(
            str(cfg.vault_root),
            _REVIEWER_TOKEN,
            "cap_fluid_slot",
            v1.id,
            "org:acme",
            "payment_term",
            "rev_contender",
            b1,
            q1,
        ),
    )
    pa1.start()
    pa2.start()
    pa1.join(timeout=45.0)
    pa2.join(timeout=45.0)
    for proc in (pa1, pa2):
        assert not proc.is_alive() and proc.exitcode == 0
    outcomes_a = [q1.get(timeout=5.0), q1.get(timeout=5.0)]
    winners_a = [o for o in outcomes_a if o["status"] == "won"]
    rejected_a = [o for o in outcomes_a if o["status"] == "rejected"]
    assert len(winners_a) == 1 and len(rejected_a) == 1, f"Unexpected supersede outcomes: {outcomes_a}"

    # Part B: Simultaneous APPROVE of two competing candidates for S1
    b2 = ctx.Barrier(2)
    q2 = ctx.Queue()
    pb1 = ctx.Process(
        target=_worker_approve_contender,
        args=(str(cfg.vault_root), res_a.review_item.review_id, "owner_a", "cand_a", b2, q2),
    )
    pb2 = ctx.Process(
        target=_worker_approve_contender,
        args=(str(cfg.vault_root), res_b.review_item.review_id, "owner_b", "cand_b", b2, q2),
    )
    pb1.start()
    pb2.start()
    pb1.join(timeout=45.0)
    pb2.join(timeout=45.0)
    for proc in (pb1, pb2):
        assert not proc.is_alive() and proc.exitcode == 0
    outcomes_b = [q2.get(timeout=5.0), q2.get(timeout=5.0)]
    winners_b = [o for o in outcomes_b if o["status"] == "won"]
    rejected_b = [o for o in outcomes_b if o["status"] == "rejected"]
    assert len(winners_b) == 1 and len(rejected_b) == 1, f"Unexpected APPROVE outcomes: {outcomes_b}"

    # Part C: Simultaneous empty active slot claim on (cap_fluid_slot, org:gamma, shipping_rule)
    b3 = ctx.Barrier(2)
    q3 = ctx.Queue()
    pc1 = ctx.Process(
        target=_worker_empty_slot_contender,
        args=(
            str(cfg.vault_root),
            _EXEC_TOKEN,
            "cap_fluid_slot",
            "org:gamma",
            "shipping_rule",
            "slot_exec",
            b3,
            q3,
        ),
    )
    pc2 = ctx.Process(
        target=_worker_empty_slot_contender,
        args=(
            str(cfg.vault_root),
            _REVIEWER_TOKEN,
            "cap_fluid_slot",
            "org:gamma",
            "shipping_rule",
            "slot_rev",
            b3,
            q3,
        ),
    )
    pc1.start()
    pc2.start()
    pc1.join(timeout=45.0)
    pc2.join(timeout=45.0)
    for proc in (pc1, pc2):
        assert not proc.is_alive() and proc.exitcode == 0
    outcomes_c = [q3.get(timeout=5.0), q3.get(timeout=5.0)]
    winners_c = [o for o in outcomes_c if o["status"] == "won"]
    rejected_c = [o for o in outcomes_c if o["status"] == "rejected"]
    assert len(winners_c) == 1 and len(rejected_c) == 1, f"Unexpected slot race outcomes: {outcomes_c}"

    # Verify strict single-successor, single-active-slot, acyclic chain & Doctor invariants
    store = TransactionalStore.open(config=cfg)
    kernel = MemoryKernel(store, require_caller=False)
    winner_a_id = winners_a[0]["node_id"]
    winner_b_id = winners_b[0]["activated_node_id"]
    winner_c_id = winners_c[0]["node_id"]

    with store.repository.sqlite.connect() as conn:
        succ_v1 = conn.execute(
            "SELECT id FROM memory_nodes WHERE supersedes = ? AND effective_status IN ('active', 'superseded')",
            (v1.id,),
        ).fetchall()
        assert [str(r["id"]) for r in succ_v1] == [winner_a_id]

        succ_s1 = conn.execute(
            "SELECT id FROM memory_nodes WHERE supersedes = ? AND effective_status IN ('active', 'superseded')",
            (s1.id,),
        ).fetchall()
        assert [str(r["id"]) for r in succ_s1] == [winner_b_id]

        gamma_active = conn.execute(
            "SELECT id FROM memory_nodes WHERE entity_ref = 'org:gamma' AND slot_key = 'shipping_rule' "
            "AND effective_status = 'active'"
        ).fetchall()
        assert [str(r["id"]) for r in gamma_active] == [winner_c_id]

        quarantined = conn.execute(
            "SELECT COUNT(*) FROM memory_nodes WHERE effective_status = 'conflict_quarantined'"
        ).fetchone()[0]
        assert int(quarantined) == 0

    chain_v1 = [row["id"] for row in kernel.get_version_chain(v1.id)]
    assert chain_v1 == [v1.id, winner_a_id]
    chain_s1 = [row["id"] for row in kernel.get_version_chain(s1.id)]
    assert chain_s1 == [s1.id, winner_b_id]

    doctor = run_health_check(cfg)
    assert doctor.healthy is True
    assert doctor.error_count == 0

    # Rebuild from authoritative disk files and re-verify identical single-winner state
    rebuild_index(cfg, wipe_derived_dir=True)
    store_rebuilt = TransactionalStore.open(config=cfg)
    kernel_rebuilt = MemoryKernel(store_rebuilt, require_caller=False)
    assert [row["id"] for row in kernel_rebuilt.get_version_chain(v1.id)] == [v1.id, winner_a_id]
    assert [row["id"] for row in kernel_rebuilt.get_version_chain(s1.id)] == [s1.id, winner_b_id]
    assert run_health_check(cfg).healthy is True


# ---------------------------------------------------------------------------
# Test 3: Lossless 384d <-> 1024d bidirectional migration + live concurrent reads
# ---------------------------------------------------------------------------


def test_cross_generation_vector_migration_384_to_1024_and_back_lossless_with_concurrent_reads(
    tmp_path: Path,
) -> None:
    cfg = _init_temp_vault(tmp_path, "vault_vector_migration")
    keychain = InMemoryKeychainBackend()
    key_mgr = VaultKeyManager(cfg, keychain=keychain)
    key_mgr.initialize_vault_keys()

    owner_sdk = MemoryOS.open(cfg.vault_root, caller_token=_OWNER_TOKEN, key_manager=key_mgr)
    owner_sdk.register_capsule("cap_trade", rigor_profile=RigorProfile.BALANCED)
    owner_sdk.register_capsule("cap_eng", rigor_profile=RigorProfile.FLUID)
    owner_sdk.register_capsule("cap_legacy_frozen", rigor_profile=RigorProfile.BALANCED)

    # Seed Core Self + active bilingual nodes + frozen node + pending candidate
    core_node = _make_node(
        capsule_id=SpaceScope.CORE_SELF.value,
        scope=SpaceScope.CORE_SELF,
        zone=Zone.PROCEDURAL,
        title="核心方法论 长期复盘纪律",
        content="坚持跨项目复盘与白盒可审计记忆治理原则。",
        initial_status=InitialStatus.ACTIVE,
        trust_tier=TrustTier.VERIFIED,
        immune=True,
    )
    owner_sdk.retain(core_node, source=WriteSource.HUMAN, human_confirmed=True)

    bilingual_specs = [
        ("cap_eng", "精密激光焊接 M3_H_10 工艺参数", "精密激光焊接设备 M3_H_10 脉冲功率与氮气保护标准。"),
        ("cap_trade", "Cross-border customs clearance SOP", "Standard cross-border customs clearance SOP and HS code audit."),
        ("cap_eng", "电机控制回路 2x12S 散热测试", "无刷驱动板 2x12S 满载温升与过流保护阈值实测记录。"),
        ("cap_trade", "欧洲客户发票与原产地证核对", "出口德国机械零部件原产地证 CO 与商业发票一致核验。"),
        ("cap_eng", "嵌入式离线向量检索架构笔记", "本地 sqlite-vec 与 FTS5 双通道混合检索压测观察。"),
        ("cap_trade", "Nordic distributor SLA review", "Quarterly distributor SLA delivery and warranty checklist."),
        ("cap_eng", "电源模块 T3-Pro 浪涌防护整改", "电源板 T3-Pro 经过 TVS 二极管升级后通过浪涌测试。"),
        ("cap_trade", "海运集装箱防潮封装清单", "精密金属件海运防锈油膜与干燥剂配比标准操作流程。"),
        ("cap_eng", "固件 OTA 回滚签名校验流程", "双分区引导程序验签失败时自动回退至上一稳定镜像。"),
        ("cap_trade", "Supplier onboarding compliance", "ISO9001 quality audit and sample inspection checklist."),
    ]
    active_non_secret_ids: set[str] = {core_node.id}
    for idx, (cap_id, title, content) in enumerate(bilingual_specs):
        node = _make_node(
            capsule_id=cap_id,
            scope=SpaceScope.CAPSULE,
            zone=Zone.FACTUAL if idx % 2 == 0 else Zone.PROCEDURAL,
            title=title,
            content=content,
            initial_status=InitialStatus.ACTIVE,
            trust_tier=TrustTier.OBSERVED,
            created_at=f"2026-12-25T10:{idx:02d}:00Z",
        )
        owner_sdk.retain(node, source=WriteSource.HUMAN, human_confirmed=True)
        active_non_secret_ids.add(node.id)

    # Seed one active node inside cap_legacy_frozen, then freeze cap_legacy_frozen in-place (D-2)
    frozen_node = _make_node(
        capsule_id="cap_legacy_frozen",
        scope=SpaceScope.CAPSULE,
        zone=Zone.SUMMARY,
        title="2024 历史项目复盘归档",
        content="已完成封存的历史项目总结记录。",
        initial_status=InitialStatus.ACTIVE,
        trust_tier=TrustTier.VERIFIED,
    )
    owner_sdk.retain(frozen_node, source=WriteSource.HUMAN, human_confirmed=True)
    active_non_secret_ids.add(frozen_node.id)

    owner_sdk._store.save_capsule(
        CapsuleMetadata(
            capsule_id="cap_legacy_frozen",
            schema_version="2.1.2",
            rigor_profile=RigorProfile.BALANCED,
            capsule_status=CapsuleStatus.FROZEN,
            created_at="2026-12-25T09:00:00Z",
            frozen_at="2026-12-25T10:30:00Z",
        )
    )

    # Seed one non-active candidate node (must NOT be embedded by default active-only migration)
    cand_node = _make_node(
        capsule_id="cap_trade",
        scope=SpaceScope.CAPSULE,
        zone=Zone.PROCEDURAL,
        title="待审候选流程草案",
        content="尚未批准的候选采购审查草案。",
        initial_status=InitialStatus.CANDIDATE,
        trust_tier=TrustTier.INFERRED,
    )
    owner_sdk.retain(cand_node, source=WriteSource.AI_CONVERSATION, human_confirmed=False)

    # Seed 2 genuine AES-256-GCM vault_secret envelopes (MUST NEVER enter vectors.db!)
    secret_ids: set[str] = set()
    crypto_session = key_mgr.unlock_with_keychain()
    try:
        for s_idx in range(2):
            sec_node = _make_node(
                capsule_id="cap_trade",
                scope=SpaceScope.CAPSULE,
                zone=Zone.FACTUAL,
                title=f"Secret API Credential {s_idx}",
                content=f"Top secret vault_secret payload token_material_{s_idx}_xyz987654321",
                privacy_level=PrivacyLevel.VAULT_SECRET,
                initial_status=InitialStatus.ACTIVE,
                trust_tier=TrustTier.VERIFIED,
            )
            owner_sdk.retain(
                sec_node,
                source=WriteSource.HUMAN,
                human_confirmed=True,
                crypto_session=crypto_session,
            )
            secret_ids.add(sec_node.id)
    finally:
        crypto_session.close()

    expected_active_count = len(active_non_secret_ids)
    assert expected_active_count == 12
    assert len(secret_ids) == 2

    # Initial embedding index with 384d lightweight model
    provider_384 = HashEmbeddingProvider(MODEL_SPECS[ModelProfile.LIGHTWEIGHT_MULTILINGUAL])
    provider_1024 = HashEmbeddingProvider(MODEL_SPECS[ModelProfile.BGE_M3_QUANTIZED])
    embedder = HotSwappableEmbedder(provider_384)
    vec_store = SqliteVecStore(cfg)
    worker = AsyncEmbeddingWorker(cfg, embedder=embedder, vec_store=vec_store, batch_size=4)
    enqueued_init = worker.enqueue_missing_nodes()
    assert enqueued_init == expected_active_count
    assert worker.drain(timeout=15.0) is True
    init_meta = vec_store.get_active_model_meta()
    assert init_meta is not None
    assert (init_meta.model_gen_id, init_meta.dimension) == (
        "multilingual-e5-small-onnx-int8-v1",
        384,
    )

    # Snapshot 100% recursive SHA-256 of ALL authoritative files BEFORE migration!
    before_hashes = _snapshot_authoritative_hashes(cfg.vault_root)
    assert len(before_hashes) >= 18  # nodes + capsules + 2 secrets + vault.yaml + vault_keys.json + review

    # Authenticate owner VerifiedCaller via CallerRegistry for VectorModelMigrator
    registry = CallerRegistry()
    registry.register_token(
        _OWNER_TOKEN,
        CallerProfile(
            profile_id="owner_human",
            allowed_capsules=frozenset({"*"}),
            max_privacy_level=PrivacyLevel.VAULT_SECRET,
            allow_write=True,
            allow_frozen_read=True,
            allow_secret_unlock=True,
            is_human=True,
        ),
    )
    owner_caller = registry.authenticate(_OWNER_TOKEN)
    migrator = VectorModelMigrator(
        cfg,
        embedder=embedder,
        vec_store=vec_store,
        worker=worker,
        batch_size=4,
    )

    # Launch real concurrent spawn reader process hammering HybridSearch + Doctor during migration!
    ctx = multiprocessing.get_context("spawn")
    ready_evt = ctx.Event()
    stop_evt = ctx.Event()
    reader_q = ctx.Queue()
    reader_proc = ctx.Process(
        target=_worker_concurrent_reader_during_migration,
        args=(str(cfg.vault_root), _REVIEWER_TOKEN, ready_evt, stop_evt, reader_q),
    )
    reader_proc.start()
    assert ready_evt.wait(timeout=20.0), "Concurrent reader worker failed to initialize in time"

    try:
        # Step A: Migrate 384d -> 1024d (bge-m3-onnx-int8-v1)
        report_up = migrator.migrate(provider_1024, caller=owner_caller, drain_timeout_sec=30.0)
        assert isinstance(report_up, ModelMigrationReport)
        assert report_up.previous_model_gen_id == "multilingual-e5-small-onnx-int8-v1"
        assert report_up.previous_dimension == 384
        assert report_up.new_model_gen_id == "bge-m3-onnx-int8-v1"
        assert report_up.new_dimension == 1024
        assert report_up.reembedded_count == expected_active_count
        assert report_up.skipped_secret_count == 2
        assert report_up.failed_count == 0
        assert report_up.active_vector_count == expected_active_count
        assert report_up.drained is True
        assert report_up.elapsed_ms > 0.0

        meta_up = vec_store.get_active_model_meta()
        assert meta_up is not None
        assert (meta_up.model_gen_id, meta_up.dimension) == ("bge-m3-onnx-int8-v1", 1024)
        embedded_up = vec_store.get_embedded_meta_map()
        assert set(embedded_up.keys()) == active_non_secret_ids
        assert all(gen == "bge-m3-onnx-int8-v1" for gen, _sha in embedded_up.values())
        assert secret_ids.isdisjoint(embedded_up.keys())
        assert cand_node.id not in embedded_up

        # Verify HybridSearch works cleanly on 1024d with positive vector similarity & zero secrets
        store_main = TransactionalStore.open(config=cfg)
        engine_1024 = HybridSearchEngine(
            store_main,
            embedder=embedder,
            vec_store=vec_store,
            scoring_config=ScoringConfig(
                scoring_config_version="v2.1.2-t63-eval",
                dataset_version="t63-synth-1.0.0",
                model_gen_id="bge-m3-onnx-int8-v1",
                theta_hybrid=0.0,
            ),
            caller_guard=CallerGuard(),
            require_caller=True,
        )
        res_zh_1024 = engine_1024.search(
            "精密激光焊接 M3_H_10 工艺参数", limit=5, caller=owner_caller
        )
        assert len(res_zh_1024.results) >= 1
        assert res_zh_1024.results[0].s_vec > 0.0
        assert "M3_H_10" in res_zh_1024.results[0].title
        assert secret_ids.isdisjoint({item.node_id for item in res_zh_1024.results})

        res_en_1024 = engine_1024.search(
            "cross-border customs clearance SOP", limit=5, caller=owner_caller
        )
        assert len(res_en_1024.results) >= 1
        assert res_en_1024.results[0].s_vec > 0.0
        assert "customs clearance" in res_en_1024.results[0].title.lower()

        # Step B: Migrate back 1024d -> 384d (multilingual-e5-small-onnx-int8-v1) via migrate_to_profile
        report_down = migrator.migrate_to_profile(
            ModelProfile.LIGHTWEIGHT_MULTILINGUAL,
            caller=owner_caller,
            use_hash_provider=True,
            drain_timeout_sec=30.0,
        )
        assert report_down.previous_model_gen_id == "bge-m3-onnx-int8-v1"
        assert report_down.previous_dimension == 1024
        assert report_down.new_model_gen_id == "multilingual-e5-small-onnx-int8-v1"
        assert report_down.new_dimension == 384
        assert report_down.reembedded_count == expected_active_count
        assert report_down.skipped_secret_count == 2
        assert report_down.failed_count == 0
        assert report_down.active_vector_count == expected_active_count
        assert report_down.drained is True
        assert report_down.elapsed_ms > 0.0

        meta_down = vec_store.get_active_model_meta()
        assert meta_down is not None
        assert (meta_down.model_gen_id, meta_down.dimension) == (
            "multilingual-e5-small-onnx-int8-v1",
            384,
        )
        embedded_down = vec_store.get_embedded_meta_map()
        assert set(embedded_down.keys()) == active_non_secret_ids
        assert secret_ids.isdisjoint(embedded_down.keys())

        # Verify HybridSearch works cleanly back on 384d
        engine_384 = HybridSearchEngine(
            store_main,
            embedder=embedder,
            vec_store=vec_store,
            scoring_config=ScoringConfig(
                scoring_config_version="v2.1.2-t63-eval",
                dataset_version="t63-synth-1.0.0",
                model_gen_id="multilingual-e5-small-onnx-int8-v1",
                theta_hybrid=0.0,
            ),
            caller_guard=CallerGuard(),
            require_caller=True,
        )
        res_zh_384 = engine_384.search("电源模块 T3-Pro 浪涌防护整改", limit=5, caller=owner_caller)
        assert len(res_zh_384.results) >= 1
        assert res_zh_384.results[0].s_vec > 0.0
        assert "T3-Pro" in res_zh_384.results[0].title
        assert secret_ids.isdisjoint({item.node_id for item in res_zh_384.results})
    finally:
        stop_evt.set()
        reader_proc.join(timeout=30.0)
        if reader_proc.is_alive():
            reader_proc.kill()
            reader_proc.join(timeout=5.0)
            pytest.fail("Concurrent reader process timed out during migration")

    assert reader_proc.exitcode == 0, f"Concurrent reader crashed with exitcode={reader_proc.exitcode}"
    reader_stats = reader_q.get(timeout=5.0)
    assert reader_stats["unexpected_errors"] == [], (
        f"Concurrent reader hit errors during live migration: {reader_stats['unexpected_errors']}"
    )
    assert reader_stats["read_cycles"] >= 3
    assert reader_stats["doctor_cycles"] >= 2
    assert reader_stats["doctor_unhealthy"] == 0

    # Verify 0 vault_secret rows in embedding_jobs as well
    with store_main.repository.sqlite.connect() as conn:
        sec_jobs = conn.execute(
            "SELECT COUNT(*) FROM embedding_jobs WHERE node_id IN (?, ?)",
            tuple(sorted(secret_ids)),
        ).fetchone()[0]
    assert int(sec_jobs) == 0

    # Verify 100.0% bit-identical recursive SHA-256 across ALL authoritative paths!
    after_hashes = _snapshot_authoritative_hashes(cfg.vault_root)
    assert after_hashes == before_hashes, "Authoritative files changed during vector migration!"

    doctor_final = run_health_check(cfg)
    assert doctor_final.healthy is True
    assert doctor_final.error_count == 0
    assert doctor_final.warning_count == 0


# ---------------------------------------------------------------------------
# Test 4: CallerGuard authorization, code hygiene & CLI zero-cold-load check
# ---------------------------------------------------------------------------


def test_model_migrator_caller_guard_cli_zero_cold_load_and_code_hygiene(
    tmp_path: Path,
) -> None:
    cfg = _init_temp_vault(tmp_path, "vault_migrator_acl")
    owner = MemoryOS.open(cfg.vault_root, caller_token=_OWNER_TOKEN)
    owner.register_capsule("cap_trade", rigor_profile=RigorProfile.BALANCED)
    n1 = _make_node(
        capsule_id="cap_trade",
        scope=SpaceScope.CAPSULE,
        zone=Zone.FACTUAL,
        title="Baseline node",
        content="Vector baseline for ACL check.",
    )
    owner.retain(n1, source=WriteSource.HUMAN, human_confirmed=True)

    provider_384 = HashEmbeddingProvider(MODEL_SPECS[ModelProfile.LIGHTWEIGHT_MULTILINGUAL])
    provider_1024 = HashEmbeddingProvider(MODEL_SPECS[ModelProfile.BGE_M3_QUANTIZED])
    embedder = HotSwappableEmbedder(provider_384)
    vec_store = SqliteVecStore(cfg)
    worker = AsyncEmbeddingWorker(cfg, embedder=embedder, vec_store=vec_store)
    worker.enqueue_missing_nodes()
    assert worker.drain(timeout=10.0) is True

    migrator = VectorModelMigrator(cfg, embedder=embedder, vec_store=vec_store, worker=worker)

    registry = CallerRegistry()
    registry.register_token(
        _RO_TOKEN,
        CallerProfile(
            profile_id="ro_all",
            allowed_capsules=frozenset({"*"}),
            max_privacy_level=PrivacyLevel.PERSONAL,
            allow_write=False,
        ),
    )
    ro_caller = registry.authenticate(_RO_TOKEN)
    registry.register_token(
        _SCOPED_TOKEN,
        CallerProfile(
            profile_id="scoped_writer",
            allowed_capsules=frozenset({"cap_trade"}),
            max_privacy_level=PrivacyLevel.PERSONAL,
            allow_write=True,
        ),
    )
    scoped_caller = registry.authenticate(_SCOPED_TOKEN)

    # 1. None / forged caller -> CallerAuthError
    with pytest.raises(CallerAuthError):
        migrator.migrate(provider_1024, caller=None)  # type: ignore[arg-type]

    class _ForgedCaller:
        profile = CallerProfile(
            profile_id="forged",
            allowed_capsules=frozenset({"*"}),
            max_privacy_level=PrivacyLevel.VAULT_SECRET,
            allow_write=True,
            is_human=True,
        )
        _issuer_token = object()

    with pytest.raises(CallerAuthError):
        migrator.migrate(provider_1024, caller=_ForgedCaller())  # type: ignore[arg-type]

    # 2. Read-only full-vault caller -> CallerPermissionError
    with pytest.raises(CallerPermissionError):
        migrator.migrate(provider_1024, caller=ro_caller)
    with pytest.raises(CallerPermissionError):
        migrator.migrate_to_profile(
            ModelProfile.BGE_M3_QUANTIZED, caller=ro_caller, use_hash_provider=True
        )

    # 3. Scoped capsule writable caller (no '*') -> CallerPermissionError
    with pytest.raises(CallerPermissionError):
        migrator.migrate(provider_1024, caller=scoped_caller)
    with pytest.raises(CallerPermissionError):
        migrator.migrate_to_profile(
            ModelProfile.BGE_M3_QUANTIZED, caller=scoped_caller, use_hash_provider=True
        )

    # 4. Verify rejected attempts left vector_index_meta & embedder 100% untouched
    meta = vec_store.get_active_model_meta()
    assert meta is not None
    assert (meta.model_gen_id, meta.dimension) == ("multilingual-e5-small-onnx-int8-v1", 384)
    assert embedder.model_gen_id == "multilingual-e5-small-onnx-int8-v1"

    # 5. Invalid provider rejected cleanly for authorized caller
    registry.register_token(
        _OWNER_TOKEN,
        CallerProfile(
            profile_id="owner",
            allowed_capsules=frozenset({"*"}),
            max_privacy_level=PrivacyLevel.VAULT_SECRET,
            allow_write=True,
            is_human=True,
        ),
    )
    owner_caller = registry.authenticate(_OWNER_TOKEN)
    with pytest.raises(ModelMigrationError):
        migrator.migrate(object(), caller=owner_caller)  # type: ignore[arg-type]

    # 5b. Proof by execution: vault.lock is RELEASED before embed_passages() inference runs
    lock_free_observations: list[bool] = []

    class _LockProbeProvider:
        def __init__(self, inner: HashEmbeddingProvider) -> None:
            self._inner = inner

        @property
        def spec(self) -> Any:
            return self._inner.spec

        @property
        def model_gen_id(self) -> str:
            return self._inner.model_gen_id

        @property
        def dimension(self) -> int:
            return self._inner.dimension

        def embed_passages(self, texts: Any) -> list[list[float]]:
            # Non-reentrant raw VaultFileLock on a fresh FD succeeds ONLY if vault.lock is free!
            with VaultFileLock(cfg.vault_lock_path, timeout_sec=0.5):
                lock_free_observations.append(True)
            return self._inner.embed_passages(texts)

        def embed_queries(self, texts: Any) -> list[list[float]]:
            return self._inner.embed_queries(texts)

        def close(self) -> None:
            self._inner.close()

    probe_report = migrator.migrate(_LockProbeProvider(provider_1024), caller=owner_caller)
    assert probe_report.drained is True
    assert probe_report.reembedded_count == 1
    assert lock_free_observations == [True]
    assert probe_report.to_dict()["new_dimension"] == 1024

    # 6. AST hygiene audit on model_migrator.py (zero fault_hook, <= 150L/func, zero heavy imports)
    src_path = Path(__file__).resolve().parents[2] / "synapse_core/consolidation/model_migrator.py"
    src_text = src_path.read_text(encoding="utf-8")
    assert "fault_hook" not in src_text
    tree = ast.parse(src_text)
    heavy_mods = {"onnxruntime", "tokenizers", "numpy", "apsw", "sqlite_vec"}
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            span = (node.end_lineno or node.lineno) - node.lineno + 1
            assert span <= 150, f"Function {node.name} exceeds 150 lines ({span})"
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert alias.name.split(".")[0] not in heavy_mods
        if isinstance(node, ast.ImportFrom) and node.module:
            assert node.module.split(".")[0] not in heavy_mods

    # 7. CLI short commands (doctor / rebuild-index) remain zero-cold-load for ML/vector/migrator
    probe_code = (
        "import sys; "
        "from synapse_core.interfaces.cli import main; "
        f"rc1 = main(['doctor', '--vault', {str(cfg.vault_root)!r}]); "
        f"rc2 = main(['rebuild-index', '--vault', {str(cfg.vault_root)!r}]); "
        "loaded = [m for m in ('onnxruntime', 'tokenizers', 'apsw', 'sqlite_vec', "
        "'synapse_core.consolidation.model_migrator') if m in sys.modules]; "
        "assert rc1 == 0 and rc2 == 0, (rc1, rc2); "
        "assert not loaded, f'Unexpected cold-loaded modules: {loaded}'; "
        "print('ZERO_COLD_LOAD_OK')"
    )
    proc = subprocess.run(
        [sys.executable, "-c", probe_code],
        cwd=str(Path(__file__).resolve().parents[2]),
        capture_output=True,
        text=True,
        timeout=30.0,
        check=False,
    )
    assert proc.returncode == 0, f"CLI zero-cold-load check failed:\n{proc.stdout}\n{proc.stderr}"
    assert "ZERO_COLD_LOAD_OK" in proc.stdout
