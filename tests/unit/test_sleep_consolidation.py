"""TDD & security test suite for Phase 6 / Task 6.1 — Slow-Channel Sleep Consolidation
Protocol (``memory_sleep_prepare`` / ``memory_sleep_commit``).

Validates ``DEVELOPMENT_ROADMAP.md`` Task 6.1 and ``docs/ARCHITECTURE_v2.1.md`` (§2.2, §2.4):
- Zero built-in LLM API Key / zero external network SDK dependencies (host-driven protocol).
- ``prepare`` returns strictly read-only, CallerGuard-filtered unconsolidated episodic/working
  clusters, never mixes entities inside ``Strict`` capsules, excludes ``frozen``/``distilling``
  and ``vault_secret``, and skips already-consolidated sources on subsequent runs.
- ``commit`` enforces Rigor gates (``Strict`` ALL -> ``candidate`` + ``review_inbox/``;
  ``Balanced`` ``procedural`` -> ``candidate`` + ``review_inbox/``, ``summary`` -> active
  ``[INFERRED]``; ``Fluid`` -> auto-active ``[INFERRED]``), persists 100% ``DERIVED_FROM``
  edges into authoritative ``.md`` YAML ``relations[]``, preserves original ``.md`` SHA-256,
  survives full ``rebuild_index(wipe_derived_dir=True)``, and enforces MCP ACL & firewalls.
"""

from __future__ import annotations

import ast
import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import anyio
import pytest
import yaml
from mcp.client.session import ClientSession
from mcp.shared.memory import create_client_server_memory_streams

from synapse_core.config import SynapseConfig, VaultPathGuard
from synapse_core.consolidation.sleep_protocol import (
    SleepConsolidationError,
    SleepConsolidationProtocol,
    SleepProposal,
)
from synapse_core.doctor.health_check import run_health_check
from synapse_core.doctor.rebuilder import rebuild_index
from synapse_core.interfaces.mcp_server import create_mcp_server
from synapse_core.kernel.conflict import ReviewDecision
from synapse_core.kernel.memory_kernel import MemoryKernel
from synapse_core.kernel.models import (
    BindingScope,
    InitialStatus,
    MemoryNode,
    PrivacyLevel,
    Provenance,
    RelationType,
    RigorProfile,
    SpaceScope,
    TrustTier,
    Zone,
    generate_ulid,
)
from synapse_core.kernel.rigor import INFERRED_BADGE, RigorPolicyError, WriteSource
from synapse_core.kernel.security import (
    CallerGuard,
    CallerPermissionError,
    CallerProfile,
    CallerRegistry,
    CredentialFirewallError,
    VerifiedCaller,
    hash_caller_token,
)
from synapse_core.kernel.spaces import (
    CapsuleReadOnlyError,
    CoreSelfPromotionError,
    EntitySandboxBoundaryError,
)
from synapse_core.storage.crypto import InMemoryKeychainBackend, VaultKeyManager
from synapse_core.storage.journal import IdempotencyConflictError
from synapse_core.storage.transactional_store import TransactionalStore
from synapse_core.storage.vault_files import parse_node_markdown

REPO_ROOT = Path(__file__).resolve().parents[2]
SLEEP_MODULE_PATH = REPO_ROOT / "synapse_core" / "consolidation" / "sleep_protocol.py"

_TOKENS: dict[str, str] = {
    "sleep_owner": "sleep61_tok_owner_001",
    "sleep_ro": "sleep61_tok_ro_002",
    "sleep_scoped_strict_pub": "sleep61_tok_strict_pub_003",
}


@dataclass
class _SleepHarness:
    cfg: SynapseConfig
    store: TransactionalStore
    kernel: MemoryKernel
    protocol: SleepConsolidationProtocol
    callers: dict[str, VerifiedCaller]
    nodes: dict[str, MemoryNode]
    prov_doc: Provenance


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _write_vault_yaml(cfg: SynapseConfig) -> None:
    vault_yaml = {
        "schema_version": "2.1.2",
        "caller_profiles": [
            {
                "profile_id": "sleep_owner",
                "token_sha256": hash_caller_token(_TOKENS["sleep_owner"]),
                "allowed_capsules": ["*"],
                "max_privacy_level": "vault_secret",
                "allow_write": True,
                "allow_frozen_read": True,
                "allow_secret_unlock": True,
                "is_human": True,
            },
            {
                "profile_id": "sleep_ro",
                "token_sha256": hash_caller_token(_TOKENS["sleep_ro"]),
                "allowed_capsules": ["*"],
                "max_privacy_level": "personal",
                "allow_write": False,
                "allow_frozen_read": False,
                "allow_secret_unlock": False,
                "is_human": False,
            },
            {
                "profile_id": "sleep_scoped_strict_pub",
                "token_sha256": hash_caller_token(_TOKENS["sleep_scoped_strict_pub"]),
                "allowed_capsules": ["cap_strict"],
                "max_privacy_level": "public",
                "allow_write": True,
                "allow_frozen_read": False,
                "allow_secret_unlock": False,
                "is_human": False,
            },
        ],
    }
    cfg.vault_config_path.write_text(yaml.safe_dump(vault_yaml, sort_keys=False), encoding="utf-8")


def _build_sleep_harness(tmp_path: Path, name: str) -> _SleepHarness:
    vault_root = tmp_path / name
    VaultPathGuard.assert_not_formal_vault(vault_root)
    VaultPathGuard.initialize_vault_skeleton(vault_root)
    (vault_root / "frozen_capsules").mkdir(exist_ok=True)

    docs_dir = vault_root / "docs"
    docs_dir.mkdir(exist_ok=True)
    doc_bytes = b"# Nordic Ops Log v1\nVerified compliance protocol for customs clearance.\n"
    (docs_dir / "nordic_ops_v1.md").write_bytes(doc_bytes)
    prov_doc = Provenance(
        source_type="local_file",
        source_id="docs/nordic_ops_v1.md",
        locator="section:1",
        content_hash=hashlib.sha256(doc_bytes).hexdigest(),
        captured_at="2026-12-10T00:00:00Z",
        verified_by="sleep_owner",
    )

    cfg = SynapseConfig(vault_root=vault_root, code_root=tmp_path / f"code_{name}")
    store = TransactionalStore.open(config=cfg, prefer_fullfsync=False)
    km = VaultKeyManager(cfg, keychain=InMemoryKeychainBackend())
    km.initialize_vault_keys()
    sec_session = km.unlock_with_keychain()
    _write_vault_yaml(cfg)

    reg = CallerRegistry()
    reg.register_token(
        _TOKENS["sleep_owner"],
        CallerProfile(
            profile_id="sleep_owner",
            allowed_capsules=frozenset({"*"}),
            max_privacy_level=PrivacyLevel.VAULT_SECRET,
            allow_write=True,
            allow_frozen_read=True,
            allow_secret_unlock=True,
            is_human=True,
        ),
    )
    reg.register_token(
        _TOKENS["sleep_ro"],
        CallerProfile(
            profile_id="sleep_ro",
            allowed_capsules=frozenset({"*"}),
            max_privacy_level=PrivacyLevel.PERSONAL,
            allow_write=False,
            allow_frozen_read=False,
            allow_secret_unlock=False,
            is_human=False,
        ),
    )
    reg.register_token(
        _TOKENS["sleep_scoped_strict_pub"],
        CallerProfile(
            profile_id="sleep_scoped_strict_pub",
            allowed_capsules=frozenset({"cap_strict"}),
            max_privacy_level=PrivacyLevel.PUBLIC,
            allow_write=True,
            allow_frozen_read=False,
            allow_secret_unlock=False,
            is_human=False,
        ),
    )
    callers = {pid: reg.authenticate(tok) for pid, tok in _TOKENS.items()}
    owner = callers["sleep_owner"]
    guard = CallerGuard()
    kernel = MemoryKernel(store, caller_guard=guard, key_manager=km, require_caller=True)

    for cid, rigor in (
        ("cap_strict", RigorProfile.STRICT),
        ("cap_bal", RigorProfile.BALANCED),
        ("cap_fluid", RigorProfile.FLUID),
        ("cap_frozen", RigorProfile.BALANCED),
        ("cap_distilling", RigorProfile.BALANCED),
    ):
        kernel.spaces.register_capsule(cid, rigor_profile=rigor, created_at="2026-12-01T00:00:00Z")

    def _mk(
        *,
        cid: str,
        zone: Zone,
        scope: SpaceScope,
        title: str,
        content: str,
        ent: str | None = None,
        priv: PrivacyLevel = PrivacyLevel.PUBLIC,
        prov: Provenance | None = None,
        ts: str = "2026-12-12T08:00:00Z",
    ) -> MemoryNode:
        return MemoryNode(
            id=generate_ulid(),
            capsule_id=cid,
            zone=zone,
            scope=scope,
            entity_ref=ent,
            title=title,
            content=content,
            binding_scope=BindingScope.STANDALONE,
            initial_status=InitialStatus.ACTIVE,
            immune=False,
            trust_tier=TrustTier.OBSERVED,
            provenance=prov,
            created_at=ts,
            privacy_level=priv,
            public_alias="[LOCKED SECRET]" if priv == PrivacyLevel.VAULT_SECRET else None,
        )

    nodes: dict[str, MemoryNode] = {
        "strict_a1": _mk(
            cid="cap_strict", zone=Zone.EPISODIC, scope=SpaceScope.ENTITY_SANDBOX, ent="org:alpha",
            title="Alpha 鹿特丹清关延误记录 #1", content="Alpha 首次发货缺少原产地证书导致延误 24 小时。",
            prov=prov_doc, ts="2026-12-12T08:01:00Z",
        ),
        "strict_a2": _mk(
            cid="cap_strict", zone=Zone.EPISODIC, scope=SpaceScope.ENTITY_SANDBOX, ent="org:alpha",
            title="Alpha 鹿特丹清关复核记录 #2", content="Alpha 提前 48 小时核对箱单与发票后顺利清关。",
            prov=prov_doc, ts="2026-12-12T08:02:00Z",
        ),
        "strict_a_priv": _mk(
            cid="cap_strict", zone=Zone.EPISODIC, scope=SpaceScope.ENTITY_SANDBOX, ent="org:alpha",
            title="Alpha 个人内部备注", content="仅 personal 级别可见的 Alpha 谈判细节。",
            priv=PrivacyLevel.PERSONAL, prov=prov_doc, ts="2026-12-12T08:03:00Z",
        ),
        "strict_b1": _mk(
            cid="cap_strict", zone=Zone.EPISODIC, scope=SpaceScope.ENTITY_SANDBOX, ent="org:beta",
            title="Beta 汉堡港验货记录", content="Beta 客户要求木托盘附带熏蒸证明。",
            prov=prov_doc, ts="2026-12-12T08:04:00Z",
        ),
        "strict_cap_noprov": _mk(
            cid="cap_strict", zone=Zone.WORKING, scope=SpaceScope.CAPSULE, ent=None,
            title="Strict 舱无血统草稿", content="零散草稿记录，无外部文档 provenance。",
            prov=None, ts="2026-12-12T08:05:00Z",
        ),
        "bal_e1": _mk(
            cid="cap_bal", zone=Zone.EPISODIC, scope=SpaceScope.CAPSULE,
            title="Atlas 发布窗口回滚记录", content="周四晚间发布前需先冻结定时任务再切流量。",
            ts="2026-12-12T08:06:00Z",
        ),
        "bal_e2": _mk(
            cid="cap_bal", zone=Zone.WORKING, scope=SpaceScope.CAPSULE,
            title="Atlas 灰度观测草稿", content="灰度 10% 观察 15 分钟 P95 无抖动后再全量。",
            ts="2026-12-12T08:07:00Z",
        ),
        "fluid_e1": _mk(
            cid="cap_fluid", zone=Zone.EPISODIC, scope=SpaceScope.CAPSULE,
            title="手冲耶加雪菲水温记录", content="92 度水温、1:15 粉水比花香最清晰。",
            ts="2026-12-12T08:08:00Z",
        ),
        "fluid_e2": _mk(
            cid="cap_fluid", zone=Zone.EPISODIC, scope=SpaceScope.CAPSULE,
            title="三段式注水萃取记录", content="闷蒸 30 秒后分两段缓慢注水，甜感均衡。",
            ts="2026-12-12T08:09:00Z",
        ),
        "frozen_e1": _mk(
            cid="cap_frozen", zone=Zone.EPISODIC, scope=SpaceScope.CAPSULE,
            title="封存旧项目经历", content="FROZEN_SLEEP_SENTINEL 历史经历不得进入睡眠簇。",
            ts="2026-12-12T08:10:00Z",
        ),
        "distilling_e1": _mk(
            cid="cap_distilling", zone=Zone.EPISODIC, scope=SpaceScope.CAPSULE,
            title="整理态只读舱经历", content="DISTILLING_SLEEP_SENTINEL 只读舱不得进入睡眠簇。",
            ts="2026-12-12T08:11:00Z",
        ),
        "secret_e1": _mk(
            cid="cap_bal", zone=Zone.EPISODIC, scope=SpaceScope.CAPSULE,
            title="绝密口令经历", content="SLEEP_VAULT_SECRET_NEVER_EXPOSE_998877",
            priv=PrivacyLevel.VAULT_SECRET, ts="2026-12-12T08:12:00Z",
        ),
    }

    for node in nodes.values():
        if node.privacy_level == PrivacyLevel.VAULT_SECRET:
            kernel.retain(node, caller=owner, crypto_session=sec_session, human_confirmed=True)
        else:
            kernel.retain(node, source=WriteSource.HUMAN, human_confirmed=True, caller=owner)

    kernel.spaces.begin_distillation("cap_frozen")
    kernel.spaces.freeze_capsule("cap_frozen")
    kernel.spaces.begin_distillation("cap_distilling")

    protocol = SleepConsolidationProtocol(kernel, caller_guard=guard, require_caller=True)
    return _SleepHarness(
        cfg=cfg,
        store=store,
        kernel=kernel,
        protocol=protocol,
        callers=callers,
        nodes=nodes,
        prov_doc=prov_doc,
    )


# ---------------------------------------------------------------------------
# 1. Prepare Clustering, Strict Entity Isolation, ACL Filtering & Zero LLM SDKs
# ---------------------------------------------------------------------------


def test_sleep_prepare_clusters_by_capsule_and_entity_excludes_frozen_secrets_and_already_consolidated(
    tmp_path: Path,
) -> None:
    # Host-driven zero-API-key check: sleep_protocol.py must never import LLM or network SDKs
    tree = ast.parse(SLEEP_MODULE_PATH.read_text(encoding="utf-8"))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    forbidden_pkgs = {"openai", "anthropic", "google", "httpx", "requests", "urllib", "socket", "aiohttp"}
    assert not (imported & forbidden_pkgs), f"sleep_protocol.py must not import network/LLM packages: {imported & forbidden_pkgs}"

    h = _build_sleep_harness(tmp_path, "sleep_prepare")
    prep_owner = h.protocol.prepare(caller=h.callers["sleep_owner"])
    assert prep_owner.read_only is True

    by_key = {(c.capsule_id, c.entity_ref): set(c.source_node_ids) for c in prep_owner.clusters}
    # Strict capsule NEVER mixes org:alpha, org:beta, or capsule-level None
    assert by_key[("cap_strict", "org:alpha")] == {
        h.nodes["strict_a1"].id,
        h.nodes["strict_a2"].id,
        h.nodes["strict_a_priv"].id,
    }
    assert by_key[("cap_strict", "org:beta")] == {h.nodes["strict_b1"].id}
    assert by_key[("cap_strict", None)] == {h.nodes["strict_cap_noprov"].id}
    assert by_key[("cap_bal", None)] == {h.nodes["bal_e1"].id, h.nodes["bal_e2"].id}
    assert by_key[("cap_fluid", None)] == {h.nodes["fluid_e1"].id, h.nodes["fluid_e2"].id}

    # Frozen, distilling, and vault_secret MUST be 100% excluded
    all_returned_ids = {sid for c in prep_owner.clusters for sid in c.source_node_ids}
    assert h.nodes["frozen_e1"].id not in all_returned_ids
    assert h.nodes["distilling_e1"].id not in all_returned_ids
    assert h.nodes["secret_e1"].id not in all_returned_ids
    assert "cap_frozen" not in {c.capsule_id for c in prep_owner.clusters}
    assert "cap_distilling" not in {c.capsule_id for c in prep_owner.clusters}

    # Scoped public caller sees ONLY cap_strict public nodes (no personal, no cap_bal/cap_fluid)
    prep_scoped = h.protocol.prepare(caller=h.callers["sleep_scoped_strict_pub"])
    scoped_ids = {sid for c in prep_scoped.clusters for sid in c.source_node_ids}
    assert {c.capsule_id for c in prep_scoped.clusters} == {"cap_strict"}
    assert h.nodes["strict_a_priv"].id not in scoped_ids
    assert h.nodes["strict_a1"].id in scoped_ids
    assert h.nodes["bal_e1"].id not in scoped_ids

    # After committing a summary for cap_bal, second prepare skips consolidated bal sources
    h.protocol.commit(
        SleepProposal(
            capsule_id="cap_bal",
            zone=Zone.SUMMARY,
            title="Atlas 发布流程阶段总结",
            content="发布前先冻结定时任务并灰度 10% 观测 15 分钟。",
            source_node_ids=[h.nodes["bal_e1"].id, h.nodes["bal_e2"].id],
        ),
        caller=h.callers["sleep_owner"],
    )
    prep_after = h.protocol.prepare(caller=h.callers["sleep_owner"])
    after_ids = {sid for c in prep_after.clusters for sid in c.source_node_ids}
    assert h.nodes["bal_e1"].id not in after_ids
    assert h.nodes["bal_e2"].id not in after_ids
    assert prep_after.skipped_already_consolidated_count >= 2

    # If a Strict candidate proposal is REJECTED by human, its sources re-enter prepare
    strict_res = h.protocol.commit(
        SleepProposal(
            capsule_id="cap_strict",
            zone=Zone.SUMMARY,
            title="Beta 临时待审总结",
            content="Beta 汉堡港需附带熏蒸证明。",
            source_node_ids=[h.nodes["strict_b1"].id],
        ),
        caller=h.callers["sleep_owner"],
    )
    assert strict_res.review_id is not None
    prep_while_cand = h.protocol.prepare(caller=h.callers["sleep_owner"])
    assert h.nodes["strict_b1"].id not in {sid for c in prep_while_cand.clusters for sid in c.source_node_ids}
    h.kernel.adjudicate_review(
        strict_res.review_id, decision=ReviewDecision.REJECT, actor="sleep_owner", caller=h.callers["sleep_owner"]
    )
    prep_after_reject = h.protocol.prepare(caller=h.callers["sleep_owner"])
    assert h.nodes["strict_b1"].id in {sid for c in prep_after_reject.clusters for sid in c.source_node_ids}


# ---------------------------------------------------------------------------
# 2. Rigor Gates (Strict/Balanced/Fluid), Review Inbox, Idempotency & Immutability
# ---------------------------------------------------------------------------


def test_sleep_commit_rigor_gates_strict_balanced_fluid_and_original_md_immutability(
    tmp_path: Path,
) -> None:
    h = _build_sleep_harness(tmp_path, "sleep_rigor_gates")
    owner = h.callers["sleep_owner"]

    # Record SHA-256 of every original experience .md file before consolidation
    orig_hashes: dict[str, tuple[Path, str]] = {}
    for key, n in h.nodes.items():
        if n.privacy_level == PrivacyLevel.VAULT_SECRET:
            continue
        rec = h.store.get_node_record(n.id)
        assert rec is not None
        p = h.cfg.vault_root / str(rec["file_relpath"])
        orig_hashes[key] = (p, _sha256_file(p))

    # A) Strict capsule: BOTH summary and procedural MUST enter as candidate + review_inbox
    strict_sum = h.protocol.commit(
        SleepProposal(
            capsule_id="cap_strict",
            zone=Zone.SUMMARY,
            title="Alpha 鹿特丹清关经验汇总",
            content="UNIQUE_STRICT_SUM_TOKEN 提前核对原产地证书可避免 24 小时清关延误。",
            source_node_ids=[h.nodes["strict_a1"].id, h.nodes["strict_a2"].id],
            idempotency_key="sleep_idem_strict_sum",
        ),
        caller=owner,
    )
    assert strict_sum.initial_status == "candidate"
    assert strict_sum.effective_status == "candidate"
    assert strict_sum.ever_activated == 0
    assert strict_sum.trust_tier == "inferred"
    assert strict_sum.entity_ref == "org:alpha"
    assert strict_sum.scope == "entity_sandbox"
    assert strict_sum.review_id is not None
    assert h.kernel.review_inbox.get(strict_sum.review_id) is not None
    # Unapproved Strict sleep summary MUST NOT appear in regular retrieval!
    assert h.kernel.search_lexical("UNIQUE_STRICT_SUM_TOKEN", limit=5, caller=owner) == []

    # Idempotent replay with identical key returns exact same node_id & review_id without duplicate files
    strict_sum_replay = h.protocol.commit(
        SleepProposal(
            capsule_id="cap_strict",
            zone=Zone.SUMMARY,
            title="Alpha 鹿特丹清关经验汇总",
            content="UNIQUE_STRICT_SUM_TOKEN 提前核对原产地证书可避免 24 小时清关延误。",
            source_node_ids=[h.nodes["strict_a1"].id, h.nodes["strict_a2"].id],
            idempotency_key="sleep_idem_strict_sum",
        ),
        caller=owner,
    )
    assert strict_sum_replay.idempotent_replay is True
    assert strict_sum_replay.node_id == strict_sum.node_id
    assert strict_sum_replay.review_id == strict_sum.review_id

    # Conflicting content under same idempotency_key MUST raise IdempotencyConflictError
    with pytest.raises(IdempotencyConflictError):
        h.protocol.commit(
            SleepProposal(
                capsule_id="cap_strict",
                zone=Zone.SUMMARY,
                title="Tampered title",
                content="Different body",
                source_node_ids=[h.nodes["strict_a1"].id, h.nodes["strict_a2"].id],
                idempotency_key="sleep_idem_strict_sum",
            ),
            caller=owner,
        )

    # Strict procedural inherits provenance from strict_a1/strict_a2 and stays candidate until human APPROVE
    strict_proc = h.protocol.commit(
        SleepProposal(
            capsule_id="cap_strict",
            zone=Zone.PROCEDURAL,
            title="Alpha 清关前 48 小时核验 SOP",
            content="UNIQUE_STRICT_PROC_TOKEN 装运前 48 小时必须逐项核验箱单、发票与原产地证书。",
            source_node_ids=[h.nodes["strict_a1"].id, h.nodes["strict_a2"].id],
        ),
        caller=owner,
    )
    assert strict_proc.initial_status == "candidate"
    assert strict_proc.effective_status == "candidate"
    assert strict_proc.ever_activated == 0
    assert strict_proc.review_id is not None
    assert h.kernel.search_lexical("UNIQUE_STRICT_PROC_TOKEN", limit=5, caller=owner) == []

    # Strict procedural WITHOUT explicit or inheritable provenance MUST be rejected
    with pytest.raises(RigorPolicyError):
        h.protocol.commit(
            SleepProposal(
                capsule_id="cap_strict",
                zone=Zone.PROCEDURAL,
                title="无血统 Strict SOP",
                content="无来源证据不得成为 Strict procedural。",
                source_node_ids=[h.nodes["strict_cap_noprov"].id],
            ),
            caller=owner,
        )

    # Human approves Strict summary & procedural -> promoted to active + verified + retrievable!
    for res, token in ((strict_sum, "UNIQUE_STRICT_SUM_TOKEN"), (strict_proc, "UNIQUE_STRICT_PROC_TOKEN")):
        assert res.review_id is not None
        h.kernel.adjudicate_review(
            res.review_id, decision=ReviewDecision.APPROVE_OVERRIDE, actor="sleep_owner", caller=owner
        )
        rec = h.store.get_node_record(res.node_id)
        assert rec is not None
        assert rec["effective_status"] == "active"
        assert rec["ever_activated"] == 1
        assert rec["trust_tier"] == "verified"
        hits = h.kernel.search_lexical(token, limit=5, caller=owner)
        assert any(hit.node_id == res.node_id for hit in hits)

    # B) Balanced capsule: procedural -> candidate + review_inbox; summary -> active [INFERRED]
    bal_proc = h.protocol.commit(
        SleepProposal(
            capsule_id="cap_bal",
            zone=Zone.PROCEDURAL,
            title="Atlas 发布前检查 SOP",
            content="UNIQUE_BAL_PROC_TOKEN 发布前冻结定时任务并灰度 10% 观测。",
            source_node_ids=[h.nodes["bal_e1"].id, h.nodes["bal_e2"].id],
        ),
        caller=owner,
    )
    assert bal_proc.initial_status == "candidate"
    assert bal_proc.effective_status == "candidate"
    assert bal_proc.ever_activated == 0
    assert bal_proc.review_id is not None
    assert h.kernel.search_lexical("UNIQUE_BAL_PROC_TOKEN", limit=5, caller=owner) == []

    bal_sum = h.protocol.commit(
        SleepProposal(
            capsule_id="cap_bal",
            zone=Zone.SUMMARY,
            title="Atlas 近期发布经验摘要",
            content="UNIQUE_BAL_SUM_TOKEN 灰度观测 15 分钟有效降低发布风险。",
            source_node_ids=[h.nodes["bal_e1"].id, h.nodes["bal_e2"].id],
        ),
        caller=owner,
    )
    assert bal_sum.initial_status == "active"
    assert bal_sum.effective_status == "active"
    assert bal_sum.ever_activated == 1
    assert bal_sum.trust_tier == "inferred"
    assert bal_sum.required_badge == INFERRED_BADGE
    assert bal_sum.review_id is None
    assert any(hit.node_id == bal_sum.node_id for hit in h.kernel.search_lexical("UNIQUE_BAL_SUM_TOKEN", limit=5, caller=owner))

    # C) Fluid capsule: both summary and procedural auto-activate as inferred
    fluid_proc = h.protocol.commit(
        SleepProposal(
            capsule_id="cap_fluid",
            zone=Zone.PROCEDURAL,
            title="耶加雪菲手冲步骤",
            content="UNIQUE_FLUID_PROC_TOKEN 92 度水温、1:15 粉水比、30 秒闷蒸后两段注水。",
            source_node_ids=[h.nodes["fluid_e1"].id, h.nodes["fluid_e2"].id],
        ),
        caller=owner,
    )
    assert fluid_proc.initial_status == "active"
    assert fluid_proc.effective_status == "active"
    assert fluid_proc.trust_tier == "inferred"
    assert fluid_proc.required_badge == INFERRED_BADGE
    assert fluid_proc.review_id is None

    # Original experience .md files MUST remain 100.0% bit-identical on disk!
    for key, (p, sha_before) in orig_hashes.items():
        assert _sha256_file(p) == sha_before, f"Original experience file {key} was mutated!"


# ---------------------------------------------------------------------------
# 3. Authoritative YAML DERIVED_FROM Persistence & Full Rebuild Recovery
# ---------------------------------------------------------------------------


def test_sleep_derived_from_persisted_in_yaml_relations_and_survives_rebuild_index(
    tmp_path: Path,
) -> None:
    h = _build_sleep_harness(tmp_path, "sleep_rebuild")
    owner = h.callers["sleep_owner"]

    r_strict = h.protocol.commit(
        SleepProposal(
            capsule_id="cap_strict",
            zone=Zone.PROCEDURAL,
            title="Alpha 核验步骤",
            content="提前 48 小时核验原产地证书与箱单。",
            source_node_ids=[h.nodes["strict_a1"].id, h.nodes["strict_a2"].id],
        ),
        caller=owner,
    )
    assert r_strict.review_id is not None
    h.kernel.adjudicate_review(
        r_strict.review_id, decision=ReviewDecision.APPROVE_OVERRIDE, actor="sleep_owner", caller=owner
    )

    r_bal = h.protocol.commit(
        SleepProposal(
            capsule_id="cap_bal",
            zone=Zone.SUMMARY,
            title="Atlas 灰度摘要",
            content="冻结定时任务并灰度 10%。",
            source_node_ids=[h.nodes["bal_e1"].id, h.nodes["bal_e2"].id],
        ),
        caller=owner,
    )

    # Verify authoritative .md YAML relations[] contains 100% DERIVED_FROM edges on disk
    for res, expected_targets in (
        (r_strict, [h.nodes["strict_a1"].id, h.nodes["strict_a2"].id]),
        (r_bal, [h.nodes["bal_e1"].id, h.nodes["bal_e2"].id]),
    ):
        md_path = h.cfg.vault_root / res.file_relpath
        parsed = parse_node_markdown(md_path.read_bytes())
        derived_targets = [
            rel.target_id for rel in parsed.relations if rel.type == RelationType.DERIVED_FROM
        ]
        assert derived_targets == expected_targets

    # Wipe disposable .synapse/ and rebuild from authoritative disk files
    rebuild_rep = rebuild_index(h.cfg, wipe_derived_dir=True)
    assert rebuild_rep.nodes_rebuilt >= len(h.nodes) + 2

    # Verify 100% of DERIVED_FROM edges & states recovered in rebuilt SQLite
    with h.store.repository.sqlite.connect() as conn:
        for res, expected_targets in (
            (r_strict, {h.nodes["strict_a1"].id, h.nodes["strict_a2"].id}),
            (r_bal, {h.nodes["bal_e1"].id, h.nodes["bal_e2"].id}),
        ):
            edge_rows = conn.execute(
                "SELECT target_id, derived FROM memory_edges WHERE source_id = ? AND edge_type = 'DERIVED_FROM'",
                (res.node_id,),
            ).fetchall()
            assert {str(r["target_id"]) for r in edge_rows} == expected_targets
            assert all(int(r["derived"]) == 0 for r in edge_rows)

    rec_strict = h.store.get_node_record(r_strict.node_id)
    rec_bal = h.store.get_node_record(r_bal.node_id)
    assert rec_strict is not None and rec_strict["effective_status"] == "active" and rec_strict["trust_tier"] == "verified"
    assert rec_bal is not None and rec_bal["effective_status"] == "active" and rec_bal["trust_tier"] == "inferred"

    # Memory Doctor confirms 100% healthy Vault after sleep consolidation + approval + rebuild
    doc = run_health_check(h.cfg)
    assert doc.healthy is True, f"Doctor findings: {[f.to_dict() for f in doc.findings]}"
    assert doc.error_count == 0


# ---------------------------------------------------------------------------
# 4. Security Boundaries & End-to-End MCP Protocol (Privilege & Credential Guards)
# ---------------------------------------------------------------------------


def test_sleep_security_boundaries_and_mcp_e2e_protocol_with_privilege_and_credential_blocking(
    tmp_path: Path,
) -> None:
    h = _build_sleep_harness(tmp_path, "sleep_sec_mcp")
    owner = h.callers["sleep_owner"]
    ro = h.callers["sleep_ro"]
    scoped = h.callers["sleep_scoped_strict_pub"]

    # 1) Empty source_node_ids rejected
    with pytest.raises(SleepConsolidationError):
        h.protocol.commit(
            SleepProposal(capsule_id="cap_bal", zone=Zone.SUMMARY, title="空源", content="空", source_node_ids=[]),
            caller=owner,
        )

    # 2) Disallowed target zone rejected (only summary / procedural permitted)
    with pytest.raises(SleepConsolidationError):
        h.protocol.commit(
            SleepProposal(
                capsule_id="cap_bal", zone=Zone.FACTUAL, title="非法区", content="不得写 factual",
                source_node_ids=[h.nodes["bal_e1"].id],
            ),
            caller=owner,
        )

    # 3) Direct Core Self sleep write rejected
    with pytest.raises(CoreSelfPromotionError):
        h.protocol.commit(
            SleepProposal(
                capsule_id="core_self", zone=Zone.SUMMARY, title="越权 Core Self", content="禁止直写",
                source_node_ids=[h.nodes["bal_e1"].id],
            ),
            caller=owner,
        )

    # 4) Frozen / distilling read-only capsules rejected
    for ro_cap, src_key in (("cap_frozen", "frozen_e1"), ("cap_distilling", "distilling_e1")):
        with pytest.raises(CapsuleReadOnlyError):
            h.protocol.commit(
                SleepProposal(
                    capsule_id=ro_cap, zone=Zone.SUMMARY, title="只读舱", content="禁止写入",
                    source_node_ids=[h.nodes[src_key].id],
                ),
                caller=owner,
            )

    # 5) Cross-entity mixing inside Strict capsule rejected
    with pytest.raises(EntitySandboxBoundaryError):
        h.protocol.commit(
            SleepProposal(
                capsule_id="cap_strict", zone=Zone.SUMMARY, title="跨实体混簇", content="禁止混簇",
                source_node_ids=[h.nodes["strict_a1"].id, h.nodes["strict_b1"].id],
            ),
            caller=owner,
        )

    # 6) Cross-capsule source stitching rejected
    with pytest.raises(SleepConsolidationError):
        h.protocol.commit(
            SleepProposal(
                capsule_id="cap_bal", zone=Zone.SUMMARY, title="跨舱混簇", content="禁止跨舱",
                source_node_ids=[h.nodes["bal_e1"].id, h.nodes["fluid_e1"].id],
            ),
            caller=owner,
        )

    # 7) vault_secret source or target privacy rejected
    from synapse_core.kernel.models import SecretExposureError

    with pytest.raises(SecretExposureError):
        h.protocol.commit(
            SleepProposal(
                capsule_id="cap_bal", zone=Zone.SUMMARY, title="绝密源", content="禁止整合绝密",
                source_node_ids=[h.nodes["secret_e1"].id],
            ),
            caller=owner,
        )

    # 8) Privacy downgrade (personal source -> public summary) rejected
    with pytest.raises(SleepConsolidationError):
        h.protocol.commit(
            SleepProposal(
                capsule_id="cap_strict", zone=Zone.SUMMARY, title="隐私降级", content="禁止把 personal 降为 public",
                source_node_ids=[h.nodes["strict_a1"].id, h.nodes["strict_a_priv"].id],
                privacy_level=PrivacyLevel.PUBLIC,
            ),
            caller=owner,
        )

    # 9) Read-only caller & unauthorized capsule caller rejected
    with pytest.raises(CallerPermissionError):
        h.protocol.commit(
            SleepProposal(
                capsule_id="cap_bal", zone=Zone.SUMMARY, title="只读调用方", content="禁止写",
                source_node_ids=[h.nodes["bal_e1"].id],
            ),
            caller=ro,
        )
    with pytest.raises(CallerPermissionError):
        h.protocol.commit(
            SleepProposal(
                capsule_id="cap_bal", zone=Zone.SUMMARY, title="越权舱", content="无权访问 cap_bal",
                source_node_ids=[h.nodes["bal_e1"].id],
            ),
            caller=scoped,
        )

    # 10) Credential Firewall blocks plaintext API key in sleep content
    fake_key = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
    with pytest.raises(CredentialFirewallError):
        h.protocol.commit(
            SleepProposal(
                capsule_id="cap_bal", zone=Zone.SUMMARY, title="含凭据摘要",
                content=f"Do not store token {fake_key} in summary.",
                source_node_ids=[h.nodes["bal_e1"].id],
            ),
            caller=owner,
        )

    # 11) End-to-End MCP Protocol Session: prepare, commit, privilege injection, credential & RO guards
    async def _run_mcp_checks() -> None:
        async def _call(profile: str, tool: str, arguments: dict[str, Any]) -> tuple[dict[str, Any], bool]:
            srv = create_mcp_server(h.cfg, caller_profile=profile)
            out: tuple[dict[str, Any], bool] | None = None
            async with create_client_server_memory_streams() as (c_streams, s_streams):
                c_read, c_write = c_streams
                s_read, s_write = s_streams
                init_opts = srv.create_initialization_options()
                async with anyio.create_task_group() as tg:
                    tg.start_soon(srv.run, s_read, s_write, init_opts)
                    async with ClientSession(c_read, c_write) as sess:
                        await sess.initialize()
                        res = await sess.call_tool(tool, arguments)
                        raw_txt = res.content[0].text  # type: ignore[union-attr]
                        out = (json.loads(raw_txt), bool(res.is_error))
                        tg.cancel_scope.cancel()
            assert out is not None
            return out

        # Prepare over MCP
        prep_data, prep_err = await _call("sleep_owner", "memory_sleep_prepare", {"capsule_ids": ["cap_strict"]})
        assert not prep_err and prep_data["ok"] is True
        assert all(c["capsule_id"] == "cap_strict" for c in prep_data["clusters"])

        # Commit over MCP -> Strict candidate + review_id + DERIVED_FROM persisted
        com_data, com_err = await _call(
            "sleep_owner",
            "memory_sleep_commit",
            {
                "capsule_id": "cap_strict",
                "zone": "summary",
                "title": "MCP Alpha 清关整理",
                "content": "经 MCP 提交的 Alpha 阶段清关摘要。",
                "source_node_ids": [h.nodes["strict_a1"].id, h.nodes["strict_a2"].id],
            },
        )
        assert not com_err and com_data["ok"] is True
        assert com_data["effective_status"] == "candidate"
        assert com_data["ever_activated"] == 0
        assert com_data["review_id"] is not None
        assert com_data["derived_from_ids"] == [h.nodes["strict_a1"].id, h.nodes["strict_a2"].id]

        # Privilege field injection rejected with forbidden
        inj_data, inj_err = await _call(
            "sleep_owner",
            "memory_sleep_commit",
            {
                "capsule_id": "cap_bal",
                "zone": "summary",
                "title": "提权测试",
                "content": "尝试注入 human_confirmed",
                "source_node_ids": [h.nodes["bal_e1"].id],
                "human_confirmed": True,
            },
        )
        assert inj_err is True and inj_data["error"] == "forbidden"

        # Plaintext credential rejected with credential_firewall and ZERO echo
        cred_data, cred_err = await _call(
            "sleep_owner",
            "memory_sleep_commit",
            {
                "capsule_id": "cap_bal",
                "zone": "summary",
                "title": "凭据测试",
                "content": f"Leaked key {fake_key}",
                "source_node_ids": [h.nodes["bal_e1"].id],
            },
        )
        assert cred_err is True and cred_data["error"] == "credential_firewall"
        assert fake_key not in json.dumps(cred_data)

        # Read-only MCP profile rejected with forbidden
        ro_data, ro_err = await _call(
            "sleep_ro",
            "memory_sleep_commit",
            {
                "capsule_id": "cap_bal",
                "zone": "summary",
                "title": "只读测试",
                "content": "只读 profile 不得提交睡眠整理。",
                "source_node_ids": [h.nodes["bal_e1"].id],
            },
        )
        assert ro_err is True and ro_data["error"] == "forbidden"

    anyio.run(_run_mcp_checks)
