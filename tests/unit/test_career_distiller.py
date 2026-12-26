"""TDD & security test suite for Phase 6 / Task 6.2 — Career Distiller &
Anti-Generalization Guardrails (``synapse_core/consolidation/career_distiller.py``).

Validates ``DEVELOPMENT_ROADMAP.md`` Task 6.2 and ``docs/ARCHITECTURE_v2.1.md`` (§2.1 D-2,
§2.4 Table B, §4.4):
- Zero built-in LLM API Keys / zero external network SDK imports (AST verified).
- 100% Anti-Generalization blocking: proposals or sources bound to concrete entities
  (``entity_ref != null``), explicit ``<type>:<slug>`` references in text, and domain-specific
  numeric parameters (currency/prices, percentages/tax rates, product model codes, concrete
  payment/lead-time days) are strictly blocked from entering ``Core Self`` (zero disk writes,
  zero review tickets).
- Abstract cross-domain methodologies (``entity_ref == null``) with cross-capsule
  corroboration (``>= 2`` capsules prioritized) nominate cleanly as ``Core Self`` ``candidate``
  with 100% ``DERIVED_FROM`` edges persisted in ``.md`` YAML ``relations[]`` and routed to
  ``review_inbox/``; invisible to regular recall until human ``APPROVE`` promotes to
  ``(active, verified)``.
- In-place logical archival (D-2): ``capsules/<id>/capsule.yaml`` updates to ``frozen`` with
  non-null ``frozen_at``, original ``.md`` paths and SHA-256 remain 100% unchanged, regular
  retrieval returns 0 hits, triple-gate returns ``[FROZEN_HISTORICAL]``, legacy
  ``frozen_capsules/`` stays 100% empty, and ``rebuild_index`` + ``Memory Doctor`` pass cleanly.
"""

from __future__ import annotations

import ast
import hashlib
from dataclasses import dataclass
from pathlib import Path

import pytest
import yaml

from synapse_core.config import SynapseConfig, VaultPathGuard
from synapse_core.consolidation.career_distiller import (
    AntiGeneralizationError,
    CareerDistillationError,
    CareerDistiller,
    CoreSelfNominationProposal,
)
from synapse_core.doctor.health_check import run_health_check
from synapse_core.doctor.rebuilder import rebuild_index
from synapse_core.kernel.memory_kernel import MemoryKernel
from synapse_core.kernel.models import (
    BindingScope,
    CapsuleStatus,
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
from synapse_core.kernel.rigor import WriteSource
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
    FROZEN_HISTORICAL_TAG,
    CapsuleReadOnlyError,
    CapsuleStateTransitionError,
    CoreSelfPromotionError,
)
from synapse_core.storage.crypto import InMemoryKeychainBackend, VaultKeyManager
from synapse_core.storage.journal import IdempotencyConflictError
from synapse_core.storage.transactional_store import TransactionalStore
from synapse_core.storage.vault_files import parse_capsule_yaml, parse_node_markdown

REPO_ROOT = Path(__file__).resolve().parents[2]
DISTILLER_MODULE_PATH = REPO_ROOT / "synapse_core" / "consolidation" / "career_distiller.py"

_TOKENS: dict[str, str] = {
    "dist_owner": "dist62_tok_owner_001",
    "dist_ai_agent": "dist62_tok_ai_agent_002",
    "dist_ro": "dist62_tok_ro_003",
    "dist_scoped_a": "dist62_tok_scoped_a_004",
}


@dataclass
class _CareerHarness:
    cfg: SynapseConfig
    store: TransactionalStore
    kernel: MemoryKernel
    distiller: CareerDistiller
    callers: dict[str, VerifiedCaller]
    nodes: dict[str, MemoryNode]


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _write_vault_yaml(cfg: SynapseConfig) -> None:
    vault_yaml = {
        "schema_version": "2.1.2",
        "caller_profiles": [
            {
                "profile_id": "dist_owner",
                "token_sha256": hash_caller_token(_TOKENS["dist_owner"]),
                "allowed_capsules": ["*"],
                "max_privacy_level": "vault_secret",
                "allow_write": True,
                "allow_frozen_read": True,
                "allow_secret_unlock": True,
                "is_human": True,
            },
            {
                "profile_id": "dist_ai_agent",
                "token_sha256": hash_caller_token(_TOKENS["dist_ai_agent"]),
                "allowed_capsules": ["*"],
                "max_privacy_level": "personal",
                "allow_write": True,
                "allow_frozen_read": False,
                "allow_secret_unlock": False,
                "is_human": False,
            },
            {
                "profile_id": "dist_ro",
                "token_sha256": hash_caller_token(_TOKENS["dist_ro"]),
                "allowed_capsules": ["*"],
                "max_privacy_level": "personal",
                "allow_write": False,
                "allow_frozen_read": False,
                "allow_secret_unlock": False,
                "is_human": False,
            },
            {
                "profile_id": "dist_scoped_a",
                "token_sha256": hash_caller_token(_TOKENS["dist_scoped_a"]),
                "allowed_capsules": ["cap_career_trade"],
                "max_privacy_level": "public",
                "allow_write": True,
                "allow_frozen_read": False,
                "allow_secret_unlock": False,
                "is_human": False,
            },
        ],
    }
    cfg.vault_config_path.write_text(yaml.safe_dump(vault_yaml, sort_keys=False), encoding="utf-8")


def _build_career_harness(tmp_path: Path, name: str) -> _CareerHarness:
    vault_root = tmp_path / name
    VaultPathGuard.assert_not_formal_vault(vault_root)
    VaultPathGuard.initialize_vault_skeleton(vault_root)
    (vault_root / "frozen_capsules").mkdir(exist_ok=True)

    docs_dir = vault_root / "docs"
    docs_dir.mkdir(exist_ok=True)
    doc_bytes = b"# Trade Review Method\nVerified retrospective document for evidence-first checks.\n"
    (docs_dir / "trade_method_v1.md").write_bytes(doc_bytes)
    prov_doc = Provenance(
        source_type="local_file",
        source_id="docs/trade_method_v1.md",
        locator="section:1",
        content_hash=hashlib.sha256(doc_bytes).hexdigest(),
        captured_at="2026-12-01T00:00:00Z",
        verified_by="dist_owner",
    )

    cfg = SynapseConfig(vault_root=vault_root, code_root=tmp_path / f"code_{name}")
    store = TransactionalStore.open(config=cfg, prefer_fullfsync=False)
    km = VaultKeyManager(cfg, keychain=InMemoryKeychainBackend())
    km.initialize_vault_keys()
    sec_session = km.unlock_with_keychain()
    _write_vault_yaml(cfg)

    reg = CallerRegistry()
    for pid, allowed, max_priv, aw, afr, asu, ih in (
        ("dist_owner", frozenset({"*"}), PrivacyLevel.VAULT_SECRET, True, True, True, True),
        ("dist_ai_agent", frozenset({"*"}), PrivacyLevel.PERSONAL, True, False, False, False),
        ("dist_ro", frozenset({"*"}), PrivacyLevel.PERSONAL, False, False, False, False),
        ("dist_scoped_a", frozenset({"cap_career_trade"}), PrivacyLevel.PUBLIC, True, False, False, False),
    ):
        reg.register_token(
            _TOKENS[pid],
            CallerProfile(
                profile_id=pid,
                allowed_capsules=allowed,
                max_privacy_level=max_priv,
                allow_write=aw,
                allow_frozen_read=afr,
                allow_secret_unlock=asu,
                is_human=ih,
            ),
        )
    callers = {pid: reg.authenticate(tok) for pid, tok in _TOKENS.items()}
    owner = callers["dist_owner"]
    guard = CallerGuard()
    kernel = MemoryKernel(store, caller_guard=guard, key_manager=km, require_caller=True)

    for cid, rigor in (
        ("cap_career_trade", RigorProfile.STRICT),
        ("cap_career_eng", RigorProfile.BALANCED),
        ("cap_career_ops", RigorProfile.BALANCED),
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
        tier: TrustTier = TrustTier.VERIFIED,
        ts: str = "2026-12-10T08:00:00Z",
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
            immune=True,
            trust_tier=tier,
            provenance=prov,
            created_at=ts,
            privacy_level=priv,
            public_alias="[LOCKED SECRET]" if priv == PrivacyLevel.VAULT_SECRET else None,
        )

    nodes: dict[str, MemoryNode] = {
        # Abstract capsule-level methodology in cap_career_trade (entity_ref=None)
        "trade_abstract_1": _mk(
            cid="cap_career_trade", zone=Zone.SUMMARY, scope=SpaceScope.CAPSULE,
            title="变更前先建立证据基线与回滚验证",
            content="任何长期默认规则变更前，必须保留客观证据基线并验证可回滚路径，避免主观覆盖。",
            prov=prov_doc, ts="2026-12-10T08:01:00Z",
        ),
        # Corroborating abstract methodology in cap_career_eng (entity_ref=None)
        "eng_abstract_1": _mk(
            cid="cap_career_eng", zone=Zone.PROCEDURAL, scope=SpaceScope.CAPSULE,
            title="系统变更前先建立证据基线与回滚验证流程",
            content="工程发布修改默认配置前，坚持客观证据基线与可回滚机制验证，杜绝盲目覆盖。",
            ts="2026-12-10T08:02:00Z",
        ),
        # Third corroborating capsule in cap_career_ops (entity_ref=None)
        "ops_abstract_1": _mk(
            cid="cap_career_ops", zone=Zone.SUMMARY, scope=SpaceScope.CAPSULE,
            title="运维变更证据基线与回滚验证原则",
            content="跨团队变更均以可复现证据基线与安全回滚路径为前提。",
            ts="2026-12-10T08:03:00Z",
        ),
        # Single-capsule abstract note (corroborating_capsule_count=1)
        "trade_single_abstract": _mk(
            cid="cap_career_trade", zone=Zone.SUMMARY, scope=SpaceScope.CAPSULE,
            title="异步协作清晰同步预期原则",
            content="跨时区协同讨论时主动明确决策边界与待确认项。",
            prov=prov_doc, ts="2026-12-10T08:04:00Z",
        ),
        # Entity-bound domain detail (MUST BE BLOCKED from Core Self!)
        "trade_entity_nordic": _mk(
            cid="cap_career_trade", zone=Zone.FACTUAL, scope=SpaceScope.ENTITY_SANDBOX,
            ent="org:nordic",
            title="Nordic 常规交付条款细节",
            content="TRADE_FROZEN_SENTINEL_99 Nordic 订单默认采用 DDP 鹿特丹交付条款。",
            prov=prov_doc, ts="2026-12-10T08:05:00Z",
        ),
        # Personal privacy abstract node (for privacy ceiling & downgrade checks)
        "trade_personal_abstract": _mk(
            cid="cap_career_trade", zone=Zone.SUMMARY, scope=SpaceScope.CAPSULE,
            title="个人深度反思与边界意识原则",
            content="在高压力谈判中保持冷静边界与书面复核习惯。",
            priv=PrivacyLevel.PERSONAL, prov=prov_doc, ts="2026-12-10T08:06:00Z",
        ),
        # Vault secret node (MUST NEVER leak or be used as source)
        "trade_secret": _mk(
            cid="cap_career_trade", zone=Zone.FACTUAL, scope=SpaceScope.CAPSULE,
            title="贸易绝密账户口令",
            content="CAREER_VAULT_SECRET_NEVER_EXPOSE_445566",
            priv=PrivacyLevel.VAULT_SECRET, prov=prov_doc, ts="2026-12-10T08:07:00Z",
        ),
    }

    for node in nodes.values():
        if node.privacy_level == PrivacyLevel.VAULT_SECRET:
            kernel.retain(node, caller=owner, crypto_session=sec_session, human_confirmed=True)
        else:
            kernel.retain(node, source=WriteSource.HUMAN, human_confirmed=True, caller=owner)

    distiller = CareerDistiller(kernel, caller_guard=guard, require_caller=True)
    return _CareerHarness(
        cfg=cfg,
        store=store,
        kernel=kernel,
        distiller=distiller,
        callers=callers,
        nodes=nodes,
    )


# ---------------------------------------------------------------------------
# 1. Zero Built-in LLM/Network SDKs, Prepare & Cross-Capsule Corroboration
# ---------------------------------------------------------------------------


def test_career_distiller_zero_llm_sdks_prepare_and_cross_capsule_corroboration(
    tmp_path: Path,
) -> None:
    tree = ast.parse(DISTILLER_MODULE_PATH.read_text(encoding="utf-8"))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    forbidden_pkgs = {"openai", "anthropic", "google", "httpx", "requests", "urllib", "socket", "aiohttp"}
    assert not (imported & forbidden_pkgs), f"career_distiller.py must not import LLM/network pkgs: {imported & forbidden_pkgs}"

    h = _build_career_harness(tmp_path, "career_prepare")
    owner = h.callers["dist_owner"]

    # Prepare without mutating state (read-only preview)
    prep = h.distiller.prepare("cap_career_trade", caller=owner, begin_distillation=False)
    assert prep.read_only is True
    assert prep.capsule_status == CapsuleStatus.ACTIVE.value
    assert prep.blocked_entity_bound_count >= 1

    cand_by_id = {c.node_id: c for c in prep.eligible_candidates}
    # Entity-bound node & vault_secret MUST NEVER appear in eligible candidates
    assert h.nodes["trade_entity_nordic"].id not in cand_by_id
    assert h.nodes["trade_secret"].id not in cand_by_id
    # Cross-capsule corroborated methodology appears FIRST with count >= 2
    assert h.nodes["trade_abstract_1"].id in cand_by_id
    top = prep.eligible_candidates[0]
    assert top.node_id == h.nodes["trade_abstract_1"].id
    assert top.corroborating_capsule_count >= 2
    assert top.cross_capsule_priority is True
    assert "cap_career_trade" in top.corroborating_capsules
    assert "cap_career_eng" in top.corroborating_capsules

    # Scoped public caller cannot see personal node or unauthorized capsules
    prep_scoped = h.distiller.prepare("cap_career_trade", caller=h.callers["dist_scoped_a"])
    scoped_ids = {c.node_id for c in prep_scoped.eligible_candidates}
    assert h.nodes["trade_personal_abstract"].id not in scoped_ids
    assert h.nodes["trade_secret"].id not in scoped_ids
    assert cand_by_id[h.nodes["trade_abstract_1"].id].corroborating_capsule_count >= 2
    assert next(
        c for c in prep_scoped.eligible_candidates if c.node_id == h.nodes["trade_abstract_1"].id
    ).corroborating_capsule_count == 1

    # begin_distillation locks target capsule read-only; cancel_distillation safely restores active
    cap_dist = h.distiller.begin_distillation("cap_career_trade", caller=owner)
    assert cap_dist.capsule_status == CapsuleStatus.DISTILLING
    with pytest.raises(CapsuleReadOnlyError):
        h.kernel.retain(
            MemoryNode(
                id=generate_ulid(),
                capsule_id="cap_career_trade",
                zone=Zone.EPISODIC,
                scope=SpaceScope.CAPSULE,
                title="整理态写入探针",
                content="distilling 状态应拒绝新写。",
                binding_scope=BindingScope.STANDALONE,
                initial_status=InitialStatus.ACTIVE,
                immune=False,
                trust_tier=TrustTier.OBSERVED,
                created_at="2026-12-11T00:00:00Z",
                privacy_level=PrivacyLevel.PUBLIC,
            ),
            source=WriteSource.HUMAN,
            human_confirmed=True,
            caller=owner,
        )
    cap_back = h.distiller.cancel_distillation("cap_career_trade", caller=owner)
    assert cap_back.capsule_status == CapsuleStatus.ACTIVE


# ---------------------------------------------------------------------------
# 2. 100% Anti-Generalization Hard Blocking (Entities, Models, Prices, Taxes, Terms)
# ---------------------------------------------------------------------------


def test_career_distiller_anti_generalization_100pct_blocks_entities_and_domain_numeric_details(
    tmp_path: Path,
) -> None:
    h = _build_career_harness(tmp_path, "career_antigeneralize")
    owner = h.callers["dist_owner"]
    clean_srcs = [h.nodes["trade_abstract_1"].id, h.nodes["eng_abstract_1"].id]
    inbox_before = len(h.kernel.review_inbox.list_pending())

    bad_proposals = [
        # 1) Proposal itself carries entity_ref != None
        CoreSelfNominationProposal(
            target_capsule_id="cap_career_trade",
            zone=Zone.PROCEDURAL,
            title="抽象方法论带实体绑定",
            content="变更前先建立证据基线并验证可回滚路径。",
            source_node_ids=clean_srcs,
            entity_ref="org:nordic",
        ),
        # 2) Source node is bound to concrete entity (entity_ref != None)
        CoreSelfNominationProposal(
            target_capsule_id="cap_career_trade",
            zone=Zone.PROCEDURAL,
            title="引用具体实体源节点的方法论",
            content="变更前先建立证据基线并验证可回滚路径。",
            source_node_ids=[h.nodes["trade_entity_nordic"].id, h.nodes["eng_abstract_1"].id],
        ),
        # 3) Explicit <type>:<slug> entity ref in text
        CoreSelfNominationProposal(
            target_capsule_id="cap_career_trade",
            zone=Zone.PREFERENCE,
            title="面向 org:nordic 的协作原则",
            content="与 org:nordic 合作时始终保持书面确认。",
            source_node_ids=clean_srcs,
        ),
        # 4) Concrete price / currency amount
        CoreSelfNominationProposal(
            target_capsule_id="cap_career_trade",
            zone=Zone.PROCEDURAL,
            title="标准报价底线原则",
            content="海外批量订单单价不得低于 $12500 USD 或 88000 元。",
            source_node_ids=clean_srcs,
        ),
        # 5) Tax rate / percentage parameter
        CoreSelfNominationProposal(
            target_capsule_id="cap_career_trade",
            zone=Zone.PROCEDURAL,
            title="跨境税务核算原则",
            content="欧洲出口报价必须预留 13% 增值税与 8.5% 关税缓冲。",
            source_node_ids=clean_srcs,
        ),
        # 6) Exact product model codes (M3_H_10 / 2x12S / T3-Pro)
        CoreSelfNominationProposal(
            target_capsule_id="cap_career_trade",
            zone=Zone.PROCEDURAL,
            title="硬件规格选型方法论",
            content="优先采用 M3_H_10 支架与 T3-Pro 2x12S 传动配置。",
            source_node_ids=clean_srcs,
        ),
        # 7) Concrete payment term / lead-time days
        CoreSelfNominationProposal(
            target_capsule_id="cap_career_trade",
            zone=Zone.PROCEDURAL,
            title="账期与交期管控原则",
            content="大客户账期 60 天内回款，且交期 14 天内必须完成发运。",
            source_node_ids=clean_srcs,
        ),
    ]

    for idx, prop in enumerate(bad_proposals, start=1):
        with pytest.raises(AntiGeneralizationError) as exc_info:
            h.distiller.nominate_core_self(prop, caller=owner)
        assert len(exc_info.value.reasons) >= 1, f"Case #{idx} missing anti-generalization reason"

    # Zero Core Self nodes written & zero review_inbox tickets created!
    core_files = list((h.cfg.vault_root / "core_self").rglob("*.md"))
    assert core_files == []
    assert len(h.kernel.review_inbox.list_pending()) == inbox_before


# ---------------------------------------------------------------------------
# 3. Abstract Core Self Candidate -> Human APPROVE -> In-Place Frozen Archival (D-2)
# ---------------------------------------------------------------------------


def test_career_distiller_e2e_core_self_nomination_approval_inplace_freeze_and_rebuild(
    tmp_path: Path,
) -> None:
    h = _build_career_harness(tmp_path, "career_e2e_freeze")
    owner = h.callers["dist_owner"]
    ai_agent = h.callers["dist_ai_agent"]

    # Record original paths & SHA-256 of every file inside cap_career_trade before distillation/freeze
    trade_dir = h.cfg.vault_root / "capsules" / "cap_career_trade"
    orig_trade_md_hashes = {
        p.relative_to(h.cfg.vault_root).as_posix(): _sha256_file(p)
        for p in sorted(trade_dir.rglob("*.md"))
    }
    assert len(orig_trade_md_hashes) >= 4

    # Step 1: Enter distilling (read-only prep state)
    h.distiller.begin_distillation("cap_career_trade", caller=owner)

    # Step 2: Nominate pure cross-domain abstract methodology corroborated across 3 capsules
    src_ids = [
        h.nodes["trade_abstract_1"].id,
        h.nodes["eng_abstract_1"].id,
        h.nodes["ops_abstract_1"].id,
    ]
    proposal = CoreSelfNominationProposal(
        target_capsule_id="cap_career_trade",
        zone=Zone.PROCEDURAL,
        title="变更前建立客观证据基线与可回滚验证方法论",
        content="CAREER_CORE_METHOD_TOKEN 跨领域处理长期默认规则变更时，先固化客观证据基线并验证可回滚安全边界。",
        source_node_ids=src_ids,
        idempotency_key="career_nom_idem_01",
    )
    nom = h.distiller.nominate_core_self(proposal, caller=ai_agent)
    assert nom.capsule_id == "core_self"
    assert nom.scope == SpaceScope.CORE_SELF.value
    assert nom.initial_status == "candidate"
    assert nom.effective_status == "candidate"
    assert nom.ever_activated == 0
    assert nom.trust_tier in ("inferred", "observed")
    assert nom.corroborating_capsule_count == 3
    assert set(nom.corroborating_capsules) == {"cap_career_trade", "cap_career_eng", "cap_career_ops"}
    assert nom.review_id is not None
    assert nom.derived_from_ids == tuple(src_ids)

    # Idempotent replay returns exact same node_id & review_id; conflict raises IdempotencyConflictError
    nom_replay = h.distiller.nominate_core_self(proposal, caller=ai_agent)
    assert nom_replay.idempotent_replay is True
    assert nom_replay.node_id == nom.node_id
    assert nom_replay.review_id == nom.review_id

    with pytest.raises(IdempotencyConflictError):
        h.distiller.nominate_core_self(
            CoreSelfNominationProposal(
                target_capsule_id="cap_career_trade",
                zone=Zone.PROCEDURAL,
                title="篡改标题但复用幂等键",
                content="纯抽象原则但内容不同。",
                source_node_ids=src_ids,
                idempotency_key="career_nom_idem_01",
            ),
            caller=ai_agent,
        )

    # Unapproved Core Self candidate MUST NOT appear in regular retrieval
    assert h.kernel.search_lexical("CAREER_CORE_METHOD_TOKEN", limit=5, caller=owner) == []

    # Non-human AI caller CANNOT self-approve Core Self nomination
    with pytest.raises(CallerPermissionError):
        h.distiller.approve_nomination(nom.review_id, caller=ai_agent)

    # Human approves Core Self nomination -> promoted to (active, verified, ever_activated=1)!
    adj = h.distiller.approve_nomination(nom.review_id, caller=owner, reason="Verified cross-career principle")
    assert adj.activated_node_id == nom.node_id
    rec_core = h.store.get_node_record(nom.node_id)
    assert rec_core is not None
    assert rec_core["effective_status"] == "active"
    assert rec_core["ever_activated"] == 1
    assert rec_core["trust_tier"] == "verified"

    # Authoritative Core Self .md YAML carries 100% DERIVED_FROM edges + corroboration count
    core_md = h.cfg.vault_root / nom.file_relpath
    parsed_core = parse_node_markdown(core_md.read_bytes())
    assert parsed_core.entity_ref is None
    assert [r.target_id for r in parsed_core.relations if r.type == RelationType.DERIVED_FROM] == src_ids
    assert parsed_core.model_extra is not None
    assert parsed_core.model_extra["corroborating_capsule_count"] == 3

    # Step 3: Finalize in-place logical freeze (D-2 Scheme 1)
    freeze_res = h.distiller.finalize_freeze("cap_career_trade", caller=owner)
    assert freeze_res.capsule_status == CapsuleStatus.FROZEN.value
    assert freeze_res.frozen_at is not None
    assert freeze_res.legacy_frozen_dir_empty is True

    # Verify capsule.yaml updated in place to frozen + non-null frozen_at
    cap_yaml = parse_capsule_yaml((trade_dir / "capsule.yaml").read_bytes())
    assert cap_yaml.capsule_status == CapsuleStatus.FROZEN
    assert cap_yaml.frozen_at is not None

    # Verify legacy frozen_capsules/ stays 100% EMPTY (0 entries)
    legacy_dir = h.cfg.vault_root / "frozen_capsules"
    assert list(legacy_dir.iterdir()) == []

    # Verify ALL original cap_career_trade .md files stayed in place with 100% identical SHA-256
    after_trade_md_hashes = {
        p.relative_to(h.cfg.vault_root).as_posix(): _sha256_file(p)
        for p in sorted(trade_dir.rglob("*.md"))
    }
    assert after_trade_md_hashes == orig_trade_md_hashes

    # Regular retrieval: 0 hits from frozen cap_career_trade, Core Self principle still active & hit!
    assert h.kernel.search_lexical("TRADE_FROZEN_SENTINEL_99", limit=5, caller=owner) == []
    core_hits = h.kernel.search_lexical("CAREER_CORE_METHOD_TOKEN", limit=5, caller=owner)
    assert any(hit.node_id == nom.node_id for hit in core_hits)

    # Triple-gate frozen penetration returns [FROZEN_HISTORICAL]
    frozen_hits = h.kernel.search_lexical(
        "TRADE_FROZEN_SENTINEL_99", limit=5, include_frozen=True, caller=owner
    )
    assert len(frozen_hits) == 1
    assert frozen_hits[0].frozen_tag == FROZEN_HISTORICAL_TAG

    # Full rebuild-index + Memory Doctor verify zero errors and 100% DERIVED_FROM edge recovery
    rebuild_index(h.cfg, wipe_derived_dir=True)
    with h.store.repository.sqlite.connect() as conn:
        derived_rows = conn.execute(
            "SELECT target_id FROM memory_edges WHERE source_id = ? AND edge_type = 'DERIVED_FROM'",
            (nom.node_id,),
        ).fetchall()
    assert {str(r["target_id"]) for r in derived_rows} == set(src_ids)

    doc = run_health_check(h.cfg)
    assert doc.healthy is True, f"Doctor findings: {[f.to_dict() for f in doc.findings]}"
    assert doc.error_count == 0


# ---------------------------------------------------------------------------
# 4. Security Guards: Read-Only, Unauthorized, Context Override, Secret, Creds
# ---------------------------------------------------------------------------


def test_career_distiller_security_guards_acl_secrets_credentials_and_state_transitions(
    tmp_path: Path,
) -> None:
    h = _build_career_harness(tmp_path, "career_security")
    owner = h.callers["dist_owner"]
    ro = h.callers["dist_ro"]
    scoped_a = h.callers["dist_scoped_a"]

    # Read-only & unauthorized callers cannot begin distillation, nominate, or freeze
    with pytest.raises(CallerPermissionError):
        h.distiller.begin_distillation("cap_career_trade", caller=ro)
    with pytest.raises(CallerPermissionError):
        h.distiller.begin_distillation("cap_career_eng", caller=scoped_a)
    with pytest.raises(CallerPermissionError):
        h.distiller.nominate_core_self(
            CoreSelfNominationProposal(
                target_capsule_id="cap_career_trade",
                zone=Zone.PREFERENCE,
                title="只读尝试提名",
                content="纯抽象原则描述。",
                source_node_ids=[h.nodes["trade_abstract_1"].id],
            ),
            caller=ro,
        )

    # Cannot freeze directly from ACTIVE without entering distilling first
    with pytest.raises(CapsuleStateTransitionError):
        h.distiller.finalize_freeze("cap_career_trade", caller=owner)

    # Core Self forbids context_override binding_scope
    with pytest.raises(CoreSelfPromotionError):
        h.distiller.nominate_core_self(
            CoreSelfNominationProposal(
                target_capsule_id="cap_career_trade",
                zone=Zone.PREFERENCE,
                title="非法特例绑定",
                content="纯抽象原则不允许特例绑定。",
                source_node_ids=[h.nodes["trade_abstract_1"].id],
                binding_scope=BindingScope.CONTEXT_OVERRIDE,
                slot_key="comm_style",
                context_id="ctx:temp_1",
            ),
            caller=owner,
        )

    # vault_secret source rejected
    from synapse_core.kernel.models import SecretExposureError

    with pytest.raises(SecretExposureError):
        h.distiller.nominate_core_self(
            CoreSelfNominationProposal(
                target_capsule_id="cap_career_trade",
                zone=Zone.PREFERENCE,
                title="绝密来源提名",
                content="不得引用绝密节点。",
                source_node_ids=[h.nodes["trade_secret"].id],
            ),
            caller=owner,
        )

    # Privacy downgrade (personal source -> public Core Self) rejected
    with pytest.raises(CareerDistillationError):
        h.distiller.nominate_core_self(
            CoreSelfNominationProposal(
                target_capsule_id="cap_career_trade",
                zone=Zone.PREFERENCE,
                title="个人边界意识原则",
                content="在复杂协作中坚持书面复核与冷静边界。",
                source_node_ids=[h.nodes["trade_personal_abstract"].id],
                privacy_level=PrivacyLevel.PUBLIC,
            ),
            caller=owner,
        )

    # Plaintext API credential in nomination blocked by Credential Firewall
    fake_key = "ghp_" + "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3i2"
    with pytest.raises(CredentialFirewallError):
        h.distiller.nominate_core_self(
            CoreSelfNominationProposal(
                target_capsule_id="cap_career_trade",
                zone=Zone.PREFERENCE,
                title="含明文凭据原则",
                content=f"切勿记录明文密钥 {fake_key} 到抽象原则中。",
                source_node_ids=[h.nodes["trade_abstract_1"].id],
            ),
            caller=owner,
        )
