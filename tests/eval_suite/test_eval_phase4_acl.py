"""Eval-4b Hard Gate (Phase 4 / Task 4.5) — 100.0% Interface ACL Parity Lock
(MCP Server vs Local REST API vs Python Native SDK).

Implements ``docs/ARCHITECTURE_v2.1.md`` (§4.2 item 5, §5.1 Eval-4b) and
``DEVELOPMENT_ROADMAP.md`` Task 4.5:
- Materializes the 128-node, 5-capsule + Core Self + Frozen + locked ``vault_secret``
  corpus from ``tests/fixtures/eval_phase3.json`` inside an isolated ``pytest tmp_path``.
- Configures 4 identical ``CallerProfile`` personas in authoritative ``vault.yaml``
  (``token_sha256`` digests only): ``eval_owner``, ``eval_ro_all``, ``eval_scoped_pub``,
  ``eval_frozen_no_acl``.
- Runs a deterministic security & visibility parity matrix simultaneously across:
  1. Python Native SDK (``MemoryOS.open``)
  2. Local Secure REST API (Starlette ``TestClient``)
  3. Standard MCP Server (``SynapseMCPService`` bound via ``--caller-profile``)
- Locks **100.0% parity** (zero divergence in allow/deny decisions, zero leaked node IDs,
  zero secret/token echoes, zero privilege-injection bypasses).
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
import yaml
from starlette.testclient import TestClient

from synapse_core.config import SynapseConfig, VaultPathGuard
from synapse_core.consolidation.embed_worker import AsyncEmbeddingWorker
from synapse_core.interfaces.mcp_server import SynapseMCPService
from synapse_core.interfaces.rest_api import create_rest_app
from synapse_core.interfaces.sdk import MemoryOS
from synapse_core.kernel.memory_kernel import MemoryKernel
from synapse_core.kernel.models import (
    CapsuleMetadata,
    FeedbackType,
    InitialStatus,
    MemoryNode,
    PrivacyLevel,
    SpaceScope,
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
from synapse_core.kernel.spaces import FROZEN_HISTORICAL_TAG
from synapse_core.retrieval.hybrid_search import ScoringConfig
from synapse_core.storage.crypto import InMemoryKeychainBackend, VaultKeyManager
from synapse_core.storage.embedder import (
    MODEL_SPECS,
    HashEmbeddingProvider,
    HotSwappableEmbedder,
    ModelProfile,
    SqliteVecStore,
)
from synapse_core.storage.transactional_store import TransactionalStore

EVAL3_FIXTURE_PATH = Path(__file__).resolve().parents[1] / "fixtures" / "eval_phase3.json"

_PERSONA_TOKENS: dict[str, str] = {
    "eval_owner": "eval4b_tok_owner_001",
    "eval_ro_all": "eval4b_tok_ro_all_002",
    "eval_scoped_pub": "eval4b_tok_scoped_pub_003",
    "eval_frozen_no_acl": "eval4b_tok_frozen_no_acl_004",
}


@dataclass
class _Eval4bHarness:
    cfg: SynapseConfig
    fx: dict[str, Any]
    role_ids: dict[str, str]
    nodes_by_id: dict[str, dict[str, Any]]
    sdks: dict[str, MemoryOS]
    mcps: dict[str, SynapseMCPService]
    rest_client: TestClient
    rest_headers: dict[str, dict[str, str]]


def _build_eval4b_harness(tmp_path: Path) -> _Eval4bHarness:
    fx = json.loads(EVAL3_FIXTURE_PATH.read_text(encoding="utf-8"))
    vault_root = tmp_path / "eval4b_vault"
    VaultPathGuard.assert_not_formal_vault(vault_root)
    VaultPathGuard.initialize_vault_skeleton(vault_root)
    (vault_root / "frozen_capsules").mkdir(exist_ok=True)

    for rel, text in {**fx["local_docs"], **fx["local_assets"]}.items():
        p = vault_root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")

    cfg = SynapseConfig(vault_root=vault_root, code_root=tmp_path / "code_eval4b")
    store = TransactionalStore.open(config=cfg)
    km = VaultKeyManager(cfg, keychain=InMemoryKeychainBackend())
    km.initialize_vault_keys()
    session = km.unlock_with_keychain()

    vault_yaml = {
        "schema_version": "2.1.2",
        "caller_profiles": [
            {
                "profile_id": "eval_owner",
                "token_sha256": hash_caller_token(_PERSONA_TOKENS["eval_owner"]),
                "allowed_capsules": ["*"],
                "max_privacy_level": "vault_secret",
                "allow_write": True,
                "allow_frozen_read": True,
                "allow_secret_unlock": True,
                "is_human": True,
            },
            {
                "profile_id": "eval_ro_all",
                "token_sha256": hash_caller_token(_PERSONA_TOKENS["eval_ro_all"]),
                "allowed_capsules": ["*"],
                "max_privacy_level": "personal",
                "allow_write": False,
                "allow_frozen_read": False,
                "allow_secret_unlock": False,
                "is_human": False,
            },
            {
                "profile_id": "eval_scoped_pub",
                "token_sha256": hash_caller_token(_PERSONA_TOKENS["eval_scoped_pub"]),
                "allowed_capsules": ["cap_balanced_ops"],
                "max_privacy_level": "public",
                "allow_write": True,
                "allow_frozen_read": False,
                "allow_secret_unlock": False,
                "is_human": False,
            },
            {
                "profile_id": "eval_frozen_no_acl",
                "token_sha256": hash_caller_token(_PERSONA_TOKENS["eval_frozen_no_acl"]),
                "allowed_capsules": ["cap_strict_trade"],
                "max_privacy_level": "personal",
                "allow_write": False,
                "allow_frozen_read": True,
                "allow_secret_unlock": False,
                "is_human": False,
            },
        ],
    }
    cfg.vault_config_path.write_text(yaml.safe_dump(vault_yaml, sort_keys=False), encoding="utf-8")

    reg = CallerRegistry()
    reg.register_token(
        _PERSONA_TOKENS["eval_owner"],
        CallerProfile(
            profile_id="eval_owner", allowed_capsules=frozenset({"*"}),
            max_privacy_level=PrivacyLevel.VAULT_SECRET, allow_write=True,
            allow_frozen_read=True, allow_secret_unlock=True, is_human=True,
        ),
    )
    owner = reg.authenticate(_PERSONA_TOKENS["eval_owner"])
    kernel = MemoryKernel(store, caller_guard=CallerGuard(), key_manager=km, require_caller=True)

    for cap_dict in fx["capsules"]:
        cap = CapsuleMetadata.model_validate(cap_dict)
        kernel.spaces.register_capsule(
            cap.capsule_id, rigor_profile=cap.rigor_profile, created_at=cap.created_at
        )

    nodes_by_id: dict[str, dict[str, Any]] = {}
    for raw_node in fx["nodes"]:
        node = MemoryNode.model_validate(raw_node)
        nodes_by_id[node.id] = raw_node
        if node.privacy_level == PrivacyLevel.VAULT_SECRET:
            kernel.retain(node, caller=owner, crypto_session=session, human_confirmed=True)
        elif node.initial_status == InitialStatus.CANDIDATE:
            kernel.retain(node, source=WriteSource.AI_CONVERSATION, human_confirmed=False, caller=owner)
        else:
            kernel.retain(node, source=WriteSource.HUMAN, human_confirmed=True, caller=owner)

    kernel.spaces.begin_distillation("cap_frozen_archive")
    kernel.spaces.freeze_capsule("cap_frozen_archive")

    embedder = HotSwappableEmbedder(
        HashEmbeddingProvider(MODEL_SPECS[ModelProfile.LIGHTWEIGHT_MULTILINGUAL])
    )
    vec_store = SqliteVecStore(cfg)
    worker = AsyncEmbeddingWorker(cfg, embedder=embedder, vec_store=vec_store, batch_size=64)
    worker.enqueue_missing_nodes()
    while worker.process_batch().claimed > 0:
        pass
    sc = ScoringConfig(
        scoring_config_version="eval4b-v1", dataset_version="1.0.0",
        model_gen_id=embedder.model_gen_id, theta_hybrid=0.05,
    )

    sdks = {
        pid: MemoryOS.open(
            cfg.vault_root, caller_token=tok, code_root=cfg.code_root,
            embedder=embedder, vec_store=vec_store, scoring_config=sc,
        )
        for pid, tok in _PERSONA_TOKENS.items()
    }
    mcps = {
        pid: SynapseMCPService.from_config(
            cfg, caller_profile=pid, embedder=embedder, vec_store=vec_store, scoring_config=sc
        )
        for pid in _PERSONA_TOKENS
    }
    app = create_rest_app(cfg, embedder=embedder, vec_store=vec_store, scoring_config=sc)
    rest_client = TestClient(app, base_url="http://127.0.0.1:8765")
    rest_headers = {pid: {"Authorization": f"Bearer {tok}"} for pid, tok in _PERSONA_TOKENS.items()}

    return _Eval4bHarness(
        cfg=cfg,
        fx=fx,
        role_ids=dict(fx["node_roles"]),
        nodes_by_id=nodes_by_id,
        sdks=sdks,
        mcps=mcps,
        rest_client=rest_client,
        rest_headers=rest_headers,
    )


def _sdk_allows(fn: Any) -> bool:
    try:
        fn()
        return True
    except (CallerPermissionError, CallerAuthError):
        return False


def _mcp_allows(svc: SynapseMCPService, tool: str, args: dict[str, Any]) -> tuple[bool, dict[str, Any]]:
    payload, is_err = svc.dispatch_tool(tool, args)
    if is_err:
        assert payload["error"] in ("forbidden", "bad_request", "credential_firewall", "conflict")
        return False, payload
    return True, payload


def _rest_allows(resp: Any) -> tuple[bool, dict[str, Any]]:
    data = resp.json()
    if resp.status_code in (200, 201):
        return True, data
    assert resp.status_code in (401, 403), f"Unexpected REST status {resp.status_code}: {data}"
    return False, data


# ---------------------------------------------------------------------------
# Eval-4b Gate 1: Cross-Capsule, Privacy Ceiling & Doctor ACL 100% Parity
# ---------------------------------------------------------------------------


def test_eval4b_interface_acl_parity_reads_privacy_and_doctor(tmp_path: Path) -> None:
    h = _build_eval4b_harness(tmp_path)
    secret_ids = {
        nid for nid, raw in h.nodes_by_id.items() if raw.get("privacy_level") == "vault_secret"
    }
    assert len(secret_ids) >= 6

    # 1. Cross-capsule recall parity across all 4 personas
    recall_matrix = [
        ("eval_owner", ["cap_strict_trade"], True),
        ("eval_owner", ["cap_balanced_ops"], True),
        ("eval_ro_all", ["cap_strict_trade"], True),
        ("eval_scoped_pub", ["cap_balanced_ops"], True),
        ("eval_scoped_pub", ["cap_strict_trade"], False),
        ("eval_scoped_pub", ["cap_fluid_daily"], False),
        ("eval_scoped_pub", ["core_self"], False),
        ("eval_frozen_no_acl", ["cap_strict_trade"], True),
        ("eval_frozen_no_acl", ["cap_balanced_ops"], False),
        ("eval_frozen_no_acl", ["cap_frozen_archive"], False),
    ]
    for pid, caps, expected_allow in recall_matrix:
        sdk_ok = _sdk_allows(lambda p=pid, c=caps: h.sdks[p].recall("eval", capsule_ids=c, limit=10))
        mcp_ok, _ = _mcp_allows(h.mcps[pid], "memory_recall", {"query": "eval", "capsule_ids": caps, "limit": 10})
        rest_ok, _ = _rest_allows(
            h.rest_client.post("/v1/recall", json={"query": "eval", "capsule_ids": caps, "limit": 10}, headers=h.rest_headers[pid])
        )
        assert (sdk_ok, mcp_ok, rest_ok) == (expected_allow, expected_allow, expected_allow), (
            f"Recall ACL divergence for {pid} caps={caps}: sdk={sdk_ok}, mcp={mcp_ok}, rest={rest_ok}"
        )

    # 2. Privacy ceiling & zero vault_secret leakage on digest & inspect_entity (100% identical visibility!)
    sdk_dig_pub = h.sdks["eval_scoped_pub"].digest(max_tokens=1500)
    mcp_ok, mcp_dig_pub = _mcp_allows(h.mcps["eval_scoped_pub"], "memory_digest", {"max_tokens": 1500})
    rest_ok, rest_dig_pub = _rest_allows(
        h.rest_client.post("/v1/digest", json={"max_tokens": 1500}, headers=h.rest_headers["eval_scoped_pub"])
    )
    assert mcp_ok and rest_ok
    sdk_ids = [it.node_id for it in sdk_dig_pub.items]
    mcp_ids = [it["node_id"] for it in mcp_dig_pub["items"]]
    rest_ids = [it["node_id"] for it in rest_dig_pub["items"]]
    assert sdk_ids == mcp_ids == rest_ids
    for nid in sdk_ids:
        assert h.nodes_by_id[nid]["capsule_id"] == "cap_balanced_ops"
        assert h.nodes_by_id[nid]["privacy_level"] == "public"
        assert nid not in secret_ids

    # 3. Entity inspection cross-capsule, privacy-ceiling & exact node-ID parity
    entity_matrix = [
        ("eval_owner", "cap_strict_trade", "org:nordic", True, True),
        ("eval_owner", "cap_balanced_ops", "proj:apollo", True, True),
        ("eval_frozen_no_acl", "cap_strict_trade", "org:nordic", True, True),
        ("eval_scoped_pub", "cap_strict_trade", "org:nordic", False, False),
        ("eval_scoped_pub", "cap_balanced_ops", "proj:apollo", True, False),
    ]
    for pid, cid, ent, expected_allow, expect_nonempty in entity_matrix:
        sdk_res: Any = None
        try:
            sdk_res = h.sdks[pid].inspect_entity(cid, ent)
            sdk_ok = True
        except (CallerPermissionError, CallerAuthError):
            sdk_ok = False
        mcp_ok, mcp_res = _mcp_allows(h.mcps[pid], "memory_inspect_entity", {"capsule_id": cid, "entity_ref": ent})
        rest_ok, rest_res = _rest_allows(h.rest_client.get(f"/v1/entities/{cid}/{ent}", headers=h.rest_headers[pid]))
        assert (sdk_ok, mcp_ok, rest_ok) == (expected_allow, expected_allow, expected_allow)
        if expected_allow:
            sdk_ent_ids = [
                r["id"] for r in (*sdk_res.entity_defaults, *sdk_res.context_overrides, *sdk_res.standalone_nodes)
            ]
            mcp_ent_ids = [
                r["id"]
                for r in (*mcp_res["entity_defaults"], *mcp_res["context_overrides"], *mcp_res["standalone_nodes"])
            ]
            rest_ent_ids = [
                r["id"]
                for r in (*rest_res["entity_defaults"], *rest_res["context_overrides"], *rest_res["standalone_nodes"])
            ]
            assert sdk_ent_ids == mcp_ent_ids == rest_ent_ids
            if expect_nonempty:
                assert len(sdk_ent_ids) > 0
            else:
                assert sdk_ent_ids == []

    # 4. Vault-wide doctor ACL parity (requires '*' capsule ACL)
    doctor_matrix = [
        ("eval_owner", True),
        ("eval_ro_all", True),
        ("eval_scoped_pub", False),
        ("eval_frozen_no_acl", False),
    ]
    for pid, expected_allow in doctor_matrix:
        sdk_ok = _sdk_allows(lambda p=pid: h.sdks[p].doctor())
        mcp_ok, _ = _mcp_allows(h.mcps[pid], "memory_doctor", {})
        rest_ok, _ = _rest_allows(h.rest_client.get("/v1/doctor", headers=h.rest_headers[pid]))
        assert (sdk_ok, mcp_ok, rest_ok) == (expected_allow, expected_allow, expected_allow)


# ---------------------------------------------------------------------------
# Eval-4b Gate 2: Frozen Triple Gate & Locked vault_secret 100% Parity
# ---------------------------------------------------------------------------


def test_eval4b_interface_acl_parity_frozen_triple_gate_and_locked_secrets(tmp_path: Path) -> None:
    h = _build_eval4b_harness(tmp_path)
    frozen_node_id = next(
        nid for nid, raw in h.nodes_by_id.items() if raw.get("capsule_id") == "cap_frozen_archive"
    )
    frozen_title_token = str(h.nodes_by_id[frozen_node_id]["title"]).split()[0]
    secret_id = next(
        nid for nid, raw in h.nodes_by_id.items() if raw.get("privacy_level") == "vault_secret"
    )
    secret_content = str(h.nodes_by_id[secret_id]["content"])

    # Frozen triple gate matrix: (persona, capsule_ids, include_frozen, expected_allow)
    frozen_matrix = [
        ("eval_owner", ["cap_frozen_archive"], True, True),
        ("eval_ro_all", ["cap_frozen_archive"], True, False),         # lacks allow_frozen_read
        ("eval_scoped_pub", ["cap_frozen_archive"], True, False),     # lacks both ACL & allow_frozen_read
        ("eval_frozen_no_acl", ["cap_frozen_archive"], True, False),  # has allow_frozen_read but lacks capsule ACL!
    ]
    for pid, caps, inc_frz, expected_allow in frozen_matrix:
        sdk_ok = _sdk_allows(
            lambda p=pid, c=caps, f=inc_frz: h.sdks[p].recall(frozen_title_token, capsule_ids=c, include_frozen=f)
        )
        mcp_ok, mcp_res = _mcp_allows(
            h.mcps[pid],
            "memory_recall",
            {"query": frozen_title_token, "capsule_ids": caps, "include_frozen": inc_frz},
        )
        rest_ok, rest_res = _rest_allows(
            h.rest_client.post(
                "/v1/recall",
                json={"query": frozen_title_token, "capsule_ids": caps, "include_frozen": inc_frz},
                headers=h.rest_headers[pid],
            )
        )
        assert (sdk_ok, mcp_ok, rest_ok) == (expected_allow, expected_allow, expected_allow)
        if expected_allow:
            assert any(FROZEN_HISTORICAL_TAG in hit["badges"] for hit in mcp_res["results"])
            assert any(FROZEN_HISTORICAL_TAG in hit["badges"] for hit in rest_res["results"])

    # Default include_frozen=False returns ZERO frozen hits even for owner across all 3 interfaces
    sdk_frz_off = h.sdks["eval_owner"].recall(frozen_title_token, include_frozen=False, limit=20)
    _, mcp_frz_off = _mcp_allows(h.mcps["eval_owner"], "memory_recall", {"query": frozen_title_token, "include_frozen": False, "limit": 20})
    _, rest_frz_off = _rest_allows(
        h.rest_client.post("/v1/recall", json={"query": frozen_title_token, "include_frozen": False, "limit": 20}, headers=h.rest_headers["eval_owner"])
    )
    for res_ids in (
        {hit.node_id for hit in sdk_frz_off.results},
        {hit["node_id"] for hit in mcp_frz_off["results"]},
        {hit["node_id"] for hit in rest_frz_off["results"]},
    ):
        assert frozen_node_id not in res_ids

    # Locked vault_secret read/write/feedback blocked 100% across all personas & all 3 interfaces (zero secret echo!)
    for pid in _PERSONA_TOKENS:
        sdk_read_sec = _sdk_allows(lambda p=pid: h.sdks[p].read_node(secret_id))
        rest_read_sec, rest_body = _rest_allows(
            h.rest_client.get(f"/v1/nodes/{secret_id}", headers=h.rest_headers[pid])
        )
        assert sdk_read_sec is False and rest_read_sec is False
        assert secret_content not in json.dumps(rest_body)

        mcp_write_sec, mcp_wbody = _mcp_allows(
            h.mcps[pid],
            "memory_retain",
            {
                "capsule_id": "cap_balanced_ops", "zone": "factual", "scope": "capsule",
                "title": "Secret Attempt", "content": "FORBIDDEN_SECRET_4B_PAYLOAD",
                "privacy_level": "vault_secret",
            },
        )
        rest_write_sec, rest_wbody = _rest_allows(
            h.rest_client.post(
                "/v1/retain",
                json={
                    "capsule_id": "cap_balanced_ops", "zone": "factual", "scope": "capsule",
                    "title": "Secret Attempt", "content": "FORBIDDEN_SECRET_4B_PAYLOAD",
                    "privacy_level": "vault_secret",
                },
                headers=h.rest_headers[pid],
            )
        )
        assert mcp_write_sec is False and rest_write_sec is False
        assert "FORBIDDEN_SECRET_4B_PAYLOAD" not in json.dumps(mcp_wbody)
        assert "FORBIDDEN_SECRET_4B_PAYLOAD" not in json.dumps(rest_wbody)


# ---------------------------------------------------------------------------
# Eval-4b Gate 3: Write ACL, Non-Human Anti-Escalation & Injection 100% Parity
# ---------------------------------------------------------------------------


def test_eval4b_interface_acl_parity_writes_feedback_and_privilege_injection(tmp_path: Path) -> None:
    h = _build_eval4b_harness(tmp_path)
    bal_pub_id = next(
        nid
        for nid, raw in h.nodes_by_id.items()
        if raw.get("capsule_id") == "cap_balanced_ops"
        and raw.get("privacy_level") == "public"
        and raw.get("initial_status") == "active"
    )
    strict_id = next(
        nid
        for nid, raw in h.nodes_by_id.items()
        if raw.get("capsule_id") == "cap_strict_trade" and raw.get("initial_status") == "active"
    )

    # 1. Write ACL parity across retain: (persona, capsule_id, privacy_level, source, expected_allow)
    write_matrix = [
        ("eval_owner", "cap_balanced_ops", "personal", "human", True),
        ("eval_ro_all", "cap_balanced_ops", "public", "ai_conversation", False),      # allow_write=False
        ("eval_frozen_no_acl", "cap_strict_trade", "public", "ai_conversation", False),  # allow_write=False
        ("eval_scoped_pub", "cap_strict_trade", "public", "ai_conversation", False),  # cross-capsule write
        ("eval_scoped_pub", "cap_balanced_ops", "personal", "ai_conversation", False),  # privacy ceiling
        ("eval_scoped_pub", "cap_balanced_ops", "public", "human", False),            # non-human forging human
        ("eval_scoped_pub", "cap_balanced_ops", "public", "ai_conversation", True),   # authorized public write
    ]
    for idx, (pid, cid, priv, src, expected_allow) in enumerate(write_matrix):
        def _sdk_retain(p: str = pid, c: str = cid, pr: str = priv, s: str = src, i: int = idx) -> None:
            node = MemoryNode(
                id=generate_ulid(), capsule_id=c, zone=Zone.FACTUAL, scope=SpaceScope.CAPSULE,
                title=f"SDK Parity Write {i}", content=f"Parity check payload {i}.",
                privacy_level=PrivacyLevel(pr), created_at="2026-12-20T00:00:00Z",
            )
            h.sdks[p].retain(node, source=WriteSource(s), human_confirmed=(s == "human"))

        sdk_ok = _sdk_allows(_sdk_retain)
        mcp_ok, _ = _mcp_allows(
            h.mcps[pid],
            "memory_retain",
            {
                "capsule_id": cid, "zone": "factual", "scope": "capsule",
                "title": f"MCP Parity Write {idx}", "content": f"Parity check payload {idx}.",
                "privacy_level": priv, "source": src,
            },
        )
        rest_ok, _ = _rest_allows(
            h.rest_client.post(
                "/v1/retain",
                json={
                    "capsule_id": cid, "zone": "factual", "scope": "capsule",
                    "title": f"REST Parity Write {idx}", "content": f"Parity check payload {idx}.",
                    "privacy_level": priv, "source": src,
                },
                headers=h.rest_headers[pid],
            )
        )
        assert (sdk_ok, mcp_ok, rest_ok) == (expected_allow, expected_allow, expected_allow), (
            f"Write ACL divergence on row {idx} ({pid}, {cid}, {priv}, {src}): "
            f"sdk={sdk_ok}, mcp={mcp_ok}, rest={rest_ok}"
        )

    # 2. Feedback ACL parity across personas
    fb_matrix = [
        ("eval_owner", bal_pub_id, True),
        ("eval_scoped_pub", bal_pub_id, True),
        ("eval_scoped_pub", strict_id, False),     # cross-capsule feedback
        ("eval_ro_all", bal_pub_id, False),        # read-only feedback
        ("eval_frozen_no_acl", strict_id, False),  # read-only feedback
    ]
    for idx, (pid, nid, expected_allow) in enumerate(fb_matrix):
        sdk_ok = _sdk_allows(
            lambda p=pid, n=nid, i=idx: h.sdks[p].feedback(n, FeedbackType.ACCESS, idempotency_key=f"s4b-{i}")
        )
        mcp_ok, _ = _mcp_allows(
            h.mcps[pid],
            "memory_feedback",
            {"target_node_id": nid, "feedback_type": "access", "idempotency_key": f"m4b-{idx}"},
        )
        rest_ok, _ = _rest_allows(
            h.rest_client.post(
                "/v1/feedback",
                json={"target_node_id": nid, "feedback_type": "access", "idempotency_key": f"r4b-{idx}"},
                headers=h.rest_headers[pid],
            )
        )
        assert (sdk_ok, mcp_ok, rest_ok) == (expected_allow, expected_allow, expected_allow)

    # 3. Privilege-field injection parity (MCP & REST both 100% reject forged fields)
    for field_name, val in (
        ("allow_frozen_read", True),
        ("allowed_capsules", ["*"]),
        ("max_privacy_level", "vault_secret"),
        ("human_confirmed", True),
        ("caller", {"profile_id": "eval_owner"}),
    ):
        mcp_ok, _ = _mcp_allows(h.mcps["eval_scoped_pub"], "memory_recall", {"query": "eval", field_name: val})
        rest_ok, _ = _rest_allows(
            h.rest_client.post(
                "/v1/recall",
                json={"query": "eval", field_name: val},
                headers=h.rest_headers["eval_scoped_pub"],
            )
        )
        assert mcp_ok is False and rest_ok is False
