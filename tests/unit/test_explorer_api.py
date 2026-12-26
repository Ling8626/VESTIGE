"""Unit & security tests for Phase 5 / Task 5.1 — Web Explorer Aggregation API
(``synapse_core/interfaces/explorer_api.py``) and Mac Launch Scripts
(``install.command``, ``start_explorer.command``).

Loads ``tests/fixtures/eval_phase3.json`` inside an isolated ``pytest tmp_path``
Vault (never touching formal ``Memory-Vault``).
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
import yaml
from starlette.testclient import TestClient

from synapse_core.config import DEFAULT_VAULT_ROOT, SynapseConfig, VaultPathGuard
from synapse_core.interfaces.explorer_api import (
    build_arg_parser,
    create_explorer_app,
    run_explorer_server,
)
from synapse_core.kernel.memory_kernel import MemoryKernel
from synapse_core.kernel.models import (
    BindingScope,
    CapsuleMetadata,
    InitialStatus,
    MemoryNode,
    PrivacyLevel,
    RelationRef,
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
    CallerProfile,
    CallerRegistry,
    hash_caller_token,
)
from synapse_core.kernel.spaces import FROZEN_HISTORICAL_TAG
from synapse_core.storage.crypto import InMemoryKeychainBackend, VaultKeyManager
from synapse_core.storage.transactional_store import TransactionalStore

REPO_ROOT = Path(__file__).resolve().parents[2]
EVAL3_FIXTURE_PATH = REPO_ROOT / "tests" / "fixtures" / "eval_phase3.json"

_TOKENS: dict[str, str] = {
    "exp_owner": "exp51_tok_owner_001",
    "exp_ro_all": "exp51_tok_ro_all_002",
    "exp_scoped_pub": "exp51_tok_scoped_pub_003",
    "exp_frozen_no_acl": "exp51_tok_frozen_no_acl_004",
}


@dataclass
class _ExplorerHarness:
    cfg: SynapseConfig
    store: TransactionalStore
    client: TestClient
    headers: dict[str, dict[str, str]]
    nodes_by_id: dict[str, dict[str, Any]]
    review_id: str
    review_candidate_id: str
    review_existing_id: str
    chain_v1_id: str
    chain_v2_id: str
    graph_ids: dict[str, str]
    non_immune_id: str
    immune_id: str
    secret_id: str
    frozen_node_id: str


def _snapshot_vault_hashes(vault_root: Path) -> dict[str, str]:
    """Compute SHA-256 of every regular file inside ``vault_root`` (excluding transient -shm)."""
    snap: dict[str, str] = {}
    for path in sorted(vault_root.rglob("*")):
        if not path.is_file() or path.is_symlink():
            continue
        rel = path.relative_to(vault_root).as_posix()
        if rel.endswith("-shm"):
            continue
        snap[rel] = hashlib.sha256(path.read_bytes()).hexdigest()
    return snap


def _build_explorer_harness(tmp_path: Path) -> _ExplorerHarness:
    fx = json.loads(EVAL3_FIXTURE_PATH.read_text(encoding="utf-8"))
    vault_root = tmp_path / "explorer_vault"
    VaultPathGuard.assert_not_formal_vault(vault_root)
    VaultPathGuard.initialize_vault_skeleton(vault_root)
    (vault_root / "frozen_capsules").mkdir(exist_ok=True)

    for rel, text in {**fx["local_docs"], **fx["local_assets"]}.items():
        p = vault_root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")

    cfg = SynapseConfig(vault_root=vault_root, code_root=tmp_path / "code_exp")
    store = TransactionalStore.open(config=cfg, prefer_fullfsync=False)
    km = VaultKeyManager(cfg, keychain=InMemoryKeychainBackend())
    km.initialize_vault_keys()
    session = km.unlock_with_keychain()

    vault_yaml = {
        "schema_version": "2.1.2",
        "caller_profiles": [
            {
                "profile_id": "exp_owner",
                "token_sha256": hash_caller_token(_TOKENS["exp_owner"]),
                "allowed_capsules": ["*"],
                "max_privacy_level": "vault_secret",
                "allow_write": True,
                "allow_frozen_read": True,
                "allow_secret_unlock": True,
                "is_human": True,
            },
            {
                "profile_id": "exp_ro_all",
                "token_sha256": hash_caller_token(_TOKENS["exp_ro_all"]),
                "allowed_capsules": ["*"],
                "max_privacy_level": "personal",
                "allow_write": False,
                "allow_frozen_read": False,
                "allow_secret_unlock": False,
                "is_human": False,
            },
            {
                "profile_id": "exp_scoped_pub",
                "token_sha256": hash_caller_token(_TOKENS["exp_scoped_pub"]),
                "allowed_capsules": ["cap_balanced_ops"],
                "max_privacy_level": "public",
                "allow_write": True,
                "allow_frozen_read": False,
                "allow_secret_unlock": False,
                "is_human": False,
            },
            {
                "profile_id": "exp_frozen_no_acl",
                "token_sha256": hash_caller_token(_TOKENS["exp_frozen_no_acl"]),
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
        _TOKENS["exp_owner"],
        CallerProfile(
            profile_id="exp_owner", allowed_capsules=frozenset({"*"}),
            max_privacy_level=PrivacyLevel.VAULT_SECRET, allow_write=True,
            allow_frozen_read=True, allow_secret_unlock=True, is_human=True,
        ),
    )
    reg.register_token(
        _TOKENS["exp_scoped_pub"],
        CallerProfile(
            profile_id="exp_scoped_pub", allowed_capsules=frozenset({"cap_balanced_ops"}),
            max_privacy_level=PrivacyLevel.PUBLIC, allow_write=True,
            allow_frozen_read=False, allow_secret_unlock=False, is_human=False,
        ),
    )
    owner = reg.authenticate(_TOKENS["exp_owner"])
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

    # Create a strict default conflict ticket in review_inbox (cap_strict_trade / org:nordic)
    existing_nordic_def = next(
        raw
        for raw in fx["nodes"]
        if raw["capsule_id"] == "cap_strict_trade"
        and raw.get("entity_ref") == "org:nordic"
        and raw.get("binding_scope") == "entity_default"
        and raw.get("initial_status") == "active"
    )
    cand_node = MemoryNode(
        id=generate_ulid(),
        capsule_id="cap_strict_trade",
        zone=Zone.FACTUAL,
        scope=SpaceScope.ENTITY_SANDBOX,
        entity_ref="org:nordic",
        binding_scope=BindingScope.ENTITY_DEFAULT,
        slot_key=existing_nordic_def["slot_key"],
        initial_status=InitialStatus.CANDIDATE,
        trust_tier=TrustTier.OBSERVED,
        privacy_level=PrivacyLevel.PERSONAL,
        title="Nordic AI 建议变更默认条款",
        content="AI 提议将默认贸易条款从 DDP 变更为 CIF。",
        provenance=existing_nordic_def["provenance"],
        created_at="2026-12-18T10:00:00Z",
    )
    ret_inbox = kernel.retain(
        cand_node, source=WriteSource.AI_CONVERSATION, human_confirmed=False, caller=owner
    )
    assert ret_inbox.review_item is not None

    # Create an explicit 2-version chain (V1 -> V2) on cap_balanced_ops / proj:apollo for timeline & rollback
    v1 = MemoryNode(
        id=generate_ulid(),
        capsule_id="cap_balanced_ops",
        zone=Zone.FACTUAL,
        scope=SpaceScope.ENTITY_SANDBOX,
        entity_ref="proj:apollo",
        binding_scope=BindingScope.ENTITY_DEFAULT,
        slot_key="explorer_release_cadence",
        trust_tier=TrustTier.VERIFIED,
        privacy_level=PrivacyLevel.PUBLIC,
        title="Apollo 发布节奏 v1",
        content="Apollo 默认每两周周四晚间发版。",
        created_at="2026-12-12T00:00:00Z",
    )
    kernel.retain(v1, source=WriteSource.HUMAN, human_confirmed=True, caller=owner)
    v2 = MemoryNode(
        id=generate_ulid(),
        capsule_id="cap_balanced_ops",
        zone=Zone.FACTUAL,
        scope=SpaceScope.ENTITY_SANDBOX,
        entity_ref="proj:apollo",
        binding_scope=BindingScope.ENTITY_DEFAULT,
        slot_key="explorer_release_cadence",
        supersedes=v1.id,
        trust_tier=TrustTier.VERIFIED,
        privacy_level=PrivacyLevel.PUBLIC,
        title="Apollo 发布节奏 v2",
        content="Apollo 改为每周二上午滚动发版。",
        created_at="2026-12-14T00:00:00Z",
    )
    kernel.retain(v2, source=WriteSource.HUMAN, human_confirmed=True, caller=owner)

    # Create a 3-hop strong-edge chain in cap_balanced_ops (h0 -> h1 -> h2 -> h3) plus a personal 1-hop neighbor
    h3 = MemoryNode(
        id=generate_ulid(), capsule_id="cap_balanced_ops", zone=Zone.FACTUAL, scope=SpaceScope.CAPSULE,
        title="Graph Hop 3 Far Node", content="Third hop node must be excluded from 2-hop ego-graph.",
        privacy_level=PrivacyLevel.PUBLIC, created_at="2026-12-10T01:00:00Z",
    )
    kernel.retain(h3, source=WriteSource.HUMAN, human_confirmed=True, caller=owner)
    h2 = MemoryNode(
        id=generate_ulid(), capsule_id="cap_balanced_ops", zone=Zone.FACTUAL, scope=SpaceScope.CAPSULE,
        title="Graph Hop 2 Node", content="Second hop node included in hops=2 ego-graph.",
        privacy_level=PrivacyLevel.PUBLIC,
        relations=(RelationRef(type=RelationType.DERIVED_FROM, target_id=h3.id, weight=0.9),),
        created_at="2026-12-10T02:00:00Z",
    )
    kernel.retain(h2, source=WriteSource.HUMAN, human_confirmed=True, caller=owner)
    h1_priv = MemoryNode(
        id=generate_ulid(), capsule_id="cap_balanced_ops", zone=Zone.FACTUAL, scope=SpaceScope.CAPSULE,
        title="Graph Hop 1 Personal Node", content="Personal 1-hop node hidden from public-only caller.",
        privacy_level=PrivacyLevel.PERSONAL, created_at="2026-12-10T02:30:00Z",
    )
    kernel.retain(h1_priv, source=WriteSource.HUMAN, human_confirmed=True, caller=owner)
    h1 = MemoryNode(
        id=generate_ulid(), capsule_id="cap_balanced_ops", zone=Zone.FACTUAL, scope=SpaceScope.CAPSULE,
        title="Graph Hop 1 Public Node", content="First hop public node.",
        privacy_level=PrivacyLevel.PUBLIC,
        relations=(RelationRef(type=RelationType.CAUSED_BY, target_id=h2.id, weight=0.9),),
        created_at="2026-12-10T03:00:00Z",
    )
    kernel.retain(h1, source=WriteSource.HUMAN, human_confirmed=True, caller=owner)
    h0 = MemoryNode(
        id=generate_ulid(), capsule_id="cap_balanced_ops", zone=Zone.EPISODIC, scope=SpaceScope.CAPSULE,
        title="Graph Center Episodic Node", content="Center node (non-immune episodic) for ego-graph & decay.",
        immune=False, privacy_level=PrivacyLevel.PUBLIC,
        relations=(
            RelationRef(type=RelationType.BELONGS_TO, target_id=h1.id, weight=0.95),
            RelationRef(type=RelationType.CAUSED_BY, target_id=h1_priv.id, weight=0.85),
        ),
        created_at="2026-12-10T04:00:00Z",
    )
    kernel.retain(h0, source=WriteSource.HUMAN, human_confirmed=True, caller=owner)

    # Freeze cap_frozen_archive after loading
    kernel.spaces.begin_distillation("cap_frozen_archive")
    kernel.spaces.freeze_capsule("cap_frozen_archive")

    secret_id = next(nid for nid, r in nodes_by_id.items() if r["privacy_level"] == "vault_secret")
    frozen_node_id = next(nid for nid, r in nodes_by_id.items() if r["capsule_id"] == "cap_frozen_archive")

    app = create_explorer_app(cfg, allowed_origins=["http://127.0.0.1:5173"])
    client = TestClient(app, base_url="http://127.0.0.1:8765")
    headers = {pid: {"Authorization": f"Bearer {tok}"} for pid, tok in _TOKENS.items()}

    return _ExplorerHarness(
        cfg=cfg,
        store=store,
        client=client,
        headers=headers,
        nodes_by_id=nodes_by_id,
        review_id=ret_inbox.review_item.review_id,
        review_candidate_id=cand_node.id,
        review_existing_id=str(existing_nordic_def["id"]),
        chain_v1_id=v1.id,
        chain_v2_id=v2.id,
        graph_ids={"h0": h0.id, "h1": h1.id, "h1_priv": h1_priv.id, "h2": h2.id, "h3": h3.id},
        non_immune_id=h0.id,
        immune_id=v2.id,
        secret_id=secret_id,
        frozen_node_id=frozen_node_id,
    )


# ---------------------------------------------------------------------------
# 1. View 1: Dashboard Overview, Doctor ACL & Inbox Adjudication
# ---------------------------------------------------------------------------


def test_explorer_overview_doctor_and_inbox_adjudication_acl(tmp_path: Path) -> None:
    h = _build_explorer_harness(tmp_path)

    # Owner gets full dashboard overview + doctor report + pending reviews
    r_own = h.client.get("/v1/explorer/overview", headers=h.headers["exp_owner"])
    assert r_own.status_code == 200
    d_own = r_own.json()
    assert d_own["schema_version"] == "2.1.2"
    assert d_own["profile_id"] == "exp_owner"
    assert d_own["doctor"] is not None and d_own["doctor"]["index_db_present"] is True
    assert d_own["counts"]["pending_reviews_count"] >= 1
    assert d_own["counts"]["locked_secret_stubs_count"] >= 6
    # Default include_frozen=false omits frozen capsule from dashboard
    assert all(c["capsule_id"] != "cap_frozen_archive" for c in d_own["capsules"])

    # Scoped public caller sees ONLY cap_balanced_ops, NO doctor data, NO secret stub count!
    r_pub = h.client.get("/v1/explorer/overview", headers=h.headers["exp_scoped_pub"])
    assert r_pub.status_code == 200
    d_pub = r_pub.json()
    assert [c["capsule_id"] for c in d_pub["capsules"]] == ["cap_balanced_ops"]
    assert d_pub["doctor"] is None and d_pub["doctor_access"] == "forbidden_scoped_caller"
    assert d_pub["counts"]["locked_secret_stubs_count"] == 0

    # Explicit /v1/explorer/doctor enforces '*' vault-wide ACL
    assert h.client.get("/v1/explorer/doctor", headers=h.headers["exp_owner"]).status_code == 200
    assert h.client.get("/v1/explorer/doctor", headers=h.headers["exp_ro_all"]).status_code == 200
    assert h.client.get("/v1/explorer/doctor", headers=h.headers["exp_scoped_pub"]).status_code == 403
    assert h.client.get("/v1/explorer/doctor", headers=h.headers["exp_frozen_no_acl"]).status_code == 403

    # Inbox cross-capsule isolation
    r_inb_own = h.client.get("/v1/explorer/inbox", headers=h.headers["exp_owner"])
    assert r_inb_own.status_code == 200
    assert any(it["review_id"] == h.review_id for it in r_inb_own.json()["items"])

    r_inb_pub = h.client.get("/v1/explorer/inbox", headers=h.headers["exp_scoped_pub"])
    assert r_inb_pub.status_code == 200
    assert all(it["capsule_id"] == "cap_balanced_ops" for it in r_inb_pub.json()["items"])
    assert all(it["review_id"] != h.review_id for it in r_inb_pub.json()["items"])

    # Adjudication: read-only, non-human, and privilege injection MUST return 403
    for bad_caller in ("exp_ro_all", "exp_scoped_pub", "exp_frozen_no_acl"):
        resp = h.client.post(
            f"/v1/explorer/inbox/{h.review_id}/adjudicate",
            json={"decision": "approve_override"},
            headers=h.headers[bad_caller],
        )
        assert resp.status_code == 403
    assert (
        h.client.post(
            f"/v1/explorer/inbox/{h.review_id}/adjudicate",
            json={"decision": "approve_override", "actor": "forged_admin"},
            headers=h.headers["exp_owner"],
        ).status_code
        == 403
    )

    # Authorized human owner adjudicates APPROVE_OVERRIDE cleanly
    r_adj = h.client.post(
        f"/v1/explorer/inbox/{h.review_id}/adjudicate",
        json={"decision": "approve_override", "reason": "Confirmed by owner"},
        headers=h.headers["exp_owner"],
    )
    assert r_adj.status_code == 200
    adj = r_adj.json()
    assert adj["activated_node_id"] == h.review_candidate_id
    assert adj["superseded_node_id"] == h.review_existing_id
    # Ticket removed from pending inbox
    r_after = h.client.get("/v1/explorer/inbox", headers=h.headers["exp_owner"]).json()
    assert all(it["review_id"] != h.review_id for it in r_after["items"])


# ---------------------------------------------------------------------------
# 2. View 2: Six-Zone Archive Cards, Entity Timeline & Append-Only Rollback
# ---------------------------------------------------------------------------


def test_explorer_nodes_timeline_and_append_only_rollback(tmp_path: Path) -> None:
    h = _build_explorer_harness(tmp_path)
    secret_plain = str(h.nodes_by_id[h.secret_id]["content"])

    # Secret stub sanitization: owner sees ONLY [LOCKED SECRET] alias, ZERO plaintext/ciphertext/crypto_header
    r_sec_own = h.client.get(
        "/v1/explorer/nodes?include_secret_stubs=true&limit=200", headers=h.headers["exp_owner"]
    )
    assert r_sec_own.status_code == 200
    sec_cards = [n for n in r_sec_own.json()["nodes"] if n["privacy_level"] == "vault_secret"]
    assert len(sec_cards) >= 6
    assert secret_plain not in r_sec_own.text
    for card in sec_cards:
        assert card["effective_status"] == "locked_opaque"
        assert card["locked"] is True
        assert card["public_alias"]
        assert "content" not in card and "crypto_header_json" not in card

    # Scoped/personal callers NEVER see secret stubs even when requesting include_secret_stubs=true
    for pid in ("exp_ro_all", "exp_scoped_pub"):
        r_low = h.client.get("/v1/explorer/nodes?include_secret_stubs=true&limit=200", headers=h.headers[pid])
        assert r_low.status_code == 200
        assert all(n["privacy_level"] != "vault_secret" for n in r_low.json()["nodes"])

    # Frozen triple gate on /v1/explorer/nodes
    assert (
        h.client.get(
            "/v1/explorer/nodes?capsule_id=cap_frozen_archive&include_frozen=true",
            headers=h.headers["exp_frozen_no_acl"],
        ).status_code
        == 403
    )
    r_frz_ok = h.client.get(
        "/v1/explorer/nodes?capsule_id=cap_frozen_archive&include_frozen=true",
        headers=h.headers["exp_owner"],
    )
    assert r_frz_ok.status_code == 200 and len(r_frz_ok.json()["nodes"]) > 0
    assert all(FROZEN_HISTORICAL_TAG in n["badges"] for n in r_frz_ok.json()["nodes"])

    # Timeline: node mode & entity mode (acyclic V1 -> V2) + cross-capsule/secret 403
    r_tl = h.client.get(
        f"/v1/explorer/timeline?node_id={h.chain_v2_id}", headers=h.headers["exp_scoped_pub"]
    )
    assert r_tl.status_code == 200
    tl = r_tl.json()
    assert tl["mode"] == "node" and tl["has_cycle"] is False
    assert [n["id"] for n in tl["chains"][0]["nodes"]] == [h.chain_v1_id, h.chain_v2_id]

    assert (
        h.client.get(
            "/v1/explorer/timeline?capsule_id=cap_strict_trade&entity_ref=org:nordic",
            headers=h.headers["exp_scoped_pub"],
        ).status_code
        == 403
    )
    assert (
        h.client.get(
            f"/v1/explorer/timeline?node_id={h.secret_id}", headers=h.headers["exp_owner"]
        ).status_code
        == 403
    )

    # Append-only rollback: non-human & read-only blocked (403); owner creates V3 while V1 & V2 SHA-256 unchanged
    for bad_pid in ("exp_scoped_pub", "exp_ro_all"):
        assert (
            h.client.post(
                "/v1/explorer/rollback",
                json={"current_head_id": h.chain_v2_id, "target_historical_id": h.chain_v1_id},
                headers=h.headers[bad_pid],
            ).status_code
            == 403
        )

    v1_rec_before = h.store.get_node_record(h.chain_v1_id)
    v2_rec_before = h.store.get_node_record(h.chain_v2_id)
    assert v1_rec_before is not None and v2_rec_before is not None
    v1_sha_before = hashlib.sha256((h.cfg.vault_root / v1_rec_before["file_relpath"]).read_bytes()).hexdigest()
    v2_sha_before = hashlib.sha256((h.cfg.vault_root / v2_rec_before["file_relpath"]).read_bytes()).hexdigest()

    r_rb = h.client.post(
        "/v1/explorer/rollback",
        json={"current_head_id": h.chain_v2_id, "target_historical_id": h.chain_v1_id},
        headers=h.headers["exp_owner"],
    )
    assert r_rb.status_code == 201
    rb = r_rb.json()
    assert rb["supersedes"] == h.chain_v2_id and rb["reverted_from"] == h.chain_v1_id
    assert hashlib.sha256((h.cfg.vault_root / v1_rec_before["file_relpath"]).read_bytes()).hexdigest() == v1_sha_before
    assert hashlib.sha256((h.cfg.vault_root / v2_rec_before["file_relpath"]).read_bytes()).hexdigest() == v2_sha_before

    # Timeline now shows V1 -> V2 -> V3 with zero cycles
    tl_after = h.client.get(
        f"/v1/explorer/timeline?node_id={rb['new_node_id']}", headers=h.headers["exp_owner"]
    ).json()
    assert tl_after["has_cycle"] is False
    assert [n["id"] for n in tl_after["chains"][0]["nodes"]] == [h.chain_v1_id, h.chain_v2_id, rb["new_node_id"]]


# ---------------------------------------------------------------------------
# 3. View 3: Local 1-2 Hop Strong-Edge Ego-Graph & CallerGuard Filtering
# ---------------------------------------------------------------------------


def test_explorer_ego_graph_1_to_2_hop_boundaries_and_acl_isolation(tmp_path: Path) -> None:
    h = _build_explorer_harness(tmp_path)
    g = h.graph_ids

    # hops=1 includes h0 (0) + h1 (1) + h1_priv (1 for owner), excludes h2 & h3
    r1_own = h.client.get(
        f"/v1/explorer/graph?center_node_id={g['h0']}&hops=1", headers=h.headers["exp_owner"]
    )
    assert r1_own.status_code == 200
    ids_1_own = {n["id"] for n in r1_own.json()["nodes"]}
    assert {g["h0"], g["h1"], g["h1_priv"]}.issubset(ids_1_own)
    assert g["h2"] not in ids_1_own and g["h3"] not in ids_1_own

    # hops=2 includes h0, h1, h2 — STRICTLY excludes 3rd hop h3!
    r2_own = h.client.get(
        f"/v1/explorer/graph?center_node_id={g['h0']}&hops=2", headers=h.headers["exp_owner"]
    )
    assert r2_own.status_code == 200
    d2 = r2_own.json()
    hop_map = {n["id"]: n["hop"] for n in d2["nodes"]}
    assert hop_map[g["h0"]] == 0 and hop_map[g["h1"]] == 1 and hop_map[g["h2"]] == 2
    assert g["h3"] not in hop_map

    # Public-only caller sees h0 -> h1 -> h2, but NEVER sees personal neighbor h1_priv!
    r2_pub = h.client.get(
        f"/v1/explorer/graph?center_node_id={g['h0']}&hops=2", headers=h.headers["exp_scoped_pub"]
    )
    assert r2_pub.status_code == 200
    pub_ids = {n["id"] for n in r2_pub.json()["nodes"]}
    assert {g["h0"], g["h1"], g["h2"]}.issubset(pub_ids)
    assert g["h1_priv"] not in pub_ids
    assert all(e["target_id"] != g["h1_priv"] and e["source_id"] != g["h1_priv"] for e in r2_pub.json()["edges"])

    # Invalid hops (0, 3) -> 400; vault_secret or unauthorized frozen center -> 403
    assert h.client.get(f"/v1/explorer/graph?center_node_id={g['h0']}&hops=3", headers=h.headers["exp_owner"]).status_code == 400
    assert h.client.get(f"/v1/explorer/graph?center_node_id={g['h0']}&hops=0", headers=h.headers["exp_owner"]).status_code == 400
    assert h.client.get(f"/v1/explorer/graph?center_node_id={h.secret_id}&hops=1", headers=h.headers["exp_owner"]).status_code == 403
    assert (
        h.client.get(
            f"/v1/explorer/graph?center_node_id={h.frozen_node_id}&hops=1&include_frozen=true",
            headers=h.headers["exp_ro_all"],
        ).status_code
        == 403
    )


# ---------------------------------------------------------------------------
# 4. View 3: 100% Read-Only +N Days ACT-R Decay Simulation (Full Vault SHA-256 Proof)
# ---------------------------------------------------------------------------


def test_explorer_decay_simulation_is_100_percent_read_only_with_sha256_proof(tmp_path: Path) -> None:
    h = _build_explorer_harness(tmp_path)
    before_hashes = _snapshot_vault_hashes(h.cfg.vault_root)
    assert len(before_hashes) >= 120

    base_now = "2026-12-11T00:00:00Z"
    retentions_non_immune: list[float] = []
    for offset_days in (0, 5, 15, 365):
        resp = h.client.post(
            "/v1/explorer/decay/simulate",
            json={
                "simulated_offset_days": offset_days,
                "now": base_now,
                "capsule_ids": ["cap_balanced_ops"],
                "limit": 200,
            },
            headers=h.headers["exp_scoped_pub"],
        )
        assert resp.status_code == 200
        data = resp.json()
        assert data["read_only"] is True
        by_id = {n["node_id"]: n for n in data["nodes"]}
        assert h.immune_id in by_id and h.non_immune_id in by_id
        assert h.secret_id not in by_id
        # Immune node ALWAYS stays locked at 1.0 regardless of +N days
        assert by_id[h.immune_id]["immune"] is True
        assert by_id[h.immune_id]["retention"] == 1.0
        # Non-immune node decays smoothly while respecting R_min floor
        ni = by_id[h.non_immune_id]
        assert ni["immune"] is False
        assert ni["r_min"] <= ni["retention"] <= 1.0
        retentions_non_immune.append(ni["retention"])

    assert retentions_non_immune[0] > retentions_non_immune[1] > retentions_non_immune[2] >= retentions_non_immune[3]

    # Unauthorized cross-capsule or invalid negative/NaN offset rejected
    assert (
        h.client.post(
            "/v1/explorer/decay/simulate",
            json={"simulated_offset_days": 30, "capsule_ids": ["cap_strict_trade"]},
            headers=h.headers["exp_scoped_pub"],
        ).status_code
        == 403
    )
    assert (
        h.client.post(
            "/v1/explorer/decay/simulate",
            json={"simulated_offset_days": -5},
            headers=h.headers["exp_owner"],
        ).status_code
        == 400
    )

    # Full Vault SHA-256 bit-for-bit proof: ZERO files added, removed, or modified!
    after_hashes = _snapshot_vault_hashes(h.cfg.vault_root)
    assert after_hashes == before_hashes


# ---------------------------------------------------------------------------
# 5. Zero Bare Routes, Loopback Bind, Host/CORS & Privilege-Injection Firewall
# ---------------------------------------------------------------------------


def test_explorer_security_firewall_host_cors_auth_and_privilege_injection(tmp_path: Path) -> None:
    h = _build_explorer_harness(tmp_path)

    # Non-loopback bind & wildcard CORS refused at startup
    for bad_host in ("0.0.0.0", "::", "*", "192.168.1.10", "localhost"):
        with pytest.raises(ValueError):
            run_explorer_server(h.client.app, host=bad_host, port=8765)
    with pytest.raises(ValueError):
        create_explorer_app(h.cfg, allowed_origins=["*"])

    # CLI arg parser defaults strictly to 127.0.0.1
    parsed = build_arg_parser().parse_args(["--vault", str(h.cfg.vault_root)])
    assert parsed.host == "127.0.0.1"

    # Zero bare routes: missing or wrong token returns 401 without echoing token
    bad_tok = "tok_invalid_explorer_probe_999"
    for method, path in (
        ("GET", "/v1/explorer/overview"),
        ("GET", "/v1/explorer/doctor"),
        ("GET", "/v1/explorer/inbox"),
        ("GET", "/v1/explorer/nodes"),
        ("GET", f"/v1/explorer/timeline?node_id={h.chain_v2_id}"),
        ("GET", f"/v1/explorer/graph?center_node_id={h.graph_ids['h0']}"),
        ("POST", "/v1/explorer/decay/simulate"),
        ("POST", "/v1/explorer/rollback"),
    ):
        r_no = h.client.request(method, path)
        assert r_no.status_code == 401
        r_bad = h.client.request(method, path, headers={"Authorization": f"Bearer {bad_tok}"})
        assert r_bad.status_code == 401 and bad_tok not in r_bad.text

    # Illegal Host (DNS rebinding) & untrusted Origin -> 403
    assert (
        h.client.get("/v1/explorer/overview", headers={**h.headers["exp_owner"], "Host": "evil.example.com"}).status_code
        == 403
    )
    r_org = h.client.get(
        "/v1/explorer/overview",
        headers={**h.headers["exp_owner"], "Origin": "https://evil.example.com"},
    )
    assert r_org.status_code == 403 and "access-control-allow-origin" not in r_org.headers

    # Privilege-field injection in query params & JSON body -> 403
    assert (
        h.client.get("/v1/explorer/nodes?allow_frozen_read=true", headers=h.headers["exp_scoped_pub"]).status_code
        == 403
    )
    assert (
        h.client.post(
            "/v1/explorer/decay/simulate",
            json={"simulated_offset_days": 10, "allowed_capsules": ["*"]},
            headers=h.headers["exp_scoped_pub"],
        ).status_code
        == 403
    )


# ---------------------------------------------------------------------------
# 6. Mac Launch Scripts Syntax, Loopback Guard & CLI Zero Cold-Load
# ---------------------------------------------------------------------------


def test_mac_command_scripts_syntax_loopback_guard_and_cli_zero_cold_load(tmp_path: Path) -> None:
    install_cmd = REPO_ROOT / "install.command"
    start_cmd = REPO_ROOT / "start_explorer.command"

    for script in (install_cmd, start_cmd):
        assert script.is_file(), f"Missing {script.name}"
        assert os.access(script, os.X_OK), f"{script.name} must be executable (+x)"
        # Must pass bash -n (and zsh -n whenever zsh is installed)
        shells = ("bash", "zsh") if shutil.which("zsh") else ("bash",)
        for shell in shells:
            chk = subprocess.run([shell, "-n", str(script)], capture_output=True, text=True, check=False)
            assert chk.returncode == 0, f"{shell} -n failed on {script.name}: {chk.stderr}"
        text = script.read_text(encoding="utf-8")
        assert str(DEFAULT_VAULT_ROOT) not in text
        assert ("/" + "Users/") not in text

    # start_explorer.command MUST refuse non-loopback SYNAPSE_EXPLORER_HOST (0.0.0.0 / ::)
    fake_vault = tmp_path / "cmd_vault"
    fake_vault.mkdir()
    (fake_vault / "vault.yaml").write_text("schema_version: '2.1.2'\ncaller_profiles: []\n", encoding="utf-8")

    env_bad = {**os.environ, "SYNAPSE_EXPLORER_HOST": "0.0.0.0", "SYNAPSE_VAULT_PATH": str(fake_vault)}
    p_bad = subprocess.run(
        ["bash", str(start_cmd), "--check"], capture_output=True, text=True, env=env_bad, check=False
    )
    assert p_bad.returncode != 0 and "127.0.0.1" in (p_bad.stderr + p_bad.stdout)

    # Symlink vault MUST be refused
    sym_vault = tmp_path / "sym_vault"
    sym_vault.symlink_to(fake_vault)
    env_sym = {**os.environ, "SYNAPSE_EXPLORER_HOST": "127.0.0.1", "SYNAPSE_VAULT_PATH": str(sym_vault)}
    p_sym = subprocess.run(
        ["bash", str(start_cmd), "--check"], capture_output=True, text=True, env=env_sym, check=False
    )
    assert p_sym.returncode != 0

    # Valid loopback check succeeds cleanly without launching server
    env_ok = {
        **os.environ,
        "SYNAPSE_EXPLORER_HOST": "127.0.0.1",
        "SYNAPSE_VAULT_PATH": str(fake_vault),
        "SYNAPSE_PYTHON": sys.executable,
    }
    p_ok = subprocess.run(
        ["bash", str(start_cmd), "--check"], capture_output=True, text=True, env=env_ok, check=False
    )
    assert p_ok.returncode == 0, f"--check failed: {p_ok.stderr} {p_ok.stdout}"

    # Short CLI commands (doctor / rebuild-index) remain zero-cold-load for starlette/uvicorn/mcp/ML
    vault_root = tmp_path / "cli_zeroload_51"
    VaultPathGuard.assert_not_formal_vault(vault_root)
    VaultPathGuard.initialize_vault_skeleton(vault_root)
    cfg = SynapseConfig(vault_root=vault_root, code_root=tmp_path / "code_cli51")
    store = TransactionalStore.open(config=cfg, prefer_fullfsync=False)
    store.save_capsule(CapsuleMetadata(capsule_id="cap_a", rigor_profile=RigorProfile.BALANCED, created_at="2026-12-15T00:00:00Z"))
    store.save_node(
        MemoryNode(
            id=generate_ulid(), capsule_id="cap_a", zone=Zone.FACTUAL, scope=SpaceScope.CAPSULE,
            title="CLI 零冷加载验证", content="确认短命令不加载 explorer_api/starlette/ML。",
            privacy_level=PrivacyLevel.PUBLIC, created_at="2026-12-15T00:00:00Z",
        )
    )
    for subcmd in ("doctor", "rebuild-index"):
        proc = subprocess.run(
            [
                sys.executable,
                "-c",
                (
                    "import sys; from synapse_core.interfaces.cli import main; "
                    f"rc = main([{subcmd!r}, '--vault', {str(cfg.vault_root)!r}, '--json']); "
                    "heavy = [m for m in ('starlette','uvicorn','httpx','mcp','onnxruntime','tokenizers','numpy','sqlite_vec','apsw') if m in sys.modules]; "
                    "assert not heavy, f'cold-loaded forbidden modules: {heavy}'; "
                    "assert rc == 0"
                ),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, f"{subcmd} failed: {proc.stderr} {proc.stdout}"
