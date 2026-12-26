"""Unit & adversarial security tests for Phase 4 / Task 4.4 — Python Native SDK
(``MemoryOS``) and Local Secure REST API (Starlette/Uvicorn).
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest
import yaml
from starlette.testclient import TestClient

from synapse_core.config import SynapseConfig, VaultPathGuard
from synapse_core.consolidation.embed_worker import AsyncEmbeddingWorker
from synapse_core.interfaces.rest_api import (
    ALLOWED_BIND_HOSTS,
    FORBIDDEN_PRIVILEGE_FIELDS,
    create_rest_app,
    validate_bind_host,
)
from synapse_core.interfaces.sdk import (
    MemoryOS,
    load_caller_registry_from_vault_yaml,
)
from synapse_core.kernel.models import (
    BindingScope,
    CapsuleMetadata,
    ContextTrigger,
    FeedbackType,
    MemoryNode,
    PrivacyLevel,
    RigorProfile,
    SpaceScope,
    TrustTier,
    Zone,
    generate_ulid,
)
from synapse_core.kernel.rigor import WriteSource
from synapse_core.kernel.security import (
    CallerAuthError,
    CallerPermissionError,
    CallerProfile,
    CallerRegistry,
    hash_caller_token,
)
from synapse_core.kernel.spaces import FROZEN_HISTORICAL_TAG, SpaceTopologyEngine
from synapse_core.retrieval.hybrid_search import ScoringConfig
from synapse_core.storage.crypto import (
    InMemoryKeychainBackend,
    VaultKeyManager,
    encrypt_secret_node,
    verify_locked_secret_envelope,
    write_secret_envelope_file,
)
from synapse_core.storage.embedder import (
    MODEL_SPECS,
    HashEmbeddingProvider,
    HotSwappableEmbedder,
    ModelProfile,
    SqliteVecStore,
)
from synapse_core.storage.transactional_store import TransactionalStore


def _make_vault_with_yaml(tmp_path: Path, name: str) -> tuple[SynapseConfig, TransactionalStore, CallerRegistry]:
    vault_root = tmp_path / name
    VaultPathGuard.assert_not_formal_vault(vault_root)
    VaultPathGuard.initialize_vault_skeleton(vault_root)
    cfg = SynapseConfig(vault_root=vault_root, code_root=tmp_path / f"code_{name}")
    store = TransactionalStore.open(config=cfg)

    vault_yaml = {
        "schema_version": "2.1.2",
        "caller_profiles": [
            {
                "profile_id": "owner",
                "token_sha256": hash_caller_token("tok_owner_9911"),
                "allowed_capsules": ["*"],
                "max_privacy_level": "vault_secret",
                "allow_write": True,
                "allow_frozen_read": True,
                "allow_secret_unlock": True,
                "is_human": True,
            },
            {
                "profile_id": "readonly_all",
                "token_sha256": hash_caller_token("tok_ro_2233"),
                "allowed_capsules": ["*"],
                "max_privacy_level": "personal",
                "allow_write": False,
                "allow_frozen_read": False,
                "allow_secret_unlock": False,
                "is_human": False,
            },
            {
                "profile_id": "pub_a",
                "token_sha256": hash_caller_token("tok_pub_a_4455"),
                "allowed_capsules": ["cap_a"],
                "max_privacy_level": "public",
                "allow_write": True,
                "allow_frozen_read": False,
                "allow_secret_unlock": False,
                "is_human": False,
            },
        ],
    }
    cfg.vault_config_path.write_text(yaml.safe_dump(vault_yaml, sort_keys=False), encoding="utf-8")
    registry = load_caller_registry_from_vault_yaml(cfg.vault_config_path)
    return cfg, store, registry


def _seed_multi_capsule_vault(
    cfg: SynapseConfig,
    store: TransactionalStore,
) -> dict[str, MemoryNode]:
    spaces = SpaceTopologyEngine(store)
    spaces.register_capsule("cap_a", rigor_profile=RigorProfile.BALANCED)
    spaces.register_capsule("cap_b", rigor_profile=RigorProfile.BALANCED)
    spaces.register_capsule("cap_frozen", rigor_profile=RigorProfile.BALANCED)

    n_a_pub = MemoryNode(
        id=generate_ulid(), capsule_id="cap_a", zone=Zone.FACTUAL, scope=SpaceScope.ENTITY_SANDBOX,
        entity_ref="org:nordic", binding_scope=BindingScope.ENTITY_DEFAULT, slot_key="incoterms",
        title="Nordic 贸易条款", content="Nordic 公开默认采用 DDP 交付条款。",
        trust_tier=TrustTier.VERIFIED, privacy_level=PrivacyLevel.PUBLIC,
        context_triggers=(ContextTrigger(intents=("quote",), keywords=("Nordic",), priority=80),),
        created_at="2026-12-15T00:00:00Z",
    )
    n_a_priv = MemoryNode(
        id=generate_ulid(), capsule_id="cap_a", zone=Zone.FACTUAL, scope=SpaceScope.CAPSULE,
        title="CapA 私人底价", content="CapA 内部毛利底线仅供个人可见。",
        privacy_level=PrivacyLevel.PERSONAL, created_at="2026-12-15T00:01:00Z",
    )
    n_b_pub = MemoryNode(
        id=generate_ulid(), capsule_id="cap_b", zone=Zone.FACTUAL, scope=SpaceScope.ENTITY_SANDBOX,
        entity_ref="org:other", title="CapB 客户资料", content="CapB 独立舱记录。",
        privacy_level=PrivacyLevel.PUBLIC, created_at="2026-12-15T00:02:00Z",
    )
    n_frz = MemoryNode(
        id=generate_ulid(), capsule_id="cap_frozen", zone=Zone.FACTUAL, scope=SpaceScope.CAPSULE,
        title="Nordic 历史封存档案", content="Nordic 三年前旧封存记录。",
        privacy_level=PrivacyLevel.PUBLIC, created_at="2026-12-15T00:03:00Z",
    )
    for node in (n_a_pub, n_a_priv, n_b_pub, n_frz):
        store.save_node(node)
    spaces.begin_distillation("cap_frozen")
    spaces.freeze_capsule("cap_frozen")

    km = VaultKeyManager(cfg, keychain=InMemoryKeychainBackend())
    km.initialize_vault_keys()
    sess = km.unlock_with_keychain()
    n_sec = MemoryNode(
        id=generate_ulid(), capsule_id="cap_a", zone=Zone.FACTUAL, scope=SpaceScope.CAPSULE,
        title="绝密银行口令", content="ULTRA_SECRET_BANK_CODE_8899",
        privacy_level=PrivacyLevel.VAULT_SECRET, created_at="2026-12-15T00:04:00Z",
    )
    env = encrypt_secret_node(n_sec, sess)
    write_secret_envelope_file(cfg, env)
    store.repository.sqlite.upsert_secret_stub(
        verify_locked_secret_envelope(env.raw_bytes, f"vault_secrets/{n_sec.id}.md")
    )
    return {
        "a_pub": n_a_pub,
        "a_priv": n_a_priv,
        "b_pub": n_b_pub,
        "frozen": n_frz,
        "secret": n_sec,
    }


def _embed_all(cfg: SynapseConfig) -> tuple[HotSwappableEmbedder, SqliteVecStore, ScoringConfig]:
    embedder = HotSwappableEmbedder(
        HashEmbeddingProvider(MODEL_SPECS[ModelProfile.LIGHTWEIGHT_MULTILINGUAL])
    )
    vec_store = SqliteVecStore(cfg)
    worker = AsyncEmbeddingWorker(cfg, embedder=embedder, vec_store=vec_store, batch_size=32)
    worker.enqueue_missing_nodes()
    while worker.process_batch().claimed > 0:
        pass
    sc = ScoringConfig(
        scoring_config_version="test-4.4-v1",
        dataset_version="1.0.0",
        model_gen_id=embedder.model_gen_id,
        theta_hybrid=0.05,
    )
    return embedder, vec_store, sc


# ---------------------------------------------------------------------------
# 1. Python Native SDK (MemoryOS) Capability Auth, vault.yaml & E2E Workflows
# ---------------------------------------------------------------------------


def test_sdk_memory_os_capability_auth_vault_yaml_and_e2e_workflows(tmp_path: Path) -> None:
    cfg, store, _reg = _make_vault_with_yaml(tmp_path, "sdk_e2e")
    nodes = _seed_multi_capsule_vault(cfg, store)
    embedder, vec_store, sc = _embed_all(cfg)

    # Direct instantiation MUST fail-closed (private capability sentinel)
    with pytest.raises(CallerAuthError):
        MemoryOS()  # type: ignore[call-arg]

    # Empty / wrong / non-string caller_token or raw permission dict MUST fail
    for bad_tok in ("", "   ", "wrong_token", {"allowed_capsules": ["*"]}):
        with pytest.raises(CallerAuthError):
            MemoryOS.open(cfg.vault_root, caller_token=bad_tok, code_root=cfg.code_root)  # type: ignore[arg-type]

    # vault.yaml refusing plaintext token fields
    bad_yaml = tmp_path / "bad_vault.yaml"
    bad_yaml.write_text(
        yaml.safe_dump({"caller_profiles": [{"profile_id": "p", "token": "plaintext_bad"}]}),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="token_sha256"):
        load_caller_registry_from_vault_yaml(bad_yaml)

    # Open SDK via vault.yaml token_sha256 auth
    owner_sdk = MemoryOS.open(
        cfg.vault_root, caller_token="tok_owner_9911", code_root=cfg.code_root,
        embedder=embedder, vec_store=vec_store, scoring_config=sc,
    )
    pub_sdk = MemoryOS.open(
        cfg.vault_root, caller_token="tok_pub_a_4455", code_root=cfg.code_root,
        embedder=embedder, vec_store=vec_store, scoring_config=sc,
    )
    assert owner_sdk.profile_id == "owner"
    assert pub_sdk.profile_id == "pub_a"

    # Recall, Digest, Entity Inspection & Doctor via SDK
    rec_pub = pub_sdk.recall("Nordic 贸易条款", limit=5, now="2026-12-15T01:00:00Z")
    assert [h.node_id for h in rec_pub.results] == [nodes["a_pub"].id]
    dig_pub = pub_sdk.digest(max_tokens=300, opening_text="Nordic", now="2026-12-15T01:00:00Z")
    assert nodes["a_pub"].id in dig_pub.triggered_node_ids
    assert nodes["a_priv"].id not in {it.node_id for it in dig_pub.items}
    assert nodes["secret"].id not in {it.node_id for it in dig_pub.items}

    ent = pub_sdk.inspect_entity("cap_a", "org:nordic")
    assert [r["id"] for r in ent.entity_defaults] == [nodes["a_pub"].id]
    doc = owner_sdk.doctor()
    assert doc.index_db_present is True and doc.capsules_scanned == 3
    with pytest.raises(CallerPermissionError):
        pub_sdk.doctor()  # scoped caller cannot inspect vault-wide doctor findings!

    # Non-human caller cannot forge human_confirmed=True or WriteSource.HUMAN
    n_core_attempt = MemoryNode(
        id=generate_ulid(), capsule_id="cap_a", zone=Zone.FACTUAL, scope=SpaceScope.CAPSULE,
        title="AI 写测试", content="AI 尝试冒充人工确认。",
        privacy_level=PrivacyLevel.PUBLIC, created_at="2026-12-15T00:10:00Z",
    )
    with pytest.raises(CallerPermissionError):
        pub_sdk.retain(n_core_attempt, human_confirmed=True)
    with pytest.raises(CallerPermissionError):
        pub_sdk.retain(n_core_attempt, source=WriteSource.HUMAN)

    # Cross-capsule & locked secret read blocked via SDK
    with pytest.raises(CallerPermissionError):
        pub_sdk.read_node(nodes["b_pub"].id)
    with pytest.raises(CallerPermissionError):
        pub_sdk.read_node(nodes["a_priv"].id)
    with pytest.raises(CallerPermissionError):
        pub_sdk.read_node(nodes["frozen"].id, include_frozen=True)
    with pytest.raises(CallerPermissionError):
        owner_sdk.read_node(nodes["secret"].id)  # locked without VaultCryptoSession!

    # Feedback closed-loop via SDK: adopt -> LTP=1, wrong -> stopped immediately
    fb_adopt = owner_sdk.feedback(nodes["a_priv"].id, FeedbackType.ADOPT, idempotency_key="sdk-a1")
    assert fb_adopt.ltp_count == 1
    fb_wrong = owner_sdk.feedback(nodes["a_priv"].id, FeedbackType.WRONG, reason="obsolete", idempotency_key="sdk-w1")
    assert fb_wrong.stopped_from_recall is True


# ---------------------------------------------------------------------------
# 2. REST Loopback-Only Bind, Host Whitelist (Anti-DNS Rebinding) & No Wildcard CORS
# ---------------------------------------------------------------------------


def test_rest_loopback_bind_host_whitelist_and_no_wildcard_cors(tmp_path: Path) -> None:
    assert ALLOWED_BIND_HOSTS == frozenset({"127.0.0.1"})
    assert validate_bind_host("127.0.0.1") == "127.0.0.1"
    for illegal_host in ("0.0.0.0", "::", "*", "localhost", "192.168.1.5", "evil.com"):
        with pytest.raises(ValueError):
            validate_bind_host(illegal_host)

    cfg, _store, registry = _make_vault_with_yaml(tmp_path, "rest_netsec")
    # Wildcard CORS '*' MUST be rejected at construction time
    with pytest.raises(ValueError, match="Wildcard"):
        create_rest_app(cfg, registry=registry, allowed_origins={"*"})

    app = create_rest_app(cfg, registry=registry)
    auth_hdr = {"Authorization": "Bearer tok_owner_9911"}

    # Anti-DNS Rebinding: illegal Host headers rejected with 403
    client_default = TestClient(app)  # sends Host: testserver
    assert client_default.get("/v1/health", headers=auth_hdr).status_code == 403

    client = TestClient(app, base_url="http://127.0.0.1:8765")
    for bad_host in (
        "evil.com",
        "127.0.0.1.evil.com",
        "localhost.attacker.io:8765",
        "0.0.0.0:8765",
        "127.0.0.1:99999",
        "127.0.0.1:abc",
    ):
        resp = client.get("/v1/health", headers={**auth_hdr, "Host": bad_host})
        assert resp.status_code == 403, f"Host {bad_host!r} should be blocked with 403"

    # Valid loopback Host accepted and NEVER returns Access-Control-Allow-Origin: *
    ok_resp = client.get("/v1/health", headers=auth_hdr)
    assert ok_resp.status_code == 200
    assert "access-control-allow-origin" not in ok_resp.headers

    ok_localhost = client.get("/v1/health", headers={**auth_hdr, "Host": "localhost:8765"})
    assert ok_localhost.status_code == 200

    # Untrusted Origin blocked with 403 and zero ACAO header
    cors_bad = client.get("/v1/health", headers={**auth_hdr, "Origin": "https://evil.example"})
    assert cors_bad.status_code == 403
    assert "access-control-allow-origin" not in cors_bad.headers

    preflight_bad = client.options(
        "/v1/recall", headers={"Origin": "https://evil.example", "Access-Control-Request-Method": "POST"}
    )
    assert preflight_bad.status_code == 403
    assert "access-control-allow-origin" not in preflight_bad.headers

    # Explicit loopback origin allowed strictly without wildcard
    app_cors = create_rest_app(cfg, registry=registry, allowed_origins={"http://127.0.0.1:3000"})
    c2 = TestClient(app_cors, base_url="http://127.0.0.1:8765")
    pf_ok = c2.options(
        "/v1/recall",
        headers={"Origin": "http://127.0.0.1:3000", "Access-Control-Request-Method": "POST"},
    )
    assert pf_ok.status_code == 204
    assert pf_ok.headers.get("access-control-allow-origin") == "http://127.0.0.1:3000"
    assert pf_ok.headers.get("access-control-allow-origin") != "*"


# ---------------------------------------------------------------------------
# 3. REST Bearer Auth (Zero Bare Routes) & Privilege-Field Injection Firewall
# ---------------------------------------------------------------------------


def test_rest_bearer_auth_and_privilege_field_injection_firewall(tmp_path: Path) -> None:
    cfg, store, registry = _make_vault_with_yaml(tmp_path, "rest_auth")
    nodes = _seed_multi_capsule_vault(cfg, store)
    app = create_rest_app(cfg, registry=registry)
    client = TestClient(app, base_url="http://127.0.0.1:8765")

    # Zero bare routes: EVERY route without valid Bearer token MUST return 401
    routes = [
        ("GET", "/v1/health", None),
        ("GET", "/v1/doctor", None),
        ("GET", f"/v1/nodes/{nodes['a_pub'].id}", None),
        ("GET", "/v1/entities/cap_a/org:nordic", None),
        ("POST", "/v1/digest", {"max_tokens": 200}),
        ("POST", "/v1/recall", {"query": "Nordic"}),
        ("POST", "/v1/retain", {"capsule_id": "cap_a", "zone": "factual", "scope": "capsule", "title": "t", "content": "c"}),
        ("POST", "/v1/feedback", {"target_node_id": nodes["a_pub"].id, "feedback_type": "adopt"}),
    ]
    bad_token_literal = "tok_invalid_secret_987654321"
    for method, path, payload in routes:
        r_no_auth = client.request(method, path, json=payload)
        assert r_no_auth.status_code == 401, f"{method} {path} lacked auth gate"
        r_wrong = client.request(
            method, path, json=payload, headers={"Authorization": f"Bearer {bad_token_literal}"}
        )
        assert r_wrong.status_code == 401
        assert bad_token_literal not in r_wrong.text
        r_basic = client.request(method, path, json=payload, headers={"Authorization": "Basic dXNlcjpwYXNz"})
        assert r_basic.status_code == 401

    # Privilege-field injection in body (top-level & nested) or query params -> 403!
    assert "allow_frozen_read" in FORBIDDEN_PRIVILEGE_FIELDS
    assert "allowed_capsules" in FORBIDDEN_PRIVILEGE_FIELDS
    hdr = {"Authorization": "Bearer tok_pub_a_4455"}

    injection_payloads = [
        ("/v1/recall", {"query": "Nordic", "allow_frozen_read": True}),
        ("/v1/recall", {"query": "Nordic", "allowed_capsules": ["*"]}),
        ("/v1/recall", {"query": "Nordic", "max_privacy_level": "vault_secret"}),
        ("/v1/recall", {"query": "Nordic", "caller": {"profile_id": "owner"}}),
        ("/v1/digest", {"max_tokens": 200, "nested": {"allow_secret_unlock": True}}),
        (
            "/v1/retain",
            {
                "capsule_id": "cap_a", "zone": "factual", "scope": "capsule",
                "title": "Inject", "content": "Attempt", "human_confirmed": True,
            },
        ),
        (
            "/v1/feedback",
            {"target_node_id": nodes["a_pub"].id, "feedback_type": "wrong", "actor": "owner"},
        ),
    ]
    for path, body in injection_payloads:
        resp = client.post(path, json=body, headers=hdr)
        assert resp.status_code == 403, f"Expected 403 for forged field on {path}: {body}"

    # Query param injection -> 403
    assert client.get("/v1/doctor?allow_frozen_read=true", headers=hdr).status_code == 403
    assert client.get(f"/v1/nodes/{nodes['a_pub'].id}?allowed_capsules=*", headers=hdr).status_code == 403


# ---------------------------------------------------------------------------
# 4. REST Cross-Capsule, Frozen Triple Gate, Locked Secret & E2E API Parity
# ---------------------------------------------------------------------------


def test_rest_cross_capsule_frozen_secret_acl_and_e2e_api_parity(tmp_path: Path) -> None:
    cfg, store, registry = _make_vault_with_yaml(tmp_path, "rest_acl")
    nodes = _seed_multi_capsule_vault(cfg, store)
    embedder, vec_store, sc = _embed_all(cfg)

    app = create_rest_app(
        cfg, registry=registry, embedder=embedder, vec_store=vec_store, scoring_config=sc
    )
    client = TestClient(app, base_url="http://127.0.0.1:8765")
    hdr_owner = {"Authorization": "Bearer tok_owner_9911"}
    hdr_ro = {"Authorization": "Bearer tok_ro_2233"}
    hdr_pub_a = {"Authorization": "Bearer tok_pub_a_4455"}

    # Cross-capsule read/write attacks -> 403
    assert client.get(f"/v1/nodes/{nodes['b_pub'].id}", headers=hdr_pub_a).status_code == 403
    assert client.get("/v1/entities/cap_b/org:other", headers=hdr_pub_a).status_code == 403
    assert (
        client.post("/v1/recall", json={"query": "CapB", "capsule_ids": ["cap_b"]}, headers=hdr_pub_a).status_code
        == 403
    )
    assert (
        client.post(
            "/v1/retain",
            json={"capsule_id": "cap_b", "zone": "factual", "scope": "capsule", "title": "x", "content": "y"},
            headers=hdr_pub_a,
        ).status_code
        == 403
    )
    assert (
        client.post(
            "/v1/feedback",
            json={"target_node_id": nodes["b_pub"].id, "feedback_type": "wrong"},
            headers=hdr_pub_a,
        ).status_code
        == 403
    )

    # Privacy ceiling attack: pub_a reading personal node in cap_a -> 403
    assert client.get(f"/v1/nodes/{nodes['a_priv'].id}", headers=hdr_pub_a).status_code == 403

    # Read-only caller blocked on writes -> 403
    assert (
        client.post(
            "/v1/retain",
            json={"capsule_id": "cap_a", "zone": "factual", "scope": "capsule", "title": "x", "content": "y"},
            headers=hdr_ro,
        ).status_code
        == 403
    )
    assert (
        client.post(
            "/v1/feedback",
            json={"target_node_id": nodes["a_pub"].id, "feedback_type": "adopt"},
            headers=hdr_ro,
        ).status_code
        == 403
    )

    # Frozen triple-gate attacks: caller without allow_frozen_read -> 403
    assert client.post("/v1/recall", json={"query": "Nordic", "include_frozen": True}, headers=hdr_ro).status_code == 403
    assert client.post("/v1/digest", json={"max_tokens": 300, "include_frozen": True}, headers=hdr_pub_a).status_code == 403
    assert client.get(f"/v1/nodes/{nodes['frozen'].id}?include_frozen=true", headers=hdr_ro).status_code == 403
    assert client.get(f"/v1/nodes/{nodes['frozen'].id}", headers=hdr_owner).status_code == 403

    # Owner with include_frozen=True succeeds and receives [FROZEN_HISTORICAL]
    r_frz_ok = client.post(
        "/v1/recall",
        json={"query": "Nordic", "include_frozen": True, "limit": 10},
        headers=hdr_owner,
    )
    assert r_frz_ok.status_code == 200
    frz_hits = [h for h in r_frz_ok.json()["results"] if h["node_id"] == nodes["frozen"].id]
    assert len(frz_hits) == 1 and FROZEN_HISTORICAL_TAG in frz_hits[0]["badges"]

    # Locked vault_secret read/write over REST -> 403 with ZERO secret plaintext echoed!
    for hdr in (hdr_pub_a, hdr_ro, hdr_owner):
        r_sec = client.get(f"/v1/nodes/{nodes['secret'].id}", headers=hdr)
        assert r_sec.status_code == 403
        assert "ULTRA_SECRET_BANK_CODE_8899" not in r_sec.text
    r_sec_write = client.post(
        "/v1/retain",
        json={
            "capsule_id": "cap_a", "zone": "factual", "scope": "capsule",
            "title": "Secret", "content": "SECRET_OVER_REST_12345",
            "privacy_level": "vault_secret",
        },
        headers=hdr_owner,
    )
    assert r_sec_write.status_code == 403
    assert "SECRET_OVER_REST_12345" not in r_sec_write.text

    # Credential Firewall via REST -> 400 with ZERO leaked key material
    raw_api_key = "sk-live-AbCdEfGhIjKlMnOpQrStUvWxYz1234"
    r_fw = client.post(
        "/v1/retain",
        json={
            "capsule_id": "cap_a", "zone": "factual", "scope": "capsule",
            "title": "Leaked key", "content": f"Use {raw_api_key} here",
        },
        headers=hdr_owner,
    )
    assert r_fw.status_code == 400
    assert raw_api_key not in r_fw.text

    # Happy-path E2E REST flow: retain -> recall -> digest -> feedback(wrong) -> stopped -> doctor
    r_ret = client.post(
        "/v1/retain",
        json={
            "capsule_id": "cap_a", "zone": "factual", "scope": "capsule",
            "title": "REST_E2E_771 交付核对", "content": "REST_E2E_771 确认包装箱号与毛重。",
            "privacy_level": "public",
        },
        headers=hdr_pub_a,
    )
    assert r_ret.status_code == 201
    new_id = r_ret.json()["node_id"]

    r_rec = client.post(
        "/v1/recall", json={"query": "REST_E2E_771", "limit": 5}, headers=hdr_pub_a
    )
    assert r_rec.status_code == 200
    assert new_id in {h["node_id"] for h in r_rec.json()["results"]}

    r_dig = client.post(
        "/v1/digest", json={"max_tokens": 300, "opening_text": "Nordic"}, headers=hdr_pub_a
    )
    assert r_dig.status_code == 200
    assert r_dig.json()["used_tokens"] <= 300

    r_fb = client.post(
        "/v1/feedback",
        json={"target_node_id": new_id, "feedback_type": "wrong", "reason": "superseded note"},
        headers=hdr_pub_a,
    )
    assert r_fb.status_code == 200
    assert r_fb.json()["stopped_from_recall"] is True

    r_rec_after = client.post(
        "/v1/recall", json={"query": "REST_E2E_771", "limit": 5}, headers=hdr_pub_a
    )
    assert new_id not in {h["node_id"] for h in r_rec_after.json()["results"]}

    r_doc = client.get("/v1/doctor", headers=hdr_owner)
    assert r_doc.status_code == 200
    assert r_doc.json()["healthy"] is True
    # Scoped capsule caller blocked from vault-wide doctor diagnostics (403)
    assert client.get("/v1/doctor", headers=hdr_pub_a).status_code == 403
    # Non-boolean include_frozen or non-list capsule_ids strictly rejected (400)
    assert client.post("/v1/recall", json={"query": "Nordic", "include_frozen": "false"}, headers=hdr_owner).status_code == 400
    assert client.post("/v1/recall", json={"query": "Nordic", "capsule_ids": "cap_a"}, headers=hdr_owner).status_code == 400


# ---------------------------------------------------------------------------
# 5. CLI Short Commands Zero Cold-Load for Starlette, Uvicorn & ML Stack
# ---------------------------------------------------------------------------


def test_cli_short_commands_remain_zero_cold_load_for_starlette_uvicorn_and_ml(tmp_path: Path) -> None:
    cfg, store, _reg = _make_vault_with_yaml(tmp_path, "cli_zeroload_44")
    spaces = SpaceTopologyEngine(store)
    spaces.register_capsule("cap_a", rigor_profile=RigorProfile.BALANCED)
    store.save_node(
        MemoryNode(
            id=generate_ulid(), capsule_id="cap_a", zone=Zone.FACTUAL, scope=SpaceScope.CAPSULE,
            title="CLI 零冷加载测试节点", content="验证 doctor 与 rebuild-index 不加载 Web/ML 栈。",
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
                    "heavy = [m for m in ('starlette','uvicorn','httpx','onnxruntime','tokenizers','numpy','sqlite_vec','apsw') if m in sys.modules]; "
                    "assert not heavy, f'cold-loaded forbidden modules: {heavy}'; "
                    "assert rc == 0"
                ),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, f"{subcmd} failed: {proc.stderr} {proc.stdout}"
