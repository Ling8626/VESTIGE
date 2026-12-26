"""End-to-end & security tests for Phase 5 / Task 5.3 — Web Explorer View 2:
Six-Zone Memory Explorer Archive Cards & Entity Version Timeline (with Append-Only Rollback).

Loads ``tests/fixtures/eval_phase5_ui.json`` inside isolated ``pytest tmp_path`` Vaults
(never modifying the fixture or touching formal ``Memory-Vault``), testing both the local
Starlette ASGI composite app (``create_explorer_app`` + static ``web_explorer/``) and live
Node.js execution of ``web_explorer/explorer.js``.
"""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml
from starlette.staticfiles import StaticFiles
from starlette.testclient import TestClient
from starlette.types import ASGIApp, Receive, Scope, Send

from synapse_core.config import SynapseConfig, VaultPathGuard
from synapse_core.interfaces.explorer_api import (
    FORBIDDEN_PRIVILEGE_FIELDS,
    create_explorer_app,
)
from synapse_core.kernel.memory_kernel import MemoryKernel
from synapse_core.kernel.models import CapsuleMetadata, MemoryNode, PrivacyLevel
from synapse_core.kernel.rigor import WriteSource
from synapse_core.kernel.security import (
    CallerGuard,
    CallerProfile,
    CallerRegistry,
    hash_caller_token,
)
from synapse_core.storage.crypto import InMemoryKeychainBackend, VaultKeyManager
from synapse_core.storage.transactional_store import TransactionalStore

REPO_ROOT = Path(__file__).resolve().parents[2]
WEB_EXPLORER_DIR = REPO_ROOT / "web_explorer"
UI_FIXTURE_PATH = REPO_ROOT / "tests" / "fixtures" / "eval_phase5_ui.json"

_UI_TOKENS: dict[str, str] = {
    "ui_owner": "ui53_tok_owner_001",
    "ui_ro_all": "ui53_tok_ro_all_002",
    "ui_scoped_pub": "ui53_tok_scoped_pub_003",
}


class _CompositeStaticAndApiApp:
    """Test-only ASGI wrapper combining static ``web_explorer/`` with untouched ``create_explorer_app``."""

    def __init__(self, api_app: ASGIApp, static_dir: Path) -> None:
        self._api = api_app
        self._static = StaticFiles(directory=str(static_dir), html=True)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http" and str(scope.get("path", "")).startswith("/v1/"):
            await self._api(scope, receive, send)
            return
        await self._static(scope, receive, send)


@dataclass
class _TimelineUiHarness:
    cfg: SynapseConfig
    store: TransactionalStore
    client: TestClient
    headers: dict[str, dict[str, str]]
    fx: dict[str, Any]


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _write_vault_yaml(cfg: SynapseConfig) -> None:
    vault_yaml = {
        "schema_version": "2.1.2",
        "caller_profiles": [
            {
                "profile_id": "ui_owner",
                "token_sha256": hash_caller_token(_UI_TOKENS["ui_owner"]),
                "allowed_capsules": ["*"],
                "max_privacy_level": "vault_secret",
                "allow_write": True,
                "allow_frozen_read": True,
                "allow_secret_unlock": True,
                "is_human": True,
            },
            {
                "profile_id": "ui_ro_all",
                "token_sha256": hash_caller_token(_UI_TOKENS["ui_ro_all"]),
                "allowed_capsules": ["*"],
                "max_privacy_level": "personal",
                "allow_write": False,
                "allow_frozen_read": False,
                "allow_secret_unlock": False,
                "is_human": False,
            },
            {
                "profile_id": "ui_scoped_pub",
                "token_sha256": hash_caller_token(_UI_TOKENS["ui_scoped_pub"]),
                "allowed_capsules": ["cap_ui_balanced"],
                "max_privacy_level": "public",
                "allow_write": True,
                "allow_frozen_read": False,
                "allow_secret_unlock": False,
                "is_human": False,
            },
        ],
    }
    cfg.vault_config_path.write_text(yaml.safe_dump(vault_yaml, sort_keys=False), encoding="utf-8")


def _build_timeline_vault(tmp_path: Path, name: str) -> _TimelineUiHarness:
    fx = json.loads(UI_FIXTURE_PATH.read_text(encoding="utf-8"))
    vault_root = tmp_path / name
    VaultPathGuard.assert_not_formal_vault(vault_root)
    VaultPathGuard.initialize_vault_skeleton(vault_root)
    (vault_root / "frozen_capsules").mkdir(exist_ok=True)

    for rel, text in fx["local_docs"].items():
        p = vault_root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")

    cfg = SynapseConfig(vault_root=vault_root, code_root=tmp_path / f"code_{name}")
    store = TransactionalStore.open(config=cfg, prefer_fullfsync=False)
    km = VaultKeyManager(cfg, keychain=InMemoryKeychainBackend())
    km.initialize_vault_keys()
    session = km.unlock_with_keychain()
    _write_vault_yaml(cfg)

    reg = CallerRegistry()
    reg.register_token(
        _UI_TOKENS["ui_owner"],
        CallerProfile(
            profile_id="ui_owner",
            allowed_capsules=frozenset({"*"}),
            max_privacy_level=PrivacyLevel.VAULT_SECRET,
            allow_write=True,
            allow_frozen_read=True,
            allow_secret_unlock=True,
            is_human=True,
        ),
    )
    owner = reg.authenticate(_UI_TOKENS["ui_owner"])
    kernel = MemoryKernel(store, caller_guard=CallerGuard(), key_manager=km, require_caller=True)

    for cap_dict in fx["capsules"]:
        cap = CapsuleMetadata.model_validate(cap_dict)
        kernel.spaces.register_capsule(
            cap.capsule_id, rigor_profile=cap.rigor_profile, created_at=cap.created_at
        )

    for raw_node in fx["nodes"]:
        node = MemoryNode.model_validate(raw_node)
        if node.privacy_level == PrivacyLevel.VAULT_SECRET:
            kernel.retain(node, caller=owner, crypto_session=session, human_confirmed=True)
        else:
            kernel.retain(node, source=WriteSource.HUMAN, human_confirmed=True, caller=owner)

    kernel.spaces.begin_distillation("cap_ui_frozen")
    kernel.spaces.freeze_capsule("cap_ui_frozen")

    api_app = create_explorer_app(cfg, allowed_origins=["http://127.0.0.1:8765"])
    composite = _CompositeStaticAndApiApp(api_app, WEB_EXPLORER_DIR)
    client = TestClient(composite, base_url="http://127.0.0.1:8765")
    headers = {pid: {"Authorization": f"Bearer {tok}"} for pid, tok in _UI_TOKENS.items()}
    return _TimelineUiHarness(cfg=cfg, store=store, client=client, headers=headers, fx=fx)


# ---------------------------------------------------------------------------
# 1. Static Assets, Security Hygiene & Permanent Module Isolation
# ---------------------------------------------------------------------------


def test_explorer_view2_static_assets_security_and_module_isolation(tmp_path: Path) -> None:
    index_path = WEB_EXPLORER_DIR / "index.html"
    css_path = WEB_EXPLORER_DIR / "styles.css"
    js_path = WEB_EXPLORER_DIR / "explorer.js"

    for asset in (index_path, css_path, js_path):
        assert asset.is_file() and asset.stat().st_size > 200, f"Missing or empty UI asset: {asset.name}"

    syntax = subprocess.run(["node", "--check", str(js_path)], capture_output=True, text=True, check=False)
    assert syntax.returncode == 0, f"node --check failed on explorer.js:\n{syntax.stderr}"

    html = index_path.read_text(encoding="utf-8")
    css = css_path.read_text(encoding="utf-8")
    js = js_path.read_text(encoding="utf-8")

    # Zero external CDN links across HTML/CSS/JS
    ext_url_re = re.compile(r"https?://(?!127\.0\.0\.1|localhost)", re.IGNORECASE)
    for label, text in (("index.html", html), ("styles.css", css), ("explorer.js", js)):
        assert not ext_url_re.search(text), f"External CDN/URL found in {label}"

    # Zero dangerous JS sinks, zero persistent token storage, zero hardcoded tokens
    for forbidden_sink in ("eval(", "new Function", "document.write", ".innerHTML", "localStorage", "sessionStorage"):
        assert forbidden_sink not in js, f"Forbidden JS sink/storage found in explorer.js: {forbidden_sink}"
    assert "ui53_tok_" not in js and "ui52_tok_" not in js and "Bearer tok_" not in js

    # Permanent module isolation: explorer.js handles View 2 only (never View 3 endpoints)
    assert "/v1/explorer/graph" not in js
    assert "/v1/explorer/decay/simulate" not in js

    # View 2 DOM hooks and script tag present in index.html
    for required_hook in (
        'src="./explorer.js"',
        'id="view-explorer"',
        'id="explorer-filter-form"',
        'id="explorer-capsule-filter"',
        'id="explorer-zone-filter"',
        'id="explorer-entity-filter"',
        'id="explorer-status-filter"',
        'id="explorer-trust-filter"',
        'id="explorer-immune-filter"',
        'id="explorer-tag-filter"',
        'id="explorer-secrets-check"',
        'id="explorer-frozen-check"',
        'id="explorer-cards-list"',
        'id="explorer-count-summary"',
        'id="timeline-lookup-form"',
        'id="timeline-status"',
        'id="timeline-chains"',
        'id="timeline-feedback"',
    ):
        assert required_hook in html, f"Missing required View 2 hook {required_hook} in index.html"

    # Served cleanly alongside untouched Explorer API via local composite ASGI app
    h = _build_timeline_vault(tmp_path, "view2_static_serve")
    assert h.client.get("/").status_code == 200
    assert h.client.get("/explorer.js").status_code == 200


# ---------------------------------------------------------------------------
# 2. Live Node.js DOM Execution: Six Zones, Filters, Provenance, XSS & Secret Stubs
# ---------------------------------------------------------------------------


def test_explorer_js_renders_six_zones_filters_xss_escape_provenance_and_secret_stubs(
    tmp_path: Path,
) -> None:
    h = _build_timeline_vault(tmp_path, "view2_node_render")
    roles = h.fx["node_roles"]

    # Owner: all active + frozen + secret stubs across all 6 zones
    r_all = h.client.get(
        "/v1/explorer/nodes?effective_status=all&include_frozen=true&include_secret_stubs=true&limit=50",
        headers=h.headers["ui_owner"],
    )
    assert r_all.status_code == 200
    nodes_owner_all = r_all.json()
    visible_zones = {n["zone"] for n in nodes_owner_all["nodes"] if not n.get("locked")}
    assert visible_zones == {"working", "episodic", "factual", "preference", "summary", "procedural"}
    secret_cards = [n for n in nodes_owner_all["nodes"] if n.get("locked")]
    assert len(secret_cards) == 1
    assert secret_cards[0]["public_alias"] == "[LOCKED SECRET]"
    assert "content" not in secret_cards[0] and "title" not in secret_cards[0]

    # Owner: zone filter (procedural) -> returns strict_sop_customs with full provenance
    r_proc = h.client.get(
        "/v1/explorer/nodes?zone=procedural&effective_status=active",
        headers=h.headers["ui_owner"],
    )
    assert r_proc.status_code == 200
    proc_data = r_proc.json()
    assert proc_data["total"] == 1
    assert proc_data["nodes"][0]["id"] == roles["strict_sop_customs"]
    assert proc_data["nodes"][0]["provenance"]["source_id"] == "docs/trade_policy_v1.md"

    # Scoped caller: include_secret_stubs=true MUST yield 0 locked stubs; include_frozen=true MUST return 403
    r_scoped = h.client.get(
        "/v1/explorer/nodes?effective_status=active&include_secret_stubs=true",
        headers=h.headers["ui_scoped_pub"],
    )
    assert r_scoped.status_code == 200
    nodes_scoped = r_scoped.json()
    assert all(not n.get("locked") and n["privacy_level"] == "public" for n in nodes_scoped["nodes"])
    assert h.client.get(
        "/v1/explorer/nodes?include_frozen=true", headers=h.headers["ui_scoped_pub"]
    ).status_code == 403

    # Bidirectional timeline by node_id (bal_chain_v2 -> [v1, v2]) & by entity (proj:atlas)
    r_tl_node = h.client.get(
        f"/v1/explorer/timeline?node_id={roles['bal_chain_v2']}", headers=h.headers["ui_owner"]
    )
    assert r_tl_node.status_code == 200
    tl_node_data = r_tl_node.json()
    assert tl_node_data["has_cycle"] is False
    assert [n["id"] for n in tl_node_data["chains"][0]["nodes"]] == [
        roles["bal_chain_v1"],
        roles["bal_chain_v2"],
    ]

    r_tl_ent = h.client.get(
        "/v1/explorer/timeline?capsule_id=cap_ui_balanced&entity_ref=proj:atlas",
        headers=h.headers["ui_owner"],
    )
    assert r_tl_ent.status_code == 200
    tl_ent_data = r_tl_ent.json()
    assert tl_ent_data["has_cycle"] is False
    assert tl_ent_data["total_nodes"] >= 3

    # Execute web_explorer/explorer.js LIVE inside Node.js under strict textContent-only DOM harness
    js_driver = r"""
const assert = require("assert");
const expMod = require(process.argv[1]);
const payload = JSON.parse(process.argv[2]);

function makeFakeElement(tag) {
  const el = {
    tagName: String(tag).toUpperCase(),
    attributes: {},
    className: "",
    children: [],
    value: "",
    checked: false,
    disabled: false,
    hidden: false,
    _text: "",
    listeners: {},
    setAttribute(k, v) { this.attributes[k] = String(v); },
    getAttribute(k) { return this.attributes[k] ?? null; },
    appendChild(child) { this.children.push(child); return child; },
    replaceChildren(...nodes) { this.children = [...nodes]; },
    addEventListener(ev, fn) { this.listeners[ev] = fn; },
    get textContent() {
      return this._text + this.children.map((c) => c.textContent).join("");
    },
    set textContent(v) {
      this._text = String(v ?? "");
      this.children = [];
    },
  };
  Object.defineProperty(el, "innerHTML", {
    get() { return ""; },
    set() { throw new Error("FORBIDDEN innerHTML write detected!"); },
  });
  return el;
}

function collectByTag(root, tag) {
  const out = [];
  const walk = (n) => {
    if (n.tagName === tag.toUpperCase()) out.push(n);
    for (const c of n.children || []) walk(c);
  };
  walk(root);
  return out;
}

const byId = {};
for (const id of [
  "explorer-cards-list", "explorer-count-summary", "explorer-page-prev", "explorer-page-next",
  "timeline-status", "timeline-chains", "timeline-feedback",
]) {
  byId[id] = makeFakeElement("div");
}
const fakeDoc = {
  createElement: (tag) => makeFakeElement(tag),
  getElementById: (id) => byId[id] || null,
};

// 1. Query builders exclude forbidden fields & tokens
const nq = expMod.buildNodesQuery({
  capsuleId: "cap_ui_balanced",
  zone: "factual",
  entityRef: "proj:atlas",
  effectiveStatus: "all",
  trustTier: "verified",
  immune: "true",
  includeFrozen: false,
  includeSecretStubs: true,
  limit: 25,
  offset: 0,
});
assert(nq.startsWith("/v1/explorer/nodes?"));
assert(nq.includes("capsule_id=cap_ui_balanced"));
assert(nq.includes("zone=factual"));
assert(nq.includes("entity_ref=proj%3Aatlas"));
assert(nq.includes("include_secret_stubs=true"));
for (const fk of payload.forbidden_fields) {
  assert(!nq.includes(fk + "="), "Forbidden query param emitted: " + fk);
}

const tqNode = expMod.buildTimelineQuery({ nodeId: payload.roles.bal_chain_v2 });
assert(tqNode.startsWith("/v1/explorer/timeline?node_id="));
const tqEnt = expMod.buildTimelineQuery({ capsuleId: "cap_ui_balanced", entityRef: "proj:atlas", slotKey: "oncall_rotation" });
assert(tqEnt.includes("capsule_id=cap_ui_balanced") && tqEnt.includes("entity_ref=proj%3Aatlas") && tqEnt.includes("slot_key=oncall_rotation"));
assert.throws(() => expMod.buildTimelineQuery({}));

// 2. Render owner full 6-zone archive cards + secret stub + provenance + XSS probe
const openedTimelines = [];
expMod.renderArchiveCards(fakeDoc, payload.nodes_owner_all, {
  tagQuery: "",
  onOpenTimeline: (req) => openedTimelines.push(req),
});
const cardsText = byId["explorer-cards-list"].textContent;
assert(cardsText.includes("[IMMUNE]"));
assert(cardsText.includes("[VERIFIED]"));
assert(cardsText.includes("[OBSERVED]"));
assert(cardsText.includes("[INFERRED]"));
assert(cardsText.includes("[FROZEN_HISTORICAL]"));
assert(cardsText.includes("docs/trade_policy_v1.md"));
assert(cardsText.includes("section:1"));
assert(cardsText.includes("[LOCKED SECRET]"));
// Secret plaintext MUST NEVER appear anywhere in rendered DOM
assert(!cardsText.includes("UI_VAULT_SECRET_NEVER_EXPOSE_778899"));
assert(!cardsText.includes("绝密银行口令"));
// XSS probe preserved literally as inert textContent (zero innerHTML threw!)
assert(cardsText.includes("<img src=x onerror=alert('xss')>"));
assert(cardsText.includes("<script>window.__xss_hit=true;</script>"));

// 3. Client-side badge/tag filtering narrows rendered cards accurately
const filteredFrozen = expMod.filterNodesByTag(payload.nodes_owner_all.nodes, "FROZEN_HISTORICAL");
assert.strictEqual(filteredFrozen.length, 1);
assert.strictEqual(filteredFrozen[0].id, payload.roles.frozen_hist_note);

// 4. Scoped caller renders zero secret stubs and zero frozen sentinel
expMod.renderArchiveCards(fakeDoc, payload.nodes_scoped, { tagQuery: "" });
const scopedText = byId["explorer-cards-list"].textContent;
assert(!scopedText.includes("[LOCKED SECRET]"));
assert(!scopedText.includes("FROZEN_UI_SENTINEL_2025"));
assert(!scopedText.includes("UI_VAULT_SECRET_NEVER_EXPOSE_778899"));

// 5. Render node timeline (v1 -> v2): acyclic badge, supersedes link, rollback button ONLY on historical v1
const rollbackCalls = [];
expMod.renderTimeline(fakeDoc, payload.tl_node_data, (rb) => rollbackCalls.push(rb));
assert(byId["timeline-status"].textContent.includes("无环"));
const tlText = byId["timeline-chains"].textContent;
assert(tlText.includes(payload.roles.bal_chain_v1));
assert(tlText.includes(payload.roles.bal_chain_v2));
assert(tlText.indexOf(payload.roles.bal_chain_v1) < tlText.indexOf(payload.roles.bal_chain_v2));

const rbButtons = collectByTag(byId["timeline-chains"], "button").filter(
  (b) => b.getAttribute("data-rollback-target")
);
assert.strictEqual(rbButtons.length, 1, "Expected rollback button ONLY on historical v1, not head v2");
assert.strictEqual(rbButtons[0].getAttribute("data-rollback-target"), payload.roles.bal_chain_v1);
assert.strictEqual(rbButtons[0].getAttribute("data-rollback-head"), payload.roles.bal_chain_v2);
rbButtons[0].listeners.click();
assert.strictEqual(rollbackCalls.length, 1);
assert.strictEqual(rollbackCalls[0].currentHeadId, payload.roles.bal_chain_v2);
assert.strictEqual(rollbackCalls[0].targetHistoricalId, payload.roles.bal_chain_v1);

// 6. Rollback payload guard blocks self-rollback & ALL FORBIDDEN_PRIVILEGE_FIELDS
const rbPayload = expMod.buildRollbackPayload({
  currentHeadId: payload.roles.bal_chain_v2,
  targetHistoricalId: payload.roles.bal_chain_v1,
});
assert.deepStrictEqual(rbPayload, {
  current_head_id: payload.roles.bal_chain_v2,
  target_historical_id: payload.roles.bal_chain_v1,
});
for (const fk of payload.forbidden_fields) {
  assert(!(fk in rbPayload), "Forbidden field in rollback payload: " + fk);
}
assert.throws(() => expMod.buildRollbackPayload({
  currentHeadId: payload.roles.bal_chain_v2,
  targetHistoricalId: payload.roles.bal_chain_v2,
}));
assert.throws(() => expMod.assertNoForbiddenFields({ current_head_id: "a", is_human: true }));

// 7. Token hygiene: header-only, loopback-only, zero token echo on 403
const sess = expMod.createTokenSession();
sess.set("tok_view2_secret_999");
assert.throws(() => expMod.normalizeLoopbackBase("https://attacker.example.com"));
(async () => {
  let seenAuth = "";
  let seenUrl = "";
  const mockOk = async (u, init) => {
    seenUrl = u;
    seenAuth = init.headers.Authorization;
    return { ok: true, status: 201, json: async () => ({ new_node_id: "01TEST" }) };
  };
  await expMod.apiRequest(mockOk, "http://127.0.0.1:8765", sess.get(), "POST", "/v1/explorer/rollback", rbPayload);
  assert.strictEqual(seenAuth, "Bearer tok_view2_secret_999");
  assert(!seenUrl.includes("tok_view2_secret_999"));

  const mock403 = async () => ({ ok: false, status: 403, json: async () => ({ error: "forbidden" }) });
  let errMsg = "";
  try {
    await expMod.apiRequest(mock403, "http://127.0.0.1:8765", sess.get(), "POST", "/v1/explorer/rollback", rbPayload);
  } catch (e) {
    errMsg = e.message;
  }
  assert(errMsg.includes("403") && !errMsg.includes("tok_view2_secret_999"));
  sess.clear();
  assert.strictEqual(sess.get(), "");
  console.log("NODE_EXPLORER_JS_ALL_ASSERTIONS_PASSED");
})().catch((err) => { console.error(err); process.exit(1); });
"""
    proc = subprocess.run(
        [
            "node",
            "-e",
            js_driver,
            str(WEB_EXPLORER_DIR / "explorer.js"),
            json.dumps(
                {
                    "roles": roles,
                    "nodes_owner_all": nodes_owner_all,
                    "nodes_scoped": nodes_scoped,
                    "tl_node_data": tl_node_data,
                    "forbidden_fields": sorted(FORBIDDEN_PRIVILEGE_FIELDS),
                },
                ensure_ascii=False,
            ),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"Node.js explorer.js test failed:\nSTDOUT:{proc.stdout}\nSTDERR:{proc.stderr}"
    assert "NODE_EXPLORER_JS_ALL_ASSERTIONS_PASSED" in proc.stdout


# ---------------------------------------------------------------------------
# 3. E2E Append-Only Rollback: New Node Appended, Historical .md SHA-256 Unchanged
# ---------------------------------------------------------------------------


def test_explorer_timeline_e2e_append_only_rollback_preserves_history_sha256_and_acl(
    tmp_path: Path,
) -> None:
    h = _build_timeline_vault(tmp_path, "view2_e2e_rollback")
    roles = h.fx["node_roles"]
    v1_id = roles["bal_chain_v1"]
    v2_id = roles["bal_chain_v2"]

    rec_v1_before = h.store.get_node_record(v1_id)
    rec_v2_before = h.store.get_node_record(v2_id)
    assert rec_v1_before is not None and rec_v2_before is not None
    v1_path = h.cfg.vault_root / str(rec_v1_before["file_relpath"])
    v2_path = h.cfg.vault_root / str(rec_v2_before["file_relpath"])
    v1_sha_before = _sha256_file(v1_path)
    v2_sha_before = _sha256_file(v2_path)

    # Read-only & non-human callers MUST be rejected (403) with zero mutation
    for bad_pid in ("ui_ro_all", "ui_scoped_pub"):
        r_deny = h.client.post(
            "/v1/explorer/rollback",
            json={"current_head_id": v2_id, "target_historical_id": v1_id},
            headers=h.headers[bad_pid],
        )
        assert r_deny.status_code == 403
    assert _sha256_file(v1_path) == v1_sha_before
    assert _sha256_file(v2_path) == v2_sha_before

    # Privilege field injection in rollback body rejected (403)
    r_inj = h.client.post(
        "/v1/explorer/rollback",
        json={"current_head_id": v2_id, "target_historical_id": v1_id, "is_human": True},
        headers=h.headers["ui_owner"],
    )
    assert r_inj.status_code == 403

    # Authorized owner executes append-only rollback: V2 -> revert to V1 => creates new V3
    r_rb = h.client.post(
        "/v1/explorer/rollback",
        json={"current_head_id": v2_id, "target_historical_id": v1_id},
        headers=h.headers["ui_owner"],
    )
    assert r_rb.status_code == 201
    rb_data = r_rb.json()
    v3_id = rb_data["new_node_id"]
    assert v3_id not in (v1_id, v2_id)
    assert rb_data["supersedes"] == v2_id
    assert rb_data["reverted_from"] == v1_id
    assert rb_data["effective_status"] == "active"

    # Historical V1 and V2 .md files on disk MUST remain 100.0% bit-identical!
    assert _sha256_file(v1_path) == v1_sha_before
    assert _sha256_file(v2_path) == v2_sha_before
    rec_v3 = h.store.get_node_record(v3_id)
    assert rec_v3 is not None
    v3_path = h.cfg.vault_root / str(rec_v3["file_relpath"])
    assert v3_path.is_file() and _sha256_file(v3_path) == rb_data["file_sha256"]

    # Refreshed bidirectional timeline (both node mode & entity mode) is strictly acyclic: [V1, V2, V3]
    r_tl_after = h.client.get(f"/v1/explorer/timeline?node_id={v3_id}", headers=h.headers["ui_owner"])
    assert r_tl_after.status_code == 200
    tl_after = r_tl_after.json()
    assert tl_after["has_cycle"] is False
    assert tl_after["total_nodes"] == 3
    chain_nodes = tl_after["chains"][0]["nodes"]
    assert [n["id"] for n in chain_nodes] == [v1_id, v2_id, v3_id]
    assert [n["effective_status"] for n in chain_nodes] == ["superseded", "superseded", "active"]
    assert chain_nodes[2]["supersedes"] == v2_id
    assert chain_nodes[2]["reverted_from"] == v1_id
    assert "[ROLLBACK]" in chain_nodes[2]["badges"]

    r_tl_ent_after = h.client.get(
        "/v1/explorer/timeline?capsule_id=cap_ui_balanced&entity_ref=proj:atlas&slot_key=oncall_rotation",
        headers=h.headers["ui_owner"],
    )
    assert r_tl_ent_after.status_code == 200
    ent_after = r_tl_ent_after.json()
    assert ent_after["has_cycle"] is False
    assert [n["id"] for n in ent_after["chains"][0]["nodes"]] == [v1_id, v2_id, v3_id]

    # Verify live Node.js explorer.js renders the 3-node post-rollback chain with [ROLLBACK] & 2 historical targets
    js_check = r"""
const assert = require("assert");
const expMod = require(process.argv[1]);
const tl = JSON.parse(process.argv[2]);
const ids = JSON.parse(process.argv[3]);

function makeEl(tag) {
  const el = {
    tagName: String(tag).toUpperCase(), attributes: {}, className: "", children: [], _text: "",
    setAttribute(k, v) { this.attributes[k] = String(v); },
    getAttribute(k) { return this.attributes[k] ?? null; },
    appendChild(c) { this.children.push(c); return c; },
    replaceChildren(...ns) { this.children = [...ns]; },
    addEventListener() {},
    get textContent() { return this._text + this.children.map((c) => c.textContent).join(""); },
    set textContent(v) { this._text = String(v ?? ""); this.children = []; },
  };
  Object.defineProperty(el, "innerHTML", { set() { throw new Error("FORBIDDEN innerHTML"); } });
  return el;
}
function walk(root, pred, out = []) {
  if (pred(root)) out.push(root);
  for (const c of root.children || []) walk(c, pred, out);
  return out;
}
const byId = { "timeline-status": makeEl("div"), "timeline-chains": makeEl("div") };
const doc = { createElement: makeEl, getElementById: (id) => byId[id] || null };
expMod.renderTimeline(doc, tl, () => {});
const out = byId["timeline-chains"].textContent;
assert(out.includes("[ROLLBACK]"));
const stepNodes = walk(byId["timeline-chains"], (n) => Boolean(n.getAttribute("data-timeline-node-id")));
assert.deepStrictEqual(
  stepNodes.map((n) => n.getAttribute("data-timeline-node-id")),
  [ids.v1, ids.v2, ids.v3]
);
const rbBtns = walk(byId["timeline-chains"], (n) => Boolean(n.getAttribute("data-rollback-target")));
assert.deepStrictEqual(
  rbBtns.map((b) => [b.getAttribute("data-rollback-head"), b.getAttribute("data-rollback-target")]),
  [[ids.v3, ids.v1], [ids.v3, ids.v2]]
);
console.log("POST_ROLLBACK_TIMELINE_RENDER_OK");
"""
    proc = subprocess.run(
        [
            "node",
            "-e",
            js_check,
            str(WEB_EXPLORER_DIR / "explorer.js"),
            json.dumps(tl_after, ensure_ascii=False),
            json.dumps({"v1": v1_id, "v2": v2_id, "v3": v3_id}),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"Post-rollback timeline render failed:\n{proc.stderr}"
    assert "POST_ROLLBACK_TIMELINE_RENDER_OK" in proc.stdout

    # Vault secret stub preserved & Memory Doctor reports healthy=True after append-only rollback
    ov = h.client.get("/v1/explorer/overview", headers=h.headers["ui_owner"]).json()
    assert ov["counts"]["locked_secret_stubs_count"] == 1
    assert ov["doctor"]["healthy"] is True
    assert ov["doctor"]["error_count"] == 0
