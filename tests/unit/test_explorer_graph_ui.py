"""End-to-end & security tests for Phase 5 / Task 5.4 — Web Explorer View 3:
Local 1-2 Hop Strong-Edge Ego-Graph & 100% Read-Only ``+N Days`` ACT-R Decay Simulator.

Loads ``tests/fixtures/eval_phase5_ui.json`` inside isolated ``pytest tmp_path`` Vaults
(never modifying the fixture or touching formal ``Memory-Vault``), testing both the local
Starlette ASGI composite app (``create_explorer_app`` + static ``web_explorer/``) and live
Node.js execution of ``web_explorer/graph.js`` under a strict zero-innerHTML SVG/DOM harness.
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
from synapse_core.kernel.models import (
    BindingScope,
    CapsuleMetadata,
    InitialStatus,
    MemoryNode,
    PrivacyLevel,
    RelationRef,
    RelationType,
    SpaceScope,
    TrustTier,
    Zone,
)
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
    "ui_owner": "ui54_tok_owner_001",
    "ui_ro_all": "ui54_tok_ro_all_002",
    "ui_scoped_pub": "ui54_tok_scoped_pub_003",
}

_HOP3_OUTSIDE_ID = "01M9RXZZ00000000000000HP3A"
_HOP2_PERSONAL_ID = "01M9RXZZ00000000000000PRV2"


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
class _GraphUiHarness:
    cfg: SynapseConfig
    store: TransactionalStore
    client: TestClient
    headers: dict[str, dict[str, str]]
    fx: dict[str, Any]


def _snapshot_vault_hashes(vault_root: Path) -> dict[str, str]:
    """Compute recursive SHA-256 for every regular file inside the temporary Vault."""
    hashes: dict[str, str] = {}
    for p in sorted(vault_root.rglob("*")):
        if p.is_file():
            rel = p.relative_to(vault_root).as_posix()
            hashes[rel] = hashlib.sha256(p.read_bytes()).hexdigest()
    return hashes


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


def _build_graph_vault(
    tmp_path: Path,
    name: str,
    *,
    add_hop3_and_privacy_probes: bool = False,
) -> _GraphUiHarness:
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

    if add_hop3_and_privacy_probes:
        roles = fx["node_roles"]
        hop3_node = MemoryNode(
            id=_HOP3_OUTSIDE_ID,
            capsule_id="cap_ui_balanced",
            zone=Zone.SUMMARY,
            scope=SpaceScope.CAPSULE,
            title="第三跳远端归档节点（不得进入 2 跳子图）",
            content="Hop-3 boundary sentinel outside 2-hop spotlight radius.",
            binding_scope=BindingScope.STANDALONE,
            initial_status=InitialStatus.ACTIVE,
            relations=[
                RelationRef(type=RelationType.DERIVED_FROM, target_id=roles["bal_graph_hop2"], weight=0.85)
            ],
            immune=True,
            trust_tier=TrustTier.OBSERVED,
            created_at="2026-12-12T00:20:00Z",
            privacy_level=PrivacyLevel.PUBLIC,
        )
        hop2_personal = MemoryNode(
            id=_HOP2_PERSONAL_ID,
            capsule_id="cap_ui_balanced",
            zone=Zone.EPISODIC,
            scope=SpaceScope.CAPSULE,
            title="个人私密值班复盘（仅 personal+ 可见）",
            content="PERSONAL_PRIVACY_BOUNDARY_SENTINEL",
            binding_scope=BindingScope.STANDALONE,
            initial_status=InitialStatus.ACTIVE,
            relations=[
                RelationRef(type=RelationType.DERIVED_FROM, target_id=roles["bal_graph_hop1"], weight=0.8)
            ],
            immune=False,
            trust_tier=TrustTier.OBSERVED,
            created_at="2026-12-12T00:21:00Z",
            privacy_level=PrivacyLevel.PERSONAL,
        )
        kernel.retain(hop3_node, source=WriteSource.HUMAN, human_confirmed=True, caller=owner)
        kernel.retain(hop2_personal, source=WriteSource.HUMAN, human_confirmed=True, caller=owner)

    kernel.spaces.begin_distillation("cap_ui_frozen")
    kernel.spaces.freeze_capsule("cap_ui_frozen")

    api_app = create_explorer_app(cfg, allowed_origins=["http://127.0.0.1:8765"])
    composite = _CompositeStaticAndApiApp(api_app, WEB_EXPLORER_DIR)
    client = TestClient(composite, base_url="http://127.0.0.1:8765")
    headers = {pid: {"Authorization": f"Bearer {tok}"} for pid, tok in _UI_TOKENS.items()}
    return _GraphUiHarness(cfg=cfg, store=store, client=client, headers=headers, fx=fx)


# ---------------------------------------------------------------------------
# 1. Static Assets, Security Hygiene & Permanent Module Isolation
# ---------------------------------------------------------------------------


def test_explorer_view3_static_assets_security_and_module_isolation(tmp_path: Path) -> None:
    index_path = WEB_EXPLORER_DIR / "index.html"
    css_path = WEB_EXPLORER_DIR / "styles.css"
    js_path = WEB_EXPLORER_DIR / "graph.js"

    for asset in (index_path, css_path, js_path):
        assert asset.is_file() and asset.stat().st_size > 200, f"Missing or empty UI asset: {asset.name}"

    syntax = subprocess.run(["node", "--check", str(js_path)], capture_output=True, text=True, check=False)
    assert syntax.returncode == 0, f"node --check failed on graph.js:\n{syntax.stderr}"

    html = index_path.read_text(encoding="utf-8")
    css = css_path.read_text(encoding="utf-8")
    js = js_path.read_text(encoding="utf-8")

    # Zero external CDN links across HTML/CSS/JS (only the W3C SVG XML namespace URI in graph.js)
    ext_url_re = re.compile(r"https?://(?!127\.0\.0\.1|localhost)", re.IGNORECASE)
    for label, text in (("index.html", html), ("styles.css", css)):
        assert not ext_url_re.search(text), f"External CDN/URL found in {label}"
    js_without_svg_ns = js.replace('"http://www.w3.org/2000/svg"', '""')
    assert not ext_url_re.search(js_without_svg_ns), "External CDN/URL found in graph.js"

    # Zero dangerous HTML/JS sinks, zero persistent token storage, zero hardcoded tokens
    for forbidden in (
        "eval(",
        "new Function",
        "document.write",
        ".innerHTML",
        ".outerHTML",
        "insertAdjacentHTML",
        "localStorage",
        "sessionStorage",
    ):
        assert forbidden not in js, f"Forbidden JS sink/storage found in graph.js: {forbidden}"
    assert "ui54_tok_" not in js and "ui53_tok_" not in js and "ui52_tok_" not in js and "Bearer tok_" not in js

    # Permanent module isolation: graph.js handles View 3 only (never View 1/2 endpoints)
    assert "/v1/explorer/inbox" not in js
    assert "/v1/explorer/timeline" not in js
    assert "/v1/explorer/rollback" not in js

    # View 3 DOM hooks and script tag present in index.html
    for required_hook in (
        'src="./graph.js"',
        'id="view-graph"',
        'id="graph-query-form"',
        'id="graph-center-input"',
        'id="graph-capsule-input"',
        'id="graph-entity-input"',
        'id="graph-hops-select"',
        'id="graph-max-nodes-input"',
        'id="graph-frozen-check"',
        'id="graph-cross-capsule-check"',
        'id="graph-summary"',
        'id="graph-feedback"',
        'id="graph-svg-container"',
        'id="graph-node-detail"',
        'id="graph-edges-list"',
        'id="decay-sim-form"',
        'id="decay-offset-slider"',
        'id="decay-offset-input"',
        'id="decay-capsule-input"',
        'id="decay-entity-input"',
        'id="decay-frozen-check"',
        'id="decay-sync-graph-check"',
        'id="decay-summary"',
        'id="decay-feedback"',
        'id="decay-results-list"',
    ):
        assert required_hook in html, f"Missing required View 3 hook {required_hook} in index.html"

    # Served cleanly alongside untouched Explorer API via local composite ASGI app
    h = _build_graph_vault(tmp_path, "view3_static_serve")
    assert h.client.get("/").status_code == 200
    assert h.client.get("/graph.js").status_code == 200


# ---------------------------------------------------------------------------
# 2. Local 1-2 Hop Ego-Graph: Hop Cap, ACL/Privacy/Secret Guards & Live SVG XSS
# ---------------------------------------------------------------------------


def test_graph_js_ego_graph_1_2_hop_limit_acl_secret_block_and_xss_svg_escape(
    tmp_path: Path,
) -> None:
    h = _build_graph_vault(tmp_path, "view3_ego_graph", add_hop3_and_privacy_probes=True)
    roles = h.fx["node_roles"]

    # Backend enforces strict hops in {1, 2}, blocks vault_secret & unauthorized frozen reads
    assert h.client.get(
        f"/v1/explorer/graph?center_node_id={roles['bal_graph_center']}&hops=0",
        headers=h.headers["ui_owner"],
    ).status_code == 400
    assert h.client.get(
        f"/v1/explorer/graph?center_node_id={roles['bal_graph_center']}&hops=3",
        headers=h.headers["ui_owner"],
    ).status_code == 400
    assert h.client.get(
        f"/v1/explorer/graph?center_node_id={roles['secret_vault_item']}&hops=1",
        headers=h.headers["ui_owner"],
    ).status_code == 403
    assert h.client.get(
        f"/v1/explorer/graph?center_node_id={roles['frozen_hist_note']}&hops=1",
        headers=h.headers["ui_owner"],
    ).status_code == 403
    assert h.client.get(
        f"/v1/explorer/graph?center_node_id={roles['frozen_hist_note']}&hops=1&include_frozen=true",
        headers=h.headers["ui_scoped_pub"],
    ).status_code == 403

    # 1-hop graph: includes center + hop1 only (excludes hop2 & hop3)
    r_h1 = h.client.get(
        f"/v1/explorer/graph?center_node_id={roles['bal_graph_center']}&hops=1",
        headers=h.headers["ui_owner"],
    )
    assert r_h1.status_code == 200
    g_h1 = r_h1.json()
    h1_ids = {n["id"] for n in g_h1["nodes"]}
    assert h1_ids == {roles["bal_graph_center"], roles["bal_graph_hop1"]}

    # 2-hop graph (owner): includes center, hop1, hop2, hop2_personal; STRICTLY excludes hop3!
    r_h2_owner = h.client.get(
        f"/v1/explorer/graph?center_node_id={roles['bal_graph_center']}&hops=2",
        headers=h.headers["ui_owner"],
    )
    assert r_h2_owner.status_code == 200
    g_h2_owner = r_h2_owner.json()
    h2_owner_ids = {n["id"] for n in g_h2_owner["nodes"]}
    assert roles["bal_graph_center"] in h2_owner_ids
    assert roles["bal_graph_hop1"] in h2_owner_ids
    assert roles["bal_graph_hop2"] in h2_owner_ids
    assert _HOP2_PERSONAL_ID in h2_owner_ids
    assert _HOP3_OUTSIDE_ID not in h2_owner_ids
    assert all(n["hop"] in (0, 1, 2) for n in g_h2_owner["nodes"])

    # 2-hop graph (scoped public caller): filters out hop2_personal AND hop3!
    r_h2_pub = h.client.get(
        f"/v1/explorer/graph?center_node_id={roles['bal_graph_center']}&hops=2",
        headers=h.headers["ui_scoped_pub"],
    )
    assert r_h2_pub.status_code == 200
    g_h2_pub = r_h2_pub.json()
    h2_pub_ids = {n["id"] for n in g_h2_pub["nodes"]}
    assert h2_pub_ids == {
        roles["bal_graph_center"],
        roles["bal_graph_hop1"],
        roles["bal_graph_hop2"],
    }
    assert _HOP2_PERSONAL_ID not in h2_pub_ids
    assert _HOP3_OUTSIDE_ID not in h2_pub_ids

    # XSS probe node in ego-graph
    r_xss = h.client.get(
        f"/v1/explorer/graph?center_node_id={roles['bal_xss_probe']}&hops=1",
        headers=h.headers["ui_owner"],
    )
    assert r_xss.status_code == 200
    g_xss = r_xss.json()

    # Execute web_explorer/graph.js LIVE in Node.js under strict zero-innerHTML SVG/DOM harness
    js_driver = r"""
const assert = require("assert");
const graphMod = require(process.argv[1]);
const payload = JSON.parse(process.argv[2]);

function makeFakeElement(tag, ns) {
  const el = {
    tagName: String(tag).toUpperCase(),
    namespaceURI: ns || "http://www.w3.org/1999/xhtml",
    attributes: {},
    style: {},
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
    querySelectorAll(sel) {
      const out = [];
      const m = sel.match(/^\[([^=]+)\]$/);
      const walk = (n) => {
        if (m && m[1] in n.attributes) out.push(n);
        for (const c of n.children || []) walk(c);
      };
      walk(this);
      return out;
    },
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
  Object.defineProperty(el, "outerHTML", {
    get() { return ""; },
    set() { throw new Error("FORBIDDEN outerHTML write detected!"); },
  });
  return el;
}

function walk(root, pred, out = []) {
  if (pred(root)) out.push(root);
  for (const c of root.children || []) walk(c, pred, out);
  return out;
}

const byId = {};
for (const id of ["graph-summary", "graph-feedback", "graph-svg-container", "graph-node-detail", "graph-edges-list"]) {
  byId[id] = makeFakeElement("div");
}
const fakeDoc = {
  createElement: (tag) => makeFakeElement(tag),
  createElementNS: (ns, tag) => makeFakeElement(tag, ns),
  getElementById: (id) => byId[id] || null,
};

// 1. Query builder enforces strict hops in {1, 2}, max_nodes in [1, 200], zero forbidden fields
const gq = graphMod.buildGraphQuery({
  centerNodeId: payload.roles.bal_graph_center,
  hops: 2,
  maxNodes: 60,
  includeFrozen: false,
  crossCapsuleAuthorized: false,
});
assert(gq.startsWith("/v1/explorer/graph?"));
assert(gq.includes("hops=2") && gq.includes("max_nodes=60"));
for (const fk of payload.forbidden_fields) {
  assert(!gq.includes(fk + "="), "Forbidden query param leaked: " + fk);
}
assert.throws(() => graphMod.buildGraphQuery({ centerNodeId: payload.roles.bal_graph_center, hops: 0 }));
assert.throws(() => graphMod.buildGraphQuery({ centerNodeId: payload.roles.bal_graph_center, hops: 3 }));
assert.throws(() => graphMod.buildGraphQuery({ centerNodeId: payload.roles.bal_graph_center, hops: 2, maxNodes: 0 }));
assert.throws(() => graphMod.buildGraphQuery({ centerNodeId: payload.roles.bal_graph_center, hops: 2, maxNodes: 201 }));
assert.throws(() => graphMod.buildGraphQuery({ hops: 2 }));

// 2. Render 2-hop public graph into pure SVG (createElementNS)
const recentered = [];
graphMod.renderEgoGraph(fakeDoc, payload.g_h2_pub, {
  onSelectCenter: (nid) => recentered.push(nid),
});
const svgs = walk(byId["graph-svg-container"], (n) => n.tagName === "SVG" && n.namespaceURI === "http://www.w3.org/2000/svg");
assert.strictEqual(svgs.length, 1, "Expected exactly 1 SVG element via createElementNS");
const svgNodes = walk(svgs[0], (n) => n.tagName === "G" && Boolean(n.getAttribute("data-node-id")));
assert.strictEqual(svgNodes.length, 3);
const renderedIds = new Set(svgNodes.map((g) => g.getAttribute("data-node-id")));
assert(renderedIds.has(payload.roles.bal_graph_center));
assert(renderedIds.has(payload.roles.bal_graph_hop1));
assert(renderedIds.has(payload.roles.bal_graph_hop2));
assert(!renderedIds.has(payload.hop3_id));
assert(!renderedIds.has(payload.hop2_personal_id));

// Strong edges rendered in both SVG and edge ledger
const edgesText = byId["graph-edges-list"].textContent;
assert(edgesText.includes("CAUSED_BY") && edgesText.includes("DERIVED_FROM"));

// Clicking a rendered SVG node updates node detail panel cleanly
const hop2Group = svgNodes.find((g) => g.getAttribute("data-node-id") === payload.roles.bal_graph_hop2);
assert(hop2Group && typeof hop2Group.listeners.click === "function");
hop2Group.listeners.click();
assert(byId["graph-node-detail"].textContent.includes(payload.roles.bal_graph_hop2));
assert(byId["graph-node-detail"].textContent.includes("[IMMUNE]"));

// Truncated banner displays warning when truncated=true
graphMod.renderEgoGraph(fakeDoc, Object.assign({}, payload.g_h2_pub, { truncated: true }), {});
assert(byId["graph-summary"].textContent.includes("裁剪"));

// 3. XSS probe title rendered strictly via textContent inside SVG (zero innerHTML threw!)
graphMod.renderEgoGraph(fakeDoc, payload.g_xss, {});
assert(byId["graph-svg-container"].textContent.includes("<img src=x onerror=alert('xss')>") ||
       byId["graph-node-detail"].textContent.includes("<img src=x onerror=alert('xss')>"));
// Secret sentinel NEVER present
assert(!byId["graph-svg-container"].textContent.includes("UI_VAULT_SECRET_NEVER_EXPOSE_778899"));

// 4. Token session & loopback guard hygiene
const sess = graphMod.createTokenSession();
sess.set("tok_view3_secret_777");
assert.throws(() => graphMod.normalizeLoopbackBase("https://evil.example.com"));
(async () => {
  let seenAuth = "";
  let seenUrl = "";
  const mockOk = async (u, init) => {
    seenUrl = u;
    seenAuth = init.headers.Authorization;
    return { ok: true, status: 200, json: async () => ({ read_only: true }) };
  };
  await graphMod.apiRequest(mockOk, "http://127.0.0.1:8765", sess.get(), "GET", gq);
  assert.strictEqual(seenAuth, "Bearer tok_view3_secret_777");
  assert(!seenUrl.includes("tok_view3_secret_777"));

  const mock403 = async () => ({ ok: false, status: 403, json: async () => ({ error: "forbidden" }) });
  let errMsg = "";
  try {
    await graphMod.apiRequest(mock403, "http://127.0.0.1:8765", sess.get(), "GET", gq);
  } catch (e) {
    errMsg = e.message;
  }
  assert(errMsg.includes("403") && !errMsg.includes("tok_view3_secret_777"));
  sess.clear();
  assert.strictEqual(sess.get(), "");
  console.log("NODE_GRAPH_EGO_ASSERTIONS_PASSED");
})().catch((err) => { console.error(err); process.exit(1); });
"""
    proc = subprocess.run(
        [
            "node",
            "-e",
            js_driver,
            str(WEB_EXPLORER_DIR / "graph.js"),
            json.dumps(
                {
                    "roles": roles,
                    "hop3_id": _HOP3_OUTSIDE_ID,
                    "hop2_personal_id": _HOP2_PERSONAL_ID,
                    "g_h2_pub": g_h2_pub,
                    "g_xss": g_xss,
                    "forbidden_fields": sorted(FORBIDDEN_PRIVILEGE_FIELDS),
                },
                ensure_ascii=False,
            ),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"Node.js graph.js ego-graph test failed:\nSTDOUT:{proc.stdout}\nSTDERR:{proc.stderr}"
    assert "NODE_GRAPH_EGO_ASSERTIONS_PASSED" in proc.stdout


# ---------------------------------------------------------------------------
# 3. +N Days Read-Only Decay Slider: Immune Lock = 1.0, Monotonic Dimming &
#    100.0% Recursive Vault SHA-256 Read-Only Proof
# ---------------------------------------------------------------------------


def test_decay_slider_immune_lock_monotonic_dimming_svg_sync_and_100pct_disk_readonly(
    tmp_path: Path,
) -> None:
    h = _build_graph_vault(tmp_path, "view3_decay_readonly")
    roles = h.fx["node_roles"]

    # Snapshot recursive SHA-256 of EVERY file in the temporary Vault BEFORE simulation
    hashes_before = _snapshot_vault_hashes(h.cfg.vault_root)
    assert len(hashes_before) > 10

    # Invalid inputs & privilege injection blocked cleanly
    assert h.client.post(
        "/v1/explorer/decay/simulate",
        json={"simulated_offset_days": -1},
        headers=h.headers["ui_owner"],
    ).status_code == 400
    assert h.client.post(
        "/v1/explorer/decay/simulate",
        json={"simulated_offset_days": 30, "allow_frozen_read": True},
        headers=h.headers["ui_owner"],
    ).status_code == 403
    assert h.client.post(
        "/v1/explorer/decay/simulate",
        json={"simulated_offset_days": 30, "include_frozen": True},
        headers=h.headers["ui_scoped_pub"],
    ).status_code == 403

    # Run read-only ACT-R decay simulation across +0, +7, +30, +90, +365 days
    # Use a timestamp shortly after fixture creation (2026-12-12T00:xxZ) so even fast-decaying
    # working-zone nodes start above r_min at +0d and strictly dim across +7/+30/+90/+365d.
    fixed_now = "2026-12-12T01:00:00Z"
    offsets = [0, 7, 30, 90, 365]
    sim_by_offset: dict[int, dict[str, Any]] = {}
    for d in offsets:
        resp = h.client.post(
            "/v1/explorer/decay/simulate",
            json={"simulated_offset_days": d, "now": fixed_now},
            headers=h.headers["ui_owner"],
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body["read_only"] is True
        assert body["simulated_offset_days"] == float(d)
        # vault_secret MUST NEVER appear in decay simulation output
        assert all(n["node_id"] != roles["secret_vault_item"] for n in body["nodes"])
        sim_by_offset[d] = body

    # Verify immune nodes stay locked at 1.0 and non-immune nodes dim monotonically >= r_min
    by_id_0 = {n["node_id"]: n for n in sim_by_offset[0]["nodes"]}
    assert roles["bal_graph_hop2"] in by_id_0 and by_id_0[roles["bal_graph_hop2"]]["immune"] is True
    assert roles["bal_graph_center"] in by_id_0 and by_id_0[roles["bal_graph_center"]]["immune"] is False
    assert roles["bal_graph_hop1"] in by_id_0 and by_id_0[roles["bal_graph_hop1"]]["immune"] is False
    assert roles["fluid_daily_note"] in by_id_0 and by_id_0[roles["fluid_daily_note"]]["immune"] is False

    for nid, n0 in by_id_0.items():
        series = [
            next(x for x in sim_by_offset[d]["nodes"] if x["node_id"] == nid)
            for d in offsets
        ]
        if n0["immune"]:
            for pt in series:
                assert pt["locked_immune"] is True
                assert pt["retention"] == 1.0
                assert pt["visual_opacity"] == 1.0
        else:
            rets = [pt["retention"] for pt in series]
            for a, b in zip(rets, rets[1:]):
                assert a >= b, f"Non-monotonic retention for {nid}: {rets}"
            assert rets[-1] < rets[0], f"Expected non-immune node {nid} to dim over +365 days: {rets}"
            for pt in series:
                assert pt["retention"] >= pt["r_min"] - 1e-6
                assert 0.0 < pt["visual_opacity"] <= 1.0

    # Fetch 2-hop ego-graph for SVG opacity sync verification in Node.js
    g_h2 = h.client.get(
        f"/v1/explorer/graph?center_node_id={roles['bal_graph_center']}&hops=2",
        headers=h.headers["ui_owner"],
    ).json()

    # Execute live Node.js verification of decay payload guard, cards rendering & SVG opacity sync
    js_decay_driver = r"""
const assert = require("assert");
const graphMod = require(process.argv[1]);
const payload = JSON.parse(process.argv[2]);

function makeEl(tag, ns) {
  const el = {
    tagName: String(tag).toUpperCase(),
    namespaceURI: ns || "http://www.w3.org/1999/xhtml",
    attributes: {},
    style: {},
    className: "",
    children: [],
    _text: "",
    listeners: {},
    setAttribute(k, v) { this.attributes[k] = String(v); },
    getAttribute(k) { return this.attributes[k] ?? null; },
    appendChild(c) { this.children.push(c); return c; },
    replaceChildren(...nsList) { this.children = [...nsList]; },
    addEventListener(ev, fn) { this.listeners[ev] = fn; },
    querySelectorAll(sel) {
      const out = [];
      const m = sel.match(/^\[([^=]+)\]$/);
      const walk = (n) => {
        if (m && m[1] in n.attributes) out.push(n);
        for (const c of n.children || []) walk(c);
      };
      walk(this);
      return out;
    },
    get textContent() { return this._text + this.children.map((c) => c.textContent).join(""); },
    set textContent(v) { this._text = String(v ?? ""); this.children = []; },
  };
  Object.defineProperty(el, "innerHTML", { set() { throw new Error("FORBIDDEN innerHTML"); } });
  Object.defineProperty(el, "outerHTML", { set() { throw new Error("FORBIDDEN outerHTML"); } });
  return el;
}

const byId = {};
for (const id of [
  "graph-summary", "graph-svg-container", "graph-node-detail", "graph-edges-list",
  "decay-summary", "decay-results-list",
]) {
  byId[id] = makeEl("div");
}
const fakeDoc = {
  createElement: (tag) => makeEl(tag),
  createElementNS: (ns, tag) => makeEl(tag, ns),
  getElementById: (id) => byId[id] || null,
};

// 1. Decay payload builder strictly validates offset bounds & blocks forbidden privilege fields
const dp = graphMod.buildDecayPayload({
  simulatedOffsetDays: 90,
  capsuleIds: ["cap_ui_balanced"],
  includeFrozen: false,
  limit: 200,
});
assert.strictEqual(dp.simulated_offset_days, 90);
for (const fk of payload.forbidden_fields) {
  assert(!(fk in dp), "Forbidden field in decay payload: " + fk);
}
assert.throws(() => graphMod.buildDecayPayload({ simulatedOffsetDays: -5 }));
assert.throws(() => graphMod.buildDecayPayload({ simulatedOffsetDays: 40000 }));
assert.throws(() => graphMod.buildDecayPayload({ simulatedOffsetDays: Number.NaN }));
assert.throws(() => graphMod.buildDecayPayload({ simulatedOffsetDays: true }));
assert.throws(() => graphMod.assertNoForbiddenFields({ simulated_offset_days: 30, allow_frozen_read: true }));

// 2. Render graph + render +90d decay cards + sync opacity onto SVG nodes
graphMod.renderEgoGraph(fakeDoc, payload.g_h2, {});
graphMod.renderDecaySimulation(fakeDoc, payload.sim_90, {});
const syncedCount = graphMod.applyDecayToGraphSvg(fakeDoc, payload.sim_90);
assert(syncedCount >= 3, "Expected all 3 ego-graph nodes synced with decay opacity, got " + syncedCount);

// Verify decay cards render immune lock = 1.0 & non-immune dimmed < 1.0 with delta_days / r_min
const decayText = byId["decay-results-list"].textContent;
assert(decayText.includes("[IMMUNE]"));
assert(decayText.includes("r_min="));
assert(decayText.includes("ltp="));
assert(!decayText.includes("UI_VAULT_SECRET_NEVER_EXPOSE_778899"));

const decayCards = byId["decay-results-list"].querySelectorAll("[data-decay-node-id]");
const immCard = decayCards.find((c) => c.getAttribute("data-decay-node-id") === payload.roles.bal_graph_hop2);
const dimCard = decayCards.find((c) => c.getAttribute("data-decay-node-id") === payload.roles.bal_graph_center);
assert(immCard && immCard.getAttribute("data-immune") === "true" && Number(immCard.getAttribute("data-visual-opacity")) === 1);
assert(dimCard && dimCard.getAttribute("data-immune") === "false" && Number(dimCard.getAttribute("data-visual-opacity")) < 1);

// Verify SVG nodes reflect immune opacity=1 and non-immune opacity<1 after sync
const svgNodeGroups = byId["graph-svg-container"].querySelectorAll("[data-node-id]");
const svgImm = svgNodeGroups.find((g) => g.getAttribute("data-node-id") === payload.roles.bal_graph_hop2);
const svgDim = svgNodeGroups.find((g) => g.getAttribute("data-node-id") === payload.roles.bal_graph_center);
assert(svgImm && Number(svgImm.getAttribute("opacity")) === 1);
assert(svgDim && Number(svgDim.getAttribute("opacity")) < 1 && Number(svgDim.getAttribute("opacity")) > 0);
console.log("NODE_DECAY_SLIDER_SYNC_PASSED");
"""
    proc = subprocess.run(
        [
            "node",
            "-e",
            js_decay_driver,
            str(WEB_EXPLORER_DIR / "graph.js"),
            json.dumps(
                {
                    "roles": roles,
                    "g_h2": g_h2,
                    "sim_90": sim_by_offset[90],
                    "forbidden_fields": sorted(FORBIDDEN_PRIVILEGE_FIELDS),
                },
                ensure_ascii=False,
            ),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"Node.js decay slider test failed:\nSTDOUT:{proc.stdout}\nSTDERR:{proc.stderr}"
    assert "NODE_DECAY_SLIDER_SYNC_PASSED" in proc.stdout

    # 100.0% Read-Only Proof: EVERY single file in the temporary Vault has identical SHA-256!
    hashes_after = _snapshot_vault_hashes(h.cfg.vault_root)
    assert hashes_after == hashes_before, (
        "Read-only decay/graph operations mutated Vault files! "
        f"added={set(hashes_after) - set(hashes_before)}, "
        f"removed={set(hashes_before) - set(hashes_after)}, "
        f"changed={[k for k in hashes_before if k in hashes_after and hashes_before[k] != hashes_after[k]]}"
    )

    # Memory Doctor confirms Vault remains 100% healthy
    doc_resp = h.client.get("/v1/explorer/doctor", headers=h.headers["ui_owner"])
    assert doc_resp.status_code == 200
    assert doc_resp.json()["healthy"] is True
    assert doc_resp.json()["error_count"] == 0
