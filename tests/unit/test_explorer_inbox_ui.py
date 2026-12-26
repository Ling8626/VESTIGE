"""End-to-end & security tests for Phase 5 / Task 5.2 — Web Explorer View 1:
Pending Review & Health Inbox (Dashboard + 6-Point Memory Doctor + Conflict Center).

Loads ``tests/fixtures/eval_phase5_ui.json`` inside isolated ``pytest tmp_path``
Vaults (never touching formal ``Memory-Vault``) and tests both the Starlette ASGI
composite app (``create_explorer_app`` + static ``web_explorer/`` hosting) and real
Node.js execution of ``web_explorer/inbox.js``.
"""

from __future__ import annotations

import json
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
import yaml
from starlette.responses import FileResponse
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles
from starlette.testclient import TestClient
from starlette.types import ASGIApp, Receive, Scope, Send

from synapse_core.config import SynapseConfig, VaultPathGuard
from synapse_core.interfaces.explorer_api import (
    FORBIDDEN_PRIVILEGE_FIELDS,
    create_explorer_app,
)
from synapse_core.kernel.conflict import ReviewItem
from synapse_core.kernel.memory_kernel import MemoryKernel
from synapse_core.kernel.models import (
    CapsuleMetadata,
    InitialStatus,
    MemoryNode,
    PrivacyLevel,
    StateEvent,
    StateEventType,
    SpaceScope,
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
from synapse_core.storage.vault_files import serialize_node_markdown

REPO_ROOT = Path(__file__).resolve().parents[2]
WEB_EXPLORER_DIR = REPO_ROOT / "web_explorer"
UI_FIXTURE_PATH = REPO_ROOT / "tests" / "fixtures" / "eval_phase5_ui.json"

_UI_TOKENS: dict[str, str] = {
    "ui_owner": "ui52_tok_owner_001",
    "ui_ro_all": "ui52_tok_ro_all_002",
    "ui_scoped_pub": "ui52_tok_scoped_pub_003",
}


class _CompositeStaticAndApiApp:
    """Test-only ASGI wrapper combining static ``web_explorer/`` with untouched ``create_explorer_app``."""

    def __init__(self, api_app: ASGIApp, static_dir: Path) -> None:
        self._api = api_app
        self._static_dir = static_dir
        self._static = StaticFiles(directory=str(static_dir), html=True)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http" and str(scope.get("path", "")).startswith("/v1/"):
            await self._api(scope, receive, send)
            return
        await self._static(scope, receive, send)


@dataclass
class _UiHarness:
    cfg: SynapseConfig
    store: TransactionalStore
    client: TestClient
    headers: dict[str, dict[str, str]]
    fx: dict[str, Any]
    review_ids: dict[str, str]
    proposal_node_ids: dict[str, str]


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


def _build_ui_vault(tmp_path: Path, name: str, *, inject_six_doctor_defects: bool = False) -> _UiHarness:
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
            profile_id="ui_owner", allowed_capsules=frozenset({"*"}),
            max_privacy_level=PrivacyLevel.VAULT_SECRET, allow_write=True,
            allow_frozen_read=True, allow_secret_unlock=True, is_human=True,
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

    review_ids: dict[str, str] = {}
    proposal_node_ids: dict[str, str] = {}
    for prop in fx["pending_proposals"]:
        pnode = MemoryNode.model_validate(prop["node"])
        res = kernel.retain(
            pnode,
            source=WriteSource.AI_CONVERSATION,
            human_confirmed=False,
            ambiguous_conflict=bool(prop["ambiguous_conflict"]),
            reason=str(prop["reason"]),
            caller=owner,
        )
        assert res.review_item is not None
        review_ids[str(prop["proposal_role"])] = res.review_item.review_id
        proposal_node_ids[str(prop["proposal_role"])] = pnode.id

    kernel.spaces.begin_distillation("cap_ui_frozen")
    kernel.spaces.freeze_capsule("cap_ui_frozen")

    if inject_six_doctor_defects:
        dspec = fx["doctor_six_defects"]
        dnodes = dspec["defect_nodes"]
        # Defect 1 (hash_desync): save normally, then mutate file on disk behind SQLite's back
        n_desync = MemoryNode.model_validate(dnodes["hash_desync_node"])
        res_desync = store.save_node(n_desync)
        # Defect 4 (broken_local_reference): save node referencing non-existent docs/missing_contract.md
        store.save_node(MemoryNode.model_validate(dnodes["broken_ref_node"]))
        # Defect 5 (source_content_hash_drift): save node with original doc hash, then mutate doc on disk
        store.save_node(MemoryNode.model_validate(dnodes["hash_drift_node"]))
        (vault_root / dspec["drifted_doc_relpath"]).write_text(
            dspec["drifted_doc_mutated_content"], encoding="utf-8"
        )
        # Apply Defect 1 disk tamper after legitimate saves
        (vault_root / res_desync.relpath).write_text(
            (vault_root / res_desync.relpath).read_text(encoding="utf-8") + "\n<!-- disk tamper -->\n",
            encoding="utf-8",
        )
        # Defect 3 (strict_missing_provenance): drop unindexed strict factual node without provenance onto disk
        n_noprov = MemoryNode.model_validate(dnodes["strict_no_prov_node"])
        p_noprov = vault_root / "capsules" / "cap_ui_strict" / "factual" / f"{n_noprov.id}.md"
        p_noprov.parent.mkdir(parents=True, exist_ok=True)
        p_noprov.write_bytes(serialize_node_markdown(n_noprov))
        # Defect 2 (version_chain_anomaly): drop node with dangling supersedes pointer onto disk
        n_dang = MemoryNode.model_validate(dnodes["dangling_sup_node"])
        p_dang = vault_root / "capsules" / "cap_ui_balanced" / "factual" / f"{n_dang.id}.md"
        p_dang.parent.mkdir(parents=True, exist_ok=True)
        p_dang.write_bytes(serialize_node_markdown(n_dang))
        # Defect 6 (review_inbox_backlog): write a stale (>72h) review ticket into review_inbox/
        stale_item = ReviewItem(
            review_id=str(dspec["stale_inbox_review_id"]),
            node_id=proposal_node_ids["review_approve_strict"],
            existing_active_node_id=fx["node_roles"]["strict_nordic_default"],
            capsule_id="cap_ui_strict",
            scope=SpaceScope.ENTITY_SANDBOX.value,
            entity_ref="org:nordic",
            slot_key="delivery_terms",
            reason="Stale review backlog probe",
            created_at=str(dspec["stale_inbox_created_at"]),
            file_relpath=f"review_inbox/{dspec['stale_inbox_review_id']}.yaml",
        )
        kernel.review_inbox.write(stale_item)

    api_app = create_explorer_app(cfg, allowed_origins=["http://127.0.0.1:8765"])
    composite = _CompositeStaticAndApiApp(api_app, WEB_EXPLORER_DIR)
    client = TestClient(composite, base_url="http://127.0.0.1:8765")
    headers = {pid: {"Authorization": f"Bearer {tok}"} for pid, tok in _UI_TOKENS.items()}
    return _UiHarness(
        cfg=cfg,
        store=store,
        client=client,
        headers=headers,
        fx=fx,
        review_ids=review_ids,
        proposal_node_ids=proposal_node_ids,
    )


# ---------------------------------------------------------------------------
# 1. Static Assets, Zero External CDN, White-Box Shell & Anti-Bleed Check
# ---------------------------------------------------------------------------


def test_web_explorer_static_assets_zero_cdn_and_no_task53_54_bleed(tmp_path: Path) -> None:
    index_path = WEB_EXPLORER_DIR / "index.html"
    css_path = WEB_EXPLORER_DIR / "styles.css"
    js_path = WEB_EXPLORER_DIR / "inbox.js"

    for asset in (index_path, css_path, js_path):
        assert asset.is_file() and asset.stat().st_size > 200, f"Missing or empty UI asset: {asset.name}"

    # Verify fixture header matches v2.1.2 contract
    fx = json.loads(UI_FIXTURE_PATH.read_text(encoding="utf-8"))
    assert fx["dataset_version"] == "1.0.0"
    assert fx["schema_version"] == "2.1.2"
    assert fx["random_seed"] == 20261211

    html = index_path.read_text(encoding="utf-8")
    css = css_path.read_text(encoding="utf-8")
    js = js_path.read_text(encoding="utf-8")

    # Zero external CDN links across HTML/CSS/JS
    ext_url_re = re.compile(r"https?://(?!127\.0\.0\.1|localhost)", re.IGNORECASE)
    for label, text in (("index.html", html), ("styles.css", css), ("inbox.js", js)):
        assert not ext_url_re.search(text), f"External CDN/URL found in {label}"

    # Zero dangerous JS sinks & zero hardcoded default Bearer tokens
    assert "eval(" not in js
    assert "new Function" not in js
    assert "document.write" not in js
    assert ".innerHTML" not in js, "inbox.js must render strictly via textContent/DOM nodes, never innerHTML"
    assert "ui52_tok_" not in js and "Bearer tok_" not in js

    # Three-view shell hooks present, while Views 2 & 3 stay placeholders (zero Task 5.3/5.4 bleed!)
    for required_id in (
        'id="token-input"',
        'id="dashboard-metrics"',
        'id="capsule-grid"',
        'id="zone-breakdown"',
        'id="doctor-checks-grid"',
        'id="doctor-findings-list"',
        'id="doctor-restricted-banner"',
        'id="inbox-list"',
        'data-view="inbox"',
        'data-view="explorer"',
        'data-view="graph"',
    ):
        assert required_id in html, f"Missing required shell hook {required_id} in index.html"
    assert "/v1/explorer/decay/simulate" not in js
    assert "/v1/explorer/graph" not in js
    assert "/v1/explorer/rollback" not in js

    # Served cleanly alongside Explorer API via local composite ASGI app
    h = _build_ui_vault(tmp_path, "static_serve")
    assert h.client.get("/").status_code == 200
    assert h.client.get("/styles.css").status_code == 200
    assert h.client.get("/inbox.js").status_code == 200


# ---------------------------------------------------------------------------
# 2. Live Node.js Execution: 6 Doctor Defects, XSS Escaping & Scoped Caller UI
# ---------------------------------------------------------------------------


def test_inbox_js_renders_dashboard_6_doctor_defects_xss_escape_and_scoped_guard(tmp_path: Path) -> None:
    h = _build_ui_vault(tmp_path, "doctor_6_defects", inject_six_doctor_defects=True)

    # Fetch REAL responses from untouched Explorer API
    ov_owner = h.client.get("/v1/explorer/overview", headers=h.headers["ui_owner"])
    assert ov_owner.status_code == 200
    ov_owner_data = ov_owner.json()
    doc_owner = ov_owner_data["doctor"]
    assert doc_owner is not None and doc_owner["healthy"] is False

    detected_checks = {f["check"] for f in doc_owner["findings"]}
    expected_six = set(h.fx["doctor_six_defects"]["expected_check_codes"])
    assert expected_six.issubset(detected_checks), (
        f"Missing expected Doctor checks: {expected_six - detected_checks}; got {detected_checks}"
    )

    ov_scoped = h.client.get("/v1/explorer/overview", headers=h.headers["ui_scoped_pub"])
    assert ov_scoped.status_code == 200
    ov_scoped_data = ov_scoped.json()
    assert ov_scoped_data["doctor"] is None
    assert ov_scoped_data["doctor_access"] == "forbidden_scoped_caller"

    inb_owner = h.client.get("/v1/explorer/inbox", headers=h.headers["ui_owner"])
    assert inb_owner.status_code == 200
    inb_owner_data = inb_owner.json()
    assert inb_owner_data["total"] >= 3

    # Execute web_explorer/inbox.js LIVE in Node.js with a strict textContent-only DOM harness!
    js_driver = r"""
const assert = require("assert");
const inboxMod = require(process.argv[1]);
const payload = JSON.parse(process.argv[2]);

function makeFakeElement(tag) {
  const el = {
    tagName: String(tag).toUpperCase(),
    attributes: {},
    className: "",
    children: [],
    dataset: {},
    value: "",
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

const byId = {};
const ids = [
  "dashboard-metrics", "capsule-grid", "zone-breakdown",
  "doctor-summary", "doctor-checks-grid", "doctor-findings-list",
  "doctor-restricted-banner", "inbox-count", "inbox-list", "caller-badge",
];
for (const id of ids) byId[id] = makeFakeElement("div");

const fakeDoc = {
  createElement: (tag) => makeFakeElement(tag),
  getElementById: (id) => byId[id] || null,
};

// 1. Render owner Dashboard + 6-defect Doctor + XSS Inbox
inboxMod.renderDashboard(fakeDoc, payload.ov_owner);
assert(byId["dashboard-metrics"].textContent.includes(String(payload.ov_owner.counts.total_visible_nodes)));
assert(byId["capsule-grid"].textContent.includes("cap_ui_strict"));
assert(byId["capsule-grid"].textContent.includes("cap_ui_balanced"));

inboxMod.renderDoctor(fakeDoc, payload.ov_owner.doctor, payload.ov_owner.doctor_access);
assert.strictEqual(byId["doctor-restricted-banner"].hidden, true);
const checksText = byId["doctor-checks-grid"].textContent;
const findingsText = byId["doctor-findings-list"].textContent;
for (const code of payload.expected_six) {
  assert(findingsText.includes(code), "Doctor findings UI missing check code: " + code);
}
assert(checksText.includes("6") || byId["doctor-checks-grid"].children.length >= 6);

inboxMod.renderInbox(fakeDoc, payload.inb_owner, () => {});
const inboxText = byId["inbox-list"].textContent;
assert(inboxText.includes("Nordic"));
// Untrusted XSS string preserved literally as inert textContent (zero innerHTML threw!)
assert(inboxText.includes("<img src=x onerror=alert(2)>"));
assert(inboxText.includes("<script>alert(1)</script>"));
// Secret & frozen sentinels NEVER present
assert(!inboxText.includes("UI_VAULT_SECRET_NEVER_EXPOSE_778899"));
assert(!inboxText.includes("FROZEN_UI_SENTINEL_2025"));

// 2. Render scoped caller Doctor restricted state gracefully (no crash!)
inboxMod.renderDoctor(fakeDoc, payload.ov_scoped.doctor, payload.ov_scoped.doctor_access);
assert.strictEqual(byId["doctor-restricted-banner"].hidden, false);
assert(byId["doctor-restricted-banner"].textContent.length > 5);

// 3. Payload builder strictly excludes ALL FORBIDDEN_PRIVILEGE_FIELDS
const pApprove = inboxMod.buildAdjudicatePayload({ decision: "approve_override", reason: "verified" });
const pConvert = inboxMod.buildAdjudicatePayload({ decision: "convert_to_override", contextId: "ctx:hotfix_2026_12", reason: "one-off" });
const pReject = inboxMod.buildAdjudicatePayload({ decision: "reject", reason: "noise" });
for (const body of [pApprove, pConvert, pReject]) {
  for (const fk of payload.forbidden_fields) {
    assert(!(fk in body), "Forbidden privilege field leaked in adjudicate payload: " + fk);
  }
}
assert.throws(() => inboxMod.assertNoForbiddenFields({ decision: "reject", actor: "forged" }));
assert.throws(() => inboxMod.assertNoForbiddenFields({ nested: { allow_frozen_read: true } }));

// 4. Token session & apiRequest hygiene: memory-only, header-only, zero token echo on 403
const store = inboxMod.createTokenSession();
assert.strictEqual(store.get(), "");
store.set("tok_mem_only_123");
assert.strictEqual(store.get(), "tok_mem_only_123");
const url = inboxMod.buildApiUrl("http://127.0.0.1:8765", "/v1/explorer/overview");
assert(!url.includes("tok_mem_only_123"));
assert.throws(() => inboxMod.normalizeLoopbackBase("https://evil.example.com"));

(async () => {
  let seenUrl = "";
  let seenAuth = "";
  const mockFetchOk = async (u, init) => {
    seenUrl = u;
    seenAuth = init.headers.Authorization;
    return { ok: true, status: 200, json: async () => ({ ok: true }) };
  };
  await inboxMod.apiRequest(mockFetchOk, "http://127.0.0.1:8765", store.get(), "POST", "/v1/explorer/inbox/r1/adjudicate", pApprove);
  assert.strictEqual(seenAuth, "Bearer tok_mem_only_123");
  assert(!seenUrl.includes("tok_mem_only_123"));

  const mockFetch403 = async () => ({ ok: false, status: 403, json: async () => ({ error: "forbidden" }) });
  let errMsg = "";
  try {
    await inboxMod.apiRequest(mockFetch403, "http://127.0.0.1:8765", store.get(), "GET", "/v1/explorer/doctor");
  } catch (e) {
    errMsg = e.message;
  }
  assert(errMsg.includes("403") && !errMsg.includes("tok_mem_only_123"));
  store.clear();
  assert.strictEqual(store.get(), "");
  console.log("NODE_INBOX_JS_ALL_ASSERTIONS_PASSED");
})().catch((err) => { console.error(err); process.exit(1); });
"""
    proc = subprocess.run(
        [
            "node",
            "-e",
            js_driver,
            str(WEB_EXPLORER_DIR / "inbox.js"),
            json.dumps(
                {
                    "ov_owner": ov_owner_data,
                    "ov_scoped": ov_scoped_data,
                    "inb_owner": inb_owner_data,
                    "expected_six": sorted(expected_six),
                    "forbidden_fields": sorted(FORBIDDEN_PRIVILEGE_FIELDS),
                },
                ensure_ascii=False,
            ),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"Node.js inbox.js test failed:\nSTDOUT:{proc.stdout}\nSTDERR:{proc.stderr}"
    assert "NODE_INBOX_JS_ALL_ASSERTIONS_PASSED" in proc.stdout


# ---------------------------------------------------------------------------
# 3. E2E Adjudication Flow: Approve / Convert-to-Override / Reject -> Disk + SQLite
# ---------------------------------------------------------------------------


def test_inbox_ui_e2e_adjudicate_approve_convert_override_and_reject_persists_to_disk(
    tmp_path: Path,
) -> None:
    h = _build_ui_vault(tmp_path, "inbox_e2e_adjudicate", inject_six_doctor_defects=False)

    # Initial inbox has all 3 pending proposals
    inb0 = h.client.get("/v1/explorer/inbox", headers=h.headers["ui_owner"]).json()
    assert inb0["total"] == 3

    # Read-only & non-human callers blocked (403) with zero disk state_events writes
    for bad_pid in ("ui_ro_all", "ui_scoped_pub"):
        r_forb = h.client.post(
            f"/v1/explorer/inbox/{h.review_ids['review_approve_strict']}/adjudicate",
            json={"decision": "approve_override"},
            headers=h.headers[bad_pid],
        )
        assert r_forb.status_code == 403
    assert not h.cfg.state_events_path.exists() or h.cfg.state_events_path.read_text(encoding="utf-8").strip() == ""

    # 1. APPROVE_OVERRIDE on strict capsule entity_default (DDP -> CIF)
    r_app = h.client.post(
        f"/v1/explorer/inbox/{h.review_ids['review_approve_strict']}/adjudicate",
        json={"decision": "approve_override", "reason": "Owner verified CIF amendment"},
        headers=h.headers["ui_owner"],
    )
    assert r_app.status_code == 200
    d_app = r_app.json()
    assert d_app["activated_node_id"] == h.proposal_node_ids["review_approve_strict"]
    assert d_app["superseded_node_id"] == h.fx["node_roles"]["strict_nordic_default"]

    rec_new = h.store.get_node_record(d_app["activated_node_id"])
    rec_old = h.store.get_node_record(d_app["superseded_node_id"])
    assert rec_new is not None and rec_new["effective_status"] == "active" and rec_new["trust_tier"] == "verified"
    assert rec_old is not None and rec_old["effective_status"] == "superseded"

    # 2. CONVERT_TO_OVERRIDE on balanced capsule (default preserved untouched; isolated context_override created)
    r_conv = h.client.post(
        f"/v1/explorer/inbox/{h.review_ids['review_convert_override']}/adjudicate",
        json={
            "decision": "convert_to_override",
            "context_id": "ctx:hotfix_2026_12",
            "reason": "One-off hotfix window",
        },
        headers=h.headers["ui_owner"],
    )
    assert r_conv.status_code == 200
    d_conv = r_conv.json()
    assert d_conv["override_node_id"] is not None
    assert d_conv["rejected_node_id"] == h.proposal_node_ids["review_convert_override"]

    rec_def = h.store.get_node_record(h.fx["node_roles"]["bal_atlas_default"])
    rec_ovr = h.store.get_node_record(d_conv["override_node_id"])
    rec_cand_conv = h.store.get_node_record(d_conv["rejected_node_id"])
    assert rec_def is not None and rec_def["effective_status"] == "active"
    assert rec_ovr is not None and rec_ovr["binding_scope"] == "context_override" and rec_ovr["context_id"] == "ctx:hotfix_2026_12"
    assert rec_cand_conv is not None and rec_cand_conv["effective_status"] == "rejected" and rec_cand_conv["ever_activated"] == 0

    # 3. REJECT on Core Self candidate (ever_activated stays 0)
    r_rej = h.client.post(
        f"/v1/explorer/inbox/{h.review_ids['review_reject_core_self']}/adjudicate",
        json={"decision": "reject", "reason": "False AI inference"},
        headers=h.headers["ui_owner"],
    )
    assert r_rej.status_code == 200
    d_rej = r_rej.json()
    rec_rej = h.store.get_node_record(d_rej["rejected_node_id"])
    assert rec_rej is not None and rec_rej["effective_status"] == "rejected" and rec_rej["ever_activated"] == 0

    # Verify authoritative audit/state_events.jsonl recorded all 3 state transitions accurately
    ev_lines = [
        StateEvent.model_validate_json(line)
        for line in h.cfg.state_events_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    assert len(ev_lines) == 3
    assert [e.event_type for e in ev_lines] == [
        StateEventType.APPROVE,
        StateEventType.REJECT,
        StateEventType.REJECT,
    ]
    assert all(e.actor == "ui_owner" for e in ev_lines)

    # Inbox refreshed to 0 pending, vault_secret stub preserved, and Memory Doctor reports healthy=True!
    inb_after = h.client.get("/v1/explorer/inbox", headers=h.headers["ui_owner"]).json()
    assert inb_after["total"] == 0 and inb_after["items"] == []

    ov_after = h.client.get("/v1/explorer/overview", headers=h.headers["ui_owner"]).json()
    assert ov_after["counts"]["pending_reviews_count"] == 0
    assert ov_after["counts"]["locked_secret_stubs_count"] == 1
    assert ov_after["doctor"]["healthy"] is True
    assert ov_after["doctor"]["error_count"] == 0
