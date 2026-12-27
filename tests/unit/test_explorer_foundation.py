"""VESTIGE — entry point, component contract and local-only requests."""
from __future__ import annotations

import re
import subprocess
import xml.etree.ElementTree as ET
from html.parser import HTMLParser
from pathlib import Path

WEB = Path(__file__).resolve().parents[2] / "web_explorer"


class _Entry(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.ids = set()
        self.references = set()
        self.scripts = []
        self.styles = []
        self.images = []
        self.panels = set()
        self.views = set()

    def handle_starttag(self, tag, attrs):
        props = dict(attrs)
        if "id" in props:
            assert props["id"] not in self.ids
            self.ids.add(props["id"])
        for name in ("for", "list", "aria-labelledby", "aria-describedby", "aria-controls", "data-jump"):
            self.references.update(props.get(name, "").split())
        if "data-view" in props:
            self.views.add(props["data-view"])
        if "data-panel" in props:
            assert "hidden" in props
            self.panels.add(props["data-panel"])
        if tag == "script":
            assert "defer" in props
            self.scripts.append(props["src"])
        if tag == "link" and props["rel"] == "stylesheet":
            self.styles.append(props["href"])
        if tag == "link" and props["rel"] == "icon":
            self.images.append(props["href"])
        if tag == "img":
            self.images.append(props["src"])
            assert "alt" in props
        if props.get("id") == "token-input":
            assert props["type"] == "password" and props["autocomplete"] == "off"
            assert not props.get("name") and not props.get("value")
        assert not any(key.startswith("on") for key in props)


def test_navigation_and_all_new_local_assets():
    entry = _Entry()
    html = (WEB / "index.html").read_text(encoding="utf-8")
    entry.feed(html)
    assert entry.views == entry.panels == {"inbox", "explorer", "graph"}
    assert entry.references <= entry.ids
    assert entry.scripts == ["./inbox.js", "./explorer.js", "./graph.js", "./shell.js",
                             "./universe-space.js", "./universe-gl.js", "./universe-controls.js",
                             "./sky-effects.js", "./universe.js", "./chronology.js", "./catalogue.js", "./workspace.js"]
    assert entry.styles == ["./tokens.css", "./styles.css", "./shell.css", "./universe.css", "./catalogue.css",
                            "./chronology.css"]
    assert "script-src 'self'; style-src 'self'; connect-src 'self' http://127.0.0.1:* http://localhost:*;" in html
    assert entry.images == ["./vestige.svg"] * 5
    for ref in entry.styles + entry.scripts + sorted(set(entry.images)):
        asset = WEB / ref
        assert asset.is_file() and asset.resolve().parent == WEB
        source = asset.read_text(encoding="utf-8").replace('"http://www.w3.org/2000/svg"', '""')
        assert not re.search(r"https?://(?!127\.0\.0\.1|localhost)", source, re.I)
        for forbidden in ("innerHTML", "outerHTML", "insertAdjacentHTML", "eval(", "new Function",
                          "document.write", "localStorage", "sessionStorage", "indexedDB",
                          "document.cookie", "sendBeacon", "caches.open"):
            assert forbidden not in source
        if asset.suffix == ".js":
            subprocess.run(["node", "--check", str(asset)], check=True)


def test_connection_and_brand_are_self_contained():
    entry = _Entry()
    entry.feed((WEB / "index.html").read_text(encoding="utf-8"))
    assert {"connection", "application", "auth-form", "connection-state", "advanced-options",
            "connect-btn", "cancel-connect", "restore-address", "preferences", "theme-choice",
            "motion-toggle", "nav-toggle", "reduce-effects", "credential-note"} <= entry.ids
    logo = ET.parse(WEB / "vestige.svg").getroot()
    assert logo.attrib["viewBox"] == "0 0 64 64"
    for node in logo.iter():
        assert node.tag.split("}")[-1] in {"svg", "defs", "linearGradient", "stop", "path"}
        assert not any(attr.startswith("on") or "href" in attr for attr in node.attrib)
        for value in node.attrib.values():
            if "url(" in value:
                assert value == "url(#trail)"


def test_shared_browser_client_and_missing_statistics_fail_closed():
    source = """
const assert = require("node:assert/strict");
const ui = require("./inbox.js");
for (const api of [ui, require("./graph.js"), require("./explorer.js")]) {
  assert.equal(api.apiRequest, ui.apiRequest);
  for (const base of ["http://localhost:0", "http://127.0.0.1:65536", "http://localhost:5000/x",
                      "http://localhost.evil", "http://127.0.0.1@evil", "http://localhost?x"]) {
    assert.throws(() => api.normalizeLoopbackBase(base));
  }
  assert.equal(api.normalizeLoopbackBase("http://localhost:65535/"), "http://localhost:65535");
  assert.equal(api.normalizeLoopbackBase("http://127.0.0.1:1"), "http://127.0.0.1:1");
}
const counts = {total_visible_nodes:0, pending_reviews_count:0, immune_count:0, non_immune_count:0,
                locked_secret_stubs_count:0, by_zone:Object.fromEntries(Object.keys(ui.ZONE_LABELS).map(z=>[z,0]))};
const overview = {profile_id:"synthetic", capsules:[], counts};
ui.validateOverview(overview, {items:[]});
assert.throws(() => ui.validateOverview(overview, {}));
delete counts.by_zone.factual;
assert.throws(() => ui.validateOverview(overview, {items:[]}));
const signal = new AbortController().signal;
(async () => {
  const transport = async (url, init) => {
    assert.equal(init.cache, "no-store");
    assert.equal(init.redirect, "error");
    assert.equal(init.credentials, "omit");
    assert.equal(init.signal, signal);
    return {ok:false, status:401, json:async () => ({error:"must remain private"})};
  };
  await assert.rejects(ui.apiRequest(transport, "", "synthetic", "GET", "/", undefined, signal),
    e => e.status === 401 && !e.message.includes("private"));
})().catch(() => { process.exitCode = 1; });
"""
    subprocess.run(["node", "-e", source], cwd=WEB, check=True)


def test_workspace_destinations_search_and_dense_graph():
    source = """
const assert = require("node:assert/strict");
const {memoryLink} = require("./inbox.js");
const {matchesText} = require("./explorer.js");
const {computeEgoLayout} = require("./graph.js");
const doc = {createElement: () => ({setAttribute(k,v) { this[k] = v; }})};
const row = {id:"record", effective_status:"active", capsule_status:"active", title:"One", content:"Two",
             privacy_level:"public", locked:false};
assert(matchesText(row, "two"));
assert(!matchesText({...row, locked:true}, "two"));
assert(!matchesText({...row, privacy_level:"vault_secret"}, "one"));
for (const patch of [{locked:true},{capsule_status:"frozen"},{privacy_level:"vault_secret"},
                      {effective_status:"candidate"},{effective_status:"superseded"}]) {
  assert.equal(memoryLink(doc, {...row,...patch}),null);
}
for (const kind of ["sky","graph","explorer"]) {
  const link = memoryLink(doc,row,kind);
  assert.equal(link["data-memory-id"],row.id);
  assert.equal(link["data-destination"],kind);
}
for (const hop of [0,1,2,null]) {
  const nodes=Array.from({length:200},(_,i)=>({id:"n"+i,hop:hop??i%3}));
  const layout=computeEgoLayout(nodes);
  assert.deepEqual(layout,computeEgoLayout(nodes));
  const points=Object.values(layout.positions);
  assert.equal(points.length,200);
  for (const [i,p] of points.entries()) {
    assert(p.x>=42 && p.y>=42 && p.x<=layout.width-42 && p.y<=layout.height-42);
    for(const q of points.slice(0,i)) assert(Math.hypot(p.x-q.x,p.y-q.y)>78);
  }
}
"""
    subprocess.run(["node", "-e", source], cwd=WEB, check=True)
