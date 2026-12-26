/**
 * Synapse-Core v2.1.2 — Web Explorer View 3: Local 1-2 Hop Strong-Edge Ego-Graph
 * and 100% Read-Only +N Days ACT-R Forgetting Simulator (Luminous Workbench Edition).
 *
 * Security invariants:
 * - Zero external CDN/chart libraries; pure local SVG via createElementNS and textContent.
 * - Bearer Token stays strictly in memory closure and is sent only via Authorization header.
 * - Client guards strictly enforce hops in {1, 2}, finite offset days in [0, 36500],
 *   loopback-only origins, and zero FORBIDDEN_PRIVILEGE_FIELDS.
 * - Read-only simulation never mutates disk files or derived SQLite state.
 */

(function initSynapseGraph(globalScope) {
  "use strict";

  const SVG_NS = "http://www.w3.org/2000/svg";
  const MAX_SIMULATED_OFFSET_DAYS = 36500;
  const shared = (globalScope && globalScope.SynapseInboxUI) || null;

  const FORBIDDEN_PRIVILEGE_FIELDS = (shared && shared.FORBIDDEN_PRIVILEGE_FIELDS) || Object.freeze([
    "caller",
    "verified_caller",
    "caller_profile",
    "caller_context",
    "caller_token",
    "profile",
    "profile_id",
    "allowed_capsules",
    "max_privacy_level",
    "allow_write",
    "allow_frozen_read",
    "allow_secret_unlock",
    "is_human",
    "human_confirmed",
    "actor",
    "crypto_session",
  ]);
  const FORBIDDEN_SET = new Set(FORBIDDEN_PRIVILEGE_FIELDS);

  const ZONE_LABELS = (shared && shared.ZONE_LABELS) || Object.freeze({
    working: "Working 短期草稿",
    episodic: "Episodic 经历流水",
    factual: "Factual 客观事实",
    preference: "Preference 长期偏好",
    summary: "Summary 阶段摘要",
    procedural: "Procedural 执行 SOP",
  });

  const EDGE_CLASS_MAP = Object.freeze({
    BELONGS_TO: "edge-belongs",
    DERIVED_FROM: "edge-derived",
    CAUSED_BY: "edge-caused",
    SUPERSEDED_BY: "edge-superseded",
  });

  function createEl(doc, tag, className, text) {
    const node = doc.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function createSvgEl(doc, tag, attrs, text) {
    const el = doc.createElementNS(SVG_NS, tag);
    if (attrs && typeof attrs === "object") {
      for (const [k, v] of Object.entries(attrs)) {
        el.setAttribute(k, String(v));
      }
    }
    if (text !== undefined && text !== null) el.textContent = String(text);
    return el;
  }

  function createTokenSession() {
    if (shared && typeof shared.createTokenSession === "function") {
      return shared.createTokenSession();
    }
    let memToken = "";
    return {
      get() {
        return memToken;
      },
      set(raw) {
        memToken = typeof raw === "string" ? raw.trim() : "";
      },
      clear() {
        memToken = "";
      },
    };
  }

  function normalizeLoopbackBase(rawBase) {
    if (shared && typeof shared.normalizeLoopbackBase === "function") {
      return shared.normalizeLoopbackBase(rawBase);
    }
    const fallback = "http://127.0.0.1:8765";
    const trimmed = typeof rawBase === "string" ? rawBase.trim().replace(/\/+$/, "") : "";
    if (!trimmed) return fallback;
    if (!/^https?:\/\/(127\.0\.0\.1|localhost)(:\d{1,5})?$/i.test(trimmed)) {
      throw new Error("仅允许连接本机回环地址（127.0.0.1 / localhost）。");
    }
    return trimmed;
  }

  function buildApiUrl(baseUrl, path) {
    if (shared && typeof shared.buildApiUrl === "function") {
      return shared.buildApiUrl(baseUrl, path);
    }
    const safeBase = normalizeLoopbackBase(baseUrl);
    const cleanPath = String(path || "").startsWith("/") ? String(path) : "/" + String(path || "");
    return safeBase + cleanPath;
  }

  function assertNoForbiddenFields(obj) {
    if (shared && typeof shared.assertNoForbiddenFields === "function") {
      return shared.assertNoForbiddenFields(obj);
    }
    if (Array.isArray(obj)) {
      for (const item of obj) assertNoForbiddenFields(item);
      return;
    }
    if (obj && typeof obj === "object") {
      for (const key of Object.keys(obj)) {
        if (FORBIDDEN_SET.has(String(key).trim().toLowerCase())) {
          throw new Error("Blocked forbidden privilege field in API request: " + key);
        }
        assertNoForbiddenFields(obj[key]);
      }
    }
  }

  async function apiRequest(fetchImpl, baseUrl, token, method, path, bodyObj) {
    if (shared && typeof shared.apiRequest === "function") {
      return shared.apiRequest(fetchImpl, baseUrl, token, method, path, bodyObj);
    }
    if (!token) throw new Error("请先输入本地会话 Bearer Token。");
    const url = buildApiUrl(baseUrl, path);
    const headers = { Authorization: "Bearer " + token };
    const init = { method, headers };
    if (bodyObj !== undefined) {
      assertNoForbiddenFields(bodyObj);
      headers["Content-Type"] = "application/json";
      init.body = JSON.stringify(bodyObj);
    }
    const resp = await fetchImpl(url, init);
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      const code = data && data.error ? String(data.error) : "http_" + resp.status;
      throw new Error("请求被拒绝（HTTP " + resp.status + " · " + code + "）");
    }
    return data;
  }

  function buildGraphQuery(opts) {
    const o = opts || {};
    const centerNodeId = typeof o.centerNodeId === "string" ? o.centerNodeId.trim() : "";
    const capsuleId = typeof o.capsuleId === "string" ? o.capsuleId.trim() : "";
    const entityRef = typeof o.entityRef === "string" ? o.entityRef.trim() : "";
    const hops = o.hops === undefined ? 2 : Number(o.hops);
    const maxNodes = o.maxNodes === undefined ? 60 : Number(o.maxNodes);

    if (!Number.isInteger(hops) || (hops !== 1 && hops !== 2)) {
      throw new Error("局部星图跳数 hops 必须严格为 1 或 2。");
    }
    if (!Number.isInteger(maxNodes) || maxNodes < 1 || maxNodes > 200) {
      throw new Error("局部星图 max_nodes 必须在 1..200 之间。");
    }

    const params = new URLSearchParams();
    if (centerNodeId) {
      params.set("center_node_id", centerNodeId);
    } else if (capsuleId && entityRef) {
      params.set("capsule_id", capsuleId);
      params.set("entity_ref", entityRef);
    } else {
      throw new Error("请提供 center_node_id，或同时填写 capsule_id 与 entity_ref。");
    }

    params.set("hops", String(hops));
    params.set("max_nodes", String(maxNodes));
    if (o.includeFrozen === true) params.set("include_frozen", "true");
    if (o.crossCapsuleAuthorized === true) params.set("cross_capsule_authorized", "true");

    for (const k of params.keys()) {
      if (FORBIDDEN_SET.has(k.toLowerCase())) {
        throw new Error("Blocked forbidden query field: " + k);
      }
    }
    return "/v1/explorer/graph?" + params.toString();
  }

  function buildDecayPayload(opts) {
    const o = opts || {};
    const rawDays = o.simulatedOffsetDays === undefined ? 0 : o.simulatedOffsetDays;
    if (typeof rawDays === "boolean" || typeof rawDays !== "number" || !Number.isFinite(rawDays)) {
      throw new Error("模拟偏移天数 simulated_offset_days 必须为有限非负数字。");
    }
    if (rawDays < 0 || rawDays > MAX_SIMULATED_OFFSET_DAYS) {
      throw new Error("模拟偏移天数必须在 0.." + MAX_SIMULATED_OFFSET_DAYS + " 之间。");
    }

    const payload = { simulated_offset_days: rawDays };
    if (Array.isArray(o.capsuleIds) && o.capsuleIds.length > 0) {
      payload.capsule_ids = o.capsuleIds.map((c) => String(c).trim()).filter(Boolean);
    }
    if (Array.isArray(o.nodeIds) && o.nodeIds.length > 0) {
      payload.node_ids = o.nodeIds.map((n) => String(n).trim()).filter(Boolean);
    }
    if (typeof o.entityRef === "string" && o.entityRef.trim()) {
      payload.entity_ref = o.entityRef.trim();
    }
    if (o.includeFrozen === true) payload.include_frozen = true;
    if (o.limit !== undefined) {
      const lim = Number(o.limit);
      if (!Number.isInteger(lim) || lim < 1 || lim > 500) {
        throw new Error("模拟 limit 必须在 1..500 之间。");
      }
      payload.limit = lim;
    }
    if (typeof o.now === "string" && o.now.trim()) {
      payload.now = o.now.trim();
    }
    assertNoForbiddenFields(payload);
    return payload;
  }

  function computeEgoLayout(nodes, width, height) {
    const w = width || 800;
    const h = height || 580;
    const cx = w / 2;
    const cy = h / 2;
    const buckets = { 0: [], 1: [], 2: [] };
    for (const n of Array.isArray(nodes) ? nodes : []) {
      const hop = n && (n.hop === 0 || n.hop === 1 || n.hop === 2) ? n.hop : 2;
      buckets[hop].push(n);
    }

    const pos = {};
    const placeRing = (list, radius, startAngle) => {
      if (list.length === 0) return;
      if (radius === 0 && list.length === 1) {
        pos[list[0].id] = { x: cx, y: cy };
        return;
      }
      const effR = radius === 0 ? 48 : radius;
      list.forEach((n, idx) => {
        const angle = startAngle + (2 * Math.PI * idx) / list.length;
        pos[n.id] = {
          x: Math.round(cx + effR * Math.cos(angle)),
          y: Math.round(cy + effR * Math.sin(angle)),
        };
      });
    };

    placeRing(buckets[0], 0, -Math.PI / 2);
    placeRing(buckets[1], 148, -Math.PI / 2);
    placeRing(buckets[2], 242, -Math.PI / 3);
    return { width: w, height: h, cx, cy, positions: pos };
  }

  function shortLabel(text, maxLen) {
    const s = String(text || "");
    return s.length > maxLen ? s.slice(0, maxLen - 1) + "…" : s;
  }

  function renderNodeDetail(doc, node, decayEntry, onSelectCenter) {
    const box = doc.getElementById("graph-node-detail");
    if (!box) return;
    if (!node) {
      box.replaceChildren(createEl(doc, "div", "mini-card-meta", "点击左侧星图节点以查看白盒元数据。"));
      return;
    }

    const parts = [];
    parts.push(createEl(doc, "div", "archive-card-title", node.title || node.id));
    const badges = createEl(doc, "div", "badge-row");
    badges.appendChild(createEl(doc, "span", "badge badge-accent", "Hop " + String(node.hop)));
    badges.appendChild(
      createEl(
        doc,
        "span",
        node.immune ? "badge badge-ok" : "badge badge-neutral",
        node.immune ? "免疫恒亮 [IMMUNE]" : "可衰减"
      )
    );
    for (const b of Array.isArray(node.badges) ? node.badges : []) {
      if (String(b) === "[IMMUNE]") continue;
      badges.appendChild(createEl(doc, "span", "badge badge-neutral", String(b)));
    }
    parts.push(badges);

    const zLabel = ZONE_LABELS[node.zone] || String(node.zone || "-");
    parts.push(
      createEl(
        doc,
        "div",
        "archive-card-meta",
        "ID=" + String(node.id)
          + " · 舱=" + String(node.capsule_id)
          + " · 区=" + zLabel
          + " · 状态=" + String(node.effective_status)
          + " · 隐私=" + String(node.privacy_level)
          + " · LTP=" + String(node.ltp_count || 0)
      )
    );
    if (node.entity_ref || node.slot_key) {
      parts.push(
        createEl(
          doc,
          "div",
          "archive-card-meta",
          (node.entity_ref ? "实体=" + String(node.entity_ref) : "")
            + (node.slot_key ? " · 槽位=" + String(node.slot_key) : "")
        )
      );
    }
    if (decayEntry) {
      const op = decayEntry.immune ? 1.0 : Number(decayEntry.visual_opacity);
      parts.push(
        createEl(
          doc,
          "div",
          "provenance-box",
          "当前模拟亮度 opacity=" + op.toFixed(4)
            + " · retention=" + Number(decayEntry.retention).toFixed(4)
            + " · delta_days=" + Number(decayEntry.delta_days).toFixed(2)
            + " · r_min=" + String(decayEntry.r_min)
        )
      );
    }
    if (typeof onSelectCenter === "function") {
      const btn = createEl(doc, "button", "btn btn-secondary", "以此节点为中心重绘");
      btn.setAttribute("type", "button");
      btn.addEventListener("click", () => onSelectCenter(node.id));
      parts.push(btn);
    }
    box.replaceChildren(...parts);
  }

  function renderEdgeLedger(doc, edges, nodeById) {
    const el = doc.getElementById("graph-edges-list");
    if (!el) return;
    const list = Array.isArray(edges) ? edges : [];
    if (list.length === 0) {
      el.replaceChildren(createEl(doc, "div", "mini-card-meta", "当前半径内无可见强边关系。"));
      return;
    }
    const rows = list.map((e) => {
      const row = createEl(doc, "div", "edge-row");
      const srcTitle = (nodeById[e.source_id] && nodeById[e.source_id].title) || e.source_id;
      const tgtTitle = (nodeById[e.target_id] && nodeById[e.target_id].title) || e.target_id;
      row.appendChild(
        createEl(
          doc,
          "div",
          "",
          String(e.edge_type) + " (w=" + Number(e.weight || 0).toFixed(2) + (e.derived ? " · derived" : "") + ")"
        )
      );
      row.appendChild(createEl(doc, "div", "section-hint", shortLabel(srcTitle, 24) + " → " + shortLabel(tgtTitle, 24)));
      return row;
    });
    el.replaceChildren(...rows);
  }

  function appendSvgOrbitalGuides(doc, svg, layout) {
    svg.appendChild(createSvgEl(doc, "line", { class: "ego-axis", x1: 24, y1: layout.cy, x2: layout.width - 24, y2: layout.cy }));
    svg.appendChild(createSvgEl(doc, "line", { class: "ego-axis", x1: layout.cx, y1: 24, x2: layout.cx, y2: layout.height - 24 }));
    svg.appendChild(createSvgEl(doc, "circle", { class: "ego-ring", cx: layout.cx, cy: layout.cy, r: 148 }));
    svg.appendChild(createSvgEl(doc, "circle", { class: "ego-ring", cx: layout.cx, cy: layout.cy, r: 242 }));
  }

  function buildSvgNodeGroup(doc, n, pt, op, isSelected, onPick) {
    const radius = n.hop === 0 ? 32 : n.hop === 1 ? 25 : 21;
    const grp = createSvgEl(doc, "g", {
      class: "ego-node",
      "data-node-id": n.id,
      "data-hop": n.hop,
      "data-immune": n.immune ? "true" : "false",
      "data-selected": isSelected ? "true" : "false",
      opacity: String(op),
    });
    grp.appendChild(createSvgEl(doc, "title", {}, String(n.title || n.id)));
    if (n.hop === 0 || n.immune) {
      grp.appendChild(
        createSvgEl(doc, "circle", {
          class: n.immune ? "ego-node-aura is-immune-aura" : "ego-node-aura",
          cx: pt.x,
          cy: pt.y,
          r: radius + 7,
        })
      );
    }
    grp.appendChild(createSvgEl(doc, "circle", { class: "ego-node-pulse", cx: pt.x, cy: pt.y, r: radius + 11 }));
    grp.appendChild(
      createSvgEl(doc, "circle", {
        class: "ego-node-circle hop-" + String(n.hop),
        cx: pt.x,
        cy: pt.y,
        r: radius,
      })
    );
    grp.appendChild(
      createSvgEl(
        doc,
        "text",
        { class: "ego-node-label", x: pt.x, y: pt.y + radius + 16 },
        (n.immune ? "[IMMUNE] " : "") + shortLabel(n.title || n.id, 18)
      )
    );
    grp.appendChild(createSvgEl(doc, "text", { class: "ego-node-sub", x: pt.x, y: pt.y + 4 }, "H" + String(n.hop)));
    grp.addEventListener("click", () => onPick(n, grp));
    return grp;
  }

  function renderEgoGraph(doc, graphData, opts) {
    const summaryEl = doc.getElementById("graph-summary");
    const svgBox = doc.getElementById("graph-svg-container");
    const nodes = Array.isArray(graphData && graphData.nodes) ? graphData.nodes : [];
    const edges = Array.isArray(graphData && graphData.edges) ? graphData.edges : [];
    const decayMap = (opts && opts.decayMap) || {};
    const lookupDecay = (opts && typeof opts.getDecayEntry === "function")
      ? opts.getDecayEntry
      : (id) => decayMap[id] || null;
    const onSelectCenter = opts && opts.onSelectCenter;
    const nodeById = {};
    for (const n of nodes) nodeById[n.id] = n;

    if (summaryEl) {
      const chips = [
        createEl(doc, "span", "badge badge-ok", "半径 " + String((graphData && graphData.hops) || 2) + " 跳"),
        createEl(doc, "span", "badge badge-neutral", String(nodes.length) + " 节点 · " + String(edges.length) + " 强边"),
      ];
      if (graphData && graphData.truncated) {
        chips.push(createEl(doc, "span", "badge badge-warn", "已触发 max_nodes 上限裁剪"));
      }
      summaryEl.replaceChildren(...chips);
    }

    renderEdgeLedger(doc, edges, nodeById);
    if (!svgBox) return;
    if (nodes.length === 0) {
      svgBox.replaceChildren(createEl(doc, "div", "mini-card-meta", "当前查询未命中可见节点。"));
      renderNodeDetail(doc, null, null, onSelectCenter);
      return;
    }

    const layout = computeEgoLayout(nodes, 800, 580);
    const svg = createSvgEl(doc, "svg", {
      class: "ego-svg",
      viewBox: "0 0 " + layout.width + " " + layout.height,
      role: "img",
      "aria-label": "局部 1-2 跳强边星图",
    });
    appendSvgOrbitalGuides(doc, svg, layout);

    for (const e of edges) {
      const p1 = layout.positions[e.source_id];
      const p2 = layout.positions[e.target_id];
      if (!p1 || !p2) continue;
      const edgeKind = EDGE_CLASS_MAP[String(e.edge_type)] || "";
      const edgeCls = edgeKind ? "ego-edge-line " + edgeKind : "ego-edge-line";
      svg.appendChild(createSvgEl(doc, "line", { class: edgeCls, x1: p1.x, y1: p1.y, x2: p2.x, y2: p2.y }));
      svg.appendChild(
        createSvgEl(
          doc,
          "text",
          { class: "ego-edge-label", x: Math.round((p1.x + p2.x) / 2), y: Math.round((p1.y + p2.y) / 2) - 5 },
          String(e.edge_type) + " " + Number(e.weight || 0).toFixed(2)
        )
      );
    }

    const firstCenter = nodes.find((n) => n.hop === 0) || nodes[0];
    const nodeGroups = [];
    const onPickNode = (picked, pickedGrp) => {
      for (const g of nodeGroups) g.setAttribute("data-selected", g === pickedGrp ? "true" : "false");
      renderNodeDetail(doc, picked, lookupDecay(picked.id), onSelectCenter);
    };
    for (const n of nodes) {
      const pt = layout.positions[n.id];
      if (!pt) continue;
      const dEntry = lookupDecay(n.id);
      const op = n.immune ? 1 : (dEntry ? Number(dEntry.visual_opacity) : 1);
      const grp = buildSvgNodeGroup(doc, n, pt, op, n.id === firstCenter.id, onPickNode);
      nodeGroups.push(grp);
      svg.appendChild(grp);
    }

    svgBox.replaceChildren(svg);
    renderNodeDetail(doc, firstCenter, lookupDecay(firstCenter.id), onSelectCenter);
  }

  function renderDecaySimulation(doc, simData) {
    const summaryEl = doc.getElementById("decay-summary");
    const listEl = doc.getElementById("decay-results-list");
    const nodes = Array.isArray(simData && simData.nodes) ? simData.nodes : [];
    const offsetDays = Number((simData && simData.simulated_offset_days) || 0);

    if (summaryEl) {
      summaryEl.replaceChildren(
        createEl(doc, "span", "badge badge-ok", simData && simData.read_only ? "100% 只读模拟" : "模拟态"),
        createEl(
          doc,
          "span",
          "section-hint",
          " · 偏移 +" + offsetDays + " 天"
            + " · 免疫恒亮 " + String((simData && simData.immune_count) || 0)
            + " · 已衰减 " + String((simData && simData.decayed_count) || 0)
            + " · 推演时间 " + String((simData && simData.effective_now_utc) || "-")
        )
      );
    }

    if (!listEl) return;
    if (nodes.length === 0) {
      listEl.replaceChildren(createEl(doc, "div", "mini-card-meta", "当前范围内无活跃可模拟节点。"));
      return;
    }

    const cards = nodes.map((n) => {
      const isImmune = Boolean(n.immune || n.locked_immune);
      const effOpacity = isImmune ? 1 : Number(n.visual_opacity);
      const retPct = Math.round(Number(n.retention) * 1000) / 10;
      const card = createEl(doc, "article", isImmune ? "decay-card is-immune" : "decay-card");
      card.setAttribute("data-decay-node-id", String(n.node_id));
      card.setAttribute("data-immune", isImmune ? "true" : "false");
      card.setAttribute("data-visual-opacity", String(effOpacity));
      if (card.style) card.style.opacity = String(effOpacity);

      const hdr = createEl(doc, "div", "archive-card-header");
      hdr.appendChild(createEl(doc, "div", "archive-card-title", n.title || n.node_id));
      hdr.appendChild(
        createEl(
          doc,
          "span",
          isImmune ? "badge badge-ok" : "badge badge-warn",
          isImmune ? "免疫锁 [IMMUNE] · 1.00" : "亮度 " + effOpacity.toFixed(4) + " (" + retPct + "%)"
        )
      );
      card.appendChild(hdr);

      const barTrack = createEl(doc, "div", "retention-bar-track");
      const barFill = createEl(doc, "div", "retention-bar-fill");
      if (barFill.style) barFill.style.width = String(Math.max(0, Math.min(100, retPct))) + "%";
      barTrack.appendChild(barFill);
      card.appendChild(barTrack);

      card.appendChild(
        createEl(
          doc,
          "div",
          "archive-card-meta",
          "舱=" + String(n.capsule_id)
            + " · 区=" + String(n.zone)
            + " · delta_days=" + Number(n.delta_days).toFixed(2)
            + " · ltp=" + String(n.ltp_count)
            + " · r_min=" + String(n.r_min)
            + " · d=" + String(n.d_decay)
        )
      );
      return card;
    });

    listEl.replaceChildren(...cards);
  }

  function applyDecayToGraphSvg(doc, simData) {
    const svgBox = doc.getElementById("graph-svg-container");
    if (!svgBox || typeof svgBox.querySelectorAll !== "function") return 0;
    const byId = {};
    for (const n of Array.isArray(simData && simData.nodes) ? simData.nodes : []) {
      byId[n.node_id] = n;
    }
    const groups = svgBox.querySelectorAll("[data-node-id]");
    let updated = 0;
    for (const g of groups) {
      const nid = g.getAttribute("data-node-id");
      const entry = byId[nid];
      if (!entry) continue;
      const isImmune = Boolean(entry.immune || entry.locked_immune || g.getAttribute("data-immune") === "true");
      g.setAttribute("opacity", isImmune ? "1" : String(entry.visual_opacity));
      updated += 1;
    }
    return updated;
  }

  function clearGraphViewDom(doc, setGraphNotice, setDecayNotice) {
    const svgBox = doc.getElementById("graph-svg-container");
    const detail = doc.getElementById("graph-node-detail");
    const edges = doc.getElementById("graph-edges-list");
    const summary = doc.getElementById("graph-summary");
    const decayList = doc.getElementById("decay-results-list");
    if (svgBox) svgBox.replaceChildren();
    if (edges) edges.replaceChildren();
    if (summary) summary.replaceChildren();
    if (decayList) decayList.replaceChildren();
    if (detail) detail.textContent = "尚未加载局部星图";
    setGraphNotice("");
    setDecayNotice("");
  }

  function bindGraphDomEvents(doc, ctx) {
    const authForm = doc.getElementById("auth-form");
    const tokenInput = doc.getElementById("token-input");
    const clearBtn = doc.getElementById("clear-token-btn");
    const gForm = doc.getElementById("graph-query-form");
    const gReset = doc.getElementById("graph-reset-btn");
    const dForm = doc.getElementById("decay-sim-form");
    const slider = doc.getElementById("decay-offset-slider");
    const numInput = doc.getElementById("decay-offset-input");

    if (authForm) {
      authForm.addEventListener("submit", (ev) => {
        ev.preventDefault();
        ctx.onAuthSubmit(tokenInput ? tokenInput.value : "");
      });
    }
    if (clearBtn) clearBtn.addEventListener("click", () => ctx.onClearSession());
    if (gForm) {
      gForm.addEventListener("submit", (ev) => {
        ev.preventDefault();
        ctx.onLoadGraph();
      });
    }
    if (gReset) {
      gReset.addEventListener("click", () => {
        if (gForm) gForm.reset();
        ctx.onResetGraph();
      });
    }
    if (dForm) {
      dForm.addEventListener("submit", (ev) => {
        ev.preventDefault();
        ctx.onRunDecay();
      });
    }
    if (slider && numInput) {
      slider.addEventListener("input", () => {
        numInput.value = slider.value;
      });
      slider.addEventListener("change", () => {
        numInput.value = slider.value;
        ctx.onRunDecay();
      });
      numInput.addEventListener("input", () => {
        const v = Number(numInput.value);
        if (Number.isFinite(v) && v >= 0 && v <= 365) slider.value = String(Math.round(v));
      });
    }
    const presetBtns = doc.querySelectorAll(".decay-preset-btn[data-days]");
    presetBtns.forEach((btn) => {
      btn.addEventListener("click", () => {
        const d = Number(btn.getAttribute("data-days") || 0);
        if (slider) slider.value = String(Math.min(365, d));
        if (numInput) numInput.value = String(d);
        ctx.onRunDecay();
      });
    });
    const tab = doc.querySelector('.nav-tab[data-view="graph"]');
    if (tab) tab.addEventListener("click", () => ctx.onTabActivated());
  }

  function wireBrowserGraph() {
    if (typeof document === "undefined" || typeof window === "undefined") return;
    const tokenSession = createTokenSession();
    const apiInput = document.getElementById("api-base-input");
    const gFeedback = document.getElementById("graph-feedback");
    const dFeedback = document.getElementById("decay-feedback");
    let latestDecayMap = {};

    const getBase = () => {
      if (apiInput && apiInput.value) return apiInput.value;
      return shared && typeof shared.resolveDefaultApiBase === "function"
        ? shared.resolveDefaultApiBase(window.location)
        : "http://127.0.0.1:8765";
    };
    const setNotice = (el, msg) => {
      if (!el) return;
      el.hidden = !msg;
      el.textContent = msg ? String(msg) : "";
    };
    const val = (id) => {
      const el = document.getElementById(id);
      return el && typeof el.value === "string" ? el.value.trim() : "";
    };
    const chk = (id) => Boolean((document.getElementById(id) || {}).checked);

    async function loadGraph(overrideCenterId) {
      const tok = tokenSession.get();
      if (!tok) {
        setNotice(gFeedback, "请先在顶部输入本地会话 Token 并连接。");
        return;
      }
      if (overrideCenterId) {
        const cIn = document.getElementById("graph-center-input");
        const capIn = document.getElementById("graph-capsule-input");
        const entIn = document.getElementById("graph-entity-input");
        if (cIn) cIn.value = overrideCenterId;
        if (capIn) capIn.value = "";
        if (entIn) entIn.value = "";
      }
      setNotice(gFeedback, "正在查询局部 1～2 跳强边星图...");
      try {
        const q = buildGraphQuery({
          centerNodeId: val("graph-center-input"),
          capsuleId: val("graph-capsule-input"),
          entityRef: val("graph-entity-input"),
          hops: Number(val("graph-hops-select") || "2"),
          maxNodes: Number(val("graph-max-nodes-input") || "60"),
          includeFrozen: chk("graph-frozen-check"),
          crossCapsuleAuthorized: chk("graph-cross-capsule-check"),
        });
        const gData = await apiRequest(window.fetch.bind(window), getBase(), tok, "GET", q);
        renderEgoGraph(document, gData, {
          getDecayEntry: (nid) => latestDecayMap[nid] || null,
          onSelectCenter: (nid) => loadGraph(nid),
        });
        setNotice(gFeedback, "");
      } catch (err) {
        setNotice(gFeedback, err instanceof Error ? err.message : "星图加载失败");
      }
    }

    async function runDecaySimulation() {
      const tok = tokenSession.get();
      if (!tok) {
        setNotice(dFeedback, "请先在顶部输入本地会话 Token 并连接。");
        return;
      }
      setNotice(dFeedback, "正在运行只读 ACT-R 衰减推演（零磁盘写入）...");
      try {
        const capVal = val("decay-capsule-input");
        const body = buildDecayPayload({
          simulatedOffsetDays: Number(val("decay-offset-input") || "0"),
          capsuleIds: capVal ? [capVal] : undefined,
          entityRef: val("decay-entity-input") || undefined,
          includeFrozen: chk("decay-frozen-check"),
          limit: 200,
        });
        const simData = await apiRequest(
          window.fetch.bind(window), getBase(), tok, "POST", "/v1/explorer/decay/simulate", body
        );
        latestDecayMap = {};
        for (const n of Array.isArray(simData.nodes) ? simData.nodes : []) {
          latestDecayMap[n.node_id] = n;
        }
        renderDecaySimulation(document, simData);
        if (chk("decay-sync-graph-check")) applyDecayToGraphSvg(document, simData);
        setNotice(dFeedback, "");
      } catch (err) {
        setNotice(dFeedback, err instanceof Error ? err.message : "衰减模拟失败");
      }
    }

    bindGraphDomEvents(document, {
      onAuthSubmit(rawToken) {
        tokenSession.set(rawToken);
        runDecaySimulation();
      },
      onClearSession() {
        tokenSession.clear();
        latestDecayMap = {};
        clearGraphViewDom(document, (m) => setNotice(gFeedback, m), (m) => setNotice(dFeedback, m));
      },
      onLoadGraph: () => loadGraph(),
      onResetGraph() {
        setNotice(gFeedback, "");
      },
      onRunDecay: runDecaySimulation,
      onTabActivated() {
        if (tokenSession.get()) runDecaySimulation();
      },
    });
  }

  const exportsObj = {
    FORBIDDEN_PRIVILEGE_FIELDS,
    MAX_SIMULATED_OFFSET_DAYS,
    SVG_NS,
    ZONE_LABELS,
    apiRequest,
    applyDecayToGraphSvg,
    assertNoForbiddenFields,
    buildApiUrl,
    buildDecayPayload,
    buildGraphQuery,
    computeEgoLayout,
    createTokenSession,
    normalizeLoopbackBase,
    renderDecaySimulation,
    renderEdgeLedger,
    renderEgoGraph,
    renderNodeDetail,
  };

  if (typeof module !== "undefined" && module.exports) {
    module.exports = exportsObj;
  } else {
    globalScope.SynapseGraphUI = exportsObj;
    if (typeof document !== "undefined") {
      if (document.readyState === "loading") {
        document.addEventListener("DOMContentLoaded", wireBrowserGraph);
      } else {
        wireBrowserGraph();
      }
    }
  }
})(typeof globalThis !== "undefined" ? globalThis : window);
