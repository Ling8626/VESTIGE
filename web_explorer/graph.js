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
  const {
    FORBIDDEN_PRIVILEGE_FIELDS, ZONE_LABELS, createTokenSession, memoryLink,
    normalizeLoopbackBase, buildApiUrl, assertNoForbiddenFields, apiRequest,
  } = typeof module !== "undefined" && module.exports ? require("./inbox.js") : globalScope.SynapseInboxUI;
  const FORBIDDEN_SET = new Set(FORBIDDEN_PRIVILEGE_FIELDS);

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
    const buckets = { 0: [], 1: [], 2: [] };
    for (const n of Array.isArray(nodes) ? nodes : []) {
      const hop = n && (n.hop === 0 || n.hop === 1 || n.hop === 2) ? n.hop : 2;
      buckets[hop].push(n);
    }

    // Grow a hop into as many orbits as it needs. Keep the normal 3-node
    // layout, but avoid stacking hundreds of hit targets on a single ring.
    const rings = [];
    let outer = 0;
    for (const hop of [0, 1, 2]) {
      const bucket = buckets[hop];
      let radius = Math.max([bucket.length === 1 ? 0 : 60,148,242][hop], outer ? outer+94 : 0);
      for (let i = 0; i < bucket.length;) {
        const capacity = Math.max(1, Math.floor(2*Math.PI*radius / (hop === 0 ? 100 : 86)));
        rings.push({ radius, hop, items:bucket.slice(i,i+capacity) });
        outer = radius;
        radius += 94;
        i += capacity;
      }
    }
    const w = Math.max(width || 800, 2*outer+120);
    const h = Math.max(height || 580, 2*outer+96);
    const cx = w / 2, cy = h / 2;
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

    for (const ring of rings) placeRing(ring.items, ring.radius, ring.hop === 2 ? -Math.PI/14 : -Math.PI/2);
    return { width: w, height: h, cx, cy, positions: pos, radii:rings.map(r => r.radius).filter(Boolean) };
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
    const facts = createEl(doc, "dl", "node-facts archive-card-meta");
    for (const [name,value] of [
      ["节点 ID",node.id], ["胶囊",node.capsule_id], ["认知区",zLabel],
      ["状态",node.effective_status], ["隐私",node.privacy_level], ["LTP",node.ltp_count],
      ["实体",node.entity_ref], ["槽位",node.slot_key],
    ]) {
      if (value === null || value === undefined || value === "") continue;
      facts.appendChild(createEl(doc, "dt", "", name));
      facts.appendChild(createEl(doc, "dd", "", value));
    }
    parts.push(facts);
    if (decayEntry) {
      const op = decayEntry.immune ? 1.0 : Number(decayEntry.visual_opacity);
      parts.push(
        createEl(
          doc,
          "div",
          "provenance-box",
          "模拟亮度 " + op.toFixed(4)
            + " · 保留率 " + Number(decayEntry.retention).toFixed(4)
            + " · 间隔 " + Number(decayEntry.delta_days).toFixed(2)
            + " 天 · 保留率下限 " + String(decayEntry.r_min)
        )
      );
    }
    if (typeof onSelectCenter === "function") {
      const btn = createEl(doc, "button", "btn btn-secondary", "以此节点为中心重绘");
      btn.setAttribute("type", "button");
      btn.addEventListener("click", () => onSelectCenter(node.id));
      parts.push(btn);
    }
    const actions = createEl(doc, "div", "card-actions");
    for (const destination of ["explorer", "sky"]) {
      const link = memoryLink(doc, node, destination);
      if (link) actions.appendChild(link);
    }
    parts.push(actions);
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
      row.setAttribute("data-from", e.source_id);
      row.setAttribute("data-to", e.target_id);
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
      row.appendChild(createEl(doc, "div", "section-hint", srcTitle + " → " + tgtTitle));
      return row;
    });
    el.replaceChildren(...rows);
  }

  function appendSvgOrbitalGuides(doc, svg, layout) {
    svg.appendChild(createSvgEl(doc, "line", { class: "ego-axis", x1: 24, y1: layout.cy, x2: layout.width - 24, y2: layout.cy }));
    svg.appendChild(createSvgEl(doc, "line", { class: "ego-axis", x1: layout.cx, y1: 24, x2: layout.cx, y2: layout.height - 24 }));
    for (const r of layout.radii) {
      svg.appendChild(createSvgEl(doc, "circle", { class: "ego-ring", cx: layout.cx, cy: layout.cy, r }));
    }
  }

  function nodeRadius(node) {
    return node.hop === 0 ? 32 : node.hop === 1 ? 25 : 21;
  }

  // Text stays legible at low retention. The ledger keeps the full edge data
  // when a dense neighbourhood leaves no room for an inline label.
  function graphLabels(doc, layout, nodes) {
    const boxes = nodes.map((node) => {
      const { x, y } = layout.positions[node.id];
      const radius = nodeRadius(node) + 10;
      return { x, y, w: radius, h: radius };
    });
    const layer = createSvgEl(doc, "g", { "aria-hidden": "true" });

    function place(label, className, candidates) {
      const w = [...label].reduce((width, ch) => width + (ch.charCodeAt(0) > 127 ? 7.5 : 4.5), 4);
      for (const [x, y] of candidates) {
        if (x - w < 4 || x + w > layout.width - 4 || y < 13 || y > layout.height - 13) continue;
        if (boxes.some((b) => Math.abs(x - b.x) < w + b.w && Math.abs(y - b.y) < 11 + b.h)) continue;
        boxes.push({ x, y, w, h: 11 });
        const text = createSvgEl(doc, "text", { class: className, x, y: y + 4 }, label);
        layer.appendChild(text);
        return text;
      }
    }

    function edge(e, p1, p2) {
      const label = e.edge_type + " " + Number(e.weight).toFixed(2);
      const x = Math.round((p1.x + p2.x) / 2);
      const y = Math.round((p1.y + p2.y) / 2);
      place(label, "ego-edge-label", [[x, y - 12], [x, y + 12], [x + 84, y], [x - 84, y]]);
    }

    function node(n, pt, onPick) {
      layer.appendChild(createSvgEl(doc, "text", { class: "ego-node-sub", x: pt.x, y: pt.y + 4 }, "H" + n.hop));
      const label = (n.immune ? "[IMMUNE] " : "") + shortLabel(n.title || n.id, 18);
      const dy = nodeRadius(n) + 26;
      const text = place(label, "ego-node-label", [[pt.x, pt.y + dy], [pt.x, pt.y - dy],
        [pt.x - 131, pt.y], [pt.x + 131, pt.y]]);
      if (text) text.addEventListener("click", onPick);
    }
    function bounds() {
      const left = Math.min(...boxes.map((b) => b.x - b.w));
      const right = Math.max(...boxes.map((b) => b.x + b.w));
      const top = Math.min(...boxes.map((b) => b.y - b.h));
      const bottom = Math.max(...boxes.map((b) => b.y + b.h));
      const width = Math.max(430, right - left + 36);
      const height = Math.max(380, bottom - top + 36);
      return [(left + right - width) / 2, (top + bottom - height) / 2, width, height].join(" ");
    }
    return { layer, node, edge, bounds };
  }

  function buildSvgNodeGroup(doc, n, pt, op, isSelected, onPick) {
    const radius = nodeRadius(n);
    const grp = createSvgEl(doc, "g", {
      class: "ego-node",
      role: "button",
      tabindex: "0",
      "aria-label": String(n.title || n.id) + " · " + String(n.hop) + " 跳",
      "data-node-id": n.id,
      "data-hop": n.hop,
      "data-immune": n.immune ? "true" : "false",
      "data-selected": isSelected ? "true" : "false",
      "aria-pressed": String(isSelected),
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
    grp.addEventListener("click", () => onPick(n, grp));
    grp.addEventListener("keydown", (event) => {
      if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        onPick(n, grp);
      }
    });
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
      "data-bounds": "0 0 " + layout.width + " " + layout.height,
      role: "group",
      "aria-label": "局部 1-2 跳强边星图",
    });
    appendSvgOrbitalGuides(doc, svg, layout);
    const labels = graphLabels(doc, layout, nodes);

    for (const e of edges) {
      const p1 = layout.positions[e.source_id];
      const p2 = layout.positions[e.target_id];
      if (!p1 || !p2) continue;
      const edgeKind = EDGE_CLASS_MAP[String(e.edge_type)] || "";
      const edgeCls = edgeKind ? "ego-edge-line " + edgeKind : "ego-edge-line";
      const line = createSvgEl(doc, "line", { class: edgeCls, x1: p1.x, y1: p1.y, x2: p2.x, y2: p2.y });
      line.appendChild(createSvgEl(doc, "title", {}, e.edge_type + " · " + e.weight));
      svg.appendChild(line);
      labels.edge(e, p1, p2);
    }

    const firstCenter = nodes.find((n) => n.hop === 0) || nodes[0];
    const nodeGroups = [];
    const onPickNode = (picked, pickedGrp) => {
      for (const g of nodeGroups) {
        g.setAttribute("data-selected", String(g === pickedGrp));
        g.setAttribute("aria-pressed", String(g === pickedGrp));
      }
      if (opts?.onPick) opts.onPick(picked);
      renderNodeDetail(doc, picked, lookupDecay(picked.id), onSelectCenter);
    };
    for (const n of nodes) {
      const pt = layout.positions[n.id];
      if (!pt) continue;
      const dEntry = lookupDecay(n.id);
      const op = n.immune ? 1 : (dEntry ? Number(dEntry.visual_opacity) : 1);
      const grp = buildSvgNodeGroup(doc, n, pt, op, n.id === firstCenter.id, onPickNode);
      labels.node(n, pt, () => onPickNode(n, grp));
      nodeGroups.push(grp);
      svg.appendChild(grp);
    }

    svg.appendChild(labels.layer);
    svg.setAttribute("data-compact-bounds", labels.bounds());
    svgBox.replaceChildren(svg);
    if (opts?.onPick) opts.onPick(firstCenter);
    renderNodeDetail(doc, firstCenter, lookupDecay(firstCenter.id), onSelectCenter);
  }

  function renderDecaySimulation(doc, simData, allowLocate = false) {
    const summaryEl = doc.getElementById("decay-summary");
    const listEl = doc.getElementById("decay-results-list");
    const nodes = Array.isArray(simData && simData.nodes) ? simData.nodes : [];
    const offsetDays = Number((simData && simData.simulated_offset_days) || 0);

    if (summaryEl) {
      summaryEl.replaceChildren(
        createEl(doc, "span", "badge badge-ok", simData && simData.read_only ? "只读模拟" : "模拟态"),
        createEl(
          doc,
          "span",
          "section-hint",
          "偏移 +" + offsetDays + " 天"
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


      const hdr = createEl(doc, "div", "archive-card-header");
      hdr.appendChild(createEl(doc, "div", "archive-card-title", n.title || n.node_id));
      hdr.appendChild(
        createEl(
          doc,
          "span",
          isImmune ? "badge badge-ok" : "badge badge-warn",
          isImmune ? "免疫锁 [IMMUNE] · 1.00" : "保留率 " + retPct + "%"
        )
      );
      card.appendChild(hdr);

      const barTrack = createEl(doc, "div", "retention-bar-track");
      const barFill = createEl(doc, "div", "retention-bar-fill");
      if (barFill.style) {
        barFill.style.width = String(Math.max(0, Math.min(100, retPct))) + "%";
        barFill.style.opacity = String(effOpacity);
      }
      barTrack.appendChild(barFill);
      card.appendChild(barTrack);

      const details = createEl(doc, "details", "record-info");
      details.appendChild(createEl(doc, "summary", "", n.capsule_id + " · " + (ZONE_LABELS[n.zone] || n.zone)));
      details.appendChild(
        createEl(
          doc,
          "div",
          "archive-card-meta",
          "亮度 " + effOpacity.toFixed(4) + " · delta_days=" + Number(n.delta_days).toFixed(2)
            + " · ltp=" + String(n.ltp_count)
            + " · r_min=" + String(n.r_min)
            + " · d=" + String(n.d_decay)
        )
      );
      card.appendChild(details);
      if (allowLocate) {
        const link = memoryLink(doc, { id:n.node_id, effective_status:"active" });
        if (link) card.appendChild(link);
      }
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
    if (detail) detail.textContent = "查询后选择节点查看详情。";
    setGraphNotice("");
    setDecayNotice("");
  }

  function bindGraphDomEvents(doc, ctx) {
    const gForm = doc.getElementById("graph-query-form");
    const gReset = doc.getElementById("graph-reset-btn");
    const dForm = doc.getElementById("decay-sim-form");
    const slider = doc.getElementById("decay-offset-slider");
    const numInput = doc.getElementById("decay-offset-input");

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
  }

  function mount(request) {
    const byId = id => document.getElementById(id);
    const side = byId("graph-side"), picker = byId("graph-picker"), order = byId("decay-order");
    let zoom = 1, allowLocate = false;
    const gFeedback = document.getElementById("graph-feedback");
    const dFeedback = document.getElementById("decay-feedback");
    let latestDecayMap = {};
    let selected = null;
    let lastSimulation = null;
    let graphRevision = 0;
    let decayRevision = 0;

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

    const stage = document.getElementById("graph-svg-container");
    const incident = byId("incident-only");
    function filterEdges() {
      const rows = byId("graph-edges-list").querySelectorAll(".edge-row");
      let count = 0;
      for (const row of rows) {
        const linked = [row.dataset.from,row.dataset.to].includes(selected?.id);
        row.hidden = incident.checked && !linked;
        row.classList.toggle("linked", linked);
        if (!row.hidden) count++;
      }
      byId("graph-edges-list").classList.toggle("no-incident", !!rows.length && count === 0);
    }
    incident.addEventListener("change", filterEdges);
    function panel(open, focus = false) {
      side.hidden = !open;
      byId("toggle-graph-side").setAttribute("aria-expanded", String(open));
      if (open) {
        side.scrollTop = 0;
        if (focus) byId("node-heading").focus();
      } else if (focus) byId("toggle-graph-side").focus();
    }
    byId("toggle-graph-side").addEventListener("click", () => panel(side.hidden, true));
    byId("close-graph-side").addEventListener("click", () => panel(false, true));
    side.addEventListener("keydown", e => {
      if (e.key === "Escape" && !e.isComposing) panel(false, true);
    });
    function centerSelection() {
      const current = stage.querySelector('[data-selected="true"]');
      if (!current || zoom === 1) return;
      const point = current.getBoundingClientRect(), box = stage.getBoundingClientRect();
      stage.scrollBy(point.left-box.left+(point.width-stage.clientWidth)/2,
        point.top-box.top+(point.height-stage.clientHeight)/2);
    }
    function fitGraph() {
      const svg = stage.querySelector("svg");
      if (!svg) return;
      svg.setAttribute("viewBox", stage.clientWidth < 580 ? svg.dataset.compactBounds : svg.dataset.bounds);
      svg.style.width = (zoom * 100) + "%";
      svg.style.maxHeight = zoom > 1 ? "none" : "";
      byId("graph-fit").textContent = zoom === 1 ? "适应" : Math.round(zoom*100) + "%";
      byId("graph-fit").title = "恢复全图";
      byId("graph-smaller").disabled = zoom <= 1;
      byId("graph-larger").disabled = zoom >= 6;
      centerSelection();
    }
    new ResizeObserver(fitGraph).observe(stage);
    for (const [name, delta] of [["smaller",-.5],["larger",.5],["fit",0]]) {
      byId("graph-"+name).addEventListener("click", () => {
        zoom = delta ? Math.max(1, Math.min(6,zoom+delta)) : 1;
        fitGraph();
      });
    }
    picker.addEventListener("change", () => {
      for (const g of stage.querySelectorAll(".ego-node")) {
        if (g.dataset.nodeId === picker.value) {
          g.dispatchEvent(new MouseEvent("click"));
          centerSelection();
          break;
        }
      }
    });
    function emptyGraph() {
      selected = null;
      zoom = 1;
      panel(false);
      stage.replaceChildren();
      picker.replaceChildren();
      incident.checked = false;
      byId("graph-canvas-panel").hidden = true;
      byId("graph-node-detail").replaceChildren();
      byId("graph-edges-list").replaceChildren();
      byId("graph-edges-list").classList.remove("no-incident");
      byId("graph-summary").replaceChildren();
    }

    async function loadGraph(overrideCenterId) {
      const revision = ++graphRevision;
      if (overrideCenterId) {
        const cIn = document.getElementById("graph-center-input");
        const capIn = document.getElementById("graph-capsule-input");
        const entIn = document.getElementById("graph-entity-input");
        if (cIn) cIn.value = overrideCenterId;
        if (capIn) capIn.value = "";
        if (entIn) entIn.value = "";
      }
      emptyGraph();
      setNotice(gFeedback, "正在查询局部关系…");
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
        const gData = await request("GET", q);
        if (revision !== graphRevision) return;
        if (!Array.isArray(gData?.nodes) || !Array.isArray(gData.edges)) throw new Error("未取得有效的关系图数据。");
        if (!gData.nodes.length) {
          byId("graph-options").open = true;
          setNotice(gFeedback, "当前查询未命中可见节点，请调整条件。");
          return;
        }
        byId("graph-canvas-panel").hidden = false;
        for (const n of gData.nodes) picker.add(new Option("H" + n.hop + " · " + (n.title || n.id), n.id));
        renderEgoGraph(document, gData, {
          onPick: (node) => {
            selected = node;
            picker.value = node.id;
            panel(true);
            filterEdges();
          },
          getDecayEntry: (nid) => latestDecayMap[nid] || null,
          onSelectCenter: (nid) => loadGraph(nid),
        });
        fitGraph();
        const options = document.getElementById("graph-options");
        if (gData.nodes?.length) {
          if (options.contains(document.activeElement)) options.querySelector("summary").focus();
          options.open = false;
          if (window.matchMedia("(max-width: 820px)").matches) {
            document.getElementById("graph-heading").scrollIntoView();
          }
        }
        setNotice(gFeedback, "");
      } catch (err) {
        if (err.name === "AbortError") return;
        if (revision === graphRevision) {
          byId("graph-options").open = true;
          setNotice(gFeedback, err.message);
        }
      }
    }

    function syncBrightness() {
      const simulation = chk("decay-sync-graph-check") ? lastSimulation : null;
      latestDecayMap = {};
      for (const node of simulation?.nodes || []) latestDecayMap[node.node_id] = node;
      for (const group of stage.querySelectorAll("[data-node-id]")) {
        if (!latestDecayMap[group.dataset.nodeId]) group.setAttribute("opacity", "1");
      }
      if (simulation) applyDecayToGraphSvg(document, simulation);
      if (selected) renderNodeDetail(document, selected, latestDecayMap[selected.id], loadGraph);
    }
    document.getElementById("decay-sync-graph-check").addEventListener("change", syncBrightness);

    function drawSimulation() {
      if (!lastSimulation) return;
      const nodes = [...lastSimulation.nodes];
      const sign = order.value === "lowest" ? 1 : -1;
      if (order.value !== "natural") nodes.sort((a,b) => (a.retention - b.retention)*sign);
      byId("decay-tools").hidden = !nodes.length;
      byId("decay-range").textContent = "本次返回 " + nodes.length + " 条" +
        (nodes.length === 200 ? " · 已达上限，可缩小范围" : "");
      renderDecaySimulation(document, { ...lastSimulation, nodes }, allowLocate);
    }
    order.addEventListener("change", drawSimulation);

    async function runDecaySimulation() {
      const revision = ++decayRevision;
      setNotice(dFeedback, "正在运行只读衰减模拟…");
      try {
        const capVal = val("decay-capsule-input");
        const body = buildDecayPayload({
          simulatedOffsetDays: Number(val("decay-offset-input") || "0"),
          capsuleIds: capVal ? [capVal] : undefined,
          entityRef: val("decay-entity-input") || undefined,
          includeFrozen: chk("decay-frozen-check"),
          limit: 200,
        });
        const simData = await request("POST", "/v1/explorer/decay/simulate", body);
        if (revision !== decayRevision) return;
        if (simData?.read_only !== true || !Array.isArray(simData.nodes) ||
            simData.nodes.some(n => !Number.isFinite(n.retention) || !Number.isFinite(n.visual_opacity))) {
          throw new Error("未取得有效的只读模拟结果。");
        }
        allowLocate = !body.include_frozen;
        lastSimulation = simData;
        drawSimulation();
        syncBrightness();
        setNotice(dFeedback, "");
      } catch (err) {
        if (err.name === "AbortError") return;
        if (revision === decayRevision) setNotice(dFeedback, (lastSimulation ? "仍显示上次模拟。" : "") + err.message);
      }
    }

    bindGraphDomEvents(document, {
      onLoadGraph: () => loadGraph(),
      onResetGraph() {
        graphRevision++;
        emptyGraph();
        setNotice(gFeedback, "");
      },
      onRunDecay: runDecaySimulation,
    });
    function invalidate() {
      graphRevision++;
      decayRevision++;
      latestDecayMap = {};
      lastSimulation = null;
      emptyGraph();
      byId("graph-options").open = true;
      byId("decay-summary").replaceChildren();
      byId("decay-range").textContent = "";
      byId("decay-tools").hidden = true;
      clearGraphViewDom(document, (m) => setNotice(gFeedback, m), (m) => setNotice(dFeedback, m));
    }
    return {
      open() { if (!lastSimulation) runDecaySimulation(); },
      invalidate,
      locateNode(nodeId) {
        document.getElementById("graph-query-form").reset();
        loadGraph(nodeId);
      },
      clear() {
        invalidate();
        order.value = "natural";
        document.getElementById("graph-query-form").reset();
        document.getElementById("decay-sim-form").reset();
      },
    };
  }

  const exportsObj = {
    mount,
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
  }
})(typeof globalThis !== "undefined" ? globalThis : window);
