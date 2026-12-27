/**
 * Synapse-Core v2.1.2 — Web Explorer View 2: Six-Zone Memory Explorer Archive Cards
 * and On-Demand Entity Version Timeline (with Append-Only Rollback).
 *
 * Security invariants:
 * - Zero external CDN dependencies and strictly textContent-only DOM rendering.
 * - Bearer Token is held strictly in memory and sent only via Authorization header.
 * - Client payload & query guards reject FORBIDDEN_PRIVILEGE_FIELDS before sending requests.
 * - Locked vault_secret stubs display only public alias metadata (never plaintext or crypto headers).
 */

(function initSynapseExplorer(globalScope) {
  "use strict";

  const {
    FORBIDDEN_PRIVILEGE_FIELDS, ZONE_LABELS, createTokenSession, memoryLink,
    normalizeLoopbackBase, buildApiUrl, assertNoForbiddenFields, apiRequest,
  } = typeof module !== "undefined" && module.exports ? require("./inbox.js") : globalScope.SynapseInboxUI;
  const FORBIDDEN_SET = new Set(FORBIDDEN_PRIVILEGE_FIELDS);

  const VALID_ZONES = new Set(Object.keys(ZONE_LABELS));
  const VALID_STATUSES = new Set([
    "candidate",
    "active",
    "superseded",
    "archived",
    "rejected",
    "conflict_quarantined",
    "all",
  ]);
  const VALID_TRUST = new Set(["verified", "observed", "inferred"]);

  function createEl(doc, tag, className, text) {
    const node = doc.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function buildNodesQuery(filters) {
    const f = filters || {};
    const params = new URLSearchParams();
    const cap = typeof f.capsuleId === "string" ? f.capsuleId.trim() : "";
    const zone = typeof f.zone === "string" ? f.zone.trim() : "";
    const entityRef = typeof f.entityRef === "string" ? f.entityRef.trim() : "";
    const status = typeof f.effectiveStatus === "string" && f.effectiveStatus.trim()
      ? f.effectiveStatus.trim()
      : "active";
    const trust = typeof f.trustTier === "string" ? f.trustTier.trim() : "";
    const immuneRaw = typeof f.immune === "string" ? f.immune.trim().toLowerCase() : "";

    if (cap) params.set("capsule_id", cap);
    if (zone) {
      if (!VALID_ZONES.has(zone)) throw new Error("无效认知区过滤：" + zone);
      params.set("zone", zone);
    }
    if (entityRef) params.set("entity_ref", entityRef);
    if (!VALID_STATUSES.has(status)) throw new Error("无效状态过滤：" + status);
    params.set("effective_status", status);
    if (trust) {
      if (!VALID_TRUST.has(trust)) throw new Error("无效可信度过滤：" + trust);
      params.set("trust_tier", trust);
    }
    if (immuneRaw === "true" || immuneRaw === "false") {
      params.set("immune", immuneRaw);
    }
    if (f.includeFrozen === true) params.set("include_frozen", "true");
    if (f.includeSecretStubs === true) params.set("include_secret_stubs", "true");

    const limit = Number.isInteger(f.limit) && f.limit >= 1 && f.limit <= 200 ? f.limit : 50;
    const offset = Number.isInteger(f.offset) && f.offset >= 0 ? f.offset : 0;
    params.set("limit", String(limit));
    params.set("offset", String(offset));

    for (const k of params.keys()) {
      if (FORBIDDEN_SET.has(k.toLowerCase())) {
        throw new Error("Blocked forbidden query field: " + k);
      }
    }
    return "/v1/explorer/nodes?" + params.toString();
  }

  function filterNodesByTag(nodes, tagQuery) {
    const list = Array.isArray(nodes) ? nodes : [];
    const q = typeof tagQuery === "string" ? tagQuery.trim().toLowerCase() : "";
    if (!q) return list;
    return list.filter((card) => {
      if (!card || typeof card !== "object") return false;
      const tokens = [];
      if (Array.isArray(card.badges)) tokens.push(...card.badges);
      if (card.zone) tokens.push(card.zone);
      if (card.trust_tier) tokens.push(card.trust_tier);
      if (card.effective_status) tokens.push(card.effective_status);
      if (card.slot_key) tokens.push(card.slot_key);
      if (card.privacy_level) tokens.push(card.privacy_level);
      if (card.locked) tokens.push("[LOCKED SECRET]");
      return tokens.some((t) => String(t).toLowerCase().includes(q));
    });
  }

  function buildTimelineQuery(opts) {
    const o = opts || {};
    const nodeId = typeof o.nodeId === "string" ? o.nodeId.trim() : "";
    const capsuleId = typeof o.capsuleId === "string" ? o.capsuleId.trim() : "";
    const entityRef = typeof o.entityRef === "string" ? o.entityRef.trim() : "";
    const slotKey = typeof o.slotKey === "string" ? o.slotKey.trim() : "";
    const params = new URLSearchParams();

    if (nodeId) {
      params.set("node_id", nodeId);
    } else if (capsuleId && entityRef) {
      params.set("capsule_id", capsuleId);
      params.set("entity_ref", entityRef);
      if (slotKey) params.set("slot_key", slotKey);
    } else {
      throw new Error("请提供 node_id，或同时填写 capsule_id 与 entity_ref 查询时间线。");
    }
    if (o.includeFrozen === true) params.set("include_frozen", "true");
    return "/v1/explorer/timeline?" + params.toString();
  }

  function buildRollbackPayload(opts) {
    const headId = opts && typeof opts.currentHeadId === "string" ? opts.currentHeadId.trim() : "";
    const targetId = opts && typeof opts.targetHistoricalId === "string" ? opts.targetHistoricalId.trim() : "";
    if (!headId || !targetId) {
      throw new Error("回滚必须同时指定当前 Head 节点与目标历史节点 ID。");
    }
    if (headId === targetId) {
      throw new Error("无法将当前 Head 节点回滚至其自身。");
    }
    const payload = {
      current_head_id: headId,
      target_historical_id: targetId,
    };
    const idem = opts && typeof opts.idempotencyKey === "string" ? opts.idempotencyKey.trim() : "";
    if (idem) payload.idempotency_key = idem;
    assertNoForbiddenFields(payload);
    return payload;
  }

  function trustBadgeClass(tier) {
    if (tier === "verified") return "badge badge-ok";
    if (tier === "inferred") return "badge badge-warn";
    return "badge badge-accent";
  }

  function statusBadgeClass(status) {
    if (status === "active") return "badge badge-ok";
    if (status === "rejected" || status === "conflict_quarantined") return "badge badge-err";
    return "badge badge-neutral";
  }

  function buildProvenanceBlock(doc, prov) {
    if (!prov || typeof prov !== "object") {
      return createEl(doc, "div", "archive-card-meta", "未提供外部来源");
    }
    const parts = [
      "来源=" + String(prov.source_type || "-"),
      "文件=" + String(prov.source_id || "-"),
    ];
    if (prov.locator) parts.push("定位=" + String(prov.locator));
    if (prov.content_hash) parts.push("sha256=" + String(prov.content_hash).slice(0, 16) + "...");
    if (prov.verified_by) parts.push("核验=" + String(prov.verified_by));
    return createEl(doc, "div", "provenance-box", "来源定位 · " + parts.join(" · "));
  }

  function buildLockedStubCard(doc, card) {
    const art = createEl(doc, "article", "archive-card is-locked");
    art.setAttribute("data-node-id", String(card.id || ""));
    art.setAttribute("data-locked", "true");

    const hdr = createEl(doc, "div", "archive-card-header");
    hdr.appendChild(createEl(doc, "div", "archive-card-title", String(card.public_alias || "[LOCKED SECRET]")));
    const badges = createEl(doc, "div", "badge-row");
    badges.appendChild(createEl(doc, "span", "badge badge-warn", "[LOCKED SECRET]"));
    badges.appendChild(createEl(doc, "span", "badge badge-neutral", String(card.effective_status || "locked_opaque")));
    hdr.appendChild(badges);
    art.appendChild(hdr);

    const metaLine = "ID=" + String(card.id || "")
      + " · 隐私=vault_secret"
      + (card.capsule_id ? " · 舱=" + String(card.capsule_id) : " · 舱=[OPAQUE]");
    art.appendChild(createEl(doc, "div", "archive-card-meta", metaLine));
    art.appendChild(
      createEl(
        doc,
        "div",
        "archive-card-body",
        "绝密密文已锁定：Web Explorer 仅展示脱敏存根代号，绝不传输、解密或暴露正文明文与加密头。"
      )
    );
    return art;
  }

  function buildStandardArchiveCard(doc, card, onOpenTimeline, selectedNodeId) {
    const isSelected = Boolean(selectedNodeId && card.id === selectedNodeId);
    const art = createEl(doc, "article", isSelected ? "archive-card is-selected" : "archive-card");
    art.setAttribute("data-node-id", String(card.id || ""));
    art.setAttribute("data-zone", String(card.zone || ""));

    const hdr = createEl(doc, "div", "archive-card-header");
    hdr.appendChild(createEl(doc, "div", "archive-card-title", card.title || card.id));
    const badgeRow = createEl(doc, "div", "badge-row");
    badgeRow.appendChild(createEl(doc, "span", statusBadgeClass(card.effective_status), String(card.effective_status)));
    badgeRow.appendChild(
      createEl(
        doc,
        "span",
        card.immune ? "badge badge-ok" : "badge badge-neutral",
        card.immune ? "免疫锁 [IMMUNE]" : "可衰减"
      )
    );
    if (card.trust_tier) {
      badgeRow.appendChild(createEl(doc, "span", trustBadgeClass(card.trust_tier), "[" + String(card.trust_tier).toUpperCase() + "]"));
    }
    const extraBadges = Array.isArray(card.badges) ? card.badges : [];
    for (const b of extraBadges) {
      const bStr = String(b);
      if (bStr === "[IMMUNE]" || bStr === "[" + String(card.trust_tier || "").toUpperCase() + "]") continue;
      badgeRow.appendChild(createEl(doc, "span", bStr === "[FROZEN_HISTORICAL]" ? "badge badge-warn" : "badge badge-neutral", bStr));
    }
    hdr.appendChild(badgeRow);
    art.appendChild(hdr);

    const zLabel = ZONE_LABELS[card.zone] || String(card.zone || "-");
    const tag = createEl(doc, "div", "archive-label");
    tag.appendChild(createEl(doc, "span", "zone-dot zone-" + (VALID_ZONES.has(card.zone) ? card.zone : "")));
    tag.appendChild(createEl(doc, "span", "", [card.capsule_id, zLabel, card.created_at].filter(Boolean).join(" · ")));
    art.appendChild(tag);
    art.appendChild(createEl(doc, "div", "archive-card-body", String(card.content || "")));
    const details = createEl(doc, "details", "record-info");
    details.appendChild(createEl(doc, "summary", "", "来源与版本标识"));
    const metaParts = [
      "隐私=" + String(card.privacy_level || "-"),
      "LTP=" + String(card.ltp_count || 0),
    ];
    if (card.entity_ref) metaParts.push("实体=" + String(card.entity_ref));
    if (card.slot_key) metaParts.push("槽位=" + String(card.slot_key));
    if (card.context_id) metaParts.push("特例=" + String(card.context_id));
    details.appendChild(createEl(doc, "div", "archive-card-meta", metaParts.join(" · ")));
    details.appendChild(buildProvenanceBlock(doc, card.provenance));

    const verParts = ["ID=" + String(card.id || "")];
    if (card.supersedes) verParts.push("supersedes=" + String(card.supersedes));
    if (card.superseded_by) verParts.push("superseded_by=" + String(card.superseded_by));
    if (card.reverted_from) verParts.push("reverted_from=" + String(card.reverted_from));
    details.appendChild(createEl(doc, "div", "archive-card-meta", verParts.join(" · ")));
    art.appendChild(details);

    const actions = createEl(doc, "div", "card-actions");
    const btnNodeTl = createEl(doc, "button", "btn btn-secondary", "节点版本");
    btnNodeTl.setAttribute("type", "button");
    btnNodeTl.addEventListener("click", () => {
      if (typeof onOpenTimeline === "function") {
        onOpenTimeline({
          mode: "node",
          nodeId: card.id,
          includeFrozen: card.capsule_status === "frozen",
        });
      }
    });
    actions.appendChild(btnNodeTl);

    if (card.entity_ref) {
      const btnEntTl = createEl(doc, "button", "btn btn-ghost", "实体时间线");
      btnEntTl.setAttribute("type", "button");
      btnEntTl.addEventListener("click", () => {
        if (typeof onOpenTimeline === "function") {
          onOpenTimeline({
            mode: "entity",
            nodeId: "",
            selectedCardId: card.id,
            capsuleId: card.capsule_id,
            entityRef: card.entity_ref,
            slotKey: card.slot_key || "",
            includeFrozen: card.capsule_status === "frozen",
          });
        }
      });
      actions.appendChild(btnEntTl);
    }
    for (const destination of ["graph", "sky"]) {
      const link = memoryLink(doc, card, destination);
      if (link) actions.appendChild(link);
    }
    art.appendChild(actions);
    return art;
  }

  function matchesText(card, term) {
    if (!term) return true;
    const keys = card.locked || card.privacy_level === "vault_secret"
      ? [card.public_alias, card.id] : [card.title, card.content, card.id];
    return keys.some(s => typeof s === "string" && s.toLowerCase().includes(term));
  }

  function renderArchiveCards(doc, data, opts) {
    const listEl = doc.getElementById("explorer-cards-list");
    const summaryEl = doc.getElementById("explorer-count-summary");
    const prevBtn = doc.getElementById("explorer-page-prev");
    const nextBtn = doc.getElementById("explorer-page-next");

    const rawNodes = Array.isArray(data && data.nodes) ? data.nodes : [];
    const tagQuery = (opts && opts.tagQuery) || "";
    const term = opts?.textQuery?.trim().toLowerCase();
    const filtered = filterNodesByTag(rawNodes, tagQuery).filter(row => matchesText(row, term));
    const total = Number((data && data.total) || 0);
    const offset = Number((data && data.offset) || 0);
    const limit = Number((data && data.limit) || 50);

    if (summaryEl) {
      const tagNote = tagQuery || term ? " · 本页匹配 " + filtered.length + " 条" : "";
      summaryEl.textContent =
        "共 " + total + " 条 · 第 " + (Math.floor(offset / limit) + 1) + " 页 · 本页 " + rawNodes.length + " 条" + tagNote;
    }
    if (prevBtn) prevBtn.disabled = offset <= 0;
    if (nextBtn) nextBtn.disabled = offset + limit >= total || offset + limit > 100000;
    if (summaryEl && offset + limit < total && offset + limit > 100000) {
      summaryEl.textContent += " · 已达分页上限，请细化筛选";
    }
    if (!listEl) return;

    if (filtered.length === 0) {
      listEl.replaceChildren(createEl(doc, "div", "mini-card-meta", "本页没有匹配的档案，请调整筛选条件或页码。"));
      return;
    }

    const onOpenTimeline = opts && opts.onOpenTimeline;
    const selectedNodeId = opts && opts.selectedNodeId;
    const elements = filtered.map((card) =>
      card && (card.locked === true || card.privacy_level === "vault_secret")
        ? buildLockedStubCard(doc, card)
        : buildStandardArchiveCard(doc, card, onOpenTimeline, selectedNodeId)
    );
    listEl.replaceChildren(...elements);
  }

  function buildTimelineNodeEl(doc, node, idx, headId, canRollback, onRollback) {
    const isHead = node.id === headId;
    const item = createEl(doc, "div", isHead ? "timeline-node is-head" : "timeline-node");
    item.setAttribute("data-timeline-node-id", String(node.id || ""));

    const hdr = createEl(doc, "div", "archive-card-header");
    hdr.appendChild(
      createEl(doc, "div", "archive-card-title", "V" + String(idx + 1) + " · " + String(node.title || node.id))
    );
    const badges = createEl(doc, "div", "badge-row");
    badges.appendChild(createEl(doc, "span", statusBadgeClass(node.effective_status), String(node.effective_status)));
    if (isHead) badges.appendChild(createEl(doc, "span", "badge badge-ok", "当前 Head"));
    const nodeBadges = Array.isArray(node.badges) ? node.badges : [];
    for (const b of nodeBadges) {
      badges.appendChild(createEl(doc, "span", String(b) === "[ROLLBACK]" ? "badge badge-warn" : "badge badge-neutral", String(b)));
    }
    hdr.appendChild(badges);
    item.appendChild(hdr);

    item.appendChild(createEl(doc, "div", "archive-card-body", String(node.content || "")));

    if (node.created_at) item.appendChild(createEl(doc, "time", "archive-card-meta", node.created_at));
    const info = createEl(doc, "details", "record-info");
    info.appendChild(createEl(doc, "summary", "", "来源与版本标识"));
    const links = createEl(doc, "div", "timeline-links");
    links.appendChild(createEl(doc, "span", "", "ID=" + String(node.id || "")));
    if (node.supersedes) links.appendChild(createEl(doc, "span", "", "← 前驱 supersedes=" + String(node.supersedes)));
    if (node.superseded_by) links.appendChild(createEl(doc, "span", "", "→ 后继 superseded_by=" + String(node.superseded_by)));
    if (node.reverted_from) links.appendChild(createEl(doc, "span", "", "↩ 回滚源自 reverted_from=" + String(node.reverted_from)));
    info.appendChild(links);
    if (node.provenance) info.appendChild(buildProvenanceBlock(doc, node.provenance));
    item.appendChild(info);
    const jump = memoryLink(doc, node);
    if (jump) item.appendChild(jump);

    if (!isHead && canRollback) {
      const btnWrap = createEl(doc, "div", "card-actions");
      const rbBtn = createEl(doc, "button", "btn btn-override", "追加式回滚至此版本");
      rbBtn.setAttribute("type", "button");
      rbBtn.setAttribute("data-rollback-target", String(node.id));
      rbBtn.setAttribute("data-rollback-head", String(headId));
      rbBtn.addEventListener("click", () => {
        if (typeof onRollback === "function") {
          onRollback({ currentHeadId: headId, targetHistoricalId: node.id });
        }
      });
      btnWrap.appendChild(rbBtn);
      item.appendChild(btnWrap);
    }
    return item;
  }

  function renderTimeline(doc, timelineData, onRollback) {
    const statusEl = doc.getElementById("timeline-status");
    const chainsEl = doc.getElementById("timeline-chains");
    const chains = Array.isArray(timelineData && timelineData.chains) ? timelineData.chains : [];
    const hasCycle = Boolean(timelineData && timelineData.has_cycle);

    if (statusEl) {
      const cycleBadge = createEl(
        doc,
        "span",
        hasCycle ? "badge badge-err" : "badge badge-ok",
        hasCycle ? "警告：检测到版本环路（has_cycle=true）" : "版本链无环"
      );
      const summary = createEl(
        doc,
        "span",
        "section-hint",
        (timelineData.mode === "node" ? "按节点" : "按实体") + " · "
          + String(timelineData.total_nodes || 0) + " 个节点 · " + chains.length + " 条版本链"
      );
      statusEl.replaceChildren(cycleBadge, summary);
    }

    if (!chainsEl) return;
    if (chains.length === 0) {
      chainsEl.replaceChildren(createEl(doc, "div", "mini-card-meta", "未查询到符合条件的版本链。"));
      return;
    }

    const boxes = chains.map((ch) => {
      const box = createEl(doc, "div", "timeline-chain-box");
      const nodes = Array.isArray(ch.nodes) ? ch.nodes : [];
      const activeNode = nodes.find((n) => n && n.effective_status === "active");
      const headId = (activeNode && activeNode.id) || ch.head_id || (nodes.length ? nodes[nodes.length - 1].id : "");
      const headNode = nodes.find((n) => n && n.id === headId) || null;
      const canRollback = Boolean(
        headNode &&
        headNode.effective_status === "active" &&
        !headNode.locked &&
        headNode.capsule_status !== "frozen"
      );

      const chHdr = createEl(doc, "div", "timeline-chain-header");
      chHdr.appendChild(
        createEl(
          doc,
          "div",
          "mini-card-title",
          [timelineData.capsule_id, timelineData.entity_ref, ch.slot_key || "独立记忆"].filter(Boolean).join(" · ")
            + (headNode && headNode.capsule_status === "frozen" ? " · 已封存只读" : "")
        )
      );
      const identifiers = createEl(doc, "details", "record-info");
      identifiers.appendChild(createEl(doc, "summary", "", (ch.length || nodes.length) + " 个版本 · 查看版本链标识"));
      identifiers.appendChild(
        createEl(
          doc,
          "span",
          "section-hint",
          "作用域 " + String(ch.binding_scope || "-") + " · Root=" + String(ch.root_id || "-") + " → Head=" + String(headId || "-")
        )
      );
      chHdr.appendChild(identifiers);
      box.appendChild(chHdr);

      const steps = createEl(doc, "div", "timeline-steps");
      nodes.forEach((n, idx) => {
        steps.appendChild(buildTimelineNodeEl(doc, n, idx, headId, canRollback, onRollback));
      });
      box.appendChild(steps);
      return box;
    });

    chainsEl.replaceChildren(...boxes);
  }

  function readFiltersFromDom(doc, offset) {
    const val = (id) => {
      const el = doc.getElementById(id);
      return el && typeof el.value === "string" ? el.value.trim() : "";
    };
    const chk = (id) => {
      const el = doc.getElementById(id);
      return Boolean(el && el.checked);
    };
    return {
      capsuleId: val("explorer-capsule-filter"),
      zone: val("explorer-zone-filter"),
      entityRef: val("explorer-entity-filter"),
      effectiveStatus: val("explorer-status-filter") || "active",
      trustTier: val("explorer-trust-filter"),
      immune: val("explorer-immune-filter"),
      tagQuery: val("explorer-tag-filter"),
      includeSecretStubs: chk("explorer-secrets-check"),
      includeFrozen: chk("explorer-frozen-check"),
      limit: 50,
      offset: offset,
    };
  }

  function syncTimelineInputs(doc, opts) {
    const nodeIn = doc.getElementById("timeline-node-input");
    const capIn = doc.getElementById("timeline-capsule-input");
    const entIn = doc.getElementById("timeline-entity-input");
    const slotIn = doc.getElementById("timeline-slot-input");
    doc.getElementById("timeline-frozen-check").checked = Boolean(opts.includeFrozen);
    if (opts.mode === "node") {
      if (nodeIn) nodeIn.value = opts.nodeId || "";
      if (capIn) capIn.value = "";
      if (entIn) entIn.value = "";
      if (slotIn) slotIn.value = "";
    } else if (opts.mode === "entity") {
      if (nodeIn) nodeIn.value = "";
      if (capIn) capIn.value = opts.capsuleId || "";
      if (entIn) entIn.value = opts.entityRef || "";
      if (slotIn) slotIn.value = opts.slotKey || "";
    }
  }

  function highlightSelectedCard(doc, nodeId) {
    const listEl = doc.getElementById("explorer-cards-list");
    if (!listEl || typeof listEl.querySelectorAll !== "function") return;
    listEl.querySelectorAll(".archive-card[data-node-id]").forEach((cardEl) => {
      const active = Boolean(nodeId && cardEl.getAttribute("data-node-id") === nodeId);
      cardEl.classList.toggle("is-selected", active);
    });
  }

  function clearExplorerViewDom(doc, setNotice) {
    const listEl = doc.getElementById("explorer-cards-list");
    const chainsEl = doc.getElementById("timeline-chains");
    const summaryEl = doc.getElementById("explorer-count-summary");
    const tlStatusEl = doc.getElementById("timeline-status");
    if (listEl) listEl.replaceChildren();
    if (chainsEl) chainsEl.replaceChildren();
    if (tlStatusEl) tlStatusEl.replaceChildren();
    if (summaryEl) summaryEl.textContent = "等待加载档案列表";
    setNotice("");
  }

  function bindExplorerDomEvents(doc, ctx) {
    const filterForm = doc.getElementById("explorer-filter-form");
    const resetBtn = doc.getElementById("explorer-reset-btn");
    const prevBtn = doc.getElementById("explorer-page-prev");
    const nextBtn = doc.getElementById("explorer-page-next");
    const tlForm = doc.getElementById("timeline-lookup-form");

    if (filterForm) {
      filterForm.addEventListener("submit", (ev) => {
        ev.preventDefault();
        ctx.onFilterApply();
      });
    }
    if (resetBtn) {
      resetBtn.addEventListener("click", () => {
        if (filterForm) filterForm.reset();
        ctx.onFilterApply();
      });
    }
    if (prevBtn) prevBtn.addEventListener("click", () => ctx.onPageStep(-50));
    if (nextBtn) nextBtn.addEventListener("click", () => ctx.onPageStep(50));
    if (tlForm) {
      tlForm.addEventListener("submit", (ev) => {
        ev.preventDefault();
        const nodeId = (doc.getElementById("timeline-node-input") || {}).value || "";
        const capId = (doc.getElementById("timeline-capsule-input") || {}).value || "";
        const entRef = (doc.getElementById("timeline-entity-input") || {}).value || "";
        const slotKey = (doc.getElementById("timeline-slot-input") || {}).value || "";
        const incFrozen = Boolean((doc.getElementById("timeline-frozen-check") || {}).checked);
        ctx.onOpenTimeline({
          mode: nodeId.trim() ? "node" : "entity",
          nodeId,
          capsuleId: capId,
          entityRef: entRef,
          slotKey,
          includeFrozen: incFrozen,
        });
      });
    }
  }

  function mount(request) {
    const byId = id => document.getElementById(id);
    const tlFeedback = byId("timeline-feedback");
    const drawer = byId("timeline-drawer");
    const filter = byId("explorer-filter-form");
    const search = byId("archive-find");
    const scope = byId("archive-scope");
    const counts = byId("explorer-count-summary");
    const toggle = byId("toggle-timeline");
    let page = null, criteria = null, opener = null;
    let cardsRevision = 0;
    let chainRevision = 0;
    let currentOffset = 0;
    let selectedNodeId = "";

    function panel(open) {
      drawer.hidden = !open;
      toggle.setAttribute("aria-expanded", String(open));
      if (open) {
        if (!drawer.contains(document.activeElement)) opener = document.activeElement;
        drawer.scrollTop = 0;
        if (window.innerWidth <= 1080 || document.activeElement === toggle) byId("timeline-heading").focus();
      } else {
        drawer.dispatchEvent(new Event("timelineclose"));
        const focus = opener?.isConnected && opener.closest(".archive-card") ? opener : toggle;
        focus.focus();
        opener = null;
      }
    }
    toggle.addEventListener("click", () => panel(drawer.hidden));
    byId("close-timeline").addEventListener("click", () => panel(false));
    drawer.addEventListener("keydown", e => {
      if (e.key === "Escape" && !e.isComposing) panel(false);
    });

    function filtersOpen(open) {
      filter.hidden = !open;
      byId("archive-filter-toggle").setAttribute("aria-expanded", String(open));
    }
    byId("archive-filter-toggle").addEventListener("click", () => {
      filtersOpen(filter.hidden);
      if (!filter.hidden) byId("explorer-capsule-filter").focus();
    });
    filter.addEventListener("keydown", e => {
      if (e.key !== "Escape" || e.isComposing) return;
      filtersOpen(false);
      byId("archive-filter-toggle").focus();
    });
    function renderScope() {
      const statusLabels = { active:"当前活跃", all:"全部版本", candidate:"待审候选", superseded:"已被替代",
        rejected:"已驳回", archived:"已归档", conflict_quarantined:"冲突隔离" };
      const labels = [
        criteria.capsuleId, criteria.zone && ZONE_LABELS[criteria.zone], criteria.entityRef,
        statusLabels[criteria.effectiveStatus], criteria.trustTier,
        criteria.immune && (criteria.immune === "true" ? "免疫" : "可衰减"),
        criteria.tagQuery && "本页标签 · " + criteria.tagQuery,
        criteria.includeSecretStubs && "含锁定存根", criteria.includeFrozen && "含封存",
      ].filter(Boolean);
      scope.replaceChildren(...labels.map(label => createEl(document, "span", "", label)));
    }
    function draw() {
      if (!page) return;
      renderArchiveCards(document, page, {
        tagQuery: criteria.tagQuery, textQuery: search.value, selectedNodeId, onOpenTimeline: handleOpenTimeline,
      });
    }
    search.addEventListener("input", draw);
    byId("explorer-reset-btn").addEventListener("click", () => { search.value = ""; });

    const setNotice = (msg) => {
      if (!tlFeedback) return;
      tlFeedback.hidden = !msg;
      tlFeedback.textContent = msg ? String(msg) : "";
    };

    async function refreshCards(reuse = false) {
      const revision = ++cardsRevision;
      if (!reuse || !criteria) {
        criteria = readFiltersFromDom(document, currentOffset);
        renderScope();
      }
      page = null;
      byId("explorer-cards-list").replaceChildren();
      byId("explorer-page-prev").disabled = byId("explorer-page-next").disabled = true;
      counts.textContent = "正在载入档案…";
      try {
        const data = await request("GET", buildNodesQuery({ ...criteria, offset: currentOffset }));
        if (revision !== cardsRevision) return;
        if (!Array.isArray(data?.nodes) || !Number.isSafeInteger(data.total) || data.offset !== currentOffset) {
          throw new Error("未取得有效档案，请重新筛选。");
        }
        page = data;
        draw();
      } catch (err) {
        if (err.name === "AbortError") return;
        if (revision !== cardsRevision) return;
        counts.textContent = err instanceof Error ? err.message : "档案加载失败";
        filtersOpen(true);
      }
    }

    async function handleOpenTimeline(opts) {
      const revision = ++chainRevision;
      panel(true);
      byId("timeline-status").replaceChildren();
      byId("timeline-chains").replaceChildren();
      selectedNodeId = opts.selectedCardId || (opts.mode === "node" ? String(opts.nodeId || "").trim() : selectedNodeId);
      highlightSelectedCard(document, selectedNodeId);
      syncTimelineInputs(document, opts);
      if (!opts.preserveNotice) setNotice("正在查询版本链…");
      try {
        const tlData = await request("GET", buildTimelineQuery(opts));
        if (revision !== chainRevision) return;
        renderTimeline(document, tlData, handleRollback);
        const options = document.getElementById("timeline-options");
        if (options.contains(document.activeElement)) options.querySelector("summary").focus();
        options.open = false;
        document.querySelector("#view-explorer .right-column").scrollTop = 0;
        if (!opts.preserveNotice) setNotice("");
      } catch (err) {
        if (err.name === "AbortError") return;
        if (revision === chainRevision) {
          byId("timeline-options").open = true;
          setNotice((opts.preserveNotice ? "回滚已提交，未能刷新时间线。" : "") + err.message);
        }
      }
    }

    async function handleRollback(opts) {
      try {
        const body = buildRollbackPayload(opts);
        const res = await request("POST", "/v1/explorer/rollback", body);
        setNotice("已追加回滚版本 " + String(res.new_node_id));
        await Promise.all([
          handleOpenTimeline({ mode: "node", nodeId: res.new_node_id, preserveNotice: true }),
          refreshCards(true),
        ]);
      } catch (err) {
        if (err.name === "AbortError") return;
        setNotice(err instanceof Error ? err.message : "追加回滚失败");
      }
    }

    bindExplorerDomEvents(document, {
      onFilterApply() {
        currentOffset = 0;
        filtersOpen(false);
        byId("archive-filter-toggle").focus();
        refreshCards();
      },
      onPageStep(delta) {
        currentOffset = Math.max(0, currentOffset + delta);
        byId("explorer-heading").focus();
        refreshCards(true);
      },
      onOpenTimeline: handleOpenTimeline,
    });

    return {
      panel,
      locateNode(nodeId) {
        handleOpenTimeline({ mode: "node", nodeId });
      },
      open(filters) {
        if (filters) {
          filter.reset();
          filtersOpen(false);
          search.value = "";
          if (filters.zone) {
            byId("explorer-zone-filter").value = filters.zone;
            byId("explorer-status-filter").value = "all";
          }
          if (filters.capsuleId) byId("explorer-capsule-filter").value = filters.capsuleId;
          currentOffset = 0;
          drawer.hidden = true;
          toggle.setAttribute("aria-expanded", "false");
          selectedNodeId = "";
        }
        if (filters || !page) refreshCards(!filters);
      },
      invalidate() {
        cardsRevision++;
        chainRevision++;
        page = null;
        selectedNodeId = "";
        clearExplorerViewDom(document, setNotice);
        byId("timeline-options").open = true;
        if (!byId("view-explorer").hidden) refreshCards(true);
      },
      clear() {
        cardsRevision++;
        chainRevision++;
        currentOffset = 0;
        page = criteria = opener = null;
        drawer.hidden = true;
        toggle.setAttribute("aria-expanded", "false");
        filtersOpen(false);
        search.value = "";
        scope.replaceChildren();
        selectedNodeId = "";
        document.getElementById("explorer-filter-form").reset();
        document.getElementById("timeline-lookup-form").reset();
        document.getElementById("timeline-options").open = true;
        document.getElementById("explorer-page-prev").disabled = true;
        document.getElementById("explorer-page-next").disabled = true;
        clearExplorerViewDom(document, setNotice);
      },
    };
  }

  const exportsObj = {
    mount,
    FORBIDDEN_PRIVILEGE_FIELDS,
    ZONE_LABELS,
    apiRequest,
    assertNoForbiddenFields,
    buildApiUrl,
    buildNodesQuery,
    buildProvenanceBlock,
    buildRollbackPayload,
    buildTimelineQuery,
    createTokenSession,
    filterNodesByTag,
    matchesText,
    normalizeLoopbackBase,
    renderArchiveCards,
    renderTimeline,
  };

  if (typeof module !== "undefined" && module.exports) {
    module.exports = exportsObj;
  } else {
    globalScope.SynapseExplorerUI = exportsObj;
  }
})(typeof globalThis !== "undefined" ? globalThis : window);
