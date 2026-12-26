/**
 * Synapse-Core v2.1.2 — Web Explorer View 2: Six-Zone Memory Explorer Archive Cards
 * and Persistent Right-Column Entity Version Timeline (with Append-Only Rollback).
 *
 * Security invariants:
 * - Zero external CDN dependencies and strictly textContent-only DOM rendering.
 * - Bearer Token is held strictly in memory and sent only via Authorization header.
 * - Client payload & query guards reject FORBIDDEN_PRIVILEGE_FIELDS before sending requests.
 * - Locked vault_secret stubs display only public alias metadata (never plaintext or crypto headers).
 */

(function initSynapseExplorer(globalScope) {
  "use strict";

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
      return createEl(doc, "div", "archive-card-meta", "来源定位：无外部文档血统（直写/内部节点）");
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
    const metaParts = [
      "舱=" + String(card.capsule_id || "-"),
      "区=" + zLabel,
      "隐私=" + String(card.privacy_level || "-"),
      "LTP=" + String(card.ltp_count || 0),
    ];
    if (card.entity_ref) metaParts.push("实体=" + String(card.entity_ref));
    if (card.slot_key) metaParts.push("槽位=" + String(card.slot_key));
    if (card.context_id) metaParts.push("特例=" + String(card.context_id));
    art.appendChild(createEl(doc, "div", "archive-card-meta", metaParts.join(" · ")));

    art.appendChild(createEl(doc, "div", "archive-card-body", String(card.content || "")));
    art.appendChild(buildProvenanceBlock(doc, card.provenance));

    const verParts = ["ID=" + String(card.id || "")];
    if (card.supersedes) verParts.push("supersedes=" + String(card.supersedes));
    if (card.superseded_by) verParts.push("superseded_by=" + String(card.superseded_by));
    if (card.reverted_from) verParts.push("reverted_from=" + String(card.reverted_from));
    if (card.created_at) verParts.push("创建=" + String(card.created_at));
    art.appendChild(createEl(doc, "div", "archive-card-meta", verParts.join(" · ")));

    const actions = createEl(doc, "div", "card-actions");
    const btnNodeTl = createEl(doc, "button", "btn btn-secondary", "查看节点版本链");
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
      const btnEntTl = createEl(doc, "button", "btn btn-ghost", "查看实体时间线");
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
    art.appendChild(actions);
    return art;
  }

  function renderArchiveCards(doc, data, opts) {
    const listEl = doc.getElementById("explorer-cards-list");
    const summaryEl = doc.getElementById("explorer-count-summary");
    const prevBtn = doc.getElementById("explorer-page-prev");
    const nextBtn = doc.getElementById("explorer-page-next");

    const rawNodes = Array.isArray(data && data.nodes) ? data.nodes : [];
    const tagQuery = (opts && opts.tagQuery) || "";
    const filtered = filterNodesByTag(rawNodes, tagQuery);
    const total = Number((data && data.total) || 0);
    const offset = Number((data && data.offset) || 0);
    const limit = Number((data && data.limit) || 50);

    if (summaryEl) {
      const tagNote = tagQuery ? "（标签过滤后 " + filtered.length + " 条）" : "";
      summaryEl.textContent =
        "共 " + total + " 条匹配 · 本页显示 " + filtered.length + " 条" + tagNote + " · 偏移 " + offset;
    }
    if (prevBtn) prevBtn.disabled = offset <= 0;
    if (nextBtn) nextBtn.disabled = offset + limit >= total;
    if (!listEl) return;

    if (filtered.length === 0) {
      listEl.replaceChildren(createEl(doc, "div", "mini-card-meta", "当前筛选条件下无可见记忆档案。"));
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

    const links = createEl(doc, "div", "timeline-links");
    links.appendChild(createEl(doc, "span", "", "ID=" + String(node.id || "")));
    if (node.supersedes) links.appendChild(createEl(doc, "span", "", "← 前驱 supersedes=" + String(node.supersedes)));
    if (node.superseded_by) links.appendChild(createEl(doc, "span", "", "→ 后继 superseded_by=" + String(node.superseded_by)));
    if (node.reverted_from) links.appendChild(createEl(doc, "span", "", "↩ 回滚源自 reverted_from=" + String(node.reverted_from)));
    if (node.created_at) links.appendChild(createEl(doc, "span", "", "时间=" + String(node.created_at)));
    item.appendChild(links);

    if (node.provenance) item.appendChild(buildProvenanceBlock(doc, node.provenance));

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
        hasCycle ? "警告：检测到版本环路（has_cycle=true）" : "无环验证 PASS（单向不可变 DAG）"
      );
      const summary = createEl(
        doc,
        "span",
        "section-hint",
        " · 模式=" + String((timelineData && timelineData.mode) || "-")
          + " · 舱=" + String((timelineData && timelineData.capsule_id) || "-")
          + (timelineData && timelineData.entity_ref ? " · 实体=" + String(timelineData.entity_ref) : "")
          + " · 共 " + String((timelineData && timelineData.total_nodes) || 0) + " 节点 / " + chains.length + " 条版本链"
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
          "槽位=" + String(ch.slot_key || "standalone")
            + " · 作用域=" + String(ch.binding_scope || "-")
            + " · 版本数=" + String(ch.length || nodes.length)
            + (headNode && headNode.capsule_status === "frozen" ? " · 已封存只读" : "")
        )
      );
      chHdr.appendChild(
        createEl(
          doc,
          "span",
          "section-hint",
          "Root=" + String(ch.root_id || "-") + " → Head=" + String(headId || "-")
        )
      );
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

  function bindExplorerDomEvents(doc, win, ctx) {
    const authForm = doc.getElementById("auth-form");
    const tokenInput = doc.getElementById("token-input");
    const clearBtn = doc.getElementById("clear-token-btn");
    const filterForm = doc.getElementById("explorer-filter-form");
    const resetBtn = doc.getElementById("explorer-reset-btn");
    const prevBtn = doc.getElementById("explorer-page-prev");
    const nextBtn = doc.getElementById("explorer-page-next");
    const tlForm = doc.getElementById("timeline-lookup-form");

    if (authForm) {
      authForm.addEventListener("submit", (ev) => {
        ev.preventDefault();
        ctx.onAuthSubmit(tokenInput ? tokenInput.value : "");
      });
    }
    if (clearBtn) clearBtn.addEventListener("click", () => ctx.onClearSession());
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
    const expTab = doc.querySelector('.nav-tab[data-view="explorer"]');
    if (expTab) expTab.addEventListener("click", () => ctx.onTabActivated());
    if (win && typeof win.addEventListener === "function") {
      win.addEventListener("synapse:select-capsule", (ev) => {
        const capId = ev && ev.detail && ev.detail.capsuleId ? String(ev.detail.capsuleId) : "";
        ctx.onSelectCapsuleShortcut(capId);
      });
    }
  }

  function wireBrowserExplorer() {
    if (typeof document === "undefined" || typeof window === "undefined") return;
    const tokenSession = createTokenSession();
    const apiInput = document.getElementById("api-base-input");
    const tlFeedback = document.getElementById("timeline-feedback");
    const capDatalist = document.getElementById("explorer-capsule-options");
    let currentOffset = 0;
    let hasLoadedCards = false;
    let selectedNodeId = "";

    const getBase = () => {
      if (apiInput && apiInput.value) return apiInput.value;
      return shared && typeof shared.resolveDefaultApiBase === "function"
        ? shared.resolveDefaultApiBase(window.location)
        : "http://127.0.0.1:8765";
    };
    const setNotice = (msg) => {
      if (!tlFeedback) return;
      tlFeedback.hidden = !msg;
      tlFeedback.textContent = msg ? String(msg) : "";
    };

    async function populateCapsules() {
      const tok = tokenSession.get();
      if (!tok || !capDatalist) return;
      try {
        const ov = await apiRequest(
          window.fetch.bind(window), getBase(), tok, "GET", "/v1/explorer/overview?include_doctor=false"
        );
        const ids = ["core_self", ...((ov && ov.capsules) || []).map((c) => String(c.capsule_id))];
        const opts = Array.from(new Set(ids)).map((id) => {
          const o = createEl(document, "option");
          o.setAttribute("value", id);
          return o;
        });
        capDatalist.replaceChildren(...opts);
      } catch (_ignored) {
        // Non-blocking datalist hint
      }
    }

    async function refreshCards() {
      const tok = tokenSession.get();
      if (!tok) return;
      const filters = readFiltersFromDom(document, currentOffset);
      try {
        const data = await apiRequest(window.fetch.bind(window), getBase(), tok, "GET", buildNodesQuery(filters));
        hasLoadedCards = true;
        renderArchiveCards(document, data, {
          tagQuery: filters.tagQuery,
          selectedNodeId,
          onOpenTimeline: handleOpenTimeline,
        });
      } catch (err) {
        const summaryEl = document.getElementById("explorer-count-summary");
        if (summaryEl) summaryEl.textContent = err instanceof Error ? err.message : "档案加载失败";
      }
    }

    async function handleOpenTimeline(opts) {
      const tok = tokenSession.get();
      if (!tok) {
        setNotice("请先在顶部输入本地会话 Token 并连接。");
        return;
      }
      selectedNodeId = opts.selectedCardId || (opts.mode === "node" ? String(opts.nodeId || "").trim() : selectedNodeId);
      highlightSelectedCard(document, selectedNodeId);
      syncTimelineInputs(document, opts);
      if (!opts.preserveNotice) setNotice("正在查询不可变版本链...");
      try {
        const tlData = await apiRequest(window.fetch.bind(window), getBase(), tok, "GET", buildTimelineQuery(opts));
        renderTimeline(document, tlData, handleRollback);
        if (!opts.preserveNotice) setNotice("");
      } catch (err) {
        setNotice(err instanceof Error ? err.message : "时间线查询失败");
      }
    }

    async function handleRollback(opts) {
      const tok = tokenSession.get();
      try {
        const body = buildRollbackPayload(opts);
        const res = await apiRequest(window.fetch.bind(window), getBase(), tok, "POST", "/v1/explorer/rollback", body);
        setNotice(
          "不可变追加回滚成功：新节点 " + String(res.new_node_id)
            + "（supersedes=" + String(res.supersedes)
            + "，reverted_from=" + String(res.reverted_from)
            + "）；历史 .md 原文件哈希保持不变。"
        );
        await Promise.all([
          handleOpenTimeline({ mode: "node", nodeId: res.new_node_id, preserveNotice: true }),
          refreshCards(),
        ]);
      } catch (err) {
        setNotice(err instanceof Error ? err.message : "追加回滚失败");
      }
    }

    bindExplorerDomEvents(document, window, {
      onAuthSubmit(rawToken) {
        tokenSession.set(rawToken);
        currentOffset = 0;
        hasLoadedCards = false;
        populateCapsules();
        refreshCards();
      },
      onClearSession() {
        tokenSession.clear();
        currentOffset = 0;
        hasLoadedCards = false;
        selectedNodeId = "";
        clearExplorerViewDom(document, setNotice);
      },
      onFilterApply() { currentOffset = 0; refreshCards(); },
      onPageStep(delta) { currentOffset = Math.max(0, currentOffset + delta); refreshCards(); },
      onOpenTimeline: handleOpenTimeline,
      onTabActivated() {
        if (tokenSession.get() && !hasLoadedCards) refreshCards();
      },
      onSelectCapsuleShortcut(capsuleId) {
        const capFilter = document.getElementById("explorer-capsule-filter");
        if (capFilter) capFilter.value = capsuleId;
        currentOffset = 0;
        if (tokenSession.get()) refreshCards();
      },
    });
  }

  const exportsObj = {
    FORBIDDEN_PRIVILEGE_FIELDS,
    ZONE_LABELS,
    apiRequest,
    assertNoForbiddenFields,
    buildApiUrl,
    buildNodesQuery,
    buildRollbackPayload,
    buildTimelineQuery,
    createTokenSession,
    filterNodesByTag,
    normalizeLoopbackBase,
    renderArchiveCards,
    renderTimeline,
  };

  if (typeof module !== "undefined" && module.exports) {
    module.exports = exportsObj;
  } else {
    globalScope.SynapseExplorerUI = exportsObj;
    if (typeof document !== "undefined") {
      if (document.readyState === "loading") {
        document.addEventListener("DOMContentLoaded", wireBrowserExplorer);
      } else {
        wireBrowserExplorer();
      }
    }
  }
})(typeof globalThis !== "undefined" ? globalThis : window);
