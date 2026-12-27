/**
 * Synapse-Core v2.1.2 — Web Explorer View 1: Pending Review & Health Inbox
 * (Dual-Theme 3-Column Workbench + KPI + Six-Zone Bars + 6-Point Doctor + Conflict Center).
 *
 * Security invariants:
 * - Zero external CDN dependencies and strictly textContent-only DOM rendering.
 * - Bearer Token and theme selection stay strictly in memory (zero browser persistence).
 * - Client payload guard blocks FORBIDDEN_PRIVILEGE_FIELDS before sending any request.
 */

(function initSynapseInbox(globalScope) {
  "use strict";

  const DEFAULT_API_BASE = "http://127.0.0.1:8765";

  const FORBIDDEN_PRIVILEGE_FIELDS = Object.freeze([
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

  const DOCTOR_CHECKS = Object.freeze([
    { code: "hash_desync", label: "1. 账本与索引 SHA-256 对账" },
    { code: "version_chain_anomaly", label: "2. 版本链与槽位一致性" },
    { code: "strict_missing_provenance", label: "3. Strict 舱血统完整性" },
    { code: "broken_local_reference", label: "4. 本地引用与附件存在性" },
    { code: "source_content_hash_drift", label: "5. 源文档哈希漂移检测" },
    { code: "review_inbox_backlog", label: "6. 待审收件箱积压与健康" },
  ]);

  const ZONE_LABELS = Object.freeze({
    working: "Working 短期草稿",
    episodic: "Episodic 经历流水",
    factual: "Factual 客观事实",
    preference: "Preference 长期偏好",
    summary: "Summary 阶段摘要",
    procedural: "Procedural 执行 SOP",
  });

  function createEl(doc, tag, className, text) {
    const node = doc.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  // Destination requests are handled inside the live session, with no record
  // bodies in navigation state. Frozen records require their own explicit gate.
  function memoryLink(doc, node, destination = "sky") {
    if (!node?.id || node.locked || node.privacy_level === "vault_secret" ||
        node.capsule_status === "frozen" || node.effective_status !== "active") return null;
    const title = { sky:"星海定位", graph:"关系图谱", explorer:"版本时间线" }[destination];
    if (!title) return null;
    const link = createEl(doc, "button", "btn memory-link", title);
    link.setAttribute("type", "button");
    link.setAttribute("data-destination", destination);
    link.setAttribute("data-memory-id", node.id);
    return link;
  }

  function createTokenSession() {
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

  function createThemeController(doc) {
    let current = "dark";
    function apply(themeName) {
      current = themeName === "light" ? "light" : "dark";
      if (doc && doc.documentElement && doc.documentElement.dataset) {
        doc.documentElement.dataset.theme = current;
      }
      const btn = doc && typeof doc.getElementById === "function"
        ? doc.getElementById("theme-toggle-btn")
        : null;
      if (btn) {
        btn.title = current === "dark" ? "切换到浅色主题" : "切换到深色主题";
        btn.setAttribute("aria-label", btn.title);
      }
      return current;
    }
    return {
      get() {
        return current;
      },
      set: apply,
      toggle() {
        return apply(current === "dark" ? "light" : "dark");
      },
    };
  }

  function normalizeLoopbackBase(rawBase) {
    const trimmed = typeof rawBase === "string" ? rawBase.trim().replace(/\/+$/, "") : "";
    if (!trimmed) return DEFAULT_API_BASE;
    if (!/^https?:\/\/(127\.0\.0\.1|localhost)(:\d{1,5})?$/i.test(trimmed)) {
      throw new Error("仅允许连接本机回环地址（127.0.0.1 / localhost）。");
    }
    const port = trimmed.match(/:(\d+)$/);
    if (port && (Number(port[1]) < 1 || Number(port[1]) > 65535)) {
      throw new Error("端口应在 1～65535 之间。");
    }
    return trimmed;
  }

  function resolveDefaultApiBase(locationObj) {
    const origin = locationObj && typeof locationObj.origin === "string" ? locationObj.origin.trim() : "";
    const port = locationObj && locationObj.port ? String(locationObj.port).trim() : "";
    if (origin && port === "8765" && /^https?:\/\/(127\.0\.0\.1|localhost)(:\d{1,5})?$/i.test(origin)) {
      return origin;
    }
    return DEFAULT_API_BASE;
  }

  function buildApiUrl(baseUrl, path) {
    const safeBase = normalizeLoopbackBase(baseUrl);
    const cleanPath = String(path || "").startsWith("/") ? String(path) : "/" + String(path || "");
    return safeBase + cleanPath;
  }

  function assertNoForbiddenFields(obj) {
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

  function buildAdjudicatePayload(opts) {
    const decision = String((opts && opts.decision) || "").trim();
    if (!["approve_override", "convert_to_override", "reject"].includes(decision)) {
      throw new Error("无效的裁决类型：" + decision);
    }
    const payload = { decision };
    const ctx = opts && typeof opts.contextId === "string" ? opts.contextId.trim() : "";
    const reason = opts && typeof opts.reason === "string" ? opts.reason.trim() : "";
    if (decision === "convert_to_override") {
      if (!ctx) throw new Error("转为单次特例必须填写 context_id（如 ctx:hotfix_01）。");
      payload.context_id = ctx;
    }
    if (reason) payload.reason = reason;
    assertNoForbiddenFields(payload);
    return payload;
  }

  function renderCapsules(doc, caps, select) {
    const rail = doc.getElementById("sidebar-capsules");
    const grid = doc.getElementById("capsule-grid");
    const shortcut = (cap, className) => {
      const button = createEl(doc, "button", className);
      button.setAttribute("type", "button");
      button.setAttribute("data-capsule-shortcut", String(cap.capsule_id));
      button.addEventListener("click", () => select?.(String(cap.capsule_id)));
      return button;
    };
    if (!caps.length) {
      for (const el of [rail, grid]) {
        if (el) el.replaceChildren(createEl(doc, "div", "rail-empty", "当前没有可见胶囊"));
      }
      return;
    }
    if (rail) {
      rail.replaceChildren(...caps.map((cap) => {
        const button = shortcut(cap, "rail-capsule-btn");
        button.appendChild(createEl(doc, "span", "capsule-name", cap.capsule_id));
        button.appendChild(createEl(doc, "span", "capsule-value", cap.active_count));
        return button;
      }));
    }
    if (grid) {
      const header = createEl(doc, "div", "capsule-row capsule-header");
      for (const label of ["名称与状态", "活跃", "候选", "总计"]) {
        header.appendChild(createEl(doc, "span", "", label));
      }
      const rows = caps.map((cap) => {
        const button = shortcut(cap, "capsule-row");
        const name = createEl(doc, "span", "capsule-name", cap.capsule_id);
        name.appendChild(createEl(doc, "small", "", cap.rigor_profile + " · " + cap.capsule_status));
        button.appendChild(name);
        for (const key of ["active_count", "candidate_count", "total_visible_count"]) {
          button.appendChild(createEl(doc, "span", "capsule-value", cap[key]));
        }
        button.setAttribute("aria-label", cap.capsule_id + "，" + cap.rigor_profile + "，" + cap.capsule_status
          + "，活跃 " + cap.active_count + "，候选 " + cap.candidate_count + "，总计 " + cap.total_visible_count + "。查看档案");
        return button;
      });
      grid.replaceChildren(header, ...rows);
    }
  }

  function renderZones(doc, byZone) {
    const host = doc.getElementById("zone-breakdown");
    if (!host) return;
    const zones = Object.keys(ZONE_LABELS);
    const total = zones.reduce((sum, key) => sum + Number(byZone[key] || 0), 0);
    if (!total) {
      host.replaceChildren(createEl(doc, "p", "section-hint", "暂无可统计的认知区数据。"));
      return;
    }
    const ring = createEl(doc, "div", "zone-ring");
    ring.setAttribute("aria-hidden", "true");
    const center = createEl(doc, "div", "zone-center");
    center.appendChild(createEl(doc, "strong", "", total));
    center.appendChild(createEl(doc, "span", "", "可见节点"));
    ring.appendChild(center);
    const list = createEl(doc, "ul", "zone-list");
    const stops = [];
    let cumulative = 0;
    for (const zone of zones) {
      const count = Number(byZone[zone] || 0);
      const share = count * 100 / total;
      if (count > 0) {
        const end = cumulative + share;
        const gap = count === total ? 0 : Math.min(0.42, share / 6);
        stops.push("var(--zone-" + zone + ") " + cumulative + "% " + (end - gap) + "%");
        if (gap) stops.push("transparent " + (end - gap) + "% " + end + "%");
        cumulative = end;
      }
      const item = createEl(doc, "li", "zone-" + zone);
      const action = createEl(doc, "button", "zone-action");
      action.setAttribute("type", "button");
      action.setAttribute("data-zone-shortcut", zone);
      action.setAttribute("title", "查看该区的全部可见版本");
      const [english, ...label] = ZONE_LABELS[zone].split(" ");
      const name = createEl(doc, "span", "zone-name", label.join(" "));
      name.appendChild(createEl(doc, "small", "", english));
      action.appendChild(name);
      action.appendChild(createEl(doc, "span", "zone-count", count));
      const pct = count && share < 0.1 ? "<0.1%" : Number(share.toFixed(1)) + "%";
      action.appendChild(createEl(doc, "span", "zone-share", pct));
      item.appendChild(action);
      list.appendChild(item);
    }
    if (ring.style) ring.style.backgroundImage = "conic-gradient(" + stops.join(",") + ")";
    host.replaceChildren(ring, list);
  }

  function renderDashboard(doc, overview, onSelectCapsule) {
    const metrics = doc.getElementById("dashboard-metrics");
    const badge = doc.getElementById("caller-badge");
    const counts = overview.counts;
    const caps = overview.capsules;
    if (badge) {
      badge.className = "badge badge-ok";
      badge.textContent = String(overview.profile_id);
    }
    if (metrics) {
      const kpis = [
        ["可见节点", counts.total_visible_nodes, "is-accent"],
        ["记忆胶囊", caps.length],
        ["免疫节点", counts.immune_count],
        ["可衰减节点", counts.non_immune_count],
        ["锁定存根", counts.locked_secret_stubs_count],
        ["待审核", counts.pending_reviews_count, counts.pending_reviews_count > 0 ? "is-warn" : ""],
      ];
      metrics.replaceChildren(...kpis.map(([label, value, tone]) => {
        const item = createEl(doc, "div", tone ? "kpi-card " + tone : "kpi-card");
        item.appendChild(createEl(doc, "div", "kpi-label", label));
        item.appendChild(createEl(doc, "div", "kpi-value", value ?? "—"));
        return item;
      }));
    }
    renderZones(doc, counts.by_zone || {});
    renderCapsules(doc, caps, onSelectCapsule);
  }

  function updateSidebarDoctorCard(doc, stateClass, title, meta) {
    const card = doc.getElementById("sidebar-doctor-card");
    const titleEl = doc.getElementById("sidebar-doctor-title");
    const metaEl = doc.getElementById("sidebar-doctor-meta");
    if (card) card.className = "rail-doctor-card " + stateClass;
    if (titleEl) titleEl.textContent = title;
    if (metaEl) metaEl.textContent = meta;
  }

  function renderDoctor(doc, doctor, doctorAccess) {
    const summaryEl = doc.getElementById("doctor-summary");
    const restrictedEl = doc.getElementById("doctor-restricted-banner");
    const checksEl = doc.getElementById("doctor-checks-grid");
    const findingsEl = doc.getElementById("doctor-findings-list");

    const details = doc.getElementById("doctor-details");
    const restricted = doctorAccess === "forbidden_scoped_caller";
    const available = doctorAccess === "granted" && doctor && Array.isArray(doctor.findings)
      && typeof doctor.healthy === "boolean" && Number.isInteger(doctor.error_count)
      && Number.isInteger(doctor.warning_count);
    if (details) details.hidden = !available;
    if (!available) {
      const title = restricted ? "体检权限受限" : "暂无体检结果";
      if (summaryEl) summaryEl.replaceChildren();
      if (restrictedEl) {
        restrictedEl.hidden = false;
        restrictedEl.textContent = restricted ? "当前身份无权查看全仓体检报告。" : "尚未取得体检报告，请刷新总览。";
      }
      if (checksEl) checksEl.replaceChildren();
      if (findingsEl) findingsEl.replaceChildren();
      updateSidebarDoctorCard(doc, "is-idle", title, "");
      return;
    }

    if (restrictedEl) {
      restrictedEl.hidden = true;
      restrictedEl.textContent = "";
    }
    const findings = [...doctor.findings].sort((a, b) => Number(a.severity === "warning") - Number(b.severity === "warning"));
    const byCheck = new Map();
    for (const finding of findings) {
      byCheck.set(finding.check, (byCheck.get(finding.check) || 0) + 1);
    }

    const tone = doctor.error_count ? "err" : doctor.warning_count ? "warn" : "ok";
    const label = doctor.error_count ? "发现异常" : doctor.warning_count ? "有待关注项" :
      doctor.healthy ? "体检正常" : "请检查报告";
    const counts = doctor.error_count + " 项错误 · " + doctor.warning_count + " 项告警";
    if (summaryEl) {
      const result = createEl(doc, "div", "doctor-result is-" + tone);
      result.appendChild(createEl(doc, "strong", "", label));
      result.appendChild(createEl(doc, "span", "", counts));
      const meta = "扫描 " + doctor.nodes_scanned + " 个节点 · Schema v" + doctor.schema_user_version;
      summaryEl.replaceChildren(result, createEl(doc, "span", "section-hint", meta));
    }
    updateSidebarDoctorCard(doc, "is-" + tone, label, tone === "ok" ? "" : counts);

    if (checksEl) {
      const cards = DOCTOR_CHECKS.map((chk) => {
        const hitCount = byCheck.get(chk.code) || 0;
        const hasError = findings.some(f => f.check === chk.code && f.severity !== "warning");
        const card = createEl(doc, "div", "mini-card");
        card.appendChild(createEl(doc, "div", "mini-card-title", chk.label));
        const badge = createEl(
          doc,
          "span",
          hitCount === 0 ? "badge badge-ok" : hasError ? "badge badge-err" : "badge badge-warn",
          hitCount === 0 ? "正常" : (hasError ? "异常 " : "告警 ") + hitCount
        );
        const meta = createEl(doc, "div", "mini-card-meta");
        meta.appendChild(badge);
        meta.appendChild(createEl(doc, "span", "section-hint", " " + chk.code));
        card.appendChild(meta);
        return card;
      });
      checksEl.replaceChildren(...cards);
    }

    if (findingsEl) {
      if (findings.length === 0) {
        findingsEl.replaceChildren();
      } else {
        const rows = findings.map((f) => {
          const isWarn = String(f.severity) === "warning";
          const row = createEl(doc, "div", isWarn ? "finding-row is-warning" : "finding-row");
          const meta = createEl(doc, "div", "finding-meta");
          meta.appendChild(
            createEl(doc, "span", isWarn ? "badge badge-warn" : "badge badge-err", String(f.severity).toUpperCase())
          );
          meta.appendChild(createEl(doc, "span", "badge badge-neutral", String(f.check)));
          meta.appendChild(createEl(doc, "span", "", "code=" + String(f.code)));
          if (f.file_relpath) meta.appendChild(createEl(doc, "span", "", "file=" + String(f.file_relpath)));
          if (f.node_id) meta.appendChild(createEl(doc, "span", "", "node=" + String(f.node_id)));
          row.appendChild(meta);
          row.appendChild(createEl(doc, "div", "finding-msg", String(f.message || "")));
          return row;
        });
        findingsEl.replaceChildren(...rows);
      }
    }
  }

  function renderCompareBox(doc, heading, nodeObj, emptyText) {
    const box = createEl(doc, "div", "compare-box");
    box.appendChild(createEl(doc, "h4", "", heading));
    if (!nodeObj) {
      box.appendChild(createEl(doc, "div", "mini-card-meta", emptyText));
      return box;
    }
    if (nodeObj.locked || nodeObj.privacy_level === "vault_secret") {
      box.appendChild(createEl(doc, "div", "compare-title", nodeObj.public_alias || "[LOCKED SECRET]"));
      return box;
    }
    box.appendChild(createEl(doc, "div", "compare-title", nodeObj.title || nodeObj.id));
    box.appendChild(createEl(doc, "div", "compare-body", nodeObj.content || ""));
    const badges = Array.isArray(nodeObj.badges) ? nodeObj.badges.join(" ") : "";
    box.appendChild(
      createEl(
        doc,
        "div",
        "mini-card-meta",
        "ID=" + nodeObj.id + " · 状态=" + nodeObj.effective_status + (badges ? " · " + badges : "")
      )
    );
    const jump = memoryLink(doc, nodeObj);
    if (jump) box.appendChild(jump);
    return box;
  }

  function renderInbox(doc, inboxData, onAdjudicate) {
    const listEl = doc.getElementById("inbox-list");
    const countEl = doc.getElementById("inbox-count");
    const items = Array.isArray(inboxData && inboxData.items) ? inboxData.items : [];
    if (countEl) {
      countEl.hidden = !items.length;
      countEl.className = items.length > 0 ? "count-pill has-pending" : "count-pill";
      countEl.textContent = String(items.length);
    }
    if (!listEl) return;

    if (items.length === 0) {
      listEl.replaceChildren(createEl(doc, "div", "mini-card-meta", "当前没有待审核的冲突或候选。"));
      return;
    }

    const cards = items.map((item) => {
      const card = createEl(doc, "details", "review-card");
      card.setAttribute("data-review-id", String(item.review_id));

      const summary = createEl(doc, "summary", "review-summary");
      const candidate = item.candidate_node;
      const title = candidate?.locked || candidate?.privacy_level === "vault_secret"
        ? candidate.public_alias || "[LOCKED SECRET]"
        : candidate?.title || item.review_id;
      summary.appendChild(createEl(doc, "span", "review-title", title));
      summary.appendChild(createEl(doc, "small", "", [item.capsule_id, item.entity_ref].filter(Boolean).join(" · ")));
      card.appendChild(summary);
      const hdr = createEl(doc, "div", "review-header");
      hdr.appendChild(
        createEl(
          doc,
          "div",
          "mini-card-title",
          "单号 " + item.review_id + " · 舱=" + item.capsule_id + (item.entity_ref ? " · 实体=" + item.entity_ref : "") + (item.slot_key ? " · 槽位=" + item.slot_key : "")
        )
      );
      hdr.appendChild(createEl(doc, "span", "badge badge-warn", String(item.reason || "待人工裁决")));
      card.appendChild(hdr);

      const cmp = createEl(doc, "div", "review-compare");
      cmp.appendChild(renderCompareBox(doc, "候选提案（Candidate）", item.candidate_node, "候选节点不可见"));
      cmp.appendChild(renderCompareBox(doc, "现有活跃规则（Existing Active）", item.existing_active_node, "无现存覆盖目标（新晋升候选）"));
      card.appendChild(cmp);

      const controls = createEl(doc, "div", "review-controls");
      const canConvert = item.scope !== "core_self" && Boolean(item.slot_key);
      const ctxInput = createEl(doc, "input");
      ctxInput.setAttribute("type", "text");
      ctxInput.setAttribute("autocomplete", "off");
      ctxInput.setAttribute("aria-label", "特例 context_id");
      ctxInput.setAttribute("placeholder", "特例 context_id（如 ctx:hotfix_01）");
      if (!canConvert) ctxInput.hidden = true;

      const reasonInput = createEl(doc, "input");
      reasonInput.setAttribute("type", "text");
      reasonInput.setAttribute("autocomplete", "off");
      reasonInput.setAttribute("aria-label", "审批备注（可选）");
      reasonInput.setAttribute("placeholder", "可选审批备注");

      const btnApprove = createEl(doc, "button", "btn btn-approve", "批准覆盖");
      btnApprove.setAttribute("type", "button");
      btnApprove.addEventListener("click", () => {
        if (typeof onAdjudicate === "function") {
          onAdjudicate(item.review_id, { decision: "approve_override", reason: reasonInput.value });
        }
      });

      const btnConvert = createEl(doc, "button", "btn btn-override", "转为单次特例");
      btnConvert.setAttribute("type", "button");
      if (!canConvert) btnConvert.hidden = true;
      btnConvert.addEventListener("click", () => {
        if (typeof onAdjudicate === "function") {
          onAdjudicate(item.review_id, {
            decision: "convert_to_override",
            contextId: ctxInput.value,
            reason: reasonInput.value,
          });
        }
      });

      const btnReject = createEl(doc, "button", "btn btn-reject", "驳回候选");
      btnReject.setAttribute("type", "button");
      btnReject.addEventListener("click", () => {
        if (typeof onAdjudicate === "function") {
          onAdjudicate(item.review_id, { decision: "reject", reason: reasonInput.value });
        }
      });

      const reasonLabel = createEl(doc, "label", "field-group");
      reasonLabel.appendChild(createEl(doc, "span", "field-label", "审批备注（可选）"));
      reasonLabel.appendChild(reasonInput);
      const ctxLabel = createEl(doc, "label", "field-group");
      ctxLabel.hidden = !canConvert;
      ctxLabel.appendChild(createEl(doc, "span", "field-label", "转为单次特例时必填"));
      ctxLabel.appendChild(ctxInput);
      controls.appendChild(reasonLabel);
      controls.appendChild(ctxLabel);
      controls.appendChild(btnApprove);
      controls.appendChild(btnConvert);
      controls.appendChild(btnReject);
      card.appendChild(controls);
      return card;
    });

    listEl.replaceChildren(...cards);
  }

  async function apiRequest(fetchImpl, baseUrl, token, method, path, bodyObj, signal) {
    if (!token) throw new Error("请先输入本地会话 Bearer Token。");
    const url = buildApiUrl(baseUrl, path);
    const headers = { Authorization: "Bearer " + token };
    const init = { method, headers, signal, cache: "no-store", redirect: "error", credentials: "omit" };
    if (bodyObj !== undefined) {
      assertNoForbiddenFields(bodyObj);
      headers["Content-Type"] = "application/json";
      init.body = JSON.stringify(bodyObj);
    }
    let resp;
    try {
      resp = await fetchImpl(url, init);
    } catch (err) {
      if (err.name === "AbortError") throw err;
      const error = new Error("无法连接本地 API，请检查地址、端口和服务状态。");
      error.code = "NETWORK";
      throw error;
    }
    if (!resp.ok) {
      const description = resp.status === 403 ? "无权执行此操作" : "本地请求失败";
      const error = new Error(description + "（HTTP " + resp.status + "）");
      error.status = resp.status;
      throw error;
    }
    const data = await resp.json().catch(() => null);
    if (!data || typeof data !== "object" || Array.isArray(data)) throw new Error("本地 API 响应格式异常。");
    return data;
  }

  function validateOverview(overview, inbox) {
    const counts = overview.counts;
    const totals = ["total_visible_nodes", "pending_reviews_count", "immune_count",
      "non_immune_count", "locked_secret_stubs_count"];
    const valid = (value) => Number.isSafeInteger(value) && value >= 0;
    if (!overview.profile_id || !Array.isArray(overview.capsules) || !Array.isArray(inbox.items)
        || !totals.every((key) => valid(counts?.[key]))
        || !Object.keys(ZONE_LABELS).every((zone) => valid(counts.by_zone?.[zone]))) {
      throw new Error("总览或审核数据不完整，请检查 API 服务。");
    }
  }

  function mount(request, report, selectCapsule) {
    const byId = (id) => document.getElementById(id);
    const refreshBtn = byId("refresh-inbox-btn");
    let revision = 0;
    let deferredDoctor = false;

    // The overview can also scan the entire vault. Keep the same authenticated
    // handshake, but do not put that disk scan on the path to the first frame.
    async function refresh({deferDoctor = false} = {}) {
      const current = ++revision;
      byId("doctor-report").removeAttribute("aria-busy");
      refreshBtn.disabled = true;
      try {
        const [overview, inbox] = await Promise.all([
          request("GET", "/v1/explorer/overview" + (deferDoctor ? "?include_doctor=false" : "")),
          request("GET", "/v1/explorer/inbox"),
        ]);
        if (current !== revision) return;
        validateOverview(overview, inbox);
        renderDashboard(document, overview, selectCapsule);
        renderDoctor(document, overview.doctor, overview.doctor_access);
        deferredDoctor = overview.doctor_access === "skipped";
        if (deferredDoctor) {
          byId("doctor-restricted-banner").textContent = "打开总览时将自动检查记忆库。";
          updateSidebarDoctorCard(document, "is-idle", "尚未体检", "");
        }
        renderInbox(document, inbox, adjudicate);
        const choices = overview.capsules.map(({ capsule_id }) => {
          const option = document.createElement("option");
          option.value = capsule_id;
          return option;
        });
        byId("explorer-capsule-options").replaceChildren(...choices);
        const date = new Date(overview.generated_at);
        const when = Number.isFinite(date.getTime()) ? date.toLocaleString("zh-CN", { hour12: false }) : "";
        report("上次同步 " + when);
      } finally {
        if (current === revision) refreshBtn.disabled = false;
      }
    }

    async function inspectOnDemand() {
      if (!deferredDoctor || refreshBtn.disabled) return;
      deferredDoctor = false;
      const current = revision;
      const reportBox = byId("doctor-report");
      reportBox.setAttribute("aria-busy","true");
      byId("doctor-restricted-banner").textContent = "正在检查记忆库，数据较多时需要稍等。";
      updateSidebarDoctorCard(document, "is-idle", "正在体检", "");
      refreshBtn.disabled = true;
      try {
        // The aggregate endpoint returns the actual permission state for
        // scoped callers without attempting a privileged doctor request.
        const result = await request("GET", "/v1/explorer/overview");
        if (current !== revision) return;
        renderDoctor(document, result.doctor, result.doctor_access);
        const details = byId("doctor-details");
        details.open = !details.hidden && byId("view-inbox").dataset.focus === "doctor-heading";
      } catch {
        if (current !== revision) return;
        renderDoctor(document, null, "unavailable");
        deferredDoctor = true;
      } finally {
        if (current === revision) {
          refreshBtn.disabled = false;
          reportBox.removeAttribute("aria-busy");
        }
      }
    }

    async function adjudicate(reviewId, opts) {
      try {
        await request("POST", "/v1/explorer/inbox/" + encodeURIComponent(reviewId) + "/adjudicate",
          buildAdjudicatePayload(opts));
        try {
          await refresh();
          report("审核完成，已更新总览。");
        } catch (err) {
          if (err.name !== "AbortError") report("裁决已提交，总览刷新失败，请重新刷新。", true);
        }
      } catch (err) {
        if (err.name !== "AbortError") report(err.message, true);
      }
    }

    function clear() {
      revision++;
      deferredDoctor = false;
      byId("doctor-report").removeAttribute("aria-busy");
      refreshBtn.disabled = false;
      for (const id of ["dashboard-metrics", "capsule-grid", "zone-breakdown", "doctor-summary",
        "doctor-checks-grid", "doctor-findings-list", "doctor-restricted-banner", "inbox-list",
        "inbox-count", "explorer-capsule-options"]) byId(id).replaceChildren();
      byId("inbox-count").hidden = true;
      byId("doctor-details").open = false;
      byId("doctor-restricted-banner").hidden = true;
      byId("caller-badge").className = "badge badge-neutral";
      byId("caller-badge").textContent = "未连接";
      byId("sidebar-capsules").replaceChildren(createEl(document, "div", "rail-empty", "连接后显示可见胶囊"));
      updateSidebarDoctorCard(document, "is-idle", "尚未体检", "");
    }

    refreshBtn.addEventListener("click", () => {
      report("正在刷新总览…");
      refresh().catch((err) => {
        if (err.name !== "AbortError") report("未能更新，仍显示上次结果。" + err.message, true);
      });
    });
    return { refresh, inspectOnDemand, clear };
  }

  const exportsObj = {
    mount,
    memoryLink,
    validateOverview,
    DEFAULT_API_BASE,
    DOCTOR_CHECKS,
    FORBIDDEN_PRIVILEGE_FIELDS,
    ZONE_LABELS,
    apiRequest,
    assertNoForbiddenFields,
    buildAdjudicatePayload,
    buildApiUrl,
    createThemeController,
    createTokenSession,
    normalizeLoopbackBase,
    renderDashboard,
    renderDoctor,
    renderInbox,
    resolveDefaultApiBase,
  };

  if (typeof module !== "undefined" && module.exports) {
    module.exports = exportsObj;
  } else {
    globalScope.SynapseInboxUI = exportsObj;
  }
})(typeof globalThis !== "undefined" ? globalThis : window);
