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
        btn.textContent = current === "dark" ? "☀ 浅色模式" : "☾ 深色模式";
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

  function renderSidebarCapsules(doc, caps, onSelectCapsule) {
    const railEl = doc.getElementById("sidebar-capsules");
    if (!railEl) return;
    if (!Array.isArray(caps) || caps.length === 0) {
      railEl.replaceChildren(createEl(doc, "div", "rail-empty", "当前无授权可见记忆舱"));
      return;
    }
    const btns = caps.map((c) => {
      const btn = createEl(doc, "button", "rail-capsule-btn");
      btn.setAttribute("type", "button");
      btn.setAttribute("data-capsule-shortcut", String(c.capsule_id));
      const top = createEl(doc, "div", "rail-capsule-top");
      top.appendChild(createEl(doc, "span", "", String(c.capsule_id)));
      top.appendChild(createEl(doc, "span", "badge badge-neutral", String(c.active_count || 0)));
      btn.appendChild(top);
      btn.appendChild(
        createEl(doc, "div", "rail-capsule-sub", String(c.rigor_profile) + " · " + String(c.capsule_status))
      );
      if (typeof onSelectCapsule === "function") {
        btn.addEventListener("click", () => onSelectCapsule(String(c.capsule_id)));
      }
      return btn;
    });
    railEl.replaceChildren(...btns);
  }

  function renderZoneBars(doc, byZone) {
    const zonesEl = doc.getElementById("zone-breakdown");
    if (!zonesEl) return;
    const zKeys = Object.keys(ZONE_LABELS);
    let total = 0;
    for (const k of zKeys) total += Number((byZone && byZone[k]) || 0);

    const rows = zKeys.map((zKey) => {
      const val = Number((byZone && byZone[zKey]) || 0);
      const pct = total > 0 ? Math.round((val / total) * 100) : 0;
      const row = createEl(doc, "div", "zone-bar-row");
      const head = createEl(doc, "div", "zone-bar-head");
      head.appendChild(createEl(doc, "span", "zone-bar-label", ZONE_LABELS[zKey]));
      head.appendChild(createEl(doc, "span", "zone-bar-val", "节点数：" + val + " (" + pct + "%)"));
      row.appendChild(head);
      const track = createEl(doc, "div", "zone-bar-track");
      const fill = createEl(doc, "div", "zone-bar-fill zone-" + zKey);
      if (fill.style) fill.style.width = String(pct) + "%";
      track.appendChild(fill);
      row.appendChild(track);
      return row;
    });
    zonesEl.replaceChildren(...rows);
  }

  function renderDashboard(doc, overview, onSelectCapsule) {
    const metricsEl = doc.getElementById("dashboard-metrics");
    const capsulesEl = doc.getElementById("capsule-grid");
    const badgeEl = doc.getElementById("caller-badge");
    const inboxCountEl = doc.getElementById("inbox-count");

    const counts = (overview && overview.counts) || {};
    const pendingCount = Number(counts.pending_reviews_count || 0);
    if (badgeEl) {
      badgeEl.className = "badge badge-ok";
      badgeEl.textContent = "已认证：" + String((overview && overview.profile_id) || "unknown");
    }
    if (inboxCountEl) {
      inboxCountEl.className = pendingCount > 0 ? "count-pill has-pending" : "count-pill";
      inboxCountEl.textContent = String(pendingCount);
    }

    const caps = Array.isArray(overview && overview.capsules) ? overview.capsules : [];
    if (metricsEl) {
      const kpis = [
        ["可见记忆节点", counts.total_visible_nodes || 0, ""],
        ["待审冲突 / 候选", pendingCount, pendingCount > 0 ? "is-warn" : "is-ok"],
        ["免疫核心节点", counts.immune_count || 0, "is-ok"],
        ["可衰减经历节点", counts.non_immune_count || 0, ""],
        ["锁定绝密存根", counts.locked_secret_stubs_count || 0, "is-warn"],
        ["可见记忆舱", caps.length, "is-indigo"],
      ];
      const nodes = kpis.map(([label, val, tone]) => {
        const card = createEl(doc, "div", tone ? "kpi-card " + tone : "kpi-card");
        card.appendChild(createEl(doc, "div", "kpi-label", label));
        card.appendChild(createEl(doc, "div", "kpi-value", val));
        return card;
      });
      metricsEl.replaceChildren(...nodes);
    }

    if (capsulesEl) {
      if (caps.length === 0) {
        capsulesEl.replaceChildren(createEl(doc, "div", "mini-card-meta", "当前无授权可见记忆舱"));
      } else {
        const cards = caps.map((c) => {
          const card = createEl(doc, "div", typeof onSelectCapsule === "function" ? "mini-card is-clickable" : "mini-card");
          card.appendChild(createEl(doc, "div", "mini-card-title", c.capsule_id));
          card.appendChild(createEl(doc, "div", "mini-card-meta", "Rigor=" + c.rigor_profile + " · 状态=" + c.capsule_status));
          card.appendChild(
            createEl(doc, "div", "mini-card-meta", "活跃 " + c.active_count + " · 候选 " + c.candidate_count + " · 总计 " + c.total_visible_count)
          );
          if (typeof onSelectCapsule === "function") {
            card.addEventListener("click", () => onSelectCapsule(String(c.capsule_id)));
          }
          return card;
        });
        capsulesEl.replaceChildren(...cards);
      }
    }

    renderZoneBars(doc, counts.by_zone || {});
    renderSidebarCapsules(doc, caps, onSelectCapsule);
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

    if (!doctor || doctorAccess === "forbidden_scoped_caller") {
      if (summaryEl) summaryEl.replaceChildren(createEl(doc, "span", "badge badge-warn", "权限受限"));
      if (restrictedEl) {
        restrictedEl.hidden = false;
        restrictedEl.textContent =
          "受限范围调用方无权读取全仓 Memory Doctor 体检报告（需 '*' 全仓 ACL）；当前仅展示已授权记忆舱与收件箱。";
      }
      if (checksEl) checksEl.replaceChildren();
      if (findingsEl) findingsEl.replaceChildren();
      updateSidebarDoctorCard(doc, "is-warn", "权限受限", "需全仓 '*' ACL 读取体检");
      return;
    }

    if (restrictedEl) {
      restrictedEl.hidden = true;
      restrictedEl.textContent = "";
    }

    const findings = Array.isArray(doctor.findings) ? doctor.findings : [];
    const byCheck = {};
    for (const f of findings) {
      const k = String(f.check || "unknown");
      byCheck[k] = (byCheck[k] || 0) + 1;
    }

    if (summaryEl) {
      const statusText = doctor.healthy
        ? "健康 · 0 错误 / 0 告警"
        : "发现异常 · " + doctor.error_count + " 错误 / " + doctor.warning_count + " 告警";
      const pill = createEl(doc, "span", doctor.healthy ? "badge badge-ok" : "badge badge-err", statusText);
      const meta = createEl(
        doc,
        "span",
        "section-hint",
        " · Schema v" + doctor.schema_user_version + " · 扫描 " + doctor.nodes_scanned + " 节点"
      );
      summaryEl.replaceChildren(pill, meta);
    }

    if (doctor.healthy) {
      updateSidebarDoctorCard(doc, "is-ok", "体检健康 PASS", "0 错误 · 扫描 " + doctor.nodes_scanned + " 节点");
    } else {
      const cls = Number(doctor.error_count || 0) > 0 ? "is-err" : "is-warn";
      updateSidebarDoctorCard(
        doc,
        cls,
        "检测到 " + doctor.error_count + " 项错误",
        doctor.warning_count + " 项告警 · 请查看右侧体检"
      );
    }

    if (checksEl) {
      const cards = DOCTOR_CHECKS.map((chk) => {
        const hitCount = byCheck[chk.code] || 0;
        const card = createEl(doc, "div", "mini-card");
        card.appendChild(createEl(doc, "div", "mini-card-title", chk.label));
        const badge = createEl(
          doc,
          "span",
          hitCount === 0 ? "badge badge-ok" : "badge badge-err",
          hitCount === 0 ? "PASS (0)" : "异常 (" + hitCount + ")"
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
        findingsEl.replaceChildren(
          createEl(doc, "div", "mini-card-meta", "Memory Doctor 6 项体检全部通过，未发现数据漂移或异常。")
        );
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
    box.appendChild(createEl(doc, "div", "compare-title", nodeObj.title || nodeObj.public_alias || nodeObj.id));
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
    return box;
  }

  function renderInbox(doc, inboxData, onAdjudicate) {
    const listEl = doc.getElementById("inbox-list");
    const countEl = doc.getElementById("inbox-count");
    const items = Array.isArray(inboxData && inboxData.items) ? inboxData.items : [];
    if (countEl) {
      countEl.className = items.length > 0 ? "count-pill has-pending" : "count-pill";
      countEl.textContent = String(items.length);
    }
    if (!listEl) return;

    if (items.length === 0) {
      listEl.replaceChildren(createEl(doc, "div", "mini-card-meta", "当前待审收件箱已清空，无待裁决冲突或候选规则。"));
      return;
    }

    const cards = items.map((item) => {
      const card = createEl(doc, "article", "review-card");
      card.setAttribute("data-review-id", String(item.review_id));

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
      ctxInput.setAttribute("placeholder", "特例 context_id（如 ctx:hotfix_01）");
      if (!canConvert) ctxInput.hidden = true;

      const reasonInput = createEl(doc, "input");
      reasonInput.setAttribute("type", "text");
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

      controls.appendChild(reasonInput);
      controls.appendChild(ctxInput);
      controls.appendChild(btnApprove);
      controls.appendChild(btnConvert);
      controls.appendChild(btnReject);
      card.appendChild(controls);
      return card;
    });

    listEl.replaceChildren(...cards);
  }

  async function apiRequest(fetchImpl, baseUrl, token, method, path, bodyObj) {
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

  function wireBrowserApp() {
    if (typeof document === "undefined" || typeof window === "undefined") return;
    const tokenSession = createTokenSession();
    const themeCtrl = createThemeController(document);
    themeCtrl.set("dark");

    const apiInput = document.getElementById("api-base-input");
    const tokenInput = document.getElementById("token-input");
    const statusEl = document.getElementById("status-banner");
    const authForm = document.getElementById("auth-form");
    const clearBtn = document.getElementById("clear-token-btn");
    const refreshBtn = document.getElementById("refresh-inbox-btn");
    const themeBtn = document.getElementById("theme-toggle-btn");

    if (apiInput && !apiInput.value) {
      apiInput.value = resolveDefaultApiBase(window.location);
    }
    if (themeBtn) {
      themeBtn.addEventListener("click", () => themeCtrl.toggle());
    }

    const tabs = document.querySelectorAll(".nav-tab[data-view]");
    const panels = document.querySelectorAll(".view-panel[data-panel]");
    function activateView(target) {
      tabs.forEach((t) => {
        const active = t.getAttribute("data-view") === target;
        t.classList.toggle("is-active", active);
        t.setAttribute("aria-selected", active ? "true" : "false");
      });
      panels.forEach((p) => {
        const active = p.getAttribute("data-panel") === target;
        p.hidden = !active;
        p.classList.toggle("is-active", active);
      });
    }
    tabs.forEach((tab) => {
      tab.addEventListener("click", () => activateView(tab.getAttribute("data-view")));
    });

    const setStatus = (msg) => {
      if (statusEl) statusEl.textContent = String(msg);
    };
    const handleSelectCapsule = (capsuleId) => {
      activateView("explorer");
      window.dispatchEvent(new CustomEvent("synapse:select-capsule", { detail: { capsuleId } }));
    };

    async function refreshView1() {
      const token = tokenSession.get();
      const base = apiInput && apiInput.value ? apiInput.value : DEFAULT_API_BASE;
      setStatus("正在从本地安全 API 拉取总览、体检与待审队列...");
      try {
        const [overview, inbox] = await Promise.all([
          apiRequest(window.fetch.bind(window), base, token, "GET", "/v1/explorer/overview"),
          apiRequest(window.fetch.bind(window), base, token, "GET", "/v1/explorer/inbox"),
        ]);
        renderDashboard(document, overview, handleSelectCapsule);
        renderDoctor(document, overview.doctor, overview.doctor_access);
        renderInbox(document, inbox, handleAdjudicate);
        setStatus("已同步本地记忆仓状态（" + String(overview.generated_at || "") + "）");
      } catch (err) {
        setStatus(err instanceof Error ? err.message : "加载失败");
      }
    }

    async function handleAdjudicate(reviewId, opts) {
      const token = tokenSession.get();
      const base = apiInput && apiInput.value ? apiInput.value : DEFAULT_API_BASE;
      try {
        const payload = buildAdjudicatePayload(opts);
        const res = await apiRequest(
          window.fetch.bind(window),
          base,
          token,
          "POST",
          "/v1/explorer/inbox/" + encodeURIComponent(reviewId) + "/adjudicate",
          payload
        );
        setStatus("审批已完成：" + String(res.decision) + "（单号 " + String(res.review_id) + "）");
        await refreshView1();
      } catch (err) {
        setStatus(err instanceof Error ? err.message : "审批操作失败");
      }
    }

    if (authForm) {
      authForm.addEventListener("submit", (ev) => {
        ev.preventDefault();
        tokenSession.set(tokenInput ? tokenInput.value : "");
        refreshView1();
      });
    }
    if (clearBtn) {
      clearBtn.addEventListener("click", () => {
        tokenSession.clear();
        if (tokenInput) tokenInput.value = "";
        const badgeEl = document.getElementById("caller-badge");
        if (badgeEl) {
          badgeEl.className = "badge badge-neutral";
          badgeEl.textContent = "未连接";
        }
        const railCaps = document.getElementById("sidebar-capsules");
        if (railCaps) railCaps.replaceChildren(createEl(document, "div", "rail-empty", "连接后展示已授权记忆舱"));
        updateSidebarDoctorCard(document, "is-idle", "等待体检同步", "连接后自动执行 6 项白盒核验");
        setStatus("已清除内存会话 Token");
      });
    }
    if (refreshBtn) refreshBtn.addEventListener("click", () => refreshView1());
  }

  const exportsObj = {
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
    if (typeof document !== "undefined") {
      if (document.readyState === "loading") {
        document.addEventListener("DOMContentLoaded", wireBrowserApp);
      } else {
        wireBrowserApp();
      }
    }
  }
})(typeof globalThis !== "undefined" ? globalThis : window);
