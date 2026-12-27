/* Existing workbench destinations. Only this closure owns the live credential. */
(function mountWorkspace() {
  "use strict";

  const inbox = window.SynapseInboxUI;
  const byId = (id) => document.getElementById(id);
  const form = byId("auth-form");
  const address = byId("api-base-input");
  const input = byId("token-input");
  const disconnect = byId("clear-token-btn");
  const status = byId("status-banner");
  const recover = byId("recover-api");
  const syncStatus = byId("workspace-status");
  const navigation = document.querySelectorAll(".nav-tab");
  const panels = document.querySelectorAll("[data-panel]");
  const theme = inbox.createThemeController(document);
  const shell = window.VestigeShell.mount(theme);
  const credential = inbox.createTokenSession();
  let timer = 0;
  let lifetime = null;
  let base = "";
  let catalogue = null;
  let writing = null;
  let returnTo = null;
  const confirm = byId("confirm-change");
  const app = byId("application");

  function describe(id, fields) {
    const host = byId(id);
    host.replaceChildren();
    for (const [key, value] of fields) {
      if (!value) continue;
      const dt = document.createElement("dt");
      const dd = document.createElement("dd");
      dt.textContent = key;
      dd.textContent = value;
      host.append(dt, dd);
    }
  }

  async function confirmWrite(path, body, signal) {
    const rollback = path.endsWith("/rollback");
    const labels = { approve_override:"批准覆盖", convert_to_override:"转为单次特例", reject:"驳回候选" };
    byId("change-title").textContent = rollback ? "追加回滚版本" : labels[body.decision];
    byId("change-note").textContent = rollback
      ? "将按历史版本追加一条新记忆。原有版本链保留。"
      : "将向当前记忆库提交裁决。请核对审核单和处理方式。";
    describe("change-fields", rollback ? [
      ["当前版本", body.current_head_id], ["目标版本", body.target_historical_id],
    ] : [
      ["审核单", decodeURIComponent(path.split("/").at(-2))], ["特例", body.context_id], ["备注", body.reason],
    ]);
    confirm.returnValue = "";
    confirm.showModal();
    await new Promise(resolve => confirm.addEventListener("close", resolve, {once:true}));
    signal.throwIfAborted();
    byId("change-fields").replaceChildren();
    if (confirm.returnValue !== "apply") throw new DOMException("已取消", "AbortError");
  }

  function report(message, error = false) {
    syncStatus.textContent = message;
    syncStatus.classList.toggle("is-error", error);
  }

  async function request(method, path, body, localSignal) {
    const session = lifetime;
    if (!session) throw new DOMException("未连接", "AbortError");
    const signal = localSignal ? AbortSignal.any([session.signal, localSignal]) : session.signal;
    const write = method === "POST" && /\/(rollback|adjudicate)$/.test(path);
    if (write && writing) throw new Error("上次操作仍在提交，请稍候。");
    try {
      if (write) {
        writing = session;
        await confirmWrite(path, body, signal);
        signal.throwIfAborted();
        app.classList.add("submitting");
      }
      const result = await inbox.apiRequest(window.fetch.bind(window), base, credential.get(),
        method, path, body, signal);
      // A completed fetch can still be waiting for its response body when the user disconnects.
      signal.throwIfAborted();
      if (write) {
        catalogue?.markDirty();
        graph.invalidate();
        if (path.endsWith("/adjudicate")) archive.invalidate();
        else home.refresh().catch(err => {
          if (err.name !== "AbortError") report("回滚已提交，请重新刷新总览。", true);
        });
      }
      return result;
    } catch (err) {
      if (!signal.aborted && err.status === 401 && session === lifetime) {
        clearSession(form.hidden ? "会话已过期，请重新连接。" : "认证失败，请检查会话令牌。", true);
      }
      signal.throwIfAborted();
      throw err;
    } finally {
      if (write && writing === session) {
        writing = null;
        app.classList.remove("submitting");
      }
    }
  }

  const archive = window.SynapseExplorerUI.mount(request);
  const graph = window.SynapseGraphUI.mount(request);
  const home = inbox.mount(request, report, (capsuleId) => show("explorer", "", { capsuleId }));

  function highlight(view, jump) {
    for (const button of navigation) {
      const active = jump ? button.dataset.jump === jump : button.dataset.view === view;
      button.classList.toggle("is-active", active);
      if (active) button.setAttribute("aria-current", jump ? "location" : "page");
      else button.removeAttribute("aria-current");
    }
  }
  byId("timeline-drawer").addEventListener("timelineclose", () => highlight("explorer"));

  function show(view, jump = "", filters) {
    if (!lifetime || !form.hidden) return;
    if (jump === "timeline-heading") view = "explorer";
    if (jump === "decay-heading") view = "graph";
    highlight(view, jump);
    for (const panel of panels) panel.hidden = panel.dataset.panel !== view;
    const focus = view === "inbox" ? jump : "";
    byId("view-inbox").dataset.focus = focus;
    if (view === "inbox" && focus !== "inbox-heading") home.inspectOnDemand();
    byId("overview-back").hidden = !focus;
    if (view === "explorer") {
      archive.open(filters);
      if (jump === "timeline-heading") archive.panel(true);
    }
    if (view === "graph") graph.open();
    byId("doctor-details").open = focus === "doctor-heading" && !byId("doctor-details").hidden;
    const target = jump ? byId(jump) : byId("view-" + view).querySelector("h2");
    target.focus({ preventScroll: true });
    if (jump && (view !== "inbox" || window.innerWidth <= 820)) target.scrollIntoView({ block: "start" });
    else if (window.matchMedia("(max-width: 820px)").matches) target.scrollIntoView({ block: "start" });
    else window.scrollTo(0, 0);
  }

  function openWorkspace(view, id) {
    catalogue?.hide();
    app.hidden = false;
    if (view === "review") show("inbox", "inbox-heading");
    else if (view === "graph") { show(view); if (id) graph.locateNode(id); }
    else if (view === "explorer") { show(view); if (id) archive.locateNode(id); }
    else if (!Array.from(panels).some(p => !p.hidden)) show("inbox");
    else {
      const target = returnTo?.trigger;
      (target?.isConnected && target.getClientRects().length ? target : byId("to-universe")).focus({preventScroll:true});
      window.scrollTo(0, returnTo?.scroll || 0);
    }
    returnTo = null;
  }

  const notice = byId("graphics-notice");
  function graphics(state) {
    const lost = state === "lost", ready = state === "restored";
    notice.hidden = !state;
    byId("graphics-state").textContent = !state ? "" :
      lost ? "星海图形连接中断，等待浏览器恢复。工作台仍可正常使用。" :
      ready ? "星海已恢复，可以返回原来的视角。" :
      "无法显示三维星海，请检查浏览器的 WebGL 2 支持。工作台仍可正常使用。";
    byId("graphics-retry").disabled = byId("to-universe").disabled = lost;
    byId("graphics-retry").textContent = lost ? "等待恢复" : ready ? "返回星海" : "重试星海";
    if (!state || ready) return;
    if (state === "failed") {
      catalogue?.dispose();
      catalogue = null;
    }
    if (app.hidden) openWorkspace();
    if (!confirm.open && !byId("preferences").open) notice.focus();
  }
  byId("graphics-graph").addEventListener("click", () => openWorkspace("graph"));
  byId("graphics-list").addEventListener("click", () => openWorkspace("explorer"));
  byId("graphics-retry").addEventListener("click", () => openSky());

  function openSky(id = "") {
    if (!lifetime || !form.hidden) return;
    if (byId("graphics-retry").disabled) return notice.focus();
    if (!app.hidden) returnTo = { trigger: document.activeElement, scroll: window.scrollY };
    byId("to-universe").hidden = false;
    try {
      catalogue ??= window.VestigeCatalogue.mount(request, openWorkspace, graphics);
      app.hidden = true;
      catalogue.show(id);
      graphics("");
    } catch {
      graphics("failed");
    }
  }

  function clearSession(message, error = false) {
    clearTimeout(timer);
    recover.hidden = true;
    lifetime?.abort();
    lifetime = null;
    writing = returnTo = null;
    app.classList.remove("submitting");
    if (confirm.open) confirm.close();
    byId("change-fields").replaceChildren();
    byId("connection-info").replaceChildren();
    byId("view-inbox").dataset.focus = "";
    byId("overview-back").hidden = true;
    credential.clear();
    catalogue?.dispose();
    catalogue = null;
    graphics("");
    byId("to-universe").hidden = true;
    base = "";
    input.value = "";
    form.hidden = false;
    shell.setPending(false, error);
    shell.setConnected(false);
    for (const panel of panels) panel.hidden = true;
    for (const button of navigation) {
      button.disabled = true;
      button.classList.remove("is-active");
      button.removeAttribute("aria-current");
    }
    home.clear();
    archive.clear();
    graph.clear();
    report("");
    status.textContent = message;
    status.classList.toggle("is-error", error);
    if (error) {
      const invalidAddress = /端口|回环/.test(message);
      (invalidAddress ? address : input).focus();
    }
  }

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (lifetime || form.hidden) return;
    recover.hidden = true;
    try {
      base = inbox.normalizeLoopbackBase(address.value);
      credential.set(input.value);
      input.value = "";
      if (!credential.get()) throw new Error("请输入有效的会话令牌。");
      lifetime = new AbortController();
      const attempt = lifetime;
      const seconds = Number(byId("connect-timeout").value);
      if (seconds > 0) {
        timer = setTimeout(() => {
          if (lifetime === attempt) clearSession("等待本地服务超时，请检查地址或延长等待时间。", true);
        }, seconds * 1000);
      }
      status.textContent = "";
      status.classList.remove("is-error");
      shell.setPending(true);
      await home.refresh({deferDoctor:true});
      attempt.signal.throwIfAborted();
      clearTimeout(timer);
      form.hidden = true;
      shell.setPending(false);
      shell.setConnected(true, true);
      describe("connection-info", [["本地 API", base], ["当前身份", byId("caller-badge").textContent]]);
      byId("advanced-options").open = false;
      for (const button of navigation) button.disabled = false;
      openSky();
    } catch (err) {
      if (err.code === "NETWORK") {
        const fallback = inbox.resolveDefaultApiBase(window.location);
        const custom = base !== fallback;
        clearSession("连不上本地 API。请确认本地 Explorer 服务已启动（如 synapse-explorer 或 ./start_explorer.command），并核对 API 端口。", true);
        recover.textContent = "恢复默认地址 " + fallback;
        recover.hidden = !custom;
      } else if (err.name !== "AbortError") clearSession(err.message, true);
    }
  });
  function restoreAddress() {
    address.value = inbox.resolveDefaultApiBase(window.location);
    recover.hidden = true;
    status.textContent = "";
    shell.setPending(false);
    address.focus();
  }
  byId("restore-address").addEventListener("click", restoreAddress);
  recover.addEventListener("click", restoreAddress);
  byId("cancel-connect").addEventListener("click", () => {
    clearSession("连接已取消。");
    input.focus();
  });
  disconnect.addEventListener("click", () => {
    clearSession("已断开连接，页面中的记忆和令牌已清除。");
    input.focus();
  });
  byId("to-universe").addEventListener("click", () => openSky());
  byId("overview-back").addEventListener("click", () => show("inbox"));
  app.addEventListener("click", event => {
    const zone = event.target.closest("[data-zone-shortcut]")?.dataset.zoneShortcut;
    if (zone) return show("explorer", "", { zone });
    const link = event.target.closest("button[data-destination]");
    if (!link || !link.dataset.memoryId) return;
    const { destination, memoryId } = link.dataset;
    if (destination === "sky") openSky(memoryId);
    if (destination === "graph" || destination === "explorer") openWorkspace(destination, memoryId);
  });
  document.addEventListener("keydown", event => {
    if (app.hidden || confirm.open || byId("preferences").open || event.isComposing) return;
    if ((event.metaKey || event.ctrlKey) && !event.altKey && !event.shiftKey && event.code === "KeyK") {
      event.preventDefault();
      openSky();
      if (app.hidden) catalogue?.search();
    }
  });
  byId("sky-disconnect").addEventListener("click", () => disconnect.click());
  for (const button of navigation) {
    button.addEventListener("click", () => show(button.dataset.view || "inbox", button.dataset.jump));
  }
  window.addEventListener("pagehide", () => clearSession("请重新连接本地 API。"));
  address.value = inbox.resolveDefaultApiBase(window.location);
  theme.set("dark");
  clearSession("");
})();
