/* Only currently authorized, active Explorer cards enter the spatial index. */
(function defineCatalogue(root) {
  "use strict";
  const node = typeof module !== "undefined" && module.exports;
  const explorer = node ? require("./explorer.js") : root.SynapseExplorerUI;
  const zones = (node ? require("./inbox.js") : root.SynapseInboxUI).ZONE_LABELS;
  const nameOf = key => zones[key].split(" ").slice(1).join(" ");
  const label = record => record.title || record.id;
  const valid = row => row && row.effective_status === "active" && row.locked === false &&
    row.privacy_level !== "vault_secret" && row.capsule_status !== "frozen" &&
    typeof row.id === "string" && !!row.id.trim() && Object.hasOwn(zones, row.zone) &&
    typeof row.capsule_id === "string" && typeof row.immune === "boolean";
  const byId = id => document.getElementById(id);
  const button = (text, click) => {
    const el = make("button", text);
    el.type = "button";
    el.addEventListener("click", click);
    return el;
  };
  function make(tag, text) {
    const el = document.createElement(tag);
    if (text !== undefined) el.textContent = String(text);
    return el;
  }

  // The API has offsets but no snapshot token. Stop on drift rather than
  // silently presenting duplicates or omissions as an exhaustive result.
  async function pages(request, signal, receive) {
    const seen = new Set();
    let offset = 0, total = null;
    do {
      signal.throwIfAborted();
      if (offset > 100000) throw new Error("超过可查询的分页上限");
      const path = explorer.buildNodesQuery({ effectiveStatus:"active", limit:200, offset });
      const page = await request("GET", path, undefined, signal);
      signal.throwIfAborted();
      if (!Number.isSafeInteger(page.total) || page.total < 0 || page.offset !== offset ||
          !Number.isInteger(page.limit) || page.limit < 1 || page.limit > 200 ||
          !Array.isArray(page.nodes) || page.nodes.length > page.limit ||
          offset + page.nodes.length > page.total) throw new Error("分页数据格式异常");
      if (total !== null && page.total !== total) throw new Error("加载期间记忆总数发生变化");
      total = page.total;
      if (!page.nodes.length && offset < total) throw new Error("分页意外中断");
      for (const item of page.nodes) {
        if (!valid(item)) throw new Error("页面包含不适用于星海的记录");
        if (seen.has(item.id)) throw new Error("检测到重复记录，分页可能已变化");
        seen.add(item.id);
      }
      offset += page.nodes.length;
      receive(page.nodes, offset, total);
    } while (offset < total);
  }

  function matches(record, query) {
    return !query || [record.id, record.title, record.content, record.capsule_id, record.entity_ref,
      zones[record.zone]].some(part => typeof part === "string" && part.toLowerCase().includes(query));
  }

  function mount(request, openWorkspace, onGraphics) {
    const session = new AbortController(), { signal } = session;
    const on = (id, event, handler) => byId(id).addEventListener(event, handler, {signal});
    const click = (id, handler) => on(id, "click", handler);
    const shell = byId("universe"), overlay = byId("sky-panels"), canvas = byId("star-field");
    const filters = byId("sky-filters"), search = byId("sky-search"), detail = byId("sky-detail");
    const query = byId("sky-query"), capsule = byId("sky-capsule"), immune = byId("sky-immunity");
    const neighbors = byId("sky-neighbors"), card = byId("sky-card");
    const records = new Map();
    let visible = [], results = [], zone = "", selected = null, index = 0;
    let loading = null, relation = null, total = null, problem = "", dirty = false;
    let pendingId = "", spotlight = "", missing = false;
    let dwellTimer = 0, previewJob = null, previewVisible = false;
    let lastRender = 0, lastCount = 0;
    const dates = byId("sky-time-panel");
    const listButton = byId("sky-list"), searchButton = byId("sky-search-open");
    let searchOrigin = searchButton, listItem = null;
    const room = root.VestigeUniverse.mount({
      title: id => label(records.get(id)),
      onSelect: showDetails,
      onHover: hoverLinks,
      onWorkspace: () => openWorkspace(),
      onGraphics,
      onEscape: escapePanel,
      onImmerse: () => time.pause(),
      arrival: true,
    });
    const time = root.VestigeChronology.mount(signal, illuminate => {
      index = 0;
      render(false,true,illuminate);
    });
    const perPage = 6;
    function panel(next) {
      if (next) stopPreview();
      time.display(next === dates);
      for (const box of [filters, search, detail]) box.hidden = box !== next;
      byId("sky-filter-open").setAttribute("aria-expanded", String(next === filters));
      searchButton.setAttribute("aria-expanded", String(next === search));
      listButton.setAttribute("aria-expanded", String(next === search && searchOrigin === listButton));
      if (next !== detail) listItem = null;
      if (next) next.scrollTop = 0;
    }
    function closeDetails() {
      relation?.abort();
      relation = null;
      selected = null;
      neighbors.replaceChildren();
      card.replaceChildren();
      room.select(null, false);
      room.setEdges([]);
      if (spotlight) {
        spotlight = "";
        render(true,true);
      }
    }
    function dismiss(returnFocus = true) {
      const previous = listItem;
      const opener = !dates.hidden ? byId("sky-time") :
        !search.hidden ? searchOrigin : !filters.hidden ? byId("sky-filter-open") : canvas;
      closeDetails();
      if (returnFocus && previous?.isConnected) {
        panel(search);
        previous.focus();
        return;
      }
      panel(null);
      if (returnFocus) opener.focus({preventScroll:true});
    }
    function escapePanel() {
      if (search.hidden && filters.hidden && detail.hidden && dates.hidden) return false;
      dismiss();
      return true;
    }
    function filtered() { return !!(zone || capsule.value || immune.value || time.filtered); }
    function updateStatus() {
      const n = records.size;
      const shown = filtered() ? "筛选 " + (visible.length - (spotlight ? 1 : 0)) + " / " + n : n + " 颗记忆";
      byId("sky-status").textContent = "已连接 · " + (problem ? "部分 " + n : loading ? "加载中" : shown);
      const text = byId("sky-progress-text");
      const info = total === null ? "" : " · " + n + " / " + total;
      text.textContent = problem ? problem + info : loading ? (pendingId ? "正在查找对应记忆" : "正在载入记忆") + info :
        missing ? "当前星海中未找到这条活跃记忆" :
        !n ? "当前身份没有可见的活跃记忆" : !visible.length ? "没有符合筛选条件的记忆" : "";
      byId("sky-progress").hidden = !text.textContent;
      byId("sky-retry").hidden = !missing && !problem && (n > 0 || !!loading);
      byId("sky-cancel").hidden = !loading;
      byId("sky-reset").hidden = !!loading || !!problem || !filtered() || visible.length > 0;
      byId("sky-filter-open").classList.toggle("filtered", filtered());
      byId("sky-time").disabled = !!loading;
      shell.dataset.catalogue = loading ? "loading" : problem ? "partial" : "ready";
    }

    function renderResults() {
      const term = query.value.trim().toLowerCase();
      results = visible.filter(r => matches(r, term));
      const end = Math.min(index + perPage, results.length);
      const list = byId("sky-results");
      const focused = list.contains(document.activeElement) ? document.activeElement.dataset.memoryId : null;
      list.replaceChildren();
      for (const row of results.slice(index,end)) {
        const item = button("", () => locate(row.id));
        item.append(make("strong", label(row)), make("small", nameOf(row.zone) + " · " + row.capsule_id));
        item.dataset.memoryId = row.id;
        list.append(item);
        if (row.id === focused) item.focus({preventScroll:true});
      }
      const scope = filtered() ? "当前筛选" : "已加载";
      byId("sky-found").textContent = scope + " · " + (results.length ? results.length + " 条记忆" : "没有匹配的记忆");
      byId("sky-range").textContent = !results.length ? "" : (index+1) + "–" + end + " / " + results.length;
      byId("sky-prev").disabled = !index;
      byId("sky-next").disabled = end >= results.length;
    }
    function filterChoices() {
      const counts = new Map(), caps = new Set();
      for (const row of records.values()) {
        caps.add(row.capsule_id);
        counts.set(row.zone, (counts.get(row.zone) || 0) + 1);
      }
      const value = capsule.value;
      capsule.replaceChildren(new Option("全部胶囊", ""));
      for (const key of [...caps].sort()) capsule.add(new Option(key, key));
      if (caps.has(value)) capsule.value = value;
      const list = byId("sky-zones");
      list.replaceChildren();
      for (const key of ["", ...Object.keys(zones)]) {
        const item = button(key ? nameOf(key) : "全部星域", () => {
          zone = key;
          apply();
        });
        item.className = "zone-choice";
        item.dataset.zone = key;
        if (key) item.style.setProperty("--zone-color", "var(--zone-" + key + ")");
        item.append(make("span", key ? counts.get(key) || 0 : records.size));
        list.append(item);
      }
    }
    function render(reframe, fromTime = false, illuminate = false) {
      if (!fromTime) time.replace(Array.from(records.values()).filter(r => (!zone || r.zone === zone) &&
        (!capsule.value || r.capsule_id === capsule.value) && (!immune.value || String(r.immune) === immune.value)));
      visible = spotlight ? [...time.rows, records.get(spotlight)] : time.rows;
      for (const el of byId("sky-zones").children) {
        el.setAttribute("aria-pressed", String(el.dataset.zone === zone));
      }
      room.setData(visible, { reframe, illuminate });
      if (selected) room.setEdges(selected.pairs);
      if (!search.hidden) renderResults();
      updateStatus();
      lastCount = records.size;
      lastRender = performance.now();
    }
    function apply() {
      pendingId = "";
      missing = false;
      closeDetails();
      index = 0;
      render(true);
    }
    function reset() {
      zone = capsule.value = immune.value = "";
      time.reset();
      apply();
    }
    async function refresh(target = "") {
      loading?.abort();
      dirty = false;
      pendingId = target;
      missing = false;
      const job = loading = new AbortController();
      dismiss(false);
      time.reset();
      records.clear();
      results = [];
      total = null;
      index = 0;
      problem = "";
      zone = immune.value = "";
      filterChoices();
      render(true);
      try {
        await pages(request, job.signal, (batch, offset, count) => {
          for (const row of batch) records.set(row.id,row);
          total = count;
          if (!lastCount || offset === total || performance.now()-lastRender > 250) {
            filterChoices();
            render(!selected && (lastCount === 0 || (offset === total && !room.controlled())), false, true);
          } else updateStatus();
        });
      } catch (err) {
        if (job !== loading || signal.aborted) return;
        problem = job.signal.aborted ? "已停止加载" : "未完整载入 · " + err.message;
      }
      if (job !== loading || signal.aborted) return;
      loading = null;
      if (lastCount !== records.size) {
        filterChoices();
        render(false);
      }
      if (pendingId && !shell.hidden) fromWorkspace(pendingId);
      updateStatus();
    }

    function fromWorkspace(id) {
      dismiss(false);
      pendingId = id;
      missing = false;
      if (!loading) {
        if (records.has(id)) {
          pendingId = "";
          // A direct jump may be outside a user's search scope. Only include
          // that already-authorized record while its drawer is open.
          if (!visible.some(row => row.id === id)) {
            spotlight = id;
            render(false,true);
          }
          locate(id);
        } else missing = true;
      }
      updateStatus();
    }

    function locate(id) {
      if (!visible.some(row => row.id === id)) return false;
      const fromSearch = !search.hidden;
      if (fromSearch && searchOrigin === listButton) {
        listItem = Array.from(byId("sky-results").children).find(button => button.dataset.memoryId === id);
      }
      room.select(id);
      room.focusNode(id);
      if (fromSearch) detail.querySelector(".sky-close").focus({preventScroll:true});
      return true;
    }
    function stopPreview() {
      clearTimeout(dwellTimer);
      previewJob?.abort();
      previewJob = null;
      if (previewVisible) {
        previewVisible = false;
        room.setEdges(selected?.pairs || []);
      }
    }
    function visibleLinks(data,id) {
      if (!Array.isArray(data.edges) || !data.center_ids?.includes(id) || data.hops !== 1) {
        throw new Error("关系响应异常");
      }
      const allowed = new Set(visible.map(record => record.id));
      return data.edges.filter(e => (e.source_id === id || e.target_id === id) &&
        allowed.has(e.source_id) && allowed.has(e.target_id));
    }
    function hoverLinks(id) {
      stopPreview();
      if (!id || !records.has(id) || selected || loading || shell.hidden ||
          !filters.hidden || !search.hidden || !dates.hidden || signal.aborted) return;
      // One cancellable query on intentional dwell, never per orbit frame.
      dwellTimer = setTimeout(async () => {
        const job = previewJob = new AbortController();
        try {
          const path = root.SynapseGraphUI.buildGraphQuery({centerNodeId:id,hops:1,maxNodes:60});
          const data = await request("GET",path,undefined,job.signal);
          if (job !== previewJob || signal.aborted || selected) return;
          const links = visibleLinks(data,id);
          if (!links.length) return;
          previewVisible = true;
          room.setEdges(links.map(e => [e.source_id,e.target_id]));
        } catch {
          // Leave the tooltip usable. Opening the node supplies explicit retry.
          if (job === previewJob) stopPreview();
        }
      },450);
    }
    async function localLinks(row) {
      const job = relation = new AbortController();
      const path = root.SynapseGraphUI.buildGraphQuery({ centerNodeId:row.id, hops:1, maxNodes:60 });
      neighbors.textContent = "正在查询一跳关系…";
      try {
        const data = await request("GET", path, undefined, job.signal);
        if (job !== relation || signal.aborted) return;
        const links = visibleLinks(data,row.id);
        selected.pairs = links.map(e => [e.source_id,e.target_id]);
        room.setEdges(selected.pairs);
        const note = data.truncated ? " · 已截断" : "";
        neighbors.textContent = "当前星海内的一跳关系 · " + links.length + note;
        for (const edge of links) {
          const forward = row.id === edge.source_id;
          const other = records.get(forward ? edge.target_id : edge.source_id);
          const link = button(label(other), () => locate(other.id));
          link.append(make("span", (forward ? "→ " : "← ") + edge.edge_type +
            (Number.isFinite(edge.weight) ? " · " + edge.weight : "")));
          neighbors.append(link);
        }
      } catch (err) {
        if (job !== relation || signal.aborted) return;
        neighbors.textContent = "一跳关系未载入";
        neighbors.append(button("重新查询", () => localLinks(row)));
      }
    }
    function showDetails(id) {
      const row = records.get(id);
      if (!row) return dismiss(false);
      if (spotlight && spotlight !== id) {
        spotlight = "";
        render(false,true);
      }
      if (pendingId || missing) {
        pendingId = "";
        missing = false;
        updateStatus();
      }
      relation?.abort();
      selected = { id, pairs:[] };
      room.setEdges([]);
      const dl = make("dl");
      const fields = [
        ["记忆胶囊", row.capsule_id], ["认知区", nameOf(row.zone)], ["创建时间", row.created_at],
        ["状态", "活跃"], ["可信等级", row.trust_tier], ["免疫状态", row.immune ? "免疫" : "可衰减"],
        ["实体", row.entity_ref], ["记忆 ID", id],
      ];
      for (const [key,value] of fields) if (value) dl.append(make("dt",key),make("dd",value));
      card.replaceChildren(make("h3",label(row)), make("p", row.content || ""), dl,
        explorer.buildProvenanceBlock(document,row.provenance));
      if (spotlight) card.prepend(make("small", "此记忆在筛选范围外，关闭详情即恢复筛选。"));
      panel(detail);
      localLinks(row);
    }
    function openSearch(origin = searchButton) {
      searchOrigin = origin;
      if (origin === listButton) query.value = "";
      pendingId = "";
      missing = false;
      closeDetails();
      updateStatus();
      panel(search);
      index = 0;
      renderResults();
      query.focus();
      query.select();
    }
    for (const el of overlay.querySelectorAll(".sky-close")) {
      el.addEventListener("click", () => dismiss(), {signal});
    }
    click("sky-filter-open", () => {
      if (!filters.hidden) return dismiss();
      closeDetails();
      panel(filters);
      filters.querySelector(".sky-close").focus();
    });
    click("sky-search-open", () => search.hidden ? openSearch() : dismiss());
    click("sky-list", () => openSearch(listButton));
    click("sky-instructions", () => { if (!dates.hidden) dismiss(false); });
    click("sky-time", () => {
      if (!dates.hidden) return dismiss();
      if (!byId("sky-help").hidden) byId("sky-instructions").click();
      pendingId = "";
      missing = false;
      closeDetails();
      panel(dates);
      updateStatus();
    });
    function turnPage(delta) {
      index += delta;
      renderResults();
      byId("sky-results").firstElementChild?.focus();
    }
    click("sky-prev", () => turnPage(-perPage));
    click("sky-next", () => turnPage(perPage));
    on("sky-query", "input", () => { index = 0; renderResults(); });
    on("sky-query", "keydown", e => {
      if (e.key === "Enter" && !e.isComposing && results[index]) {
        // Focus moves to a button. Do not activate it with this same keystroke.
        e.preventDefault();
        locate(results[index].id);
      }
    });
    document.addEventListener("keydown", e => {
      if (shell.hidden || e.isComposing || byId("preferences").open) return;
      if (e.key === "Escape" && !shell.classList.contains("immersive") && escapePanel()) {
        e.preventDefault();
        e.stopPropagation();
      } else if ((e.metaKey || e.ctrlKey) && !e.altKey && !e.shiftKey && e.code === "KeyK" &&
          !shell.classList.contains("immersive")) {
        e.preventDefault();
        openSearch();
      }
    }, {signal});
    on("sky-capsule", "change", apply);
    on("sky-immunity", "change", apply);
    click("sky-clear", reset);
    click("sky-reset", reset);
    click("sky-reload", () => refresh());
    click("sky-retry", () => refresh(pendingId));
    click("sky-cancel", () => loading?.abort());
    click("sky-focus", () => selected && room.focusNode(selected.id));
    click("sky-chain", () => selected && openWorkspace("explorer", selected.id));
    click("sky-graph", () => selected && openWorkspace("graph", selected.id));
    click("sky-review", () => openWorkspace("review"));
    function show(id = "") {
      overlay.hidden = false;
      const pending = byId("inbox-count");
      byId("sky-review").hidden = pending.hidden;
      byId("sky-review").textContent = pending.hidden ? "" : "待审核 " + pending.textContent;
      room.show();
      if (dirty || !shell.dataset.catalogue) refresh(id);
      else if (id || pendingId) fromWorkspace(id || pendingId);
    }
    function dispose() {
      session.abort();
      stopPreview();
      loading?.abort();
      relation?.abort();
      room.dispose();
      records.clear();
      selected = loading = relation = null;
      visible = results = [];
      query.value = immune.value = "";
      for (const id of ["sky-results","sky-card","sky-neighbors","sky-zones","sky-capsule",
        "sky-found","sky-range","sky-review","sky-progress-text"]) byId(id).replaceChildren();
      overlay.hidden = true;
      panel(null);
      delete shell.dataset.catalogue;
    }
    return { show, hide() { time.pause(); room.hide(); }, dispose, locate, refresh, search:openSearch,
      markDirty() { dirty = true; } };
  }

  const api = { pages, matches, mount };
  if (node) module.exports = api;
  else root.VestigeCatalogue = api;
})(globalThis);
