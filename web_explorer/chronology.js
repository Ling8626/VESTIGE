/* UTC time slices of the current authorized catalogue. No transport or write path. */
(function defineChronology(root) {
  "use strict";
  const day = 86400000;
  function timestamp(value) {
    if (typeof value !== "string" || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/.test(value)) return NaN;
    const date = value.slice(0,10), midnight = Date.parse(date+"T00:00:00Z");
    if (!Number.isFinite(midnight) || dateString(midnight) !== date) return NaN;
    return Date.parse(value);
  }
  const dateString = ms => new Date(ms).toISOString().slice(0,10);
  const instant = ms => new Date(ms).toISOString().slice(0,19).replace("T"," ");
  function ordered(rows) {
    return rows.map(row => ({row, ms:timestamp(row.created_at)})).filter(item => Number.isFinite(item.ms))
      .sort((a,b) => a.ms - b.ms || a.row.id.localeCompare(b.row.id));
  }
  // The first index after the inclusive endpoint, including all timestamp ties.
  function upper(rows, until) {
    let lo = 0, hi = rows.length;
    while (lo < hi) {
      const mid = (lo+hi) >>> 1;
      if (rows[mid].ms <= until) lo = mid+1;
      else hi = mid;
    }
    return lo;
  }
  function range(rows, start, end) {
    const from = Date.parse(start+"T00:00:00Z"), to = Date.parse(end+"T00:00:00Z");
    if (!Number.isFinite(from) || !Number.isFinite(to) || from > to ||
        dateString(from) !== start || dateString(to) !== end) return null;
    return rows.slice(upper(rows,from-1),upper(rows,to+day-1));
  }

  function mount(signal, change) {
    const get = id => document.getElementById(id);
    const listen = (id, type, fn) => get(id).addEventListener(type,fn,{signal});
    const panel = get("sky-time-panel"), toggle = get("sky-time");
    const start = get("time-start"), end = get("time-end"), seek = get("time-scrub");
    const rate = get("time-rate"), play = get("time-play"), note = get("time-note");
    const position = get("time-instant"), histogram = get("time-density");
    const ctx = histogram.getContext("2d");
    let all = [], indexed = [], section = [], shown = [];
    let useTime = false, valid = true, timer = 0, cursor = 0, tick = 0, cutoff = null;
    const stamp = () => section[0].ms + cursor;
    const duration = () => section.length ? section.at(-1).ms-section[0].ms : 0;

    function pause() {
      clearTimeout(timer);
      timer = 0;
      play.setAttribute("aria-pressed","false");
      play.querySelector("span").textContent = "播放";
    }
    function drawBars() {
      if (!ctx) return;
      const w = histogram.width, h = histogram.height;
      ctx.clearRect(0,0,w,h);
      if (!section.length) return;
      const bins = new Uint32Array(112);
      const span = duration() || 1;
      for (const item of section) bins[Math.round((item.ms-section[0].ms)/span*(bins.length-1))]++;
      const peak = Math.max(...bins);
      for (let i = 0; i < bins.length; ++i) {
        const height = bins[i] ? 8+(h-10)*Math.sqrt(bins[i]/peak) : 3;
        ctx.fillStyle = i*span <= cursor*(bins.length-1) ? "#c6b8fe" : "#626784";
        ctx.fillRect(i*w/bins.length+2,h-height,w/bins.length-4,height);
      }
    }
    function paint() {
      toggle.classList.toggle("time-active",useTime);
      toggle.title = useTime ? "创建时间筛选生效，点击修改或回到当前" : "按创建时间查看";
      get("universe").classList.toggle("time-sliced", useTime);
      const span = duration();
      const enabled = valid && span > 0;
      seek.disabled = play.disabled = rate.disabled = !enabled;
      seek.max = String(span || 1);
      seek.value = String(span ? cursor : 0);
      position.textContent = !section.length ? "无匹配时间" : instant(cutoff ?? stamp()) + " UTC";
      seek.setAttribute("aria-valuetext",position.textContent);
      get("time-count").textContent = shown.length + " / " + all.length + " 颗";
      get("time-day").disabled = !start.value && !section.length;
      const skipped = all.length-indexed.length;
      note.textContent = !valid ? "请填写有效的起止日期。画面保留上次有效范围。" :
        !all.length ? "当前范围没有记忆，请先调整星域或胶囊。" :
        !indexed.length ? "当前范围没有可识别的创建时间。" :
        !section.length ? "这段时间没有匹配的记忆。" :
        skipped ? skipped + " 条缺少有效时间，仅在回到当前时显示。" :
        !span ? "范围内只有一个创建时刻。" : "";
      drawBars();
    }
    function setCursor(next, notify = true) {
      cursor = Math.min(duration(), Math.max(0,Math.round(next)));
      cutoff = cursor === duration() ? null : stamp();
      const n = section.length ? upper(section,stamp()) : 0;
      const previous = shown.length;
      const update = !useTime || previous !== n;
      useTime = true;
      if (update) shown = section.slice(0,n).map(item => item.row);
      paint();
      if (notify && update) change(n > previous);
    }
    function applyDates(notify = true) {
      pause();
      const next = range(indexed,start.value,end.value);
      valid = !!next;
      if (!valid) { paint(); return; }
      section = next;
      useTime = false;
      setCursor(duration(),notify);
    }
    function present(notify = true) {
      pause();
      valid = true;
      cutoff = null;
      useTime = false;
      section = indexed;
      shown = all;
      cursor = duration();
      start.value = indexed.length ? dateString(indexed[0].ms) : "";
      end.value = indexed.length ? dateString(indexed.at(-1).ms) : "";
      paint();
      if (notify) change(false);
    }
    function replace(rows, reset = false) {
      pause();
      all = rows;
      indexed = ordered(rows);
      if (reset || !useTime || !valid) present(false);
      else {
        section = range(indexed,start.value,end.value) || [];
        shown = section.slice(0,upper(section, cutoff ?? Infinity)).map(item => item.row);
        cursor = section.length ? Math.min(duration(), Math.max(0,(cutoff ?? Infinity)-section[0].ms)) : 0;
        paint();
      }
    }
    function advance() {
      if (!timer || signal.aborted || document.hidden || panel.hidden) return pause();
      const now = performance.now();
      // Bound scene updates independently from the display frame rate.
      const next = cursor + Math.max(1, (now-tick)*duration()*Number(rate.value)/12000);
      tick = now;
      setCursor(next);
      if (cursor >= duration()) pause();
      else timer = setTimeout(advance,100);
    }
    listen("time-play","click",() => {
      if (timer) return pause();
      if (!duration() || !valid) return;
      if (cursor >= duration()) setCursor(0);
      play.setAttribute("aria-pressed","true");
      play.querySelector("span").textContent = "暂停";
      tick = performance.now();
      timer = setTimeout(advance,100);
    });
    listen("time-scrub","input",() => {
      pause();
      setCursor(seek.valueAsNumber);
    });
    listen("time-scrub","keydown", e => {
      if (e.metaKey || e.ctrlKey || e.altKey || !section.length || !valid) return;
      if (!["ArrowLeft","ArrowDown","ArrowRight","ArrowUp"].includes(e.key)) return;
      e.preventDefault();
      pause();
      const forward = e.key === "ArrowRight" || e.key === "ArrowUp";
      const index = forward ? upper(section,stamp()) : upper(section,stamp()-1)-1;
      const item = section[Math.max(0, Math.min(index,section.length-1))];
      setCursor(item.ms-section[0].ms);
    });
    for (const id of ["time-start","time-end"]) listen(id,"change",() => applyDates());
    listen("time-day","click",() => {
      const target = section.length && valid ? dateString(stamp()) : start.value;
      start.value = end.value = target;
      applyDates();
    });
    listen("time-now","click",() => present());
    document.addEventListener("visibilitychange",pause,{signal});
    listen("sky-immerse","click",pause);
    listen("sky-settings","click",pause);
    signal.addEventListener("abort", () => {
      pause();
      all = indexed = section = shown = [];
      start.value = end.value = note.textContent = position.textContent = get("time-count").textContent = "";
      seek.value = seek.max = rate.value = "1";
      seek.removeAttribute("aria-valuetext");
      toggle.hidden = panel.hidden = true;
      toggle.setAttribute("aria-expanded","false");
      toggle.classList.remove("time-active");
      toggle.title = "按创建时间查看";
      get("universe").classList.remove("time-sliced");
      ctx?.clearRect(0,0,histogram.width,histogram.height);
    },{once:true});
    toggle.hidden = false;
    return {
      replace, pause, reset: () => present(false),
      get rows() { return shown; },
      get filtered() { return useTime; },
      display(open) {
        if (!open) pause();
        panel.hidden = !open;
        toggle.setAttribute("aria-expanded",String(open));
        if (open) {
          panel.scrollTop = 0;
          panel.querySelector(".sky-close").focus({preventScroll:true});
        }
      },
    };
  }
  const api = { mount, timestamp, ordered, upper, range };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.VestigeChronology = api;
})(globalThis);
