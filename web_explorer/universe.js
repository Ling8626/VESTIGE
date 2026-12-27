/* An isolated viewport. The signed-in session supplies visible records and owns navigation. */
(function defineUniverse(root) {
  "use strict";
  const S = root.VestigeSpace;
  const byId = id => document.getElementById(id);
  const regionName = zone => root.SynapseInboxUI.ZONE_LABELS[zone].split(" ").slice(1).join(" ");

  // A bounded overlay pool is shared across every zoom level.
  function createLabels(container, focus, signal) {
    const slots = Array.from({ length: 14 }, () => {
      const button = document.createElement("button");
      button.type = "button";
      button.className = "sky-label";
      button.hidden = true;
      const slot = { button, group: null };
      button.addEventListener("click", () => focus(slot.group), { signal });
      container.append(button);
      return slot;
    });
    let nearGroups = [];
    function set(scene) {
      nearGroups = [...scene.clusters.values()]
        .filter(g => g.capsule)
        .sort((a,b) => b.members.length - a.members.length || a.key.localeCompare(b.key));
      for (const slot of slots) {
        slot.group = null;
        slot.button.hidden = true;
        slot.button.textContent = "";
        slot.button.removeAttribute("aria-label");
        slot.button.removeAttribute("title");
      }
    }
    function draw(scene, view, w, h, distance, selected) {
      const far = distance > 65;
      const groups = far ? scene.zones.values() : nearGroups;
      const used = [], blocked = selected && S.project(selected.position, view, w, h);
      const maxLabels = far ? 6 : w < 620 ? 4 : 8;
      let n = 0;
      for (const group of groups) {
        if (n >= maxLabels) break;
        const mid = S.project(group.center, view, w, h);
        if (!mid || mid.x < 0 || mid.x > w || mid.y < 0 || mid.y > h) continue;
        const offset = S.clamp(group.radius * h * .47 * S.FOCAL * view.lensScale / mid.depth, 14, 125);
        const name = far ? regionName(group.zone) : group.capsule;
        const width = far ? 88 : S.clamp(String(name).length * 9 + 24, 84, 180);
        const left = Math.round(mid.x - width/2);
        if (left < 6 || left + width > w - 6) continue;
        const top = [mid.y-offset-38, mid.y+offset+7, mid.y-offset-75, mid.y+offset+44].map(Math.round).find(y => {
          if (y < 96 || y + 32 > view.labelBottom) return false;
          if (y < 145 && (left < 275 || (w <= 820 && left+width > w-124))) return false;
          if (blocked && blocked.x > left-20 && blocked.x < left+width+20 &&
              blocked.y > y-16 && blocked.y < y+48) return false;
          return !used.some(b => left < b.end+4 && left+width+4 > b.left && Math.abs(y-b.top) < 36);
        });
        if (top === undefined) continue;
        const slot = slots[n++], el = slot.button;
        if (slot.group !== group) {
          slot.group = group;
          el.classList.toggle("is-cluster", !far);
          el.textContent = name;
          el.title = name + " · " + group.members.length + " 颗";
          el.setAttribute("aria-label", "聚焦" + (far ? "星域 " : "星团 ") + el.title);
          el.style.width = width + "px";
        }
        el.style.transform = "translate(" + left + "px," + top + "px)";
        el.hidden = false;
        used.push({left, end:left+width, top});
      }
      for (; n < slots.length; n++) slots[n].button.hidden = true;
    }
    return { set, draw };
  }

  function mount(options = {}) {
    const el = byId("universe"), canvas = byId("star-field");
    const status = byId("sky-status"), tip = byId("sky-hover");
    const controls = new AbortController(), { signal } = controls;
    let renderer = root.VestigeGL.create(canvas);
    const quality = new S.Quality(), choice = byId("sky-quality");
    quality.reset(choice.value);
    let dust = 1;
    const camera = new S.Camera();
    const labels = createLabels(byId("sky-labels"), focus, signal);
    const title = document.createElement("strong"), meta = document.createElement("span");
    tip.replaceChildren(title, meta);
    const reduced = () => document.documentElement.classList.contains("reduce-effects");
    const active = () => !!renderer && !signal.aborted && !el.hidden && !document.hidden;
    const immersive = () => el.classList.contains("immersive");
    let scene = S.layout([]), edges = [], selected = null, hovered = null, pointer = null;
    let frame = 0, lastTime = 0, width = 1, height = 1, ratio = 1, fit = true;
    const timePanel = byId("sky-time-panel");
    let lensScale = 1, shiftY = 0, labelBottom = 0;
    let targetScale = 1, targetShift = 0;
    // Re-centre the perspective projection over the unobstructed part of
    // the canvas. Picking and labels use this same off-axis frustum.
    function framing() {
      const open = !timePanel.hidden && !immersive();
      labelBottom = open ? timePanel.offsetTop - 8 : height - 94;
      const margin = Math.min(128,height*.22);
      targetScale = open ? S.clamp((labelBottom-margin-24)/(.68*height),.34,1) : 1;
      targetShift = open ? Math.max(0,1-(margin+labelBottom-24)/height) : 0;
      invalidate();
    }
    function viewOfCamera() {
      return Object.assign(S.basis(camera.pose),{ lensScale, shiftY, labelBottom });
    }

    function invalidate() {
      if (active() && !frame) frame = requestAnimationFrame(render);
    }
    const effects = root.VestigeEffects.mount({ camera, signal, active, reduced, invalidate,
      arrival:options.arrival });
    function size() {
      if (!active()) return;
      width = Math.max(1, canvas.clientWidth);
      height = Math.max(1, canvas.clientHeight);
      framing();
      const budget = quality.budget(width*height,root.devicePixelRatio || 1);
      ratio = budget.ratio;
      dust = budget.dust;
      const note = byId("quality-level");
      const value = choice.value === "auto" ? "· " + ["高画质","均衡","节能"][quality.level] : "";
      if (note.textContent !== value) note.textContent = value;
      const w = Math.round(width*ratio), h = Math.round(height*ratio);
      if (canvas.width !== w) canvas.width = w;
      if (canvas.height !== h) canvas.height = h;
      if (fit) {
        camera.home(scene, width/height, true);
        fit = false;
      }
      invalidate();
    }
    function hit(point, touch = false) {
      return S.pick(scene, viewOfCamera(), width, height, point.x, point.y, touch ? 18 : 10);
    }
    function hover(point) {
      pointer = immersive() ? null : point;
      invalidate();
    }
    function describe(point) {
      options.onHover?.(point?.id);
      canvas.classList.toggle("is-pointing", !!point);
      tip.hidden = !point;
      if (!point) {
        title.textContent = meta.textContent = "";
        return;
      }
      title.textContent = options.title?.(point.id) || point.id;
      meta.textContent = [regionName(point.zone), point.immune ? "免疫" : "可衰减", point.capsule].filter(Boolean).join(" · ");
    }
    function render(now) {
      frame = 0;
      if (!active()) return;
      if (quality.sample(lastTime ? now-lastTime : 0)) size();
      const dt = lastTime ? Math.max(.001, Math.min(.05, (now-lastTime)/1000)) : 1/60;
      const held = input.advance(dt);
      const moving = !effects.entering() && camera.step(dt, reduced());
      const lights = effects.frame(now);
      lastTime = held || moving ? now : 0;
      const blend = reduced() ? 1 : 1-Math.exp(-dt*18);
      lensScale += (targetScale-lensScale)*blend;
      shiftY += (targetShift-shiftY)*blend;
      if (Math.abs(targetScale-lensScale)+Math.abs(targetShift-shiftY) > .0004) invalidate();
      else { lensScale = targetScale; shiftY = targetShift; }
      const view = viewOfCamera();
      const next = pointer ? hit(pointer) : null;
      if (hovered !== next) {
        describe(next);
        hovered = next;
        if (edges.length) renderer.relationships(scene, edges, hovered?.id || selected?.id);
      }
      if (hovered) {
        const x = S.clamp(pointer.x+16, 8, width-tip.offsetWidth-8);
        const y = pointer.y + tip.offsetHeight + 28 < height ? pointer.y+16 : pointer.y-tip.offsetHeight-16;
        tip.style.transform = "translate(" + Math.round(x) + "px," + Math.max(8, Math.round(y)) + "px)";
      }
      try {
        renderer.draw(view, ratio, selected?.index ?? -1, hovered?.index ?? -1, lights, dust);
      } catch {
        unavailable("failed");
        return;
      }
      if (!immersive()) labels.draw(scene, view, width, height, camera.pose.distance, selected);
      byId("sky-back").disabled = !camera.history.length;
      if (held || moving) invalidate();
    }

    function select(id, notify = true) {
      selected = scene.byId.get(id) || null;
      renderer?.relationships(scene, edges, selected?.id);
      if (notify) options.onSelect?.(selected?.id ?? null);
      invalidate();
    }
    function focus(group) {
      if (!group) return false;
      hover(null);
      camera.focus(group, width/height, reduced());
      canvas.focus({preventScroll:true});
      invalidate();
      return true;
    }
    function home() {
      hover(null);
      if (selected) select(null);
      camera.home(scene, width/height, reduced());
      invalidate();
    }
    function back() {
      if (selected) select(null);
      camera.back(reduced());
      invalidate();
    }
    function help(show) {
      byId("sky-help").hidden = !show;
      byId("sky-instructions").setAttribute("aria-expanded", String(show));
    }
    function immerse() {
      el.classList.toggle("immersive");
      framing();
      if (immersive()) options.onImmerse?.();
      canvas.focus({preventScroll:true});
      hover(null);
      help(false);
    }
    function escape() {
      if (immersive()) immerse();
      else if (!byId("sky-help").hidden) help(false);
      else if (options.onEscape?.()) return;
      else if (selected) select(null);
      else if (camera.history.length) back();
      else home();
    }
    function click(point, twice, touch) {
      const star = hit(point, touch);
      if (star) {
        if (selected !== star) select(star.id);
        if (twice) focus(star);
      } else if (twice) immerse();
      else if (selected) select(null);
    }
    function mode(name) {
      camera.interrupt();
      camera.mode = name;
      for (const item of ["orbit","fly"]) byId("sky-" + item).setAttribute("aria-pressed", String(item === name));
    }
    function button(name, handler) {
      byId("sky-" + name).addEventListener("click", () => {
        handler();
        if (active()) canvas.focus({preventScroll:true});
      }, { signal });
    }
    const input = root.VestigeControls.bind(canvas, camera,
      { click, hover, escape, immerse, home, active, invalidate }, signal);
    button("orbit", () => mode("orbit"));
    button("fly", () => mode("fly"));
    button("back", back);
    button("home", home);
    button("immerse", immerse);
    button("instructions", () => help(byId("sky-help").hidden));
    byId("sky-workbench").hidden = !options.onWorkspace;
    if (options.onWorkspace) button("workbench", options.onWorkspace);
    function visibility() {
      if (active()) size();
      else {
        effects.suspend();
        input.release();
        cancelAnimationFrame(frame);
        frame = lastTime = 0;
        quality.clear();
        pointer = hovered = null;
        describe(null);
      }
    }
    function unavailable(state) {
      if (state === "failed") renderer?.dispose();
      renderer = null;
      visibility();
      byId("quality-level").textContent = "";
      options.onGraphics?.(state);
    }
    canvas.addEventListener("webglcontextlost", event => {
      event.preventDefault();
      unavailable("lost");
    }, {signal});
    canvas.addEventListener("webglcontextrestored", () => {
      if (renderer) return;
      try {
        renderer = root.VestigeGL.create(canvas);
        renderer.catalogue(scene);
        renderer.relationships(scene, edges, selected?.id);
      } catch {
        unavailable("failed");
        return;
      }
      visibility();
      options.onGraphics?.("restored");
    }, {signal});
    choice.addEventListener("change", () => {
      quality.reset(choice.value);
      byId("quality-level").textContent = "";
      size();
    }, {signal});
    const observer = new ResizeObserver(size);
    observer.observe(canvas);
    observer.observe(timePanel);
    document.addEventListener("visibilitychange", visibility, {signal});
    root.addEventListener("resize", size, {signal});
    function show() {
      el.hidden = false;
      size();
      effects.begin();
      canvas.focus({preventScroll:true});
    }
    function hide() {
      el.hidden = true;
      el.classList.remove("immersive");
      help(false);
      visibility();
    }
    function setData(records, { reframe = true, message = "", illuminate = false } = {}) {
      const previous = scene;
      scene = S.layout(records);
      labels.set(scene);
      renderer?.catalogue(scene, illuminate ? previous : null);
      if (illuminate && scene.points.length > previous.points.length) effects.light();
      selected = scene.byId.get(selected?.id) || null;
      pointer = hovered = null;
      describe(null);
      edges = [];
      status.textContent = message || ("已显示 " + scene.points.length + " 颗记忆星辰");
      if (reframe) fit = true;
      size();
    }
    function dispose() {
      if (signal.aborted) return;
      hide();
      observer.disconnect();
      controls.abort();
      renderer?.dispose();
      renderer = null;
      byId("quality-level").textContent = "";
      byId("sky-labels").replaceChildren();
      tip.replaceChildren();
      status.textContent = "";
      mode("orbit");
      canvas.width = canvas.height = 1;
      scene = S.layout([]);
      labels.set(scene);
      camera.home(scene, 1, true);
      selected = null;
      options = {};
      edges = [];
    }
    return {
      show, hide, dispose, setData, select, home, back, controlled:effects.controlled,
      focusNode: id => focus(scene.byId.get(id)),
      focusRegion: zone => focus(scene.zones.get(zone)),
      focusCapsule: id => {
        const points = scene.points.filter(p => p.capsule === id);
        return points.length > 0 && focus(S.bounds(points));
      },
      setEdges(pairs) {
        edges = Array.from(pairs);
        renderer?.relationships(scene, edges, hovered?.id || selected?.id);
        invalidate();
      },
      project(id) {
        const item = scene.byId.get(id);
        return item ? S.project(item.position, viewOfCamera(), width, height) : null;
      },
    };
  }
  root.VestigeUniverse = { mount };
})(window);
