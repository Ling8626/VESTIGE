/* Pointer, touch, trackpad and keyboard navigation for a single mounted viewport. */
(function defineControls(root) {
  "use strict";
  const { FOCAL } = root.VestigeSpace;
  const movement = new Set(["KeyW", "KeyS", "KeyA", "KeyD", "KeyQ", "KeyE"]);
  function bind(canvas, camera, actions, signal) {
    const pointers = new Map(), keys = new Set();
    const on = (target, event, handler, options) =>
      target.addEventListener(event, handler, { ...options, signal });
    let start = null, lastTap = null, shift = false;

    function release() {
      keys.clear();
      for (const id of pointers.keys()) {
        if (canvas.hasPointerCapture(id)) canvas.releasePointerCapture(id);
      }
      pointers.clear();
      start = lastTap = null;
      shift = false;
    }
    function pan(dx, dy) {
      const scale = 2 * camera.pose.distance / (canvas.clientHeight * FOCAL);
      camera.move(-dx * scale, dy * scale, 0);
    }
    function position(event) {
      const rect = canvas.getBoundingClientRect();
      return { x: event.clientX - rect.left, y: event.clientY - rect.top };
    }
    function distance(a, b) { return Math.hypot(a.x - b.x, a.y - b.y); }
    function zoom(delta) {
      camera.zoom(delta);
    }
    function down(event) {
      if (![0, 2].includes(event.button)) return;
      canvas.focus({ preventScroll: true });
      camera.input();
      const point = position(event);
      canvas.setPointerCapture(event.pointerId);
      pointers.set(event.pointerId, point);
      start = pointers.size === 1 ? { ...point, moved: false, pan: event.button === 2 || event.ctrlKey } : null;
      actions.hover(null);
    }
    function move(event) {
      const point = position(event);
      const prev = pointers.get(event.pointerId);
      if (!prev) {
        if (!pointers.size && event.pointerType !== "touch") actions.hover(point);
        return;
      }
      if (start && !start.moved && distance(point, start) < 4) return;
      lastTap = null;
      pointers.set(event.pointerId, point);
      const dx = point.x - prev.x, dy = point.y - prev.y;
      if (pointers.size === 2) {
        const other = Array.from(pointers.values()).find(p => p !== point);
        zoom(Math.log(Math.max(1, distance(prev, other)) / Math.max(1, distance(point, other))));
        pan(dx / 2, dy / 2);
      } else if (start) {
        start.moved = true;
        if (start.pan) pan(dx, dy);
        else camera.turn(dx * .005, dy * .005);
      }
      actions.invalidate();
    }
    function up(event) {
      if (!pointers.delete(event.pointerId)) return;
      const click = start && !start.moved && !start.pan && event.button === 0;
      start = null;
      if (!click) return;
      const point = position(event);
      const double = lastTap && event.timeStamp - lastTap.time < 380 && distance(lastTap, point) < 11;
      lastTap = double ? null : { ...point, time: event.timeStamp };
      actions.click(point, !!double, event.pointerType === "touch");
    }
    function wheel(event) {
      if (event.metaKey || event.altKey) return;
      event.preventDefault();
      lastTap = null;
      const scale = event.deltaMode === 1 ? 16 : event.deltaMode === 2 ? canvas.clientHeight : 1;
      if (!event.ctrlKey && (event.shiftKey || Math.abs(event.deltaX) > Math.abs(event.deltaY) * .6)) {
        pan(event.deltaX * scale, event.deltaY * scale);
      } else {
        zoom(event.deltaY * scale * (event.ctrlKey ? .012 : .00165));
      }
      actions.hover(null);
      actions.invalidate();
    }
    function keydown(event) {
      if (!actions.active() || event.isComposing || event.metaKey || event.altKey || event.ctrlKey ||
          event.target.closest?.("input,textarea,select,[contenteditable],dialog,[role=textbox]")) return;
      if (event.code === "Space" && event.target.closest?.("button,summary,a")) return;
      lastTap = null;
      shift = event.shiftKey;
      if (movement.has(event.code)) {
        camera.input();
        actions.hover(null);
        keys.add(event.code);
      } else if (!event.repeat && event.code === "KeyH") actions.immerse();
      else if (!event.repeat && event.code === "Escape") actions.escape();
      else if (!event.repeat && event.code === "Space") actions.home();
      else return;
      event.preventDefault();
      actions.invalidate();
    }
    function advance(seconds) {
      if (!keys.size) return false;
      const axis = (a, b) => Number(keys.has("Key" + a)) - Number(keys.has("Key" + b));
      const x = axis("D","A"), y = axis("E","Q"), z = axis("W","S");
      const speed = Math.min(36, Math.max(1.8, camera.pose.distance * .45));
      const step = speed * seconds * (shift ? 3 : 1) / Math.max(1, Math.hypot(x,y,z));
      camera.move(x * step, y * step, z * step);
      return true;
    }
    on(canvas, "pointerdown", down);
    on(canvas, "pointermove", move);
    on(canvas, "pointerup", up);
    on(canvas, "pointercancel", release);
    on(canvas, "lostpointercapture", e => { if (pointers.has(e.pointerId)) release(); });
    on(canvas, "pointerleave", () => actions.hover(null));
    on(canvas, "wheel", wheel, { passive: false });
    on(canvas, "contextmenu", e => e.preventDefault());
    on(root, "keydown", keydown);
    on(root, "keyup", e => {
      shift = e.shiftKey;
      keys.delete(e.code);
    });
    on(root, "blur", release);
    on(document, "visibilitychange", release);
    on(document, "focusin", e => { if (e.target !== canvas) release(); });
    signal.addEventListener("abort", release);
    return { advance, release };
  }
  root.VestigeControls = { bind };
})(window);
