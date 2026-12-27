/* Page lifetime only. Arrival transition runs once per page load and respects reduced motion. */
(function defineSkyEffects(root) {
  "use strict";
  let visited = false;
  const get = id => document.getElementById(id);
  const ease = x => x * x * (3 - 2 * x);

  function mount({ camera, signal, active, reduced, invalidate, arrival }) {
    const intro = get("sky-intro"), skip = get("sky-skip");
    const el = get("universe"), canvas = get("star-field");
    let enteredAt = null, lightAt = null, touched = false;

    function endIntro() {
      if (enteredAt === null) return;
      enteredAt = null;
      intro.hidden = true;
      el.classList.remove("entering");
      camera.interrupt();
      invalidate();
    }
    function begin() {
      if (!arrival || visited) return;
      visited = true;
      if (reduced() || !active()) return;
      enteredAt = performance.now();
      intro.hidden = false;
      el.classList.add("entering");
      invalidate();
    }
    function manual(event) {
      if (!active() || event.target === skip) return;
      touched = true;
      endIntro();
    }
    function suspend() {
      endIntro();
      lightAt = null;
    }
    function preferences() {
      if (reduced()) {
        endIntro();
        lightAt = null;
      }
      invalidate();
    }
    function frame(now) {
      let arrivalProgress = 1, spark = 1;
      if (enteredAt !== null) {
        const fraction = root.VestigeSpace.clamp((now - enteredAt) / 2850, 0, 1);
        const left = (1 - fraction) ** 3;
        camera.pose.distance = camera.target.distance * (1 + 0.22 * left);
        camera.pose.yaw = camera.target.yaw + 0.043 * left;
        camera.pose.pitch = camera.target.pitch - 0.018 * left;
        arrivalProgress = ease(fraction);
        if (fraction >= 1) endIntro();
      }
      if (lightAt !== null) {
        spark = root.VestigeSpace.clamp((now - lightAt) / 640, 0, 1);
        if (spark >= 1) lightAt = null;
      }
      if (enteredAt !== null || lightAt !== null) invalidate();
      return { arrival: arrivalProgress, spark };
    }

    for (const name of ["keydown", "pointerdown", "pointermove", "wheel"]) {
      el.addEventListener(name, manual, { capture: true, passive: true, signal });
    }
    skip.addEventListener("click", () => {
      endIntro();
      canvas.focus({ preventScroll: true });
    }, { signal });
    document.addEventListener("vestige-effects", preferences, { signal });
    signal.addEventListener("abort", suspend, { once: true });

    return {
      begin, frame, suspend,
      controlled: () => touched,
      entering: () => enteredAt !== null,
      light() {
        if (active() && enteredAt === null && !reduced()) lightAt = performance.now();
      },
    };
  }
  root.VestigeEffects = { mount };
})(window);
