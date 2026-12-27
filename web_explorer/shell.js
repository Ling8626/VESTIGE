/* Decorative light on the connection screen only. No memory data or picking. */
(function initShell(scope) {
  "use strict";
  const byId = (id) => document.getElementById(id);

  function randomSequence(seed) {
    let state = seed;
    return () => {
      state = (Math.imul(1664525, state) + 1013904223) >>> 0;
      return state / 4294967296;
    };
  }

  function makeNoise(random) {
    const samples = Float32Array.from({ length: 128 * 128 }, () => random() - 0.5);
    const value = (x, y) => samples[(x & 127) + ((y & 127) << 7)];
    const blend = (x) => x * x * (3 - 2 * x);
    function noise(x, y) {
      const i = Math.floor(x);
      const j = Math.floor(y);
      const u = blend(x - i);
      const v = blend(y - j);
      const a = value(i, j) * (1 - u) + value(i + 1, j) * u;
      const b = value(i, j + 1) * (1 - u) + value(i + 1, j + 1) * u;
      return a * (1 - v) + b * v;
    }
    return (x, y, octaves) => {
      let sum = 0;
      let strength = 1;
      for (let i = 0; i < octaves; i++) {
        sum += noise(x, y) * strength;
        const nextX = 1.72 * x - 1.13 * y + 17;
        y = 1.13 * x + 1.72 * y + 9;
        x = nextX;
        strength *= 0.53;
      }
      return sum;
    };
  }

  // A low-resolution colour field underneath full-resolution dust. The two
  // offset distortion fields break up the contour without a per-frame loop.
  function gas(width, height) {
    const texture = document.createElement("canvas");
    const scale = Math.min(1, 576 / Math.max(width, height));
    const w = texture.width = Math.max(1, Math.round(width * scale));
    const h = texture.height = Math.max(1, Math.round(height * scale));
    const ctx = texture.getContext("2d");
    if (!ctx) return null;
    const image = ctx.createImageData(w, h);
    const pixels = image.data;
    const random = randomSequence(244);
    const noise = makeNoise(random);
    let offset = 0;
    for (let j = 0; j < h; j++) {
      const y = j / h - 0.5;
      for (let i = 0; i < w; i++) {
        const x = (i / w - 0.5) * Math.min(1.9, w / h);
        const warp = noise(x * 3, y * 3 + 27, 4);
        const flow = noise(x * 5 + warp, y * 5 + warp + 8, 6);
        const ridge = y + 0.49 * x + 0.13 * warp + 0.088 * flow;
        const strand = Math.exp(-Math.abs(ridge) * 10);
        const broad = Math.exp(-ridge * ridge * 9);
        const detail = noise(10 * x + flow, 16 * y - warp, 5);
        const strength = Math.max(0, 0.7 + flow * 0.92 + detail * 0.57);
        const haze = (broad * 0.5 + strand * 1.25) * strength;
        const bright = Math.min(1, 0.21 + 1.6 * Math.abs(x));
        const cool = 0.5 + 0.5 * Math.sin(4 * x - 2 * y + flow);
        const grain = random() * 1.7;
        pixels[offset++] = 5 + grain + haze * bright * (12 + cool * 11) + broad * 2;
        pixels[offset++] = 7 + grain + haze * bright * (20 - cool * 7) + broad * 3;
        pixels[offset++] = 16 + grain + haze * bright * (36 + cool * 9) + broad * 8;
        pixels[offset++] = 255;
      }
    }
    ctx.putImageData(image, 0, 0);
    return texture;
  }

  function drawSky() {
    const dust = byId("dust");
    const glints = byId("glints");
    const w = dust.clientWidth;
    const h = dust.clientHeight;
    if (!w || !h) return;
    const dpr = Math.min(scope.devicePixelRatio || 1, 2, Math.sqrt(5500000 / (w * h)));
    for (const canvas of [dust, glints]) {
      canvas.width = Math.round(w * dpr);
      canvas.height = Math.round(h * dpr);
    }
    const sky = dust.getContext("2d");
    const light = glints.getContext("2d");
    if (!sky || !light) return;
    sky.scale(dpr, dpr);
    light.scale(dpr, dpr);
    const texture = gas(w, h);
    if (texture) sky.drawImage(texture, 0, 0, w, h);
    const random = randomSequence(9441);
    const colours = ["201,215,255", "240,234,255", "171,196,255", "246,219,188"];
    const count = Math.min(6500, w * h / 600);
    for (let i = 0; i < count; i++) {
      const x = random() * w;
      const clustered = i > count * 0.69;
      const y = clustered ? h * 0.5 - (x - w / 2) * 0.49 + (random() + random() - 1) * h * 0.32 : random() * h;
      // Keep the brightest points clear of the centred wordmark and subtitle.
      const distance = Math.abs(x - w * 0.5);
      const luminosity = random() ** 6 * Math.min(1, 0.15 + (distance / 175) ** 3);
      const radius = (0.27 + luminosity * 0.83) * (clustered ? 0.68 : 1);
      const colour = colours[Math.floor(random() * colours.length)];
      const ctx = luminosity > 0.74 ? light : sky;
      if (luminosity > 0.86) {
        const size = radius * 7;
        const glow = ctx.createRadialGradient(x, y, 0, x, y, size);
        glow.addColorStop(0, "rgba(" + colour + ",.34)");
        glow.addColorStop(0.36, "rgba(" + colour + ",.085)");
        glow.addColorStop(1, "rgba(" + colour + ",0)");
        ctx.fillStyle = glow;
        ctx.fillRect(x - size, y - size, size * 2, size * 2);
      }
      ctx.fillStyle = "rgba(" + colour + "," + (0.24 + 0.65 * luminosity) + ")";
      ctx.beginPath();
      ctx.arc(x, y, radius, 0, Math.PI * 2);
      ctx.fill();
    }
  }

  function watchSky() {
    const screen = byId("connection");
    let timer = 0;
    let frame = 0;
    function update() {
      clearTimeout(timer);
      cancelAnimationFrame(frame);
      const visible = !screen.hidden && !document.hidden;
      screen.classList.toggle("sky-paused", !visible);
      if (!visible) {
        for (const canvas of screen.querySelectorAll("canvas")) canvas.width = canvas.height = 1;
      } else if (byId("dust").width <= 1) {
        frame = requestAnimationFrame(drawSky);
      } else {
        timer = setTimeout(drawSky, 120);
      }
    }
    scope.addEventListener("resize", update);
    document.addEventListener("visibilitychange", update);
    return update;
  }

  function mount(theme) {
    const screen = byId("connection");
    const app = byId("application");
    const nav = byId("navigation");
    const toggle = byId("nav-toggle");
    const dialog = byId("preferences");
    const motion = byId("motion-toggle");
    const reduce = byId("reduce-effects");
    const systemMotion = scope.matchMedia("(prefers-reduced-motion: reduce)");
    const updateSky = watchSky();
    let paused = false;

    function updateMotion() {
      const off = paused || systemMotion.matches;
      document.documentElement.classList.toggle("reduce-effects", off);
      reduce.checked = off;
      reduce.disabled = systemMotion.matches;
      motion.hidden = systemMotion.matches;
      motion.setAttribute("aria-pressed", String(off));
      motion.textContent = off ? "恢复星光" : "暂停星光";
      byId("motion-note").textContent = systemMotion.matches
        ? "已遵循系统的减少动态效果设置。" : "设置仅在当前页面有效。";
      document.dispatchEvent(new Event("vestige-effects"));
    }

    function setNavigation(visible) {
      nav.hidden = !visible;
      toggle.setAttribute("aria-expanded", String(visible));
      toggle.title = visible ? "收起导航" : "展开导航";
      toggle.setAttribute("aria-label", toggle.title);
    }

    toggle.addEventListener("click", () => setNavigation(nav.hidden));
    byId("theme-toggle-btn").addEventListener("click", () => theme.toggle());
    function openSettings() {
      byId("theme-choice").value = theme.get();
      dialog.showModal();
    }
    byId("settings-btn").addEventListener("click", openSettings);
    byId("sky-settings").addEventListener("click", openSettings);
    byId("theme-choice").addEventListener("change", (event) => theme.set(event.target.value));
    byId("close-preferences").addEventListener("click", () => dialog.close());
    dialog.addEventListener("close", () => {
      if (!app.hidden) byId("settings-btn").focus();
      else if (!byId("universe").hidden) byId("sky-settings").focus();
    });
    systemMotion.addEventListener("change", updateMotion);
    motion.addEventListener("click", () => { paused = !paused; updateMotion(); });
    reduce.addEventListener("change", () => { paused = reduce.checked; updateMotion(); });
    updateMotion();
    setNavigation(true);

    return {
      setConnected(connected, universe = false) {
        if (dialog.open) dialog.close();
        const changed = screen.hidden !== connected;
        screen.hidden = connected;
        app.hidden = !connected || universe;
        if (!connected) setNavigation(true);
        if (changed || byId("dust").width <= 1) updateSky();
      },
      setPending(pending, failed = false) {
        byId("auth-form").setAttribute("aria-busy", String(pending));
        byId("api-base-input").readOnly = pending;
        byId("token-input").readOnly = pending;
        byId("token-input").placeholder = pending ? "正在等待本地服务…" : "输入令牌";
        byId("connect-btn").hidden = pending;
        byId("connect-timeout").disabled = pending;
        byId("restore-address").disabled = pending;
        byId("cancel-connect").hidden = !pending;
        byId("connection-state").textContent = pending ? "连接中" : failed ? "连接失败" : "未连接";
        byId("connection-state").classList.toggle("is-error", failed);
        if (pending) byId("cancel-connect").focus();
      },
    };
  }
  scope.VestigeShell = { mount };
})(window);
