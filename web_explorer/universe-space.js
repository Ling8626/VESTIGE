/* World coordinates are in a local right-handed frame. This module has no DOM or I/O. */
(function defineSpace(root) {
  "use strict";
  const TAU = Math.PI * 2;
  const FOCAL = 1 / Math.tan(25 * Math.PI / 180);
  const LIMIT = Math.PI / 2 - 0.002;
  const clamp = (x, lo, hi) => Math.max(lo, Math.min(x, hi));
  const plus = (a, b, k = 1) => [a[0] + b[0] * k, a[1] + b[1] * k, a[2] + b[2] * k];
  const dot = (a, b) => a[0]*b[0] + a[1]*b[1] + a[2]*b[2];
  const length = a => Math.hypot(a[0], a[1], a[2]);

  // Fixed, asymmetrical centres avoid moving previous pages when more nodes arrive.
  const REGIONS = new Map([
    ["working", [-27, 10, -10]], ["episodic", [3, -12, 14]],
    ["factual", [23, 4, -18]], ["preference", [-19, -7, 13]],
    ["summary", [7, 16, 4]], ["procedural", [29, -9, 9]],
  ]);

  function random(seed) {
    let s = 2166136261;
    for (let i = 0; i < seed.length; ++i) s = Math.imul(s ^ seed.charCodeAt(i), 16777619);
    return () => {
      s = (s + 0x6d2b79f5) | 0;
      let x = Math.imul(s ^ (s >>> 15), s | 1);
      x ^= x + Math.imul(x ^ (x >>> 7), x | 61);
      return ((x ^ (x >>> 14)) >>> 0) / 4294967296;
    };
  }

  function rotate(x, y, z, yaw, tilt) {
    const h = y * Math.cos(tilt) - z * Math.sin(tilt);
    const d = y * Math.sin(tilt) + z * Math.cos(tilt);
    return [x * Math.cos(yaw) + d * Math.sin(yaw), h, d * Math.cos(yaw) - x * Math.sin(yaw)];
  }

  function cloud(rand, yaw, tilt, radius) {
    const arm = Math.floor(rand() * 3);
    const r = (0.05 + rand() ** 0.78) * radius;
    const angle = TAU * arm / 3 + r / radius * 2.6 + (rand() + rand() - 1) * 1.3;
    const height = (rand() + rand() + rand() - 1.5) * (radius * 0.31 + r * 0.21);
    return rotate(Math.cos(angle) * r, height, Math.sin(angle) * r * 0.78, yaw, tilt);
  }

  function bounds(items) {
    if (!items.length) return { center: [0, 0, 0], radius: 26 };
    const lo = items[0].position.slice(), hi = lo.slice();
    for (const { position } of items) {
      for (let j = 0; j < 3; j++) {
        lo[j] = Math.min(lo[j], position[j]);
        hi[j] = Math.max(hi[j], position[j]);
      }
    }
    const center = lo.map((x, i) => (x + hi[i]) / 2);
    let radius = 0;
    for (const item of items) radius = Math.max(radius, length(plus(item.position, center, -1)));
    return { center, radius };
  }

  // A capsule spanning several zones has one concentration in each zone.
  // Exclude unknown identities and locked stubs. Never keep raw node content here.
  function layout(records) {
    const points = [], byId = new Map(), zones = new Map(), clusters = new Map();
    for (const record of records) {
      if (!record || typeof record.id !== "string" || !record.id || byId.has(record.id) ||
          record.locked || record.is_locked || record.privacy_level === "vault_secret" ||
          record.effective_status === "locked_opaque" || record.is_stub) continue;
      const { id, zone, capsule_id: capsule } = record;
      if (!REGIONS.has(zone)) continue;
      if (!zones.has(zone)) zones.set(zone, { zone, members: [] });
      const region = zones.get(zone);
      const key = JSON.stringify([zone, capsule || null]);
      if (!clusters.has(key)) {
        const rng = random(key);
        const anchor = plus(REGIONS.get(zone), cloud(rng, rng() * TAU, rng() - 0.5, 12));
        clusters.set(key, { key, zone, capsule, members: [], anchor, yaw: rng() * TAU, tilt: rng() * 2 - 1 });
      }
      const cluster = clusters.get(key);
      const rng = random(id);
      const position = plus(cluster.anchor, cloud(rng, cluster.yaw, cluster.tilt, 5.8));
      const point = { id, zone, capsule, key, position, index: points.length,
        immune: record.immune === true, size: 0.75 + rng() * 0.55, tint: rng() };
      points.push(point);
      byId.set(id, point);
      region.members.push(point);
      cluster.members.push(point);
    }
    for (const group of [...zones.values(), ...clusters.values()]) Object.assign(group, bounds(group.members));
    return { points, byId, zones, clusters, ...bounds(points) };
  }

  function basis(state) {
    const c = Math.cos(state.yaw), s = Math.sin(state.yaw);
    const p = Math.cos(state.pitch), q = Math.sin(state.pitch);
    const right = [c, 0, -s], up = [-s*q, p, -c*q], forward = [-s*p, -q, -c*p];
    return { eye: plus(state.center, forward, -state.distance), forward, right, up };
  }

  function project(point, view, width, height, result = {}) {
    const x = point[0] - view.eye[0], y = point[1] - view.eye[1], z = point[2] - view.eye[2];
    const { forward: f, right: r, up: u } = view;
    const depth = f[0]*x + f[1]*y + f[2]*z;
    if (depth < 0.08 || depth > 5000) return null;
    const scale = height * 0.5 * FOCAL * (view.lensScale ?? 1) / depth;
    result.x = width * 0.5 + scale * (r[0]*x + r[1]*y + r[2]*z);
    result.y = height * 0.5 * (1-(view.shiftY ?? 0)) - scale * (u[0]*x + u[1]*y + u[2]*z);
    result.depth = depth;
    return result;
  }

  function pick(scene, view, width, height, x, y, radius = 10) {
    let hit = null, score = Infinity, front = Infinity;
    const scratch = {};
    for (const item of scene.points) {
      const p = project(item.position, view, width, height, scratch);
      if (!p || p.x < 0 || p.y < 0 || p.x > width || p.y > height) continue;
      const d = (p.x - x) ** 2 + (p.y - y) ** 2;
      if (d > Math.max(radius, Math.min(18, 95 / p.depth) * item.size) ** 2) continue;
      if (d < score || (d === score && p.depth < front)) {
        hit = item;
        front = p.depth;
        score = d;
      }
    }
    return hit;
  }

  function frameDistance(group, aspect) {
    const angle = Math.atan(Math.min(aspect, 1) / FOCAL);
    return Math.max(3.4, (group.radius + 0.95) / Math.sin(angle) * 1.12);
  }

  // Fit the actual projected extents at the home angle, leaving the header
  // and camera controls clear even for elongated and sparse populations.
  function homeDistance(scene, aspect) {
    if (!scene.points.length) return 96;
    const { right, up, forward } = basis({center:scene.center, distance:0, yaw:-.16, pitch:.18});
    let distance = 16;
    for (const item of scene.points) {
      const v = plus(item.position, scene.center, -1);
      const x = Math.abs(dot(v, right)) / (Math.min(1.9, aspect) * .77);
      const y = Math.abs(dot(v, up)) / .68;
      distance = Math.max(distance, Math.max(x,y) * FOCAL + 4 - dot(v,forward));
    }
    return distance;
  }

  const clone = state => ({ ...state, center: state.center.slice() });
  class Camera {
    constructor() {
      this.pose = { center: [0, 0, 0], distance: 96, yaw: -0.16, pitch: 0.18 };
      this.mode = "orbit";
      this.history = [];
      this.interrupt();
    }
    interrupt() {
      this.target = clone(this.pose);
      this.flying = false;
    }
    remember() {
      this.history.push(clone(this.pose));
      if (this.history.length > 32) this.history.shift();
    }
    go(state, instant = false) {
      this.target = clone(state);
      this.flying = !instant;
      if (instant) this.pose = clone(state);
    }
    home(scene, aspect, instant = false) {
      this.history.length = 0;
      this.go({ center: scene.center, distance: homeDistance(scene, aspect),
        yaw: -0.16, pitch: 0.18 }, instant);
    }
    focus(group, aspect, instant = false) {
      this.remember();
      this.go({ ...this.pose, center: group.position || group.center,
        distance: group.position ? 3.6 : frameDistance(group, aspect) }, instant);
    }
    back(instant = false) {
      const previous = this.history.pop();
      if (previous) this.go(previous, instant);
      return !!previous;
    }
    input() {
      if (this.flying) this.interrupt();
    }
    turn(dx, dy) {
      this.input();
      const t = this.target, fly = this.mode === "fly";
      const eye = fly ? basis(t).eye : null;
      t.yaw += clamp(dx * (fly ? 1 : -1), -1.2, 1.2);
      t.pitch = clamp(t.pitch + dy, -LIMIT, LIMIT);
      if (fly) t.center = plus(eye, basis(t).forward, t.distance);
    }
    move(right, up, forward) {
      this.input();
      const v = basis(this.target);
      const center = plus(plus(plus(this.target.center, v.right, right), v.up, up), v.forward, forward);
      const size = length(center);
      this.target.center = size > 800 ? center.map(n => n * 800 / size) : center;
    }
    zoom(delta) {
      this.input();
      delta = clamp(delta, -0.48, 0.48);
      if (this.mode === "fly") this.move(0, 0, -delta * Math.min(38, this.pose.distance * 0.48));
      else this.target.distance = clamp(this.target.distance * Math.exp(delta), 0.34, 740);
    }
    step(seconds, reduced) {
      const t = this.target, p = this.pose;
      const a = reduced ? 1 : 1 - Math.exp(-Math.min(0.06, seconds) * (this.flying ? 6 : 18));
      const angle = Math.atan2(Math.sin(t.yaw - p.yaw), Math.cos(t.yaw - p.yaw));
      const gap = length(plus(t.center, p.center, -1)) + Math.abs(p.distance - t.distance)
        + Math.abs(t.pitch - p.pitch) + Math.abs(angle);
      if (gap < 0.0003 || a === 1) {
        this.pose = clone(t);
        this.flying = false;
        return false;
      }
      // In Fly mode interpolate the eye itself so a look-around cannot swing it in an arc.
      const look = this.mode === "fly" && !this.flying;
      const start = look ? basis(p).eye : p.center;
      const end = look ? basis(t).eye : t.center;
      const center = start.map((x, i) => x + a * (end[i] - x));
      p.pitch += a * (t.pitch - p.pitch);
      p.yaw += a * angle;
      p.distance += a * (t.distance - p.distance);
      p.center = look ? plus(center, basis(p).forward, p.distance) : center;
      return true;
    }
  }

  // Sample consecutive animation frames only. Idle gaps, background tabs and
  // one expensive frame must not force a permanent reduction in quality.
  class Quality {
    constructor() {
      this.reset("auto");
    }
    reset(mode) {
      this.mode = mode;
      this.level = mode === "saver" ? 2 : mode === "balanced" ? 1 : 0;
      this.clear();
    }
    clear() {
      this.elapsed = this.frames = this.good = 0;
    }
    sample(ms) {
      if (this.mode !== "auto") return false;
      if (ms <= 0) { this.clear(); return false; }
      this.elapsed += Math.min(ms,200);
      this.frames++;
      if (this.elapsed < 1100 || this.frames < 8) return false;
      const duration = this.elapsed / this.frames;
      this.elapsed = this.frames = 0;
      this.good = duration < 20 ? this.good+1 : 0;
      if (duration > 36 && this.level < 2) this.level++;
      else if (this.good >= 3 && this.level > 0) this.level--;
      else return false;
      this.clear();
      return true;
    }
    budget(area, dpr) {
      const cap = [5800000,3000000,1400000][this.level];
      const max = [2,1.5,1][this.level];
      const scale = [1,1,.8][this.level];
      return {
        ratio: Math.min(max, dpr*scale, Math.sqrt(cap/area)),
        dust: [1,.65,.3][this.level],
      };
    }
  }

  const api = { random, clamp, layout, bounds, project, pick, basis, Camera, Quality, FOCAL };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.VestigeSpace = api;
})(globalThis);
