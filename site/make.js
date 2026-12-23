// Shapes and surfaces. One unit is one centimetre, y is up, z points at the visitor.
import { T, TAU, DEG, clamp, mix } from './stage.js';

export const geo = (pos, nor, uv, ix) => {
  const g = new T.BufferGeometry(); g.setAttribute('position', new T.Float32BufferAttribute(pos, 3)); g.setAttribute('uv', new T.Float32BufferAttribute(uv, 2)); g.setIndex(ix);
  if (nor) g.setAttribute('normal', new T.Float32BufferAttribute(nor, 3)); else g.computeVertexNormals(); return g;
};
export function merge(list) {
  const pos = [], nor = [], uv = [], ix = []; let o = 0;
  for (const g of list) { const p = g.attributes.position; for (const v of p.array) pos.push(v); for (const v of g.attributes.normal.array) nor.push(v); for (const v of g.attributes.uv.array) uv.push(v); if (g.index) for (const k of g.index.array) ix.push(k + o); else for (let k = 0; k < p.count; k++) ix.push(k + o); o += p.count; }
  return geo(pos, nor, uv, ix);
}
// The outline of a rectangle with round corners: [x, z, normal x, normal z]
export function rrect(w, d, r, seg = 8) {
  const p = []; for (const [sx, sz, a0] of [[1, 1, 0], [-1, 1, 90], [-1, -1, 180], [1, -1, 270]]) for (let i = 0; i <= seg; i++) { const a = (a0 + i / seg * 90) * DEG; p.push([sx * (w / 2 - r) + Math.cos(a) * r, sz * (d / 2 - r) + Math.sin(a) * r, Math.cos(a), Math.sin(a)]); }
  p.push(p[0]); return p;
}
// Pull a profile [outward, y] along an outline. round[i] = 1 makes segment i a soft edge, 2 leaves it out.
export function sweep(path, prof, round = []) {
  const n = prof.length - 1, N = [], pos = [], nor = [], uv = [], ix = [], len = [0], up = [0];
  for (let i = 1; i < path.length; i++) len.push(len[i - 1] + Math.hypot(path[i][0] - path[i - 1][0], path[i][1] - path[i - 1][1]));
  for (let i = 0; i < n; i++) { const a = prof[i + 1][0] - prof[i][0], b = prof[i + 1][1] - prof[i][1], l = Math.hypot(a, b) || 1; N.push([b / l, -a / l]); up.push(up[i] + l); }
  for (let i = 0; i < n; i++) {
    if (round[i] === 2) continue; const flat = N[i], a = round[i] ? N[Math.max(0, i - 1)] : flat, b = round[i] ? N[Math.min(n - 1, i + 1)] : flat, o = pos.length / 3;
    path.forEach((p, j) => { for (const [q, m, v] of [[prof[i], a, up[i]], [prof[i + 1], b, up[i + 1]]]) { pos.push(p[0] + p[2] * q[0], q[1], p[1] + p[3] * q[0]); nor.push(p[2] * m[0], m[1], p[3] * m[0]); uv.push(len[j], v); } if (j < path.length - 1) { const k = o + j * 2; ix.push(k, k + 1, k + 2, k + 1, k + 3, k + 2); } });
  }
  return geo(pos, nor, uv, ix);
}
// A flat lid on an outline. uv runs over w by d with the top of a print at the back
export function cap(path, inset, y, w, d, up = 1) {
  const pos = [0, y, 0], nor = [0, up, 0], uv = [.5, .5], ix = []; path.forEach((p, i) => { const x = p[0] + p[2] * inset, z = p[1] + p[3] * inset; pos.push(x, y, z); nor.push(0, up, 0); uv.push(x / w + .5, .5 - z / d); if (i) up > 0 ? ix.push(0, i + 1, i) : ix.push(0, i, i + 1); });
  return geo(pos, nor, uv, ix);
}
// A flat thing with soft edges: its side and its printed face
export const slab = (w, d, r, t, b = .06, seg = 8) => { const p = rrect(w, d, r, seg); return { side: sweep(p, [[-b, 0], [0, b], [0, t - b], [-b, t]], [1, 0, 1]), face: cap(p, -b, t, w, d) }; };
// Turn a profile [radius, y] around the y axis
export function turn(P, round = [], seg = 40) { const path = []; for (let i = 0; i <= seg; i++) { const a = i / seg * TAU; path.push([0, 0, Math.cos(a), Math.sin(a)]); } return sweep(path, P, round); }
// Cut a flat shape out of a plate. The y of the drawing points to the back
export function plate(shape, t, b = .05, seg = 2, curve = 10) { const g = new T.ExtrudeGeometry(shape, { depth: Math.max(.001, t - 2 * b), bevelEnabled: b > 0, bevelThickness: b, bevelSize: b, bevelOffset: -b, bevelSegments: seg, curveSegments: curve }); g.translate(0, 0, b); g.rotateX(-Math.PI / 2); return g; }
export function poly(p, holes = []) { const s = new T.Shape(p.map(q => new T.Vector2(q[0], q[1]))); for (const h of holes) s.holes.push(new T.Path(h.map(q => new T.Vector2(q[0], q[1])))); return s; }
export const disc = (x, y, r, n = 28) => Array.from({ length: n }, (_, i) => [x + Math.cos(i / n * TAU) * r, y + Math.sin(i / n * TAU) * r]);
export const roundBox = (x, y, w, h, r, n = 6) => rrect(w, h, r, n).slice(0, -1).map(p => [x + p[0], y + p[1]]);
export const hexagon = (r, x = 0, y = 0) => Array.from({ length: 6 }, (_, i) => [x + Math.sin(i / 6 * TAU) * r, y + Math.cos(i / 6 * TAU) * r]);
// A rod along points, with a radius for each point
export function rod(pts, r, seg = 10, round = true) {
  const pos = [], nor = [], uv = [], ix = [], n = pts.length, rad = typeof r === 'number' ? pts.map(() => r) : r, up = new T.Vector3(0, 1, 0), P = pts.map(p => p.isVector3 ? p : new T.Vector3(...p)); let L = 0;
  P.forEach((p, i) => { if (i) L += p.distanceTo(P[i - 1]); const d = P[Math.min(n - 1, i + 1)].clone().sub(P[Math.max(0, i - 1)]).normalize(), s = d.clone().cross(Math.abs(d.y) > .95 ? new T.Vector3(1, 0, 0) : up).normalize(), t = s.clone().cross(d); for (let j = 0; j <= seg; j++) { const a = j / seg * TAU, x = s.clone().multiplyScalar(Math.cos(a)).addScaledVector(t, Math.sin(a)); pos.push(p.x + x.x * rad[i], p.y + x.y * rad[i], p.z + x.z * rad[i]); nor.push(x.x, x.y, x.z); uv.push(L, j / seg * TAU * rad[i]); if (i < n - 1 && j < seg) { const k = i * (seg + 1) + j; ix.push(k, k + seg + 1, k + 1, k + 1, k + seg + 1, k + seg + 2); } } });
  if (round) for (const [i, s] of [[0, -1], [n - 1, 1]]) { const d = P[i].clone().sub(P[i ? i - 1 : 1]).normalize(), o = pos.length / 3, k = i * (seg + 1), m = 4; for (let q = 0; q <= m; q++) { const a = q / m * Math.PI / 2; for (let j = 0; j <= seg; j++) { const v = new T.Vector3(nor[(k + j) * 3], nor[(k + j) * 3 + 1], nor[(k + j) * 3 + 2]).multiplyScalar(Math.cos(a)).addScaledVector(d, Math.sin(a)); pos.push(P[i].x + v.x * rad[i], P[i].y + v.y * rad[i], P[i].z + v.z * rad[i]); nor.push(v.x, v.y, v.z); uv.push(L * (i ? 1 : 0), j / seg); if (q < m && j < seg) { const c = o + q * (seg + 1) + j; s > 0 ? ix.push(c, c + seg + 1, c + 1, c + 1, c + seg + 1, c + seg + 2) : ix.push(c, c + 1, c + seg + 1, c + 1, c + seg + 2, c + seg + 1); } } } }
  return geo(pos, nor, uv, ix);
}
export const curve = (pts, n = 40, closed = false) => new T.CatmullRomCurve3(pts.map(p => new T.Vector3(...p)), closed, 'centripetal').getPoints(n);

/* ---------- surfaces ---------- */
export function picture(w, h, px, draw, color = true) { const c = document.createElement('canvas'); c.width = Math.round(w * px); c.height = Math.round(h * px); const g = c.getContext('2d'); g.scale(px, px); draw(g, w, h); const t = new T.CanvasTexture(c); if (color) t.colorSpace = T.SRGBColorSpace; t.anisotropy = 8; return t; }
const dice = (s = 7) => () => { s = (Math.imul(s, 1664525) + 1013904223) >>> 0; return s / 4294967296; };
export { dice };
// A bump map (n by n heights that repeat) as normals
function normals(h, n, k) { const d = new Uint8Array(n * n * 4); for (let y = 0; y < n; y++) for (let x = 0; x < n; x++) { const a = (h[y * n + (x + 1) % n] - h[y * n + (x + n - 1) % n]) * k, b = (h[((y + 1) % n) * n + x] - h[((y + n - 1) % n) * n + x]) * k, l = Math.hypot(a, b, 1), i = (y * n + x) * 4; d[i] = (-a / l * .5 + .5) * 255; d[i + 1] = (-b / l * .5 + .5) * 255; d[i + 2] = (1 / l * .5 + .5) * 255; d[i + 3] = clamp(h[y * n + x]) * 255; } const t = new T.DataTexture(d, n, n); t.wrapS = t.wrapT = T.RepeatWrapping; t.magFilter = T.LinearFilter; t.minFilter = T.LinearMipmapLinearFilter; t.generateMipmaps = true; t.anisotropy = 8; t.needsUpdate = true; return t; }
function noise(n, cells, seed) { const r = dice(seed), g = Array.from({ length: cells * cells }, r), h = new Float32Array(n * n); for (let y = 0; y < n; y++) for (let x = 0; x < n; x++) { const u = x / n * cells, v = y / n * cells, i = u | 0, j = v | 0, a = u - i, b = v - j, s = a * a * (3 - 2 * a), t = b * b * (3 - 2 * b), q = (p, k) => g[(k % cells) * cells + p % cells]; h[y * n + x] = mix(mix(q(i, j), q(i + 1, j), s), mix(q(i, j + 1), q(i + 1, j + 1), s), t); } return h; }
export function leatherGrain(n = 512, cells = 44) {
  const r = dice(3), P = Array.from({ length: cells * cells }, () => [r(), r()]), h = new Float32Array(n * n), low = noise(n, 7, 5), mid = noise(n, 90, 9);
  for (let y = 0; y < n; y++) for (let x = 0; x < n; x++) { const u = x / n * cells, v = y / n * cells, i = u | 0, j = v | 0; let a = 9, b = 9; for (let q = -1; q < 2; q++) for (let p = -1; p < 2; p++) { const c = P[((j + q + cells) % cells) * cells + (i + p + cells) % cells], d = Math.hypot(i + p + c[0] - u, j + q + c[1] - v); if (d < a) { b = a; a = d; } else if (d < b) b = d; } h[y * n + x] = Math.pow(clamp((b - a) * 2.1), .55) * (.72 + .28 * low[y * n + x]) + mid[y * n + x] * .08; }
  return normals(h, n, 1.7);
}
export function napGrain(n = 256) { const r = dice(21), h = new Float32Array(n * n), a = noise(n, 64, 4), b = noise(n, 9, 8); for (let i = 0; i < n * n; i++) h[i] = a[i] * .5 + r() * .5 + b[i] * .6; return normals(h, n, 1.1); }
export function paperGrain(n = 256) { const a = noise(n, 100, 14), b = noise(n, 40, 18), c = noise(n, 12, 2), h = new Float32Array(n * n); for (let i = 0; i < n * n; i++) h[i] = a[i] * .35 + b[i] * .35 + c[i] * .4; return normals(h, n, 1.2); }
export function brushed(n = 256) { const r = dice(31), h = new Float32Array(n * n); for (let y = 0; y < n; y++) { let v = r(); for (let x = 0; x < n; x++) { if (r() < .03) v = r(); h[y * n + x] = v; } } return normals(h, n, .25); }
// The rings of the Taintward pattern, pressed into a surface
export function rings(n = 512, line = 1.1) { const h = new Float32Array(n * n), c = n / 2; for (let y = 0; y < n; y++) for (let x = 0; x < n; x++) { let d = 99; for (const [a, b] of [[0, 0], [n, 0], [0, n], [n, n], [c, c], [c, -c], [-c, c], [n + c, c], [c, n + c]]) d = Math.min(d, Math.abs(Math.hypot(x - a, y - b) - c * 1.0)); h[y * n + x] = 1 - Math.exp(-d * d / (line * line * 3.2)); } return normals(h, n, 1.5); }

// velvet keeps its light at the edges, and lies a little differently in every place
export function velvet(color, sheen, nap, size = 3) {
  const m = new T.MeshPhysicalMaterial({ color, roughness: .95, metalness: 0, sheen: 1, sheenRoughness: .42, sheenColor: new T.Color(sheen), normalMap: nap, normalScale: new T.Vector2(.14, .14) });
  m.onBeforeCompile = s => { s.vertexShader = s.vertexShader.replace('#include <common>', '#include <common>\nvarying vec3 vAt;').replace('#include <begin_vertex>', '#include <begin_vertex>\nvAt = position;'); s.fragmentShader = s.fragmentShader.replace('#include <common>', `#include <common>
varying vec3 vAt; float h2(vec2 p){ return fract(sin(dot(p, vec2(127.1, 311.7))) * 43758.5453); } float vn(vec2 p){ vec2 i = floor(p), f = fract(p); f = f * f * (3. - 2. * f); return mix(mix(h2(i), h2(i + vec2(1., 0.)), f.x), mix(h2(i + vec2(0., 1.)), h2(i + 1.), f.x), f.y); }`).replace('#include <color_fragment>', `#include <color_fragment>\nfloat nap = vn(vAt.xz * .34) * .6 + vn(vAt.xz * vec2(1.3, .8) + 7.) * .4; diffuseColor.rgb *= .74 + .5 * nap;`).replace('#include <lights_physical_fragment>', '#include <lights_physical_fragment>\nmaterial.sheenColor *= .55 + .9 * nap;'); };
  nap.repeat.set(1 / size, 1 / size); return m;
}
