// From a distance formula to a smooth mesh (surface nets). For sculpted things: animals, handles, soft shells.
//   import { solid, S } from './nets.js';
//   const f = p => S.join(S.ball(p, [0,1,0], .5), S.limb(p, [0,0,0], [0,1,0], .2, .3), .15);
//   const geometry = solid(f, [-1,-1,-1], [1,2,1], .03, { colour: p => [r,g,b] });      // p is [x, y, z]
// f must be close to a true distance (gradient about 1), else parts can be missed.
import * as T from './three.module.min.js';
const { hypot, min, max, abs } = Math;
const lerp = (a, b, t) => a + (b - a) * t;
export const S = {
  ball: (p, c, r) => hypot(p[0] - c[0], p[1] - c[1], p[2] - c[2]) - r,
  // stretched ball, radii r = [x, y, z]
  egg: (p, c, r) => { const x = p[0] - c[0], y = p[1] - c[1], z = p[2] - c[2], a = hypot(x / r[0], y / r[1], z / r[2]), b = hypot(x / (r[0] * r[0]), y / (r[1] * r[1]), z / (r[2] * r[2])); return b < 1e-9 ? -min(r[0], r[1], r[2]) : a * (a - 1) / b; },
  // round rod from a to b, radius ra to rb
  limb: (p, a, b, ra, rb = ra) => { const x = b[0] - a[0], y = b[1] - a[1], z = b[2] - a[2], u = p[0] - a[0], v = p[1] - a[1], w = p[2] - a[2], h = max(0, min(1, (u * x + v * y + w * z) / (x * x + y * y + z * z))); return hypot(u - x * h, v - y * h, w - z * h) - lerp(ra, rb, h); },
  box: (p, c, s, r = 0) => { const x = abs(p[0] - c[0]) - s[0] + r, y = abs(p[1] - c[1]) - s[1] + r, z = abs(p[2] - c[2]) - s[2] + r; return hypot(max(x, 0), max(y, 0), max(z, 0)) + min(max(x, y, z), 0) - r; },
  ring: (p, c, R, r) => { const x = p[0] - c[0], y = p[1] - c[1], z = p[2] - c[2]; return hypot(hypot(x, z) - R, y) - r; },            // lies flat, axis y
  join: (a, b, k = .1) => { const h = max(k - abs(a - b), 0) / k; return min(a, b) - h * h * k * .25; },                                 // soft union
  cut: (a, b, k = .05) => { const h = max(k - abs(a + b), 0) / k; return max(a, -b) + h * h * k * .25; },                                // a without b, soft edge
  both: (a, b, k = .05) => { const h = max(k - abs(a - b), 0) / k; return max(a, b) + h * h * k * .25; },
  mirror: p => [abs(p[0]), p[1], p[2]],                                                                                                  // left and right the same
  turn: (p, c, ax, t) => { const s = Math.sin(-t), k = Math.cos(t), x = p[0] - c[0], y = p[1] - c[1], z = p[2] - c[2]; return ax === 'x' ? [x + c[0], k * y - s * z + c[1], s * y + k * z + c[2]] : ax === 'y' ? [k * x + s * z + c[0], y + c[1], -s * x + k * z + c[2]] : [k * x - s * y + c[0], s * x + k * y + c[1], z + c[2]]; },
};
export function solid(f, lo, hi, cell, { colour, uv } = {}) {
  const n = [0, 1, 2].map(i => Math.ceil((hi[i] - lo[i]) / cell) + 1), [nx, ny, nz] = n, B = 6, v = new Float32Array(nx * ny * nz).fill(1e3), at = (i, j, k) => i + nx * (j + ny * k), P = [0, 0, 0], diag = B * cell * .9;
  // only sample blocks near the surface
  for (let k = 0; k < nz; k += B) for (let j = 0; j < ny; j += B) for (let i = 0; i < nx; i += B) {
    P[0] = lo[0] + (i + B / 2) * cell; P[1] = lo[1] + (j + B / 2) * cell; P[2] = lo[2] + (k + B / 2) * cell; const d = f(P), far = abs(d) > diag * 1.6;
    for (let c = k; c < min(nz, k + B); c++) for (let b = j; b < min(ny, j + B); b++) for (let a = i; a < min(nx, i + B); a++) { if (far) { v[at(a, b, c)] = d; continue; } P[0] = lo[0] + a * cell; P[1] = lo[1] + b * cell; P[2] = lo[2] + c * cell; v[at(a, b, c)] = f(P); }
  }
  const id = new Int32Array(nx * ny * nz).fill(-1), pos = [], ix = [], e = cell * .02;
  const grad = (p, g) => { g[0] = f([p[0] + e, p[1], p[2]]) - f([p[0] - e, p[1], p[2]]); g[1] = f([p[0], p[1] + e, p[2]]) - f([p[0], p[1] - e, p[2]]); g[2] = f([p[0], p[1], p[2] + e]) - f([p[0], p[1], p[2] - e]); const l = hypot(...g) || 1; g[0] /= l; g[1] /= l; g[2] /= l; return l / (2 * e); };
  const EDGE = []; for (let a = 0; a < 8; a++) for (const b of [1, 2, 4]) if (!(a & b)) EDGE.push([a, a | b]);
  const g = [0, 0, 0];
  for (let k = 0; k < nz - 1; k++) for (let j = 0; j < ny - 1; j++) for (let i = 0; i < nx - 1; i++) {
    let m = 0; const c = []; for (let q = 0; q < 8; q++) { const w = v[at(i + (q & 1), j + (q >> 1 & 1), k + (q >> 2))]; c.push(w); if (w < 0) m |= 1 << q; } if (m === 0 || m === 255) continue;
    let x = 0, y = 0, z = 0, s = 0; for (const [a, b] of EDGE) { if ((m >> a & 1) === (m >> b & 1)) continue; const t = c[a] / (c[a] - c[b]); x += lerp(a & 1, b & 1, t); y += lerp(a >> 1 & 1, b >> 1 & 1, t); z += lerp(a >> 2, b >> 2, t); s++; }
    const p = [lo[0] + (i + x / s) * cell, lo[1] + (j + y / s) * cell, lo[2] + (k + z / s) * cell]; for (let r = 0; r < 3; r++) { const l = grad(p, g), d = max(-cell * .5, min(cell * .5, f(p) / max(.3, l))); p[0] -= g[0] * d; p[1] -= g[1] * d; p[2] -= g[2] * d; }
    id[at(i, j, k)] = pos.length / 3; pos.push(...p);
  }
  const quad = (a, b, c, d, flip) => { if (a < 0 || b < 0 || c < 0 || d < 0) return; flip ? ix.push(a, c, b, a, d, c) : ix.push(a, b, c, a, c, d); };
  for (let k = 1; k < nz - 1; k++) for (let j = 1; j < ny - 1; j++) for (let i = 1; i < nx - 1; i++) { const a = v[at(i, j, k)] < 0;
    if (a !== v[at(i + 1, j, k)] < 0) quad(id[at(i, j - 1, k - 1)], id[at(i, j, k - 1)], id[at(i, j, k)], id[at(i, j - 1, k)], !a);
    if (a !== v[at(i, j + 1, k)] < 0) quad(id[at(i - 1, j, k - 1)], id[at(i - 1, j, k)], id[at(i, j, k)], id[at(i, j, k - 1)], !a);
    if (a !== v[at(i, j, k + 1)] < 0) quad(id[at(i - 1, j - 1, k)], id[at(i, j - 1, k)], id[at(i, j, k)], id[at(i - 1, j, k)], !a); }
  const N = pos.length / 3, nor = new Float32Array(N * 3), col = colour && new Float32Array(N * 3), tex = uv && new Float32Array(N * 2);
  for (let q = 0; q < N; q++) { const p = [pos[q * 3], pos[q * 3 + 1], pos[q * 3 + 2]]; grad(p, g); nor.set(g, q * 3); if (col) col.set(colour(p, g), q * 3); if (tex) tex.set(uv(p, g), q * 2); }
  const G = new T.BufferGeometry(); G.setAttribute('position', new T.Float32BufferAttribute(pos, 3)); G.setAttribute('normal', new T.BufferAttribute(nor, 3)); if (col) G.setAttribute('color', new T.BufferAttribute(col, 3)); if (tex) G.setAttribute('uv', new T.BufferAttribute(tex, 2)); G.setIndex(ix); return G;
}
