// The number work of this page, done beside it so that the page never waits: the surfaces, the duck, and the real library.
// ask.js starts this file as a worker. Where that does not work, it calls the same jobs on the page.
// From a distance formula to a smooth mesh (surface nets). For sculpted things: animals, handles, soft shells.
// f must be close to a true distance (gradient about 1), else parts can be missed.
const { min, max, abs } = Math, lerp = (a, b, t) => a + (b - a) * t, hypot = (x, y, z = 0) => Math.sqrt(x * x + y * y + z * z);
const S = {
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
function solid(f, lo, hi, cell, { colour, uv } = {}) {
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
  return { position: new Float32Array(pos), normal: nor, color: col || null, uv: tex || null, index: new Uint32Array(ix) };
}

const clamp = (x, a = 0, b = 1) => Math.min(b, Math.max(a, x)), mix = (a, b, t) => a + (b - a) * t, J = S.join;
export const dice = (s = 7) => () => { s = (Math.imul(s, 1664525) + 1013904223) >>> 0; return s / 4294967296; };

/* ---------- surfaces: heights that repeat, as normals ---------- */
function normals(h, n, k) { const d = new Uint8Array(n * n * 4); for (let y = 0; y < n; y++) for (let x = 0; x < n; x++) { const a = (h[y * n + (x + 1) % n] - h[y * n + (x + n - 1) % n]) * k, b = (h[((y + 1) % n) * n + x] - h[((y + n - 1) % n) * n + x]) * k, l = Math.sqrt(a * a + b * b + 1), i = (y * n + x) * 4; d[i] = (-a / l * .5 + .5) * 255; d[i + 1] = (-b / l * .5 + .5) * 255; d[i + 2] = (1 / l * .5 + .5) * 255; d[i + 3] = clamp(h[y * n + x]) * 255; } return d; }
function noise(n, cells, seed) { const r = dice(seed), g = Array.from({ length: cells * cells }, r), h = new Float32Array(n * n); for (let y = 0; y < n; y++) for (let x = 0; x < n; x++) { const u = x / n * cells, v = y / n * cells, i = u | 0, j = v | 0, a = u - i, b = v - j, s = a * a * (3 - 2 * a), t = b * b * (3 - 2 * b), q = (p, k) => g[(k % cells) * cells + p % cells]; h[y * n + x] = mix(mix(q(i, j), q(i + 1, j), s), mix(q(i, j + 1), q(i + 1, j + 1), s), t); } return h; }
function leatherGrain(n = 512, cells = 44) {
  const r = dice(3), px = new Float64Array(cells * cells), py = new Float64Array(cells * cells), h = new Float32Array(n * n); for (let i = 0; i < cells * cells; i++) { px[i] = r(); py[i] = r(); } const low = noise(n, 7, 5), mid = noise(n, 90, 9);
  for (let y = 0; y < n; y++) { const v = y / n * cells, j = v | 0; for (let x = 0; x < n; x++) { const u = x / n * cells, i = u | 0; let a = 81, b = 81;   // squares of the two shortest distances
    for (let q = -1; q < 2; q++) { const row = ((j + q + cells) % cells) * cells, dy = j + q - v; for (let p = -1; p < 2; p++) { const k = row + (i + p + cells) % cells, e = i + p + px[k] - u, f = dy + py[k], d = e * e + f * f; if (d < a) { b = a; a = d; } else if (d < b) b = d; } }
    h[y * n + x] = Math.pow(clamp((Math.sqrt(b) - Math.sqrt(a)) * 2.1), .55) * (.72 + .28 * low[y * n + x]) + mid[y * n + x] * .08; } }
  return normals(h, n, 1.7);
}
function napGrain(n = 256) { const r = dice(21), h = new Float32Array(n * n), a = noise(n, 64, 4), b = noise(n, 9, 8); for (let i = 0; i < n * n; i++) h[i] = a[i] * .5 + r() * .5 + b[i] * .6; return normals(h, n, 1.1); }
function paperGrain(n = 256) { const a = noise(n, 100, 14), b = noise(n, 40, 18), c = noise(n, 12, 2), h = new Float32Array(n * n); for (let i = 0; i < n * n; i++) h[i] = a[i] * .35 + b[i] * .35 + c[i] * .4; return normals(h, n, 1.2); }
function brushed(n = 256) { const r = dice(31), h = new Float32Array(n * n); for (let y = 0; y < n; y++) { let v = r(); for (let x = 0; x < n; x++) { if (r() < .03) v = r(); h[y * n + x] = v; } } return normals(h, n, .25); }
// The rings of the Taintward pattern
function rings(n = 512, line = 1.1) { const h = new Float32Array(n * n), c = n / 2, mid = [[0, 0], [n, 0], [0, n], [n, n], [c, c], [c, -c], [-c, c], [n + c, c], [c, n + c]]; for (let y = 0; y < n; y++) for (let x = 0; x < n; x++) { let d = 99; for (let k = 0; k < 9; k++) { const a = x - mid[k][0], b = y - mid[k][1]; d = Math.min(d, Math.abs(Math.sqrt(a * a + b * b) - c)); } h[y * n + x] = 1 - Math.exp(-d * d / (line * line * 3.2)); } return normals(h, n, 1.5); }

/* ---------- the duck. It helps with the bugs ---------- */
const duck = p => { const q = [Math.abs(p[0]), p[1], p[2]]; let b = S.egg(p, [0, 1.7, -.5], [2.5, 1.8, 3.05]); b = J(b, S.egg(p, [0, 2.75, -3.05], [.95, .62, 1.05]), 1.2); b = J(b, S.ball(p, [0, 4.55, 1.0], 2.0), .9); b = J(b, S.egg(q, [2.18, 1.75, -1.25], [.40, .72, 1.45]), .34); return Math.max(b, -p[1]); };
const bill = p => J(S.egg(p, [0, 4.42 - .1 * Math.abs(p[0]) + .05 * (p[2] - 3) ** 2, 3.05], [.98, .24, 1.0]), S.egg(p, [0, 4.05, 2.8], [.62, .16, .62]), .06);

/* ---------- the real Taintward library ---------- */
let lib = null;
const SOME = ['Dear Maya Iyer, your card 5555 5555 5555 4444 was charged twice. We will call you on 415-555-0199.', 'email: maya.iyer@example.com\npassword: blue-Lantern-42', 'my name is maya iyer'];
const redact = t => lib.redactPayload(t, 'llm', { placeholders: new lib.PlaceholderMap() });

export const jobs = {
  leather: () => leatherGrain(), nap: () => napGrain(), paper: () => paperGrain(), brushed: () => brushed(), rings: () => rings(512, 1.5),
  duck: () => solid(duck, [-3.4, -.2, -4.8], [3.4, 7, 3.6], .17), bill: () => solid(bill, [-1.4, 3.6, 1.8], [1.4, 5.1, 4.4], .07),
  // loads the library and runs it a few times, so that the first real text is quick
  async library() { lib ||= await import('./taintward.js'); for (let i = 0; i < 18; i++) redact(SOME[i % 3]); return true; },
  check(text) { const a = performance.now(), found = lib.detectText(text).map(f => ({ entityType: f.entityType })), out = text && redact(text); return { found, out, ms: performance.now() - a }; },
  // one seal per page: each covers its page and the seal before
  seals(list) { let prev = '0'.repeat(64); return list.map((rows, i) => prev = lib.createHash().update(JSON.stringify({ page: i + 1, rows, prev })).digest('hex')); },
};

if (typeof DedicatedWorkerGlobalScope !== 'undefined') onmessage = async ({ data: [id, job, args] }) => {
  try { const out = await jobs[job](...args), own = v => ArrayBuffer.isView(v) ? [v.buffer] : []; postMessage([id, out], out && typeof out === 'object' ? [...own(out), ...Object.values(ArrayBuffer.isView(out) ? {} : out).flatMap(own)] : []); } catch { postMessage([id, null, true]); }
};
