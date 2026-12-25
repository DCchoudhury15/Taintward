// The number work of this page, done beside it so that the page never waits: the surfaces, the duck, and the real library.
// ask.js starts this file as a worker. Where that does not work, it calls the same jobs on the page.
import { S, solid } from './nets.js';
const clamp = (x, a = 0, b = 1) => Math.min(b, Math.max(a, x)), mix = (a, b, t) => a + (b - a) * t, J = S.join;
export const dice = (s = 7) => () => { s = (Math.imul(s, 1664525) + 1013904223) >>> 0; return s / 4294967296; };

/* ---------- surfaces: heights that repeat, as normals ---------- */
function normals(h, n, k) { const d = new Uint8Array(n * n * 4); for (let y = 0; y < n; y++) for (let x = 0; x < n; x++) { const a = (h[y * n + (x + 1) % n] - h[y * n + (x + n - 1) % n]) * k, b = (h[((y + 1) % n) * n + x] - h[((y + n - 1) % n) * n + x]) * k, l = Math.hypot(a, b, 1), i = (y * n + x) * 4; d[i] = (-a / l * .5 + .5) * 255; d[i + 1] = (-b / l * .5 + .5) * 255; d[i + 2] = (1 / l * .5 + .5) * 255; d[i + 3] = clamp(h[y * n + x]) * 255; } return d; }
function noise(n, cells, seed) { const r = dice(seed), g = Array.from({ length: cells * cells }, r), h = new Float32Array(n * n); for (let y = 0; y < n; y++) for (let x = 0; x < n; x++) { const u = x / n * cells, v = y / n * cells, i = u | 0, j = v | 0, a = u - i, b = v - j, s = a * a * (3 - 2 * a), t = b * b * (3 - 2 * b), q = (p, k) => g[(k % cells) * cells + p % cells]; h[y * n + x] = mix(mix(q(i, j), q(i + 1, j), s), mix(q(i, j + 1), q(i + 1, j + 1), s), t); } return h; }
function leatherGrain(n = 512, cells = 44) {
  const r = dice(3), P = Array.from({ length: cells * cells }, () => [r(), r()]), h = new Float32Array(n * n), low = noise(n, 7, 5), mid = noise(n, 90, 9);
  for (let y = 0; y < n; y++) for (let x = 0; x < n; x++) { const u = x / n * cells, v = y / n * cells, i = u | 0, j = v | 0; let a = 9, b = 9; for (let q = -1; q < 2; q++) for (let p = -1; p < 2; p++) { const c = P[((j + q + cells) % cells) * cells + (i + p + cells) % cells], d = Math.hypot(i + p + c[0] - u, j + q + c[1] - v); if (d < a) { b = a; a = d; } else if (d < b) b = d; } h[y * n + x] = Math.pow(clamp((b - a) * 2.1), .55) * (.72 + .28 * low[y * n + x]) + mid[y * n + x] * .08; }
  return normals(h, n, 1.7);
}
function napGrain(n = 256) { const r = dice(21), h = new Float32Array(n * n), a = noise(n, 64, 4), b = noise(n, 9, 8); for (let i = 0; i < n * n; i++) h[i] = a[i] * .5 + r() * .5 + b[i] * .6; return normals(h, n, 1.1); }
function paperGrain(n = 256) { const a = noise(n, 100, 14), b = noise(n, 40, 18), c = noise(n, 12, 2), h = new Float32Array(n * n); for (let i = 0; i < n * n; i++) h[i] = a[i] * .35 + b[i] * .35 + c[i] * .4; return normals(h, n, 1.2); }
function brushed(n = 256) { const r = dice(31), h = new Float32Array(n * n); for (let y = 0; y < n; y++) { let v = r(); for (let x = 0; x < n; x++) { if (r() < .03) v = r(); h[y * n + x] = v; } } return normals(h, n, .25); }
// The rings of the Taintward pattern
function rings(n = 512, line = 1.1) { const h = new Float32Array(n * n), c = n / 2; for (let y = 0; y < n; y++) for (let x = 0; x < n; x++) { let d = 99; for (const [a, b] of [[0, 0], [n, 0], [0, n], [n, n], [c, c], [c, -c], [-c, c], [n + c, c], [c, n + c]]) d = Math.min(d, Math.abs(Math.hypot(x - a, y - b) - c * 1.0)); h[y * n + x] = 1 - Math.exp(-d * d / (line * line * 3.2)); } return normals(h, n, 1.5); }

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
