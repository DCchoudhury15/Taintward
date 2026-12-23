// What the agent carries. Every thing lies flat, its middle at 0, its lowest point at y = 0.
import { T, V, DEG, TAU, clamp, mix } from './stage.js';
import { sweep, rrect, cap, slab, turn, plate, poly, disc, roundBox, hexagon, rod, curve, geo, merge, picture, dice, paperGrain } from './make.js';
import { mesh } from './case.js';
import { solid, S } from './nets.js';

const PX = 100, FONT = { serif: 'Head', sans: 'Text', mono: 'Mono', ink: 'Ink' };
const text = (g, s, x, y, size, font, o = {}) => { g.font = `${o.weight || 400} ${size}px ${FONT[font]}`; g.fillStyle = o.color || '#111'; g.textAlign = o.align || 'left'; g.textBaseline = 'alphabetic'; if (o.gap !== undefined) g.letterSpacing = o.gap + 'px'; if (o.fit) { const w = g.measureText(s).width; if (w > o.fit) g.font = `${o.weight || 400} ${size * o.fit / w}px ${FONT[font]}`; } g.fillText(s, x, y); g.letterSpacing = '0px'; };
const path = (g, p, close) => { g.beginPath(); p.forEach((q, i) => i ? g.lineTo(q[0], q[1]) : g.moveTo(q[0], q[1])); if (close) g.closePath(); };
const std = o => new T.MeshPhysicalMaterial(o), v2 = k => new T.Vector2(k, k);
let fibre; const paper = o => { fibre ||= paperGrain(); return std({ roughness: .88, normalMap: fibre, normalScale: v2(.28), sheen: .25, sheenRoughness: .8, sheenColor: new T.Color('#fff4dc'), ...o }); };

/* ---------- a card: the bank card and the ID card ---------- */
function board(w, d, r, t, print, edge, o) { const g = new T.Group(), s = slab(w, d, r, t, .05, 8), face = std({ map: print, ...o }); mesh(s.side, std({ color: edge, roughness: .4 }), g); mesh(s.face, face, g); return g; }
export function card(number, look) {
  const W = 9.6, D = 6.06, [a, b, ink] = look || ['#41162b', '#1d0a18', '#f0dfc6'];
  const draw = bump => (g, w, h) => {
    if (bump) { g.fillStyle = '#808080'; g.fillRect(0, 0, w, h); } else { const l = g.createLinearGradient(0, 0, w, h); l.addColorStop(0, a); l.addColorStop(1, b); g.fillStyle = l; g.fillRect(0, 0, w, h); }
    // fine lines, like on a banknote
    g.lineWidth = .02; for (let i = 0; i < 34; i++) { g.strokeStyle = bump ? 'rgba(0,0,0,.35)' : `rgba(255,214,170,${look ? .10 : .13})`; g.beginPath(); for (let x = 0; x <= w; x += .1) { const y = h * .5 + Math.sin(x * .55 + i * .11) * (1.1 + i * .075) + (i - 17) * .13; x ? g.lineTo(x, y) : g.moveTo(x, y); } g.stroke(); }
    // the chip
    const cx = 1.0, cy = 1.85, cw = 1.36, ch = 1.04; g.fillStyle = bump ? '#a8a8a8' : (look ? b : '#d9b36a'); g.beginPath(); g.roundRect(cx, cy, cw, ch, .2); g.fill(); g.strokeStyle = bump ? '#303030' : look ? a : '#7b5a22'; g.lineWidth = .03; g.beginPath(); g.roundRect(cx + .42, cy + .22, .52, .6, .12); g.moveTo(cx, cy + .36); g.lineTo(cx + .42, cy + .36); g.moveTo(cx, cy + .7); g.lineTo(cx + .42, cy + .7); g.moveTo(cx + .94, cy + .36); g.lineTo(cx + cw, cy + .36); g.moveTo(cx + .94, cy + .7); g.lineTo(cx + cw, cy + .7); g.moveTo(cx + .68, cy); g.lineTo(cx + .68, cy + .22); g.moveTo(cx + .68, cy + .82); g.lineTo(cx + .68, cy + ch); g.stroke();
    g.strokeStyle = bump ? '#808080' : ink; g.lineWidth = .065; g.lineCap = 'round'; for (let i = 0; i < 4; i++) { g.beginPath(); g.arc(2.62, cy + ch / 2, .16 + i * .15, -.75, .75); g.stroke(); }
    const c = bump ? '#fff' : ink; text(g, number, w / 2, 4.32, .92, 'mono', { weight: 700, color: c, align: 'center', fit: w - 1.7 }); text(g, 'DEBIT', w - .8, 1.3, .46, 'sans', { weight: 700, color: bump ? '#808080' : ink, align: 'right', gap: .06 }); text(g, '09/29', .98, 5.3, .44, 'mono', { weight: 700, color: bump ? '#e0e0e0' : ink });
  };
  return board(W, D, .36, .13, picture(W, D, PX, draw(false)), b, { roughness: .34, metalness: .25, clearcoat: .9, clearcoatRoughness: .1, bumpMap: picture(W, D, PX, draw(true), false), bumpScale: 1.6 });
}
export function badge(name, look) {
  const W = 9.6, D = 6.06, green = look ? look[1] : '#12382d', back = look ? look[0] : '#ebe3d1', ink = look ? '#062018' : '#14201b';
  const draw = (g, w, h) => {
    g.fillStyle = back; g.fillRect(0, 0, w, h); const r = dice(5); g.lineWidth = .018; for (let i = 0; i < 26; i++) { g.strokeStyle = look ? 'rgba(6,32,24,.12)' : 'rgba(18,90,70,.13)'; g.beginPath(); for (let x = 0; x <= w; x += .12) { const y = 3.4 + Math.sin(x * .8 + i * .22) * (.5 + i * .05) + (i - 13) * .16; x ? g.lineTo(x, y) : g.moveTo(x, y); } g.stroke(); }
    g.fillStyle = green; g.fillRect(0, 0, w, 1.12); text(g, 'IDENTITY CARD', .62, .76, .5, 'sans', { weight: 700, color: look ? look[0] : '#efe6d2', gap: .07 }); path(g, hexagon(.36, w - .95, .56), true); g.fillStyle = look ? look[0] : '#d3a254'; g.fill(); g.fillStyle = green; g.beginPath(); g.arc(w - .95, .56, .15, 0, TAU); g.fill();
    // the photo
    const x = .62, y = 1.5, pw = 2.35, ph = 2.95, tone = look ? k => `rgb(${Math.round(mix(18, 200, k))},${Math.round(mix(70, 236, k))},${Math.round(mix(54, 218, k))})` : k => `rgb(${Math.round(mix(20, 236, k))},${Math.round(mix(24, 222, k))},${Math.round(mix(24, 200, k))})`;
    g.save(); g.beginPath(); g.roundRect(x, y, pw, ph, .06); g.clip(); const bg = g.createLinearGradient(x, y, x + pw, y + ph * .4); bg.addColorStop(0, tone(.62)); bg.addColorStop(1, tone(.40)); g.fillStyle = bg; g.fillRect(x, y, pw, ph);
    const soft = (cx, cy, rx, ry, k0, k1, edge = .8, tilt = 0) => { g.save(); g.translate(cx, cy); g.rotate(tilt); g.scale(rx, ry); const q = g.createRadialGradient(-.38, -.22, .02, 0, 0, 1); q.addColorStop(0, tone(k0)); q.addColorStop(edge, tone(k1)); q.addColorStop(1, tone(k1).replace('rgb', 'rgba').replace(')', ',0)')); g.fillStyle = q; g.beginPath(); g.arc(0, 0, 1, 0, TAU); g.fill(); g.restore(); }, m = x + pw / 2;
    soft(m + .02, y + 1.32, .84, 1.05, .16, .05, .86); soft(m, y + 2.0, .66, .62, .12, .05, .7); soft(m + .03, y + 2.1, .27, .55, .55, .26); soft(m, y + 3.28, 1.24, 1.0, .30, .12, .9); soft(m - .04, y + 2.62, .34, .3, .5, .36, .6); soft(m, y + 1.33, .5, .69, .92, .40, .9);
    soft(m + .30, y + 1.45, .26, .55, .42, .34, .3, .1); soft(m - .19, y + 1.22, .13, .055, .28, .34, .4); soft(m + .19, y + 1.22, .12, .055, .16, .24, .4); soft(m - .18, y + 1.1, .16, .035, .2, .3, .5, -.08); soft(m + .19, y + 1.1, .15, .035, .12, .22, .5, .08); soft(m + .02, y + 1.52, .09, .05, .5, .44, .3); soft(m, y + 1.68, .17, .05, .34, .36, .5); soft(m - .14, y + .78, .52, .26, .22, .07, .75, -.32); soft(m + .28, y + .84, .36, .28, .10, .05, .75, .5); g.restore();
    text(g, 'Name', 3.4, 1.98, .36, 'sans', { weight: 500, color: look ? ink : '#5d6d65' }); text(g, name, 3.36, 2.98, 1.14, 'serif', { color: ink, fit: w - 4 });
    g.fillStyle = look ? 'rgba(6,32,24,.3)' : 'rgba(20,32,27,.22)'; for (const [a, b, c] of [[3.4, 3.44, 2.1], [6.1, 3.44, 1.5], [3.4, 3.88, 3.3]]) g.fillRect(a, b, c, .16); g.strokeStyle = ink; g.lineWidth = .035; g.beginPath(); g.moveTo(7.1, 4.25); for (let i = 1; i < 22; i++) g.lineTo(7.1 + i * .075, 4.18 + Math.sin(i * 1.7) * .16 * (1 - i / 30) - i * .006); g.stroke();
    const mrz = ('ID<<' + name.toUpperCase().split(' ').reverse().join('<<') + '<<<<<<<<<<<<<<<<<<<<<<<<<<<<').slice(0, 27); text(g, mrz, .6, 5.32, .5, 'mono', { weight: 500, color: ink, fit: w - 1.2 });
  };
  return board(W, D, .36, .15, picture(W, D, PX, draw), look ? look[1] : '#7d7867', { roughness: .42, clearcoat: .7, clearcoatRoughness: .16 });
}
/* ---------- the letter ---------- */
export function envelope(mail, look) {
  const W = 16.4, D = 11.1, g = new T.Group(), ink = look ? '#0c3a2c' : '#1c2350', back = look ? look[0] : '#e9dfca', nx = 30, nz = 20, pos = [], uv = [], ix = [];
  for (let j = 0; j <= nz; j++) for (let i = 0; i <= nx; i++) { const a = i / nx * 2 - 1, b = j / nz * 2 - 1, s = (1 - Math.pow(Math.abs(a), 5)) * (1 - Math.pow(Math.abs(b), 5)); pos.push(a * W / 2, .07 + .3 * s + .03 * Math.sin(a * 5 + b * 3) * s, b * D / 2); uv.push(i / nx, 1 - j / nz); if (i < nx && j < nz) { const k = j * (nx + 1) + i; ix.push(k, k + nx + 1, k + 1, k + 1, k + nx + 1, k + nx + 2); } }
  const print = picture(W, D, 80, (g, w, h) => {
    g.fillStyle = back; g.fillRect(0, 0, w, h); const s = g.createRadialGradient(w * .5, h * .45, 2, w * .5, h * .5, w * .62); s.addColorStop(0, 'rgba(255,250,236,.35)'); s.addColorStop(1, 'rgba(120,96,58,.20)'); g.fillStyle = s; g.fillRect(0, 0, w, h);
    g.strokeStyle = 'rgba(110,90,60,.16)'; g.lineWidth = .05; path(g, [[0, h], [w * .42, h * .52], [w * .58, h * .52], [w, h]]); g.stroke();   // the seams of the back show through
    text(g, mail, 1.5, 7.35, 2.0, 'ink', { color: ink, fit: w - 3 }); g.strokeStyle = look ? 'rgba(12,58,44,.35)' : 'rgba(28,35,80,.28)'; g.lineWidth = .03; g.beginPath(); g.moveTo(1.5, 7.95); g.lineTo(w - 1.6, 7.95); g.stroke();
    // the stamp
    const x = w - 3.5, y = .85, sw = 2.5, sh = 3.0; g.save(); g.translate(x + sw / 2, y + sh / 2); g.rotate(.035); g.translate(-sw / 2, -sh / 2); g.fillStyle = look ? '#d5efe3' : '#f5eedd'; g.shadowColor = 'rgba(40,30,10,.4)'; g.shadowBlur = 6; g.fillRect(0, 0, sw, sh); g.shadowBlur = 0; g.fillStyle = back; for (let i = 0; i <= 10; i++) for (const q of [[i / 10 * sw, 0], [i / 10 * sw, sh]]) { g.beginPath(); g.arc(...q, .075, 0, TAU); g.fill(); } for (let i = 0; i <= 12; i++) for (const q of [[0, i / 12 * sh], [sw, i / 12 * sh]]) { g.beginPath(); g.arc(...q, .075, 0, TAU); g.fill(); }
    g.fillStyle = look ? '#1f6b53' : '#8c2f2a'; g.fillRect(.22, .22, sw - .44, sh - .44); path(g, hexagon(.78, sw / 2, 1.28), true); g.fillStyle = look ? '#d5efe3' : '#f0d9a8'; g.fill(); g.fillStyle = look ? '#0c3a2c' : '#3b0f10'; g.beginPath(); g.arc(sw / 2, 1.32, .36, 0, TAU); g.fill(); g.fillStyle = look ? '#d5efe3' : '#f5eedd'; g.beginPath(); g.arc(sw / 2 - .1, 1.36, .13, 0, TAU); g.fill(); text(g, '1', sw - .4, sh - .4, .62, 'serif', { color: look ? '#d5efe3' : '#f0d9a8', align: 'right' }); g.restore();
    // and its mark
    g.strokeStyle = 'rgba(30,30,36,.55)'; g.lineWidth = .055; for (const r of [1.12, .8]) { g.beginPath(); g.arc(w - 4.7, 2.35, r, 0, TAU); g.stroke(); } for (let k = 0; k < 4; k++) { g.beginPath(); for (let i = 0; i <= 40; i++) { const a = w - 3.6 + i * .075, b = 1.85 + k * .34 + Math.sin(i * .42) * .1; i ? g.lineTo(a, b) : g.moveTo(a, b); } g.stroke(); } text(g, '09 29', w - 4.7, 2.48, .42, 'sans', { weight: 700, color: 'rgba(30,30,36,.6)', align: 'center' });
  });
  mesh(geo(pos, null, uv, ix), paper({ map: print, normalScale: v2(.13) }), g); mesh(slab(W, D, .12, .1, .03).side, paper({ color: back }), g); return g;
}
/* ---------- the phone ---------- */
export function phone(number, look) {
  const W = 7.3, D = 15.1, g = new T.Group(), s = slab(W, D, 1.15, .84, .2, 12), a = look ? look[0] : '#123c31', b = look ? look[1] : '#050d0b', c = look ? '#062018' : '#f3ead8';
  const screen = picture(W, D, 90, (g, w, h) => {
    g.fillStyle = '#000'; g.fillRect(0, 0, w, h); g.beginPath(); g.roundRect(.36, .36, w - .72, h - .72, .85); g.clip(); const l = g.createLinearGradient(0, 0, w * .4, h); l.addColorStop(0, a); l.addColorStop(1, b); g.fillStyle = l; g.fillRect(0, 0, w, h);
    g.fillStyle = 'rgba(0,0,0,.55)'; g.beginPath(); g.roundRect(w / 2 - .85, .75, 1.7, .46, .23); g.fill();
    text(g, 'incoming call', w / 2, 3.35, .56, 'sans', { weight: 500, color: look ? 'rgba(6,32,24,.75)' : 'rgba(243,234,216,.72)', align: 'center' }); text(g, number, w / 2, 4.6, 1.2, 'sans', { weight: 600, color: c, align: 'center', fit: w - 1.3 });
    const ring = (r, k) => { g.strokeStyle = look ? `rgba(6,32,24,${k})` : `rgba(211,162,84,${k})`; g.lineWidth = .04; g.beginPath(); g.arc(w / 2, 7.95, r, 0, TAU); g.stroke(); }; [1.35, 1.75, 2.15].forEach((r, i) => ring(r, .6 - i * .19)); g.fillStyle = look ? 'rgba(6,32,24,.35)' : 'rgba(243,234,216,.9)'; g.beginPath(); g.arc(w / 2, 7.6, .42, 0, TAU); g.fill(); g.beginPath(); g.ellipse(w / 2, 8.75, .8, .55, 0, Math.PI, 0); g.fill();
    for (const [x, col, t] of [[w * .28, look ? '#1b5241' : '#a8323a', 1], [w * .72, look ? '#1b5241' : '#2f8f68', 0]]) { g.fillStyle = col; g.beginPath(); g.arc(x, 12.3, .92, 0, TAU); g.fill(); g.save(); g.translate(x, 12.3); g.rotate(t ? 2.36 : 0); g.strokeStyle = look ? look[0] : '#fff'; g.lineWidth = .2; g.lineCap = 'round'; g.beginPath(); g.arc(.22, -.22, .52, 1.75, 2.96); g.stroke(); g.lineWidth = .3; g.beginPath(); g.moveTo(-.27, -.14); g.lineTo(-.24, -.26); g.moveTo(.14, .27); g.lineTo(.26, .24); g.stroke(); g.restore(); }
  });
  mesh(s.side, std(look ? { color: look[1], roughness: .5 } : { color: '#8a7a5c', metalness: 1, roughness: .32 }), g); mesh(s.face, std({ color: '#020303', roughness: .07, clearcoat: 1, clearcoatRoughness: .02, emissive: '#ffffff', emissiveMap: screen, emissiveIntensity: look ? .75 : .95 }), g);
  mesh(plate(poly(roundBox(0, 0, .12, 1.7, .05)), .1, .02), std({ color: '#8a7a5c', metalness: 1, roughness: .3 }), g).position.set(W / 2 + .01, .42, -2.6); return g;
}
/* ---------- the paper tag ---------- */
export const TAG = { db: ['#5cb594', '#04170f'], model: ['#9488cd', '#150f2c'], api: ['#6a9cc0', '#081520'], bone: ['#e8dfca', '#17211c'] };
export function tag(words, w, kind, M) {
  const h = 3.9, n = 1.75, g = new T.Group(), [back, ink] = TAG[kind];
  const bend = (x, z) => .05 + .30 * Math.pow(Math.abs(x) / w * 2, 2) * (x > 0 ? 1 : .55) + .05 * z / h;
  const print = picture(w, h, PX, (g, w, h) => { g.fillStyle = back; g.fillRect(0, 0, w, h); const l = g.createLinearGradient(0, 0, w, h); l.addColorStop(0, 'rgba(255,255,255,.16)'); l.addColorStop(1, 'rgba(0,0,0,.12)'); g.fillStyle = l; g.fillRect(0, 0, w, h); g.strokeStyle = ink; g.globalAlpha = .45; g.lineWidth = .045; path(g, [[n + .12, .28], [w - .3, .28], [w - .3, h - .28], [n + .12, h - .28], [.35, h / 2 + .42], [.35, h / 2 - .42]], true); g.stroke(); g.globalAlpha = 1; text(g, words, n + (w - n - .35) / 2 + .08, h / 2 + .52, 1.55, 'mono', { weight: 700, color: ink, align: 'center', fit: w - n - 1.1 }); });
  const grid = tagSheet(w, h, n, bend); mesh(grid, paper({ map: print, side: T.DoubleSide }), g);
  const eye = mesh(new T.TorusGeometry(.33, .09, 10, 26), M.brass, g); eye.rotation.x = Math.PI / 2; eye.position.set(-w / 2 + 1.15, bend(-w / 2 + 1.15, 0) + .06, 0);
  const y = bend(-w / 2, 0), cord = curve([[-w / 2 + 1.15, y + .02, .1], [-w / 2 + .5, y + .32, .25], [-w / 2 - .6, y + .2, .9], [-w / 2 - 1.2, .16, 1.9], [-w / 2 - .5, .1, 2.6], [-w / 2 + .5, .1, 2.3]], 34); mesh(rod(cord, .065, 6), M.thread, g); return g;
}
function tagSheet(w, h, n, bend) { // the tag as a fine grid, so that the paper can curl
  const nx = 26, nz = 6, pos = [], uv = [], ix = []; const edge = x => x < -w / 2 + n ? mix(h * .14, h / 2, (x + w / 2) / n) : h / 2;
  for (let i = 0; i <= nx; i++) { const x = i < 6 ? -w / 2 + n * i / 6 : -w / 2 + n + (w - n) * (i - 6) / (nx - 6), e = edge(x); for (let j = 0; j <= nz; j++) { const z = (j / nz * 2 - 1) * e; pos.push(x, bend(x, z) + .07, z); uv.push(x / w + .5, .5 - z / h); if (i < nx && j < nz) { const k = i * (nz + 1) + j; ix.push(k, k + 1, k + nz + 1, k + 1, k + nz + 2, k + nz + 1); } } }
  return geo(pos, null, uv, ix);
}
/* ---------- the harmless things ---------- */
export function glasses(M) {
  const g = new T.Group(), sp = (p, n) => new T.CatmullRomCurve3(p.map(q => V(q[0], q[1], 0)), true, 'centripetal').getPoints(n).slice(0, -1).map(q => [q.x, q.y]), half = [[1.0, 1.72], [3.2, 2.2], [5.7, 2.32], [6.9, 2.28], [7.15, 1.65], [6.72, .8], [6.35, -.85], [5.0, -2.2], [2.8, -2.28], [1.3, -1.35], [.66, .1]], out = sp([[0, 1.2], ...half, [0, .55], ...half.map(p => [-p[0], p[1]]).reverse()], 150), hole = [[1.05, 1.15], [2.2, 1.66], [4.2, 1.78], [5.8, 1.66], [6.12, .9], [5.72, -.7], [4.6, -1.68], [2.95, -1.75], [1.65, -.95], [1.02, .2]], L = sp(hole, 60), R = L.map(p => [-p[0], p[1]]).reverse(), bend = b => { const p = b.attributes.position; for (let i = 0; i < p.count; i++) p.setY(i, p.getY(i) + 1.05 - .022 * p.getX(i) ** 2); return b; };
  mesh(bend(plate(poly(out, [L, R]), .5, .15, 4)), std({ color: '#0b0a0a', roughness: .16, clearcoat: 1, clearcoatRoughness: .04 }), g);
  const lens = std({ color: '#0c1a16', roughness: .16, clearcoat: 1, clearcoatRoughness: .12, metalness: .3 });
  for (const s of [1, -1]) { const p = (s > 0 ? L : R), c = [3.55 * s, 0], pos = [c[0], .42 + 1.0, 0], nor = [0, 1, 0], uv = [0, 0], ix = []; p.forEach((q, i) => { pos.push(q[0], 1.18 - .022 * q[0] ** 2, -q[1]); const n = V((q[0] - c[0]) * .16 + s * .1, 1, -q[1] * .16).normalize(); nor.push(n.x, n.y, n.z); uv.push(0, 0); ix.push(0, i + 1, (i + 1) % p.length + 1); }); pos[1] = 1.42 - .022 * c[0] ** 2; nor[0] = s * .1; const m = mesh(geo(pos, nor, uv, ix), lens, g); m.material.side = T.DoubleSide; }
  for (const s of [1, -1]) { const r = mesh(rod([[s * 6.35, .55, -1.72], [s * 6.75, .5, -1.68]], .1, 10), M.brass, g); r.position.y = .1; const arm = curve([[s * 6.7, .35, -1.6], [s * 3, .3, -1.35], [-s * 2.5, .28, -.9], [-s * 5.0, .28, .1], [-s * 5.9, .28, 1.3]], 24); mesh(rod(arm, .24, 8), std({ color: '#0b0a0a', roughness: .2, clearcoat: 1 }), g); }
  return g;
}
export function pen(M) {
  const g = new T.Group(), p = new T.Group(), lac = std({ color: '#5a1420', roughness: .22, clearcoat: 1, clearcoatRoughness: .05 }), add = (P, r, m) => mesh(turn(P, r, 36), m, p);
  add([[0, 0], [.3, .02], [.43, .16], [.47, .4]], [1, 1, 1], M.brass); add([[.47, .4], [.55, 2.6], [.58, 6.1]], [1, 1], lac); add([[.6, 6.1], [.66, 6.16], [.66, 6.3], [.61, 6.34], [.66, 6.38], [.66, 6.62], [.6, 6.68]], [1, 0, 1, 1, 0, 1], M.brass); add([[.63, 6.68], [.665, 7.2], [.665, 12.4], [.58, 13.2]], [1, 1, 1], lac); add([[.6, 13.2], [.6, 13.36], [.4, 13.7], [0, 13.82]], [1, 1, 1], M.brass);
  const clip = curve([[0, 13.25, .5], [0, 13.2, .92], [0, 12.6, .98], [0, 10.5, .86], [0, 8.9, .78]], 24); const c = mesh(rod(clip, clip.map((q, i) => mix(.15, .11, i / 24)), 10), M.brass, p); mesh(new T.SphereGeometry(.2, 16, 12), M.brass, p).position.set(0, 8.8, .84);
  p.rotation.set(0, 0, 0); p.position.y = -6.9; const r = new T.Group(); r.add(p); r.rotation.set(-Math.PI / 2, 0, Math.PI / 2, 'YXZ'); const o = new T.Group(); o.add(r); o.position.y = .67; g.add(o); return g;
}
export function keys(M) {
  const g = new T.Group(), steel = new T.MeshStandardMaterial({ color: '#b7bcbd', metalness: 1, roughness: .3 });
  const one = (m, turnBy, y, cut) => { const k = new T.Group(), hex = hexagon(1.18, 0, 0), b = [[.33, -1.0], [.33, -4.7], [0, -5.1], [-.33, -4.85], ...cut.map((c, i) => [-.33 + c, -4.6 + i * .42]), [-.33, -1.0]], bow = plate(poly(hex, [disc(0, .42, .36, 20).reverse()]), .26, .07, 2), blade = plate(poly(b), .2, .03, 1); mesh(bow, m, k); mesh(blade, m, k).position.y = .03; const gr = mesh(new T.BoxGeometry(.1, .02, 3.3), std({ color: '#2a2117', roughness: .6, metalness: .6 }), k); gr.position.set(.12, .235, 2.7); k.position.set(0, y, 0); const o = new T.Group(); o.add(k); k.position.z = 1.55; o.rotation.y = turnBy * DEG; o.position.z = -1.7; g.add(o); return o; };
  one(M.brass, 20, .02, [0, .2, .08, .26, .12, .22, .05, 0]); one(steel, -13, .3, [0, .12, .26, .1, .24, .16, .06, 0]);
  const ring = mesh(new T.TorusGeometry(1.0, .1, 12, 44), M.brass, g); ring.rotation.set(Math.PI / 2 - .16, 0, 0); ring.position.set(0, .42, -1.9); const ring2 = mesh(new T.TorusGeometry(1.0, .1, 12, 44), M.brass, g); ring2.rotation.set(Math.PI / 2 - .2, .05, 0); ring2.position.set(.02, .55, -1.9); return g;
}
export function tin(M) {
  const g = new T.Group(), top = picture(4.6, 4.6, PX, (g, w) => { g.fillStyle = '#e9e0cb'; g.fillRect(0, 0, w, w); g.fillStyle = '#143f33'; g.beginPath(); g.arc(w / 2, w / 2, 1.86, 0, TAU); g.fill(); g.strokeStyle = '#d3a254'; g.lineWidth = .05; for (const r of [1.72, 1.62]) { g.beginPath(); g.arc(w / 2, w / 2, r, 0, TAU); g.stroke(); } text(g, 'Mints', w / 2, w / 2 + .3, 1.0, 'serif', { color: '#efe6d2', align: 'center' }); for (let i = 0; i < 24; i++) { const a = i / 24 * TAU; g.fillStyle = '#d3a254'; g.beginPath(); g.arc(w / 2 + Math.cos(a) * 1.44, w / 2 + Math.sin(a) * 1.44, .04, 0, TAU); g.fill(); } });
  mesh(turn([[2.2, 0], [2.28, .1], [2.28, .85], [2.2, .9], [2.2, .98], [2.32, 1.02], [2.32, 1.5], [2.22, 1.62], [2.1, 1.62]], [1, 0, 1, 0, 1, 0, 1, 0], 48), M.brass, g); const c = []; for (let i = 0; i <= 48; i++) { const a = i / 48 * TAU; c.push([Math.cos(a) * 2.1, Math.sin(a) * 2.1, Math.cos(a), Math.sin(a)]); } mesh(cap(c, 0, 1.62, 4.6, 4.6), std({ map: top, roughness: .3, clearcoat: .8, clearcoatRoughness: .1 }), g); return g;
}
export function duck() { // it helps with the bugs
  const g = new T.Group(), J = S.join, y = std({ color: '#f2b51a', roughness: .3, clearcoat: .85, clearcoatRoughness: .08 });
  const body = p => { const q = [Math.abs(p[0]), p[1], p[2]]; let b = S.egg(p, [0, 1.7, -.5], [2.5, 1.8, 3.05]); b = J(b, S.egg(p, [0, 2.75, -3.05], [.95, .62, 1.05]), 1.2); b = J(b, S.ball(p, [0, 4.55, 1.0], 2.0), .9); b = J(b, S.egg(q, [2.18, 1.75, -1.25], [.40, .72, 1.45]), .34); return Math.max(b, -p[1]); };
  mesh(solid(body, [-3.4, -.2, -4.8], [3.4, 7, 3.6], .17), y, g);
  const bill = p => J(S.egg(p, [0, 4.42 - .1 * Math.abs(p[0]) + .05 * (p[2] - 3) ** 2, 3.05], [.98, .24, 1.0]), S.egg(p, [0, 4.05, 2.8], [.62, .16, .62]), .06); mesh(solid(bill, [-1.4, 3.6, 1.8], [1.4, 5.1, 4.4], .07), std({ color: '#e0661c', roughness: .34, clearcoat: .7, clearcoatRoughness: .1 }), g);
  const eye = std({ color: '#0a0a0a', roughness: .05, clearcoat: 1 }), glint = new T.MeshBasicMaterial({ color: '#ffffff' }); for (const s of [1, -1]) { const e = mesh(new T.SphereGeometry(.34, 20, 16), eye, g); e.position.set(s * .84, 5.25, 2.62); e.scale.set(1, 1.15, .5); e.rotation.set(-.25, s * .42, 0, 'YXZ'); mesh(new T.SphereGeometry(.085, 10, 8), glint, g).position.set(s * .84 - .09, 5.42, 2.82); }
  return g;
}

/* ---------- the luggage tag on the handle: who the case is for ---------- */
export function address(to, kind, M) {
  const w = 13.4, h = 5.3, n = 2.0, g = new T.Group(), [back, ink] = TAG[kind], bend = (x, z) => .06 + .34 * Math.pow(Math.max(0, x) / w * 2, 2.4) + .22 * Math.pow(Math.max(0, -x) / w * 2, 3);
  const print = picture(w, h, 90, (g, w, h) => { g.fillStyle = back; g.fillRect(0, 0, w, h); g.strokeStyle = ink; g.globalAlpha = .5; g.lineWidth = .05; path(g, [[n + .1, .34], [w - .34, .34], [w - .34, h - .34], [n + .1, h - .34], [.42, h / 2 + .5], [.42, h / 2 - .5]], true); g.stroke(); g.globalAlpha = 1; text(g, 'to', n + .6, 1.42, .95, 'serif', { color: ink }); text(g, to, n + .54, 3.2, 1.8, 'serif', { color: ink, fit: w - n - 1.2 }); const r = dice(40 + to.length); g.fillStyle = ink; for (let x = n + .6; x < w - 3.1;) { const b = .05 + r() * .12; g.fillRect(x, 3.72, b, .85); x += b + .06 + r() * .12; } text(g, '1 of 1', w - .75, 4.5, .56, 'mono', { weight: 700, color: ink, align: 'right' }); });
  mesh(tagSheet(w, h, n, bend), paper({ map: print, side: T.DoubleSide }), g); const eye = mesh(new T.TorusGeometry(.42, .11, 10, 28), M.brass, g); eye.rotation.x = Math.PI / 2; eye.position.set(-w / 2 + 1.4, bend(-w / 2 + 1.4, 0) + .09, 0); return g;
}
