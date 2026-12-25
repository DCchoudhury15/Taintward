// The scene: the case on its desk, the light, the camera, and everything that moves in it.
import { T, V, DEG, stage, studio, pause, calm, follow, clamp, mix, ease, ramp } from './stage.js';
import { roundBox, disc, rod, curve, waiting } from './make.js';
import { surfaces, buildCase, guard, mesh, SIZE } from './case.js';
import * as X from './things.js';

const box = (w, d, r = .6) => roundBox(0, 0, w, d, r), q = new URLSearchParams(location.search), num = (k, d) => q.has(k) ? +q.get(k) : d;
const SLOTS = [
  { name: 'envelope', x: -10.3, z: -6.7, turn: 0, deep: .5, hole: box(17, 11.7), size: [16.4, 1, 11.1] }, { name: 'badge', x: -13.75, z: 4.0, turn: 0, deep: .5, hole: box(10.1, 6.6, .7), size: [9.6, .6, 6.1] },
  { name: 'keys', x: -4.8, z: 4.4, turn: 0, deep: 1.2, hole: box(5.2, 7.4, 1.6), size: [5, 1.2, 7.2] }, { name: 'pen', x: -11.3, z: 10.4, turn: 0, deep: 1.1, hole: box(15, 2.2, 1.05), size: [14.4, 1.6, 2] },
  { name: 'phone', x: 3.6, z: 4.4, turn: 0, deep: .8, hole: box(7.8, 15.6, 1.4), size: [7.3, 1, 15.1] }, { name: 'glasses', x: 6.9, z: -8.7, turn: 0, deep: 1.3, hole: box(15, 5.8, 2.2), size: [14.4, 1.6, 5.4] },
  { name: 'tin', x: 17.25, z: -9.3, turn: 0, deep: 1.2, hole: disc(0, 0, 2.55, 90), size: [4.6, 1.7, 4.6] }, { name: 'card', x: 13.9, z: -1.1, turn: 0, deep: .5, hole: box(10.1, 6.6, .7), size: [9.6, .6, 6.1] },
  { name: 'duck', x: 13.9, z: 7.5, turn: 0, deep: 1.8, hole: disc(0, 0, 4.1, 120), size: [6.4, 6.4, 6.4] } ];
export const PRIVATE = ['badge', 'card', 'envelope', 'phone'];
const REAL = { badge: 'Alice Lee', card: '4111 1111 1111 1111', envelope: 'alice.lee@example.com', phone: '415-555-0132' };
const TWIN = { badge: '74kkc x0k', card: '9641 0427 7510 8158', envelope: 'kjt4m.g6n@db3al1j.cno', phone: '296-088-2352' };
const HOLD = { badge: '<PERSON_1>', card: '<CARD_1>', envelope: '<EMAIL_1>', phone: '<PHONE_1>' };
const PAPER = { envelope: [13, 3], badge: [11, -5], card: [10, 4], phone: [11, -7] }, GREEN = ['#9fd6bd', '#4aa884'];
// where the real things wait on the desk while the case is away: x, z, turn
const DESK = { envelope: [-42, 5.5, 13], badge: [-49, 16.5, -9], card: [-36.5, 17, 7], phone: [-28.6, 10.5, -11] }, DESK_TALL = { envelope: [-8.6, 29.4, 6], badge: [-12.6, 39.6, -7], card: [-.8, 39.9, 8], phone: [12.4, 33.4, -9] };

/* Where the camera stands: height angle (el), turn of the case (yaw), distance (d), the point it looks at (x, y, z), shift of the picture (sx, sy),
   how far the lid is open, and the light on the desk: its middle (px, pz) and size (pr) */
export const VIEWS = {
  hero: { el: 50, yaw: 9, d: 104, x: 0, y: 1, z: 1.5, sx: .165, sy: -.01, lid: 104, px: 7, pz: 2, pr: 64, slide: 0, py: .03, pw: 50 },
  trip: { el: 47, yaw: 7, d: 128, x: 0, y: 1, z: 1.5, sx: .205, sy: -.03, lid: 104, px: -10, pz: 4, pr: 92, slide: 0, py: -.2, pw: 54 },
  who: { el: 63, yaw: -9, d: 104, x: 0, y: 1, z: 2.4, sx: -.2, sy: 0, lid: 112, px: -4, pz: 2, pr: 66, slide: 0, py: -.2, pw: 50 },
  yours: { el: 55, yaw: 12, d: 108, x: 0, y: 1, z: 3, sx: .2, sy: .01, lid: 106, px: 7, pz: 2, pr: 62, slide: 0, py: -.2, pw: 50 },
  shut: { el: 36, yaw: -26, d: 124, x: 0, y: 3, z: 0, sx: .235, sy: .03, lid: 0, px: 6, pz: 0, pr: 62, slide: 0, py: -.24, pw: 56 },
  desk: { el: 62, yaw: -10, d: 120, x: 0, y: 0, z: 0, sx: 0, sy: 0, lid: 0, px: 0, pz: -4, pr: 88, slide: 1, py: 0, pw: 60 },
  desk2: { el: 66, yaw: -10, d: 116, x: 0, y: 0, z: 14, sx: 0, sy: 0, lid: 0, px: 10, pz: 10, pr: 92, slide: 1, py: 0, pw: 60 },
  end: { el: 21, yaw: 0, d: 100, x: 0, y: 5, z: 6, sx: 0, sy: .115, lid: 0, px: 0, pz: 6, pr: 64, slide: 0, py: .16, pw: 48 },
};

// a phone held upright shows the case higher and from further above
const TALL = { hero: { el: 61, yaw: 5, z: 0, py: .035, pw: 51, lid: 112, tag: 0 }, trip: { el: 58, yaw: 4, z: 8, py: .125, pw: 54, lid: 112, tag: 0 }, who: { el: 62, yaw: -5, z: 0, py: -.22, pw: 53, lid: 112, tag: 0 }, yours: { el: 62, yaw: 5, z: 0, py: -.22, pw: 53, lid: 112, tag: 0 }, shut: { el: 40, yaw: -24, py: -.25, pw: 58, tag: 0 }, end: { el: 24, py: .15, pw: 47, tag: 0 } };
export const tall = () => innerWidth / innerHeight < .95, viewOf = k => ({ tag: 1, ...VIEWS[k], ...(tall() ? TALL[k] : {}) });

// page.js calls this when it has taken over. Only then is the first picture drawn, so that a visit further down the page starts with the right view.
export let takeOver; const taken = new Promise(r => { takeOver = r; });
export async function openCase(canvas) {
  const fonts = Promise.all(['400 40px Head', '500 40px Text', '700 40px Text', '700 40px Mono', '500 40px Mono', '40px Ink'].map(f => document.fonts.load(f)));
  const st = stage(canvas, { fov: 24, near: 40, far: 320, bloom: .35, cut: 1.2, exposure: 1, vignette: .35, aoSize: 2.6 }), { scene: S, cam, R } = st; await pause(); const M = await surfaces(pause); await pause();   // built in small steps, so that the page can be read and scrolled meanwhile
  S.background = new T.Color('#050a09');
  S.environment = studio(R, '#070d0b', [[34, 30, 74, 52, -44, '#fff0d8', 9], [14, 60, -80, 34, -34, '#d6e4ff', 5], [70, 10, 0, 74, -30, '#fff4e4', 3.2], [30, 40, 90, 20, 40, '#ffd7a0', 1.6], [240, 240, 0, -50, 0, '#0b1a15', .6], [110, 30, -20, 14, 110, '#d8c6a2', 1.5], [70, 26, 14, -46, 38, '#ffe6c4', 1.4], [64, 22, -20, -27, 76, '#fff1de', 1.5], [120, 34, 0, -34, 80, '#ffe9d0', .55], [70, 44, -62, -57, 48, '#ffe9d0', 1.0]], .035); S.environmentIntensity = .8;
  const key = new T.DirectionalLight('#fff0da', 2.6); key.position.set(34, 58, -26); key.castShadow = true; Object.assign(key.shadow.camera, { left: -56, right: 44, top: 50, bottom: -50, near: 10, far: 150 }); key.shadow.mapSize.set(2048, 2048); key.shadow.bias = -.001; key.shadow.normalBias = .04; key.shadow.radius = .5; S.add(key, key.target);
  const fill = new T.DirectionalLight('#ffe9cc', .9); fill.position.set(-30, 22, 70); S.add(fill);
  await pause(); const C = await buildCase(M, SLOTS, pause), B = C.body; S.add(C.g);
  const desk = mesh(new T.PlaneGeometry(500, 400), M.desk); { const uv = desk.geometry.attributes.uv; for (let i = 0; i < uv.count; i++) uv.setXY(i, uv.getX(i) * 500, uv.getY(i) * 400); } desk.rotation.x = -Math.PI / 2; desk.castShadow = false; desk.renderOrder = 9; S.add(desk); C.g.traverse(o => { if (o.isMesh) o.renderOrder = { quilt: 6, pit: 5, velvet: 4, leather: 2 }[Object.keys(M).find(k => M[k] === o.material)] || 0; });   // near things first, so that hidden ones cost nothing

  /* the things, each in its cut-out */
  const make = { glasses: () => X.glasses(M), pen: () => X.pen(M), keys: () => X.keys(M), tin: () => X.tin(M), duck: () => X.duck() }, draw = { badge: X.badge, card: X.card, envelope: X.envelope, phone: X.phone };
  const paper = (n, words, kind) => { const g = new T.Group(), t = X.tag(words, PAPER[n][0], kind, M); t.position.y = n === 'phone' ? .75 : .45; t.rotation.y = PAPER[n][1] * DEG; g.add(t); return g; };
  const face = (n, kind) => kind === 'real' ? draw[n](REAL[n]) : kind === 'db' ? draw[n](TWIN[n], n === 'card' ? ['#7cc4a5', '#4aa884', '#062018'] : GREEN) : kind === 'none' ? new T.Group() : paper(n, kind === 'api' ? '[PII]' : HOLD[n], kind);
  const things = Object.fromEntries(SLOTS.map(s => [s.name, null])); for (const words of [false, true]) { if (words) await fonts; for (const s of SLOTS) {   // first the things without words, then those that need the fonts
    if (/pen|keys|glasses|duck/.test(s.name) === words) continue;
    await pause();
    const o = new T.Group(), hit = new T.Mesh(new T.BoxGeometry(...s.size)); hit.position.y = s.size[1] / 2; hit.visible = false; o.add(hit); o.position.set(s.x, SIZE.top - s.deep, s.z); B.add(o); const t = things[s.name] = { name: s.name, slot: s, o, hit, priv: PRIVATE.includes(s.name), sides: {}, kind: 'real', next: null, k: 1, wait: 0, up: 0, want: 0, hop: 0, y: SIZE.top - s.deep };
    if (t.priv) { t.sides.real = face(s.name, 'real'); o.add(t.sides.real); } else { const m = make[s.name](); if (s.name === 'duck') m.rotation.y = -46 * DEG; if (s.name === 'keys') m.rotation.y = 8 * DEG; o.add(m); }
  } }
  const has = (t, kind) => t.sides[kind] || (t.sides[kind] = face(t.name, kind), t.o.add(t.sides[kind]), t.sides[kind]), side = (t, kind) => { has(t, kind); for (const k in t.sides) t.sides[k].visible = k === kind; };

  /* the lock, and the tag on the handle */
  const G = guard(M); G.g.position.set(0, SIZE.h / 2 - .05, SIZE.d / 2 - .05); B.add(G.g);
  const label = { o: new T.Group(), sides: {}, kind: 'model', next: null, k: 1 }, WHO = { model: 'the model', api: 'an API', db: 'your database' }; label.o.position.set(-13.6, 0, 19.9); label.o.rotation.y = 5 * DEG; B.add(label.o);
  const labelSide = k => { if (!label.sides[k]) { label.sides[k] = X.address(WHO[k], k, M); label.o.add(label.sides[k]); } for (const j in label.sides) label.sides[j].visible = j === k; }; labelSide('model');
  let cordMesh; { const z = SIZE.d / 2, a = curve([[-6.2, 3.9, z + 1.1], [-6.7, 2.4, z + 1.7], [-9, .4, z + 1.5], [-14, .12, z + 1.2], [-19.4, .12, z + 1.7], [-21.4, .16, z + 3.6], [-20.6, .4, z + 5.3], [-19.0, .5, z + 5.35]], 60); cordMesh = mesh(rod(a, .1, 7), M.thread, B); }

  /* the camera */
  const view = viewOf(q.get('view') || 'hero'), ptr = { x: 0, y: 0, tx: 0, ty: 0 }, trip = { p: 0, on: false, slide: 0, lid: 1, near: 0 }; for (const k in view) view[k] = num(k, view[k]);
  function aim() {
    const el = (view.el + (calm ? 0 : ptr.y * 1.4)) * DEG, yaw = (view.yaw + (calm ? 0 : ptr.x * 2.2)) * DEG; C.g.rotation.y = yaw; C.open(view.lid * trip.lid); B.position.x = (trip.slide + view.slide) * 96; B.visible = Math.abs(B.position.x) < 95; label.o.visible = cordMesh.visible = view.tag > .5; M.desk.userData.spot.set(view.px, view.pz, 14, view.pr);
    const a = st.W / st.H, tall = a < .95, d = tall ? view.pw / (.425 * a) : view.d * Math.max(1, 1.98 / a), z = view.z + (tall ? trip.near * 9 : 0); cam.position.set(view.x, view.y + Math.sin(el) * d, z + Math.cos(el) * d); cam.far = d + 220; cam.near = Math.max(20, d - 70); cam.lookAt(view.x, view.y, z); cam.setViewOffset(st.W, st.H, -st.W * (tall ? 0 : view.sx), -st.H * (tall ? view.py : view.sy), st.W, st.H); cam.updateMatrixWorld();
  }
  addEventListener('pointermove', e => { ptr.tx = e.clientX / innerWidth * 2 - 1; ptr.ty = e.clientY / innerHeight * 2 - 1; ptr.px = e.clientX; ptr.py = e.clientY; awake = Math.max(awake, 1.6); }, { passive: true });
  let awake = 3, still = false; const mood = { v: .6, want: .6, shut: 0, blink: 2, look: null, x: 0, y: 0 }, ray = new T.Raycaster(), m2 = new T.Vector2();

  const api = {
    st, things, mood, view, M, trip,
    wake: (s = 1) => { awake = Math.max(awake, s); }, rest: v => { still = v; if (!v) awake = Math.max(awake, .5); },
    // turn private things over, one after the other: all of them show this side now
    show(kind, gap = .11) { PRIVATE.forEach((n, i) => api.turn(n, kind, i * gap)); },
    turn(n, kind, wait = 0) { const t = things[n]; if ((t.next || t.kind) === kind) return; if (calm) { t.kind = kind; side(t, kind); st.shadows(); } else { has(t, kind).visible = false; t.next = kind; t.k = 0; t.wait = wait; } api.wake(2); },
    // put own words on the tag of a thing
    words(n, words, kind = 'model') { const t = things[n], id = 'own'; if (t.words === words + kind) { api.turn(n, words ? id : 'none'); return; } t.words = words + kind; if (!words) { api.turn(n, 'none'); return; } const old = t.sides[id], fresh = paper(n, words, kind); if (old) { t.o.remove(old); old.traverse(o => { if (o.isMesh && o.material.map) o.material.map.dispose(); if (o.isMesh) o.geometry.dispose(); }); } t.sides[id] = fresh; fresh.visible = false; t.o.add(fresh); if (t.kind === id) { t.kind = 'none'; t.next = null; } api.turn(n, id); },
    to(kind) { if ((label.next || label.kind) === kind) return; if (calm) { label.kind = kind; labelSide(kind); st.shadows(); } else { label.next = kind; label.k = 0; } api.wake(2); },
    // build one side of all private things before it is needed, so that turning them over does not stutter
    prepare(kind) { for (const n of PRIVATE) { const g = has(things[n], kind); g.visible = (things[n].kind === kind); g.traverse(o => { if (o.isMesh) for (const k of ['map', 'bumpMap', 'emissiveMap', 'normalMap']) if (o.material[k]) R.initTexture(o.material[k]); }); } if (!label.sides[kind]) { labelSide(kind); label.sides[kind].traverse(o => { if (o.isMesh && o.material.map) R.initTexture(o.material.map); }); labelSide(label.kind); } },
    lift(n) { for (const k in things) things[k].want = k === n || things[k].held ? 1 : 0; api.wake(1.5); }, hop(n) { things[n].hop = 1; api.wake(1.5); },
    pick(x, y) { m2.set(x / st.W * 2 - 1, 1 - y / st.H * 2); ray.setFromCamera(m2, cam); let best = null, d = 1e9; for (const k in things) { const h = ray.intersectObject(things[k].hit, false)[0]; if (h && h.distance < d) { d = h.distance; best = k; } } return best; },
    // the box of a thing on the screen
    box(n) { const t = things[n], [w, h, d] = t.slot.size, v = V(); let a = 1e9, b = 1e9, c = -1e9, e = -1e9; t.o.updateWorldMatrix(true, false); for (let i = 0; i < 8; i++) { v.set((i & 1 ? .5 : -.5) * w, i & 2 ? h : 0, (i & 4 ? .5 : -.5) * d).applyMatrix4(t.o.matrixWorld); const [x, y] = st.at(v); a = Math.min(a, x); c = Math.max(c, x); b = Math.min(b, y); e = Math.max(e, y); } return { x: a, y: b, w: c - a, h: e - b }; },
    look(to) { let same = true; for (const k in to) if (Math.abs(view[k] - to[k]) > 1e-4) { view[k] = to[k]; same = false; } if (!same) { api.wake(.4); if (to.lid !== undefined) st.shadows(); } },
    // the way to the model and back, p from 0 to 1: the real things stay on the desk, only the tags travel
    travel(p) {
      if (p === trip.p) return; trip.p = p; const on = p > 0 && p < 1, spots = st.W / st.H < .95 ? DESK_TALL : DESK; trip.near = ramp(.06, .2, p) - ramp(.86, .98, p); if (on !== trip.on) { trip.on = on; for (const n of PRIVATE) { const t = things[n]; t.next = null; t.kind = 'real'; t.o.rotation.x = 0; side(t, 'real'); if (on) { has(t, 'model'); C.g.add(t.sides.real); } else { t.o.add(t.sides.real); t.sides.real.position.set(0, 0, 0); t.sides.real.rotation.set(0, 0, 0); t.sides.model.position.y = 0; } } }
      trip.slide = ease(ramp(.50, .58, p)) - ease(ramp(.64, .72, p)); trip.lid = 1 - ramp(.44, .51, p) + ramp(.71, .78, p);
      if (on) PRIVATE.forEach((n, i) => { const t = things[n], s = t.slot, k = ramp(.10 + i * .045, .24 + i * .045, p) - ramp(.80 + i * .035, .92 + i * .035, p), r = t.sides.real, [x, z, a] = spots[n], tag = t.sides.model; r.visible = true; r.position.set(mix(s.x, x, k), mix(t.y, .02, k) + Math.sin(k * Math.PI) * 11, mix(s.z, z, k)); r.rotation.set(Math.sin(k * Math.PI) * (n === 'phone' ? -.12 : .3), a * DEG * k, Math.sin(k * Math.PI) * -.2); const f = ramp(.45, 1, k); tag.visible = f > 0; tag.position.y = (1 - f) * 7; tag.rotation.z = (1 - f) * .5; });
      st.shadows(); api.wake(.4);
    },
    onStep: () => {},
  };
  st.onSize((w, h, same) => { aim(); if (!same) awake = Math.max(awake, 1); });

  st.run((dt, t) => {
    if (document.hidden) return false; awake -= dt; api.onStep(dt, t); if (still) return false; ptr.x = follow(ptr.x, ptr.tx, 3.2, dt); ptr.y = follow(ptr.y, ptr.ty, 3.2, dt); let moved = false;
    for (const k in things) { const o = things[k]; o.up = follow(o.up, o.want, 10, dt); let y = o.up * .9, turn = 0; if (Math.abs(o.up - o.want) > .002) moved = true;
      if (o.hop > 0) { o.hop = Math.max(0, o.hop - dt * 2.4); const a = 1 - o.hop; y += Math.abs(Math.sin(a * Math.PI * 2)) * (1 - a) * 1.7; o.o.rotation.z = Math.sin(a * Math.PI * 4) * .10 * (1 - a); moved = true; }
      if (o.next) { moved = true; if (o.wait > 0) o.wait -= dt; else { o.k = Math.min(1, o.k + dt / .62); const a = ease(o.k); if (o.k >= .5 && o.kind !== o.next) { o.kind = o.next; side(o, o.kind); } turn = (a < .5 ? a : a - 1) * Math.PI; y += Math.sin(a * Math.PI) * 4.6; if (o.k >= 1) o.next = null; } }
      o.o.position.y = o.y + y; o.o.rotation.x = turn; }
    if (label.next) { moved = true; label.k = Math.min(1, label.k + dt / .6); const a = ease(label.k); if (label.k >= .5 && label.kind !== label.next) { label.kind = label.next; labelSide(label.kind); } label.o.rotation.x = (a < .5 ? a : a - 1) * Math.PI; label.o.position.y = Math.sin(a * Math.PI) * 4.2; if (label.k >= 1) label.next = null; }
    // the guard looks at the pointer, or at what was just touched, and blinks now and then
    let x = 0, y = .1; const [gx, gy] = st.at(V(0, 4, SIZE.d / 2).applyMatrix4(B.matrixWorld)); if (mood.look) { const b = api.box(mood.look); x = (b.x + b.w / 2 - gx) / st.W * 3.2; y = (gy - b.y - b.h / 2) / st.H * 1.6; } else if (ptr.px !== undefined) { x = (ptr.px - gx) / st.W * 2.4; y = (gy - ptr.py) / st.H * 1.5; }
    const bx = mood.x, by = mood.y; mood.x = follow(mood.x, clamp(x, -.8, .8), 9, dt); mood.y = follow(mood.y, clamp(y, -.5, .6), 9, dt); mood.v = follow(mood.v, mood.want, 6, dt); mood.blink -= dt; if (mood.blink < 0) { mood.shut = 1; mood.blink = 2.6 + (t * 7.3 % 1) * 3.4; } if (mood.shut > 0) { mood.shut -= dt * 5.5; awake = Math.max(awake, .1); } if (Math.abs(bx - mood.x) + Math.abs(by - mood.y) > .0008) awake = Math.max(awake, .1); G.pose(mood.x, mood.y, calm ? 0 : Math.sin(clamp(mood.shut) * Math.PI), mood.v);
    if (moved) { st.shadows(); awake = Math.max(awake, .25); }
    if (awake < 0) return false; aim();
  }, Promise.all([...waiting, taken]));
  st.shadows(); return api;
}
