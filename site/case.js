// The agent's case: leather outside, green velvet inside, a cut-out for every thing it carries.
import { T, V, DEG, TAU, clamp } from './stage.js';
import { sweep, rrect, cap, plate, poly, roundBox, disc, hexagon, rod, curve, merge, turn, leatherGrain, napGrain, brushed, rings, velvet } from './make.js';

export const SIZE = { w: 42, d: 30, h: 7.6, lid: 4.4, r: 2.6, wall: .85, top: 6.3 };   // outside width, depth, height, lid height, corner, wall, height of the velvet

export async function surfaces(rest) {
  const v2 = k => new T.Vector2(k, k), hide = leatherGrain(), hide2 = hide.clone(); await rest(); const nap = napGrain(), scratch = brushed(); await rest(); const ring = rings(); hide.repeat.set(1 / 5, 1 / 5); hide2.repeat.set(1 / 5, 1 / 5); hide2.needsUpdate = true; scratch.repeat.set(1 / 4, 1 / 4); ring.repeat.set(1 / 6.4, 1 / 6.4);
  return {
    leather: new T.MeshPhysicalMaterial({ color: '#1b5242', roughness: .5, normalMap: hide, normalScale: v2(.75), clearcoat: .4, clearcoatRoughness: .3 }),
    strap: new T.MeshPhysicalMaterial({ color: '#12382d', roughness: .46, normalMap: hide2, normalScale: v2(.6), clearcoat: .5, clearcoatRoughness: .28 }),
    brass: new T.MeshStandardMaterial({ color: '#d3a254', metalness: 1, roughness: .3, normalMap: scratch, normalScale: v2(.12) }),
    velvet: velvet('#0f3b2e', '#57a88a', nap),
    pit: velvet('#0a2a21', '#3f8a70', nap),
    quilt: (() => { const m = velvet('#0f3b2e', '#57a88a', ring); ring.repeat.set(1 / 6.4, 1 / 6.4); m.normalScale = v2(.9); return m; })(),
    thread: new T.MeshStandardMaterial({ color: '#c8b48a', roughness: .8 }),
    desk: (() => { // the light falls on the case, the rest of the desk stays dark
      const r2 = ring.clone(), spot = { value: new T.Vector4(7, 2, 14, 64) }; r2.repeat.set(1 / 5.2, 1 / 5.2); r2.needsUpdate = true; const m = new T.MeshPhysicalMaterial({ color: '#0d3428', roughness: .8, normalMap: r2, normalScale: v2(.5), clearcoat: .22, clearcoatRoughness: .5, envMapIntensity: .5 });
      m.userData.spot = spot.value; m.onBeforeCompile = s => { s.uniforms.uSpot = spot; s.vertexShader = s.vertexShader.replace('#include <common>', '#include <common>\nvarying vec2 vDesk;').replace('#include <begin_vertex>', '#include <begin_vertex>\nvDesk = (modelMatrix * vec4(position, 1.)).xz;'); s.fragmentShader = s.fragmentShader.replace('#include <common>', '#include <common>\nvarying vec2 vDesk; uniform vec4 uSpot;').replace('#include <opaque_fragment>', 'outgoingLight *= mix(.10, 1., smoothstep(uSpot.w, uSpot.z, length((vDesk - uSpot.xy) * vec2(1., 1.25))));\n#include <opaque_fragment>'); }; return m; })(),
    dark: new T.MeshPhysicalMaterial({ color: '#06090a', roughness: .1, clearcoat: 1, clearcoatRoughness: .03 }),
    bone: new T.MeshPhysicalMaterial({ color: '#efe6d3', roughness: .35, clearcoat: .6, clearcoatRoughness: .1 }),
  };
}
const mesh = (g, m, o) => { const x = new T.Mesh(g, m); x.castShadow = x.receiveShadow = true; if (o) o.add(x); return x; };
export { mesh };

// a row of stitches along an outline
function stitches(paths, m) {
  const list = []; for (const [path, out, y, tilt] of paths) { let rest = .3; for (let i = 1; i < path.length; i++) { const a = path[i - 1], b = path[i], dx = b[0] - a[0], dz = b[1] - a[1], l = Math.hypot(dx, dz) || 1e-6; for (; rest < l; rest += .72) { const k = rest / l; list.push([a[0] + dx * k + (a[2] + (b[2] - a[2]) * k) * out, y, a[1] + dz * k + (a[3] + (b[3] - a[3]) * k) * out, Math.atan2(-dz, dx), tilt || 0]); } rest -= l; } }
  const g = new T.CapsuleGeometry(.055, .4, 3, 6); g.rotateZ(Math.PI / 2); const s = new T.InstancedMesh(g, m, list.length), q = new T.Matrix4(), e = new T.Euler(); list.forEach((p, i) => { e.set(0, p[3], p[4], 'YXZ'); s.setMatrixAt(i, q.makeRotationFromEuler(e).setPosition(p[0], p[1], p[2])); }); s.castShadow = s.receiveShadow = true; s.frustumCulled = false; return s;
}

export async function buildCase(M, slots, rest) {
  const { w, d, h, lid: LH, r, wall, top } = SIZE, g = new T.Group(), body = new T.Group(), out = rrect(w, d, r, 14), tray = new T.Group(), lid = new T.Group(); g.add(body); body.add(tray, lid);
  // the tray
  mesh(sweep(out, [[-.9, 0], [-.28, .22], [0, .9], [0, h - .2]], [1, 1, 1]), M.leather, tray);
  mesh(sweep(out, [[.02, h - .62], [.13, h - .56], [.13, h - .02], [.02, h + .1], [-wall + .06, h + .1], [-wall - .08, h - .02], [-wall - .08, h - .5]], [1, 0, 1, 0, 1, 0]), M.brass, tray);
  mesh(sweep(out, [[-wall, h - .3], [-wall, 0]]), M.velvet, tray);
  tray.add(stitches([[out, .02, h - 1.15], [out, .02, 1.25]], M.thread));
  await rest();
  // the velvet with its cut-outs, and a floor under each of them
  const iw = w - 2 * wall, id = d - 2 * wall, bed = poly(roundBox(0, 0, iw, id, r - wall, 8), slots.map(s => s.hole.map(p => { const a = s.turn * DEG; return [s.x + p[0] * Math.cos(a) - p[1] * Math.sin(a), -s.z + p[0] * Math.sin(a) + p[1] * Math.cos(a)]; })));
  await rest(0);   // the bed is the longest piece of work, so it gets a turn of its own
  const bedMesh = mesh(plate(bed, 3.4, .2, 3), M.velvet, tray); bedMesh.position.y = top - 3.4;
  await rest(0);
  for (const s of slots) { const f = mesh(plate(poly(s.hole), .1, 0), M.pit, tray); f.position.set(s.x, top - s.deep - .1, s.z); f.rotation.y = s.turn * DEG; }
  await rest();
  // the lid, drawn closed, hinged at the back
  const L = new T.Group(); lid.position.set(0, h + .12, -d / 2 + .1); L.position.set(0, 0, d / 2 - .1); lid.add(L);
  mesh(sweep(out, [[0, .2], [0, LH - .9], [-.28, LH - .22], [-.9, LH]], [1, 1, 1]), M.leather, L); mesh(cap(out, -.9, LH, 1, 1), M.leather, L);
  mesh(sweep(out, [[-wall - .08, .5], [-wall - .08, .1], [-wall + .06, 0], [.02, 0], [.13, .1], [.13, .56], [.02, .62]], [0, 1, 0, 1, 0, 1]), M.brass, L);
  mesh(sweep(out, [[-wall, LH - 1.2], [-wall, .2]]), M.velvet, L);
  { const p = cap(out, -wall, LH - 1.2, 1, 1, -1); mesh(p, M.quilt, L); }
  await rest();
  L.add(stitches([[out, .02, LH - 1.25], [out, .02, 1.15]], M.thread));
  for (const x of [-14.2, 14.2]) { const a = mesh(plate(poly(roundBox(0, 0, 3.4, 2.5, .35)), .32, .1), M.brass, L); a.rotation.x = Math.PI / 2; a.position.set(x, 1.75, d / 2); const b = mesh(plate(poly(roundBox(0, 0, 1.7, 3.2, .3)), .3, .1), M.brass, L); b.rotation.x = Math.PI / 2; b.position.set(x, .55, d / 2 + .34); }
  { const f = mesh(plate(poly(hexagon(5.2), [hexagon(4.75).reverse()]), .16, .06, 2), M.brass, L); f.position.set(0, LH - .02, 0); const e = mesh(turn([[2.0, 0], [2.0, .1], [2.12, .16], [2.3, .16], [2.42, .1], [2.42, 0]], [0, 1, 0, 1, 0], 48), M.brass, L); e.position.set(0, LH - .02, .35); const o = mesh(turn([[0, .14], [.62, .14], [.74, .08], [.74, 0]], [0, 1, 0], 32), M.brass, L); o.position.set(-.55, LH - .02, .9); }
  await rest();
  // hinges
  for (const x of [-w * .32, w * .32]) { const b = mesh(rod([[x - 2.2, 0, 0], [x + 2.2, 0, 0]], .3, 14), M.brass, tray); b.position.set(0, h + .1, -d / 2 - .1); }
  // handle and its rings
  const hz = d / 2, bar = curve([[-6.2, 4.4, hz + .55], [-6.3, 3.2, hz + 1.7], [-5.6, 1.6, hz + 3.6], [-3.6, .95, hz + 4.6], [0, .9, hz + 4.8], [3.6, .95, hz + 4.6], [5.6, 1.6, hz + 3.6], [6.3, 3.2, hz + 1.7], [6.2, 4.4, hz + .55]], 60);
  mesh(rod(bar, bar.map((p, i) => .42 + .36 * Math.pow(Math.sin(i / 60 * Math.PI), .7)), 16), M.strap, tray);
  for (const x of [-6.2, 6.2]) { const pl = mesh(plate(poly(roundBox(0, 0, 2.5, 3.2, .5)), .3, .08), M.brass, tray); pl.rotation.x = Math.PI / 2; pl.position.set(x, 4.5, hz + .0); const ri = mesh(new T.TorusGeometry(.62, .17, 12, 30), M.brass, tray); ri.position.set(x, 4.5, hz + .5); ri.rotation.y = Math.PI / 2; for (const y of [3.3, 5.7]) { const s = mesh(turn([[.0, .16], [.16, .12], [.2, 0]], [1, 1], 16), M.brass, tray); s.rotation.x = Math.PI / 2; s.position.set(x, y, hz + .3); } }
  await rest();
  // two latches
  for (const x of [-14.2, 14.2]) { const a = mesh(plate(poly(roundBox(0, 0, 4.6, 3.4, .4)), .35, .1), M.brass, tray); a.rotation.x = Math.PI / 2; a.position.set(x, 5.2, hz); const b = mesh(plate(poly(roundBox(0, 0, 2.6, 1.9, .3)), .4, .12), M.brass, tray); b.rotation.x = Math.PI / 2; b.position.set(x, 5.1, hz + .3); const c = mesh(turn([[0, .3], [.3, .3], [.42, .2], [.42, 0]], [0, 1, 0], 24), M.brass, tray); c.rotation.x = Math.PI / 2; c.position.set(x + 1.75, 5.1, hz + .3); }
  const open = a => { lid.rotation.x = -a * DEG; };
  return { g, body, tray, lid, open };
}

/* ---------- the guard: Taintward's hexagon, here the lock of the case ---------- */
export function guard(M) {
  const g = new T.Group(), black = M.dark; mesh(plate(poly(hexagon(3.05)), .5, .14, 3), M.brass, g).rotation.x = Math.PI / 2; mesh(plate(poly(hexagon(2.72)), .1, .05, 2), M.brass, g).rotation.x = Math.PI / 2; g.children[1].position.z = .46;
  const rim = mesh(new T.TorusGeometry(1.5, .16, 14, 48), M.brass, g); rim.position.set(0, -.28, .56);
  const eye = new T.Group(); eye.position.set(0, -.28, .42); g.add(eye); mesh(new T.SphereGeometry(1.36, 40, 28), black, eye); const cap = mesh(new T.SphereGeometry(1.385, 30, 14, 0, TAU, 0, .36), M.bone, eye); cap.rotation.x = Math.PI / 2;
  const lids = [1, -1].map(s => { const l = mesh(new T.SphereGeometry(1.43, 36, 14, 0, TAU, s > 0 ? 0 : Math.PI / 2, Math.PI / 2), M.brass, g); l.material = M.brass; l.position.copy(eye.position); return l; });
  const brows = [1, -1].map(s => { const b = mesh(rod([[-.78, 0, 0], [.78, 0, 0]], .17, 10), black, g); b.position.set(s * 1.02, 1.38, .62); return b; });
  const pose = (x, y, shut, mood) => { eye.rotation.set(clamp(-y, -.55, .62), clamp(x, -.75, .75), 0); lids[0].rotation.x = -(1 - shut) * 1.35 + (shut < .05 ? mood * .22 : 0); lids[1].rotation.x = (1 - shut) * 1.35; brows[0].rotation.z = .12 + mood * .42; brows[1].rotation.z = -.12 - mood * .42; brows[0].position.y = brows[1].position.y = 1.5 - mood * .12; };
  pose(0, .3, 0, 1); return { g, pose };
}
