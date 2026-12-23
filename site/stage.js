// The camera, the light and what a lens does to a picture.
import * as T from './three.module.min.js';
export { T };
export const TAU = Math.PI * 2, DEG = Math.PI / 180;
export const clamp = (v, a = 0, b = 1) => Math.max(a, Math.min(b, v)), mix = (a, b, t) => a + (b - a) * t;
export const ease = t => t * t * (3 - 2 * t), ramp = (a, b, v) => ease(clamp((v - a) / (b - a)));
export const follow = (a, b, speed, dt) => a + (b - a) * (1 - Math.exp(-dt * speed));
export const calm = matchMedia('(prefers-reduced-motion: reduce)').matches;
export const V = (x = 0, y = 0, z = 0) => new T.Vector3(x, y, z);

// Soft shadows that are sharp where a thing touches the ground and get wide with distance.
// shadow.radius is the width of the lamp, as the part of the light's view a shadow spreads over its whole depth.
T.ShaderChunk.shadowmap_pars_fragment = T.ShaderChunk.shadowmap_pars_fragment.replace('float getShadow(', `
float softShadow(sampler2D map, vec2 size, float strength, float bias, float lamp, vec4 at) {
  vec3 p = at.xyz / at.w, dx = dFdx(p), dy = dFdy(p); float det = dx.x * dy.y - dx.y * dy.x;
  vec2 slope = abs(det) < 1e-12 ? vec2(0.) : clamp(vec2(dy.y * dx.z - dx.y * dy.z, dx.x * dy.z - dy.x * dx.z) / det, -3., 3.);
  if (p.x < 0. || p.x > 1. || p.y < 0. || p.y > 1. || p.z > 1.) return 1.;
  p.z += bias; float turn = fract(52.9829189 * fract(dot(gl_FragCoord.xy, vec2(.06711056, .00583715)))) * 6.2831853, wide = lamp * .16, sum = 0., n = 0.;
  for (int i = 0; i < 11; i++) { float k = (float(i) + .5) / 11., r = k * k * wide, t = float(i) * 2.39996323 + turn; vec2 o = vec2(cos(t), sin(t)) * r; float d = unpackRGBAToDepth(texture2D(map, p.xy + o)), gap = p.z + dot(o, slope) - .0004 - d; if (gap > 0. && r < gap * lamp + 1.5 / size.x) { sum += d; n += 1.; } }   // only what really stands in the light
  if (n < .5) return 1.;
  float w = clamp((p.z - sum / n) * lamp, 1.3 / size.x, wide), lit = 0.;
  for (int i = 0; i < 20; i++) { float r = sqrt((float(i) + .5) / 20.) * w, t = float(i) * 2.39996323 + turn; vec2 o = vec2(cos(t), sin(t)) * r; lit += step(p.z + min(0., dot(o, slope)), unpackRGBAToDepth(texture2D(map, p.xy + o))); }
  return mix(1., smoothstep(0., 1., lit / 20.), strength);
}
float oldShadow(`);
T.ShaderChunk.lights_fragment_begin = T.ShaderChunk.lights_fragment_begin.replace('getShadow( directionalShadowMap', 'softShadow( directionalShadowMap');

// Light boxes around the scene: [width, height, x, y, z, colour, strength]
export function studio(R, bg, boxes, blur = .02) {
  const e = new T.Scene(); e.background = new T.Color(bg);
  for (const [w, h, x, y, z, c, i] of boxes) { const m = new T.Mesh(new T.PlaneGeometry(w, h), new T.MeshBasicMaterial({ color: new T.Color(c).multiplyScalar(i), side: T.DoubleSide })); m.position.set(x, y, z); m.lookAt(0, 0, 0); e.add(m); }
  const p = new T.PMREMGenerator(R), t = p.fromScene(e, blur).texture; p.dispose(); return t;
}

const VERT = 'varying vec2 vUv; void main(){ vUv = position.xy * .5 + .5; gl_Position = vec4(position.xy, 0., 1.); }';
const DEPTH = `uniform sampler2D tD; uniform float uNear, uFar, uFocus, uBlur;
float zOf(vec2 p){ float d = texture2D(tD, p).x; return uNear * uFar / (uFar - d * (uFar - uNear)); }
float coc(float z){ return clamp((z - uFocus) / z * uBlur, -1., 1.); }`;

export function stage(canvas, o = {}) {
  const S = { fov: 26, near: 20, far: 260, focus: 100, blur: 0, radius: 8, bloom: .4, cut: 1.1, exposure: 1, dpr: 1.5, vignette: .3, grain: .012, samples: 4, taps: 32, ao: 1, aoSize: 2.6, ...o };
  const R = new T.WebGLRenderer({ canvas, antialias: false, depth: false, stencil: false, powerPreference: 'high-performance' });
  R.toneMapping = T.NoToneMapping; R.setClearColor(0, 1); R.shadowMap.enabled = true; R.shadowMap.type = T.BasicShadowMap; R.shadowMap.autoUpdate = false; R.shadowMap.needsUpdate = true;
  const scene = new T.Scene(), cam = new T.PerspectiveCamera(S.fov, 1, S.near, S.far), half = { type: T.HalfFloatType, depthBuffer: false }, target = () => new T.WebGLRenderTarget(2, 2, half);
  const main = new T.WebGLRenderTarget(4, 4, { type: T.HalfFloatType, samples: S.samples, depthTexture: new T.DepthTexture(4, 4) }), soft = target(), ao = [target(), target()], g1 = [target(), target()], g2 = [target(), target()];
  const tri = new T.BufferGeometry(); tri.setAttribute('position', new T.Float32BufferAttribute([-1, -1, 0, 3, -1, 0, -1, 3, 0], 3));
  const quad = new T.Mesh(tri), ortho = new T.OrthographicCamera(-1, 1, 1, -1, 0, 1), flat = new T.Scene(); quad.frustumCulled = false; flat.add(quad);
  const val = v => ({ value: v }), u = { tC: val(main.texture), tD: val(main.depthTexture), tB: val(soft.texture), tG: val(null), tH: val(null), tA: val(ao[0].texture), uPx: val(new T.Vector2()), uDir: val(new T.Vector2()), uNear: val(S.near), uFar: val(S.far), uFocus: val(S.focus), uBlur: val(S.blur), uR: val(S.radius), uBloom: val(S.bloom), uCut: val(S.cut), uExp: val(S.exposure), uVig: val(S.vignette), uGrain: val(S.grain), uT: val(0), uP: val(new T.Vector4()), uAo: val(S.ao), uAoR: val(S.aoSize), uAoPx: val(new T.Vector2()) };
  const pass = (frag, defines) => new T.ShaderMaterial({ uniforms: u, vertexShader: VERT, fragmentShader: 'varying vec2 vUv;\n' + frag, depthTest: false, depthWrite: false, toneMapped: false, defines: defines || {} });
  // how much of the sky a point sees: things that stand close to each other get dark between them
  const occ = pass(DEPTH + `uniform vec4 uP; uniform vec2 uAoPx; uniform float uAoR;
vec3 at(vec2 p){ float d = zOf(p); return vec3((p * 2. - 1. + uP.zw) * d / uP.xy, -d); }
void main(){ vec3 c = at(vUv), r = at(vUv + vec2(uAoPx.x, 0.)) - c, l = c - at(vUv - vec2(uAoPx.x, 0.)), t = at(vUv + vec2(0., uAoPx.y)) - c, b = c - at(vUv - vec2(0., uAoPx.y));
  vec3 n = normalize(cross(abs(r.z) < abs(l.z) ? r : l, abs(t.z) < abs(b.z) ? t : b)); float turn = fract(52.9829189 * fract(dot(gl_FragCoord.xy, vec2(.06711056, .00583715)))), s = 0.;
  for (int i = 0; i < 16; i++) { float a = (float(i) + turn) / 16., k = (float(i) * .381966 + turn) * 6.2831853; vec2 o = vec2(cos(k) * uP.x, sin(k) * uP.y) * (a * uAoR * .5 / -c.z); vec3 v = at(vUv + o) - c; float vv = dot(v, v) / (uAoR * uAoR), w = max(0., 1. - vv); s += w * w * max(0., (dot(v, n) / uAoR - .02) / (vv + .02)); }
  gl_FragColor = vec4(clamp(1. - s * .115, 0., 1.), -c.z, 0., 1.); }`);
  const occSoft = pass(`uniform sampler2D tG; uniform vec2 uDir; void main(){ vec2 c = texture2D(tG, vUv).rg; float s = c.r, w = 1.; for (int i = 1; i < 5; i++) for (int j = -1; j < 2; j += 2) { vec2 q = texture2D(tG, vUv + uDir * float(i * j)).rg; float k = exp(-abs(q.g - c.g) * 1.6 - float(i * i) * .07); s += q.r * k; w += k; } gl_FragColor = vec4(s / w, c.g, 0., 1.); }`);
  const dof = pass(DEPTH + `uniform sampler2D tC; uniform vec2 uPx; uniform float uR;
void main(){ float z0 = zOf(vUv), c0 = coc(z0), a = 0., tot = 1., s0 = abs(c0) * uR; vec3 col = min(texture2D(tC, vUv).rgb, vec3(24.));
  for (int i = 0; i < ${S.taps}; i++) { float r = sqrt((float(i) + .5) / ${S.taps}.) * uR, t = float(i) * 2.39996323; vec2 p = vUv + vec2(cos(t), sin(t)) * r * uPx; float z = zOf(p), c = coc(z), s = abs(c) * uR; if (z > z0) s = min(s, s0 * 2.); float w = smoothstep(r - 1., r + 1., s); vec3 q = min(texture2D(tC, p).rgb, vec3(24.)); col += mix(col / tot, q, w); tot += 1.; if (c < 0.) a = max(a, w * smoothstep(1., 3., s)); }
  gl_FragColor = vec4(col / tot, a); }`);
  const bright = pass(`uniform sampler2D tB; uniform float uCut; void main(){ vec3 c = min(texture2D(tB, vUv).rgb, vec3(12.)); float l = max(c.r, max(c.g, c.b)); gl_FragColor = vec4(c * smoothstep(uCut, uCut * 2., l), 1.); }`);
  const gauss = pass(`uniform sampler2D tG; uniform vec2 uDir; void main(){ vec3 c = texture2D(tG, vUv).rgb * .1964; for (int i = 1; i < 6; i++) { float k = float(i), w = i == 1 ? .1760 : i == 2 ? .1210 : i == 3 ? .0648 : i == 4 ? .0270 : .0088; c += (texture2D(tG, vUv + uDir * k * 1.4).rgb + texture2D(tG, vUv - uDir * k * 1.4).rgb) * w; } gl_FragColor = vec4(c, 1.); }`);
  const last = pass(DEPTH + `uniform sampler2D tC, tB, tG, tH, tA; uniform float uR, uBloom, uExp, uVig, uGrain, uT, uAo; uniform vec2 uAoPx;
vec3 fit(vec3 v){ vec3 a = v * (v + .0245786) - .000090537, b = v * (.983729 * v + .4329510) + .238081; return a / b; }
const mat3 AI = mat3(.59719, .07600, .02840, .35458, .90834, .13383, .04823, .01566, .83777), AO = mat3(1.60475, -.10208, -.00327, -.53108, 1.10813, -.07276, -.07367, -.00605, 1.07602);
float hash(vec2 p){ return fract(sin(dot(p, vec2(12.9898, 78.233)) + uT) * 43758.5453); }
float seen(float z){ float s = 0., w = 0.; for (int i = 0; i < 4; i++) { vec2 q = texture2D(tA, vUv + (vec2(i & 1, i >> 1) - .5) * uAoPx).rg; float k = 1. / (.02 + abs(q.g - z)); s += q.r * k; w += k; } return s / w; }
void main(){ vec3 c = texture2D(tC, vUv).rgb; float z = zOf(vUv);
  #ifdef DOF
  vec4 b = texture2D(tB, vUv); c = mix(c, b.rgb, max(smoothstep(.5, 1.8, abs(coc(z)) * uR), b.a));
  #endif
  float s = mix(1., seen(z), uAo); c *= vec3(s, pow(s, .97), pow(s, .98));
  c += uBloom * (texture2D(tG, vUv).rgb * .6 + texture2D(tH, vUv).rgb * .55); vec2 q = vUv - .5; c *= 1. - uVig * dot(q, q) * 1.6;
  c = clamp(AO * fit(AI * (c * uExp / .6)), 0., 1.); c = mix(c * 12.92, 1.055 * pow(c, vec3(.41666)) - .055, step(.0031308, c)); c += (hash(gl_FragCoord.xy) - .5) * uGrain; gl_FragColor = vec4(c, 1.); }`, S.blur ? { DOF: 1 } : {});
  const draw = (m, to) => { quad.material = m; R.setRenderTarget(to); R.render(flat, ortho); };
  let ratio = 1, sharp = true, W = 1, H = 1; const on = [];
  function size() {
    W = innerWidth; H = innerHeight; const r = Math.min(S.dpr, devicePixelRatio || 1) * (sharp ? 1 : ratio), w = Math.max(2, Math.round(W * r)), h = Math.max(2, Math.round(H * r)), q = d => [Math.max(1, Math.round(w / d)), Math.max(1, Math.round(h / d))];
    R.setPixelRatio(1); R.setSize(w, h, false); main.setSize(w, h); soft.setSize(...q(2)); ao.forEach(t => t.setSize(...q(2))); g1.forEach(t => t.setSize(...q(4))); g2.forEach(t => t.setSize(...q(12))); cam.aspect = W / H; on.forEach(f => f(W, H)); cam.updateProjectionMatrix();
  }
  function render() {
    u.uFocus.value = S.focus; u.uBlur.value = S.blur; u.uBloom.value = S.bloom; u.uExp.value = S.exposure; u.uNear.value = cam.near; u.uFar.value = cam.far; u.uAo.value = S.ao; u.uAoR.value = S.aoSize; u.uT.value = (u.uT.value + 1.37) % 97; const e = cam.projectionMatrix.elements; u.uP.value.set(e[0], e[5], e[8], e[9]);
    R.setRenderTarget(main); R.clear(); R.render(scene, cam);
    if (S.ao) { u.uAoPx.value.set(1 / ao[0].width, 1 / ao[0].height); draw(occ, ao[0]); u.tG.value = ao[0].texture; u.uDir.value.set(1 / ao[0].width, 0); draw(occSoft, ao[1]); u.tG.value = ao[1].texture; u.uDir.value.set(0, 1 / ao[0].height); draw(occSoft, ao[0]); }
    if (S.blur) { u.uPx.value.set(1 / soft.width, 1 / soft.height); draw(dof, soft); u.tB.value = soft.texture; } else u.tB.value = main.texture;
    if (S.bloom) for (const [g, first] of [[g1, 1], [g2, 0]]) { if (first) draw(bright, g[0]); u.tG.value = g1[0].texture; u.uDir.value.set(1 / g[0].width, 0); draw(gauss, g[1]); u.tG.value = g[1].texture; u.uDir.value.set(0, 1 / g[0].height); draw(gauss, g[0]); }
    u.tG.value = g1[0].texture; u.tH.value = g2[0].texture; draw(last, null);
  }
  function run(step) {
    let prev = 0, load = .016, t = 0, idle = 9;   // a slow machine draws smaller pictures while things move, and a sharp one as soon as they stand still
    const f = n => { requestAnimationFrame(f); const real = Math.min(.4, (n - prev) / 1000 || 0); prev = n; const dt = Math.min(.05, real); t += dt; if (step(dt, t) === false) { if (ratio < 1 && !sharp && ++idle > 9) { sharp = true; size(); render(); } return; } idle = 0; if (ratio < 1 && sharp) { sharp = false; size(); } render(); if (n > 5000) { load += (Math.min(.06, real) - load) * .04; if (load > .027 && ratio > .5) { ratio *= .8; sharp = false; load = .016; size(); } } };
    size(); addEventListener('resize', size); requestAnimationFrame(f);
  }
  const at = v => { const p = v.clone().project(cam); return [(p.x + 1) / 2 * W, (1 - p.y) / 2 * H, p.z]; };
  return { R, scene, cam, set: S, run, render, size, onSize: f => on.push(f), at, main, shadows: () => { R.shadowMap.needsUpdate = true; }, get W() { return W; }, get H() { return H; }, get ratio() { return ratio; } };
}
