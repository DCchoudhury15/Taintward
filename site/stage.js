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
  float seen = 20.;
  for (int i = 0; i < 20; i++) { if (i == 7 && (lit == 0. || lit == 7.)) { seen = 7.; break; }   // all in the dark or all in the light: no need to look further
    float r = sqrt((mod(float(i) * 7., 20.) + .5) / 20.) * w, t = float(i) * 2.39996323 + turn; vec2 o = vec2(cos(t), sin(t)) * r; lit += step(p.z + min(0., dot(o, slope)), unpackRGBAToDepth(texture2D(map, p.xy + o))); }
  return mix(1., smoothstep(0., 1., lit / seen), strength);
}
float oldShadow(`);
T.ShaderChunk.lights_fragment_begin = T.ShaderChunk.lights_fragment_begin.replace('getShadow( directionalShadowMap', 'softShadow( directionalShadowMap');

// Smooth edges next to bright things: strong light is written down smaller before the samples of a dot are mixed, and read back in full afterwards.
export const PACK = 'gl_FragColor.rgb /= 1. + max(gl_FragColor.r, max(gl_FragColor.g, gl_FragColor.b));', OPEN = 'vec3 open_(vec3 c){ return c / max(.02, 1. - max(c.r, max(c.g, c.b))); }\n';
T.ShaderChunk.dithering_fragment += `\n#ifndef PLAIN\n${PACK}\n#endif`;

// Gives the page a moment, so that it can be read and scrolled while things are built. Only every few milliseconds, and without the 4 ms that setTimeout adds each time.
const bell = new MessageChannel(), due = []; let since = 0; bell.port1.onmessage = () => { since = performance.now(); due.shift()(); };
export const pause = (min = 5) => performance.now() - since < min ? undefined : new Promise(r => { due.push(r); bell.port2.postMessage(0); });
const lights = [];
// The light of a small scene for all others: what PMREMGenerator.fromScene does, but in steps, because all at once it holds up the page.
// The texture is given back at once, so that surfaces can be made with it. It has its light when its `done` is over.
function lightOf(R, e, blur) {
  const p = new T.PMREMGenerator(R); p._setSize(256); const t = p._allocateTargets(), small = new T.Mesh(p._lodPlanes[0], p._blurMaterial), eye = new T.PerspectiveCamera(); t.depthBuffer = true;
  R.setRenderTarget(t); const blurred = R.compileAsync(small, eye); R.setRenderTarget(null);
  const done = Promise.all([prepare(R, e, eye, t), blurred]).then(async () => { await quiet(R); p._sceneToCubeUV(e, .1, 100, t); await pause(); p._blur(t, 0, 0, blur); await pause(); p._applyPMREM(t); p._cleanup(t); });
  lights.push({ done, free: () => p.dispose() }); return t.texture;
}
// The graphics chip gets the programs for all surfaces of a scene ready, one kind after the other, and the page is free in between.
async function prepare(R, scene, cam, to, part = scene) {
  const all = [], seen = new Set(), list = [];
  part.traverse(o => { if (!o.material) return; const k = [[o.material].flat().map(m => m.uuid), o.isInstancedMesh, !!o.instanceColor, o.receiveShadow, Object.keys(o.geometry.attributes)].join(); if (!seen.has(k)) { seen.add(k); list.push(o); } });
  for (const o of list) { R.setRenderTarget(to); all.push(R.compileAsync(o, cam, scene)); R.setRenderTarget(null); await pause(); }
  return Promise.all(all);
}
// Waits until the graphics chip has done all it was asked for so far. The page is free meanwhile; a direct question would make it stand still.
async function quiet(R) {
  const g = R.getContext(); if (!g.fenceSync) return; const s = g.fenceSync(g.SYNC_GPU_COMMANDS_COMPLETE, 0); g.flush();
  for (let i = 0; i < 120 && !g.isContextLost() && g.getSyncParameter(s, g.SYNC_STATUS) !== g.SIGNALED; i++) await new Promise(r => setTimeout(r, 4)); g.deleteSync(s);
}
// Light boxes around the scene: [width, height, x, y, z, colour, strength]
export function studio(R, bg, boxes, blur = .02) {
  const e = new T.Scene(); e.background = new T.Color(bg);
  for (const [w, h, x, y, z, c, i] of boxes) { const m = new T.Mesh(new T.PlaneGeometry(w, h), new T.MeshBasicMaterial({ color: new T.Color(c).multiplyScalar(i), side: T.DoubleSide })); m.material.defines = { PLAIN: 1 }; m.position.set(x, y, z); m.lookAt(0, 0, 0); e.add(m); }
  return lightOf(R, e, blur);
}

const VERT = 'varying vec2 vUv; void main(){ vUv = position.xy * .5 + .5; gl_Position = vec4(position.xy, 0., 1.); }';
const DEPTH = `uniform sampler2D tD; uniform float uNear, uFar;
float zOf(vec2 p){ float d = texture2D(tD, p).x; return uNear * uFar / (uFar - d * (uFar - uNear)); }`;

// How many dots to draw while things move. It starts with every dot of the screen. A slow machine gets fewer, and gets them back when it has time again.
// If fewer dots do not help (a busy computer, a screen that saves power), it goes back to all of them and stays there.
const STEPS = [[2, 1], [2, .85], [2, .72], [0, .6]];   // samples for smooth edges, share of the dots in each direction
export function tuner() {
  let at = 0, n = 0, sum = 0, good = 0, wait = 8, first = 0, climbed = 0, fixed = false;
  return {
    get samples() { return STEPS[at][0]; }, get ratio() { return STEPS[at][1]; }, get step() { return at; },
    // called with the seconds since the last picture; true = the size has to change
    add(real) {
      if (fixed) return false; sum += Math.min(.1, real); if (++n < 30) return false; const mean = sum / n, was = at; n = sum = 0; climbed = Math.max(0, climbed - 1);
      if (mean > .027) { good = 0; if (climbed) { wait = Math.min(200, wait * 3); climbed = 0; } if (!at) first = mean; if (at < STEPS.length - 1) at++; else if (mean > first * .8) { at = 0; fixed = true; } }
      else if (mean < .019 && at) { if (++good >= wait) { good = 0; at--; climbed = 6; } } else good = 0;
      return at !== was;
    },
  };
}

export function stage(canvas, o = {}) {
  const S = { fov: 26, near: 20, far: 260, bloom: .4, cut: 1.1, exposure: 1, dpr: 2, dots: 2.6e6, vignette: .3, grain: .012, samples: 4, ao: 1, aoSize: 2.6, ...o };
  const tune = tuner(), dots = () => devicePixelRatio || 1, room = () => innerWidth * innerHeight, fine = () => tune.step > 1 ? Math.min(S.dpr, dots(), Math.sqrt(S.dots / room())) : Math.min(3, dots(), Math.sqrt(4e6 / room()));
  canvas.width = Math.max(2, Math.ceil(innerWidth * fine() - .01)); canvas.height = Math.max(2, Math.ceil(innerHeight * fine() - .01));   // a canvas that has its size before it is drawn on is made only once
  const R = new T.WebGLRenderer({ canvas, antialias: false, depth: false, stencil: false, powerPreference: 'high-performance' });
  R.debug.checkShaderErrors = false; R.toneMapping = T.NoToneMapping; R.setClearColor(0, 1); R.shadowMap.enabled = true; R.shadowMap.type = T.BasicShadowMap; R.shadowMap.autoUpdate = false; R.shadowMap.needsUpdate = true;
  const scene = new T.Scene(), cam = new T.PerspectiveCamera(S.fov, 1, S.near, S.far), half = { type: T.HalfFloatType, depthBuffer: false }, target = () => new T.WebGLRenderTarget(2, 2, half);
  const main = new T.WebGLRenderTarget(4, 4, { type: T.HalfFloatType, samples: S.samples, depthTexture: new T.DepthTexture(4, 4) }), ao = [target(), target()], g1 = [target(), target()], g2 = [target(), target()];
  const tri = new T.BufferGeometry(); tri.setAttribute('position', new T.Float32BufferAttribute([-1, -1, 0, 3, -1, 0, -1, 3, 0], 3));
  const quad = new T.Mesh(tri), ortho = new T.OrthographicCamera(-1, 1, 1, -1, 0, 1), flat = new T.Scene(); quad.frustumCulled = false; flat.add(quad);
  const val = v => ({ value: v }), u = { tC: val(main.texture), tD: val(main.depthTexture), tG: val(null), tH: val(null), tA: val(ao[0].texture), uDir: val(new T.Vector2()), uNear: val(S.near), uFar: val(S.far), uBloom: val(S.bloom), uCut: val(S.cut), uExp: val(S.exposure), uVig: val(S.vignette), uGrain: val(S.grain), uT: val(0), uP: val(new T.Vector4()), uAo: val(S.ao), uAoR: val(S.aoSize), uAoPx: val(new T.Vector2()) };
  const pass = (frag, defines) => new T.ShaderMaterial({ uniforms: u, vertexShader: VERT, fragmentShader: 'varying vec2 vUv;\n' + frag, depthTest: false, depthWrite: false, toneMapped: false, defines: defines || {} });
  // how much of the sky a point sees: things that stand close to each other get dark between them
  const occ = pass(DEPTH + `uniform vec4 uP; uniform vec2 uAoPx; uniform float uAoR;
vec3 at(vec2 p){ float d = zOf(p); return vec3((p * 2. - 1. + uP.zw) * d / uP.xy, -d); }
void main(){ vec3 c = at(vUv), r = at(vUv + vec2(uAoPx.x, 0.)) - c, l = c - at(vUv - vec2(uAoPx.x, 0.)), t = at(vUv + vec2(0., uAoPx.y)) - c, b = c - at(vUv - vec2(0., uAoPx.y));
  vec3 n = normalize(cross(abs(r.z) < abs(l.z) ? r : l, abs(t.z) < abs(b.z) ? t : b)); float turn = fract(52.9829189 * fract(dot(gl_FragCoord.xy, vec2(.06711056, .00583715)))), s = 0.;
  for (int i = 0; i < 16; i++) { float a = (float(i) + turn) / 16., k = (float(i) * .381966 + turn) * 6.2831853; vec2 o = vec2(cos(k) * uP.x, sin(k) * uP.y) * (a * uAoR * .5 / -c.z); vec3 v = at(vUv + o) - c; float vv = dot(v, v) / (uAoR * uAoR), w = max(0., 1. - vv); s += w * w * max(0., (dot(v, n) / uAoR - .02) / (vv + .02)); }
  gl_FragColor = vec4(clamp(1. - s * .115, 0., 1.), -c.z, 0., 1.); }`);
  const occSoft = pass(`uniform sampler2D tG; uniform vec2 uDir; void main(){ vec2 c = texture2D(tG, vUv).rg; float s = c.r, w = 1.; for (int i = 1; i < 5; i++) for (int j = -1; j < 2; j += 2) { vec2 q = texture2D(tG, vUv + uDir * float(i * j)).rg; float k = exp(-abs(q.g - c.g) * 1.6 - float(i * i) * .07); s += q.r * k; w += k; } gl_FragColor = vec4(s / w, c.g, 0., 1.); }`);
  const bright = pass(OPEN + `uniform sampler2D tC; uniform float uCut; void main(){ vec3 c = min(open_(texture2D(tC, vUv).rgb), vec3(12.)); float l = max(c.r, max(c.g, c.b)); gl_FragColor = vec4(c * smoothstep(uCut, uCut * 2., l), 1.); }`);
  const gauss = pass(`uniform sampler2D tG; uniform vec2 uDir; void main(){ vec3 c = texture2D(tG, vUv).rgb * .1964; for (int i = 1; i < 6; i++) { float k = float(i), w = i == 1 ? .1760 : i == 2 ? .1210 : i == 3 ? .0648 : i == 4 ? .0270 : .0088; c += (texture2D(tG, vUv + uDir * k * 1.4).rgb + texture2D(tG, vUv - uDir * k * 1.4).rgb) * w; } gl_FragColor = vec4(c, 1.); }`);
  const last = pass(DEPTH + OPEN + `uniform sampler2D tC, tG, tH, tA; uniform float uBloom, uExp, uVig, uGrain, uT, uAo; uniform vec2 uAoPx;
vec3 fit(vec3 v){ vec3 a = v * (v + .0245786) - .000090537, b = v * (.983729 * v + .4329510) + .238081; return a / b; }
const mat3 AI = mat3(.59719, .07600, .02840, .35458, .90834, .13383, .04823, .01566, .83777), AO = mat3(1.60475, -.10208, -.00327, -.53108, 1.10813, -.07276, -.07367, -.00605, 1.07602);
float hash(vec2 p){ return fract(sin(dot(p, vec2(12.9898, 78.233)) + uT) * 43758.5453); }
float seen(float z){ float s = 0., w = 0.; for (int i = 0; i < 4; i++) { vec2 q = texture2D(tA, vUv + (vec2(i & 1, i >> 1) - .5) * uAoPx).rg; float k = 1. / (.02 + abs(q.g - z)); s += q.r * k; w += k; } return s / w; }
void main(){ vec3 c = open_(texture2D(tC, vUv).rgb); float z = zOf(vUv);
  float s = mix(1., seen(z), uAo); c *= vec3(s, pow(s, .97), pow(s, .98));
  c += uBloom * (texture2D(tG, vUv).rgb * .6 + texture2D(tH, vUv).rgb * .55); vec2 q = vUv - .5; c *= 1. - uVig * dot(q, q) * 1.6;
  c = clamp(AO * fit(AI * (c * uExp / .6)), 0., 1.); c = mix(c * 12.92, 1.055 * pow(c, vec3(.41666)) - .055, step(.0031308, c)); c += (hash(gl_FragCoord.xy) - .5) * uGrain; gl_FragColor = vec4(c, 1.); }`);
  const PASSES = [occ, occSoft, bright, gauss, last];
  const draw = (m, to) => { quad.material = m; R.setRenderTarget(to); R.render(flat, ortho); };
// Two ways to draw: quickly while things move, and as sharp as the screen can show as soon as they stand still.
  let rest = true, W = 1, H = 1;
  const quick = () => Math.min(S.dpr, dots(), Math.sqrt(S.dots / room())) * tune.ratio;
  const on = [];
  function size() {
    const same = W === innerWidth && H === innerHeight; W = innerWidth; H = innerHeight; const r = rest ? fine() : quick(), w = Math.max(2, Math.ceil(W * r - .01)), h = Math.max(2, Math.ceil(H * r - .01)), q = d => [Math.max(1, Math.round(w / d)), Math.max(1, Math.round(h / d))];
    const n = !rest ? tune.samples : w * h > 2.2e6 || tune.step > 1 ? 2 : 4; if (main.samples !== n) { main.samples = n; main.dispose(); } if (canvas.width !== w || canvas.height !== h) R.setSize(w, h, false); canvas.style.width = w / r + 'px'; canvas.style.height = h / r + 'px'; main.setSize(w, h); ao.forEach(t => t.setSize(...q(2))); g1.forEach(t => t.setSize(...q(4))); g2.forEach(t => t.setSize(...q(12))); cam.aspect = w / h; on.forEach(f => f(W, H, same)); cam.updateProjectionMatrix();
  }
  function render() {
    u.uBloom.value = S.bloom; u.uExp.value = S.exposure; u.uNear.value = cam.near; u.uFar.value = cam.far; u.uAo.value = S.ao; u.uAoR.value = S.aoSize; u.uT.value = (u.uT.value + 1.37) % 97; const e = cam.projectionMatrix.elements; u.uP.value.set(e[0], e[5], e[8], e[9]);
    R.setRenderTarget(main); R.clear(); R.render(scene, cam);
    if (S.ao) { u.uAoPx.value.set(1 / ao[0].width, 1 / ao[0].height); draw(occ, ao[0]); u.tG.value = ao[0].texture; u.uDir.value.set(1 / ao[0].width, 0); draw(occSoft, ao[1]); u.tG.value = ao[1].texture; u.uDir.value.set(0, 1 / ao[0].height); draw(occSoft, ao[0]); }
    if (S.bloom) for (const [g, first] of [[g1, 1], [g2, 0]]) { if (first) draw(bright, g[0]); u.tG.value = g1[0].texture; u.uDir.value.set(1 / g[0].width, 0); draw(gauss, g[1]); u.tG.value = g[1].texture; u.uDir.value.set(0, 1 / g[0].height); draw(gauss, g[0]); }
    u.tG.value = g1[0].texture; u.tH.value = g2[0].texture; draw(last, null);
  }
  // The graphics chip gets its programs ready in the background, and the page can be read and scrolled meanwhile.
  let warmed = null; const warm = () => warmed ||= ready();
  async function ready() {
    size(); await Promise.race([Promise.all(lights.map(l => l.done)), new Promise(r => setTimeout(r, 4000))]); const all = []; for (const m of PASSES) { quad.material = m; R.setRenderTarget(m === last ? null : main); all.push(R.compileAsync(flat, ortho)); R.setRenderTarget(null); } all.push(prepare(R, scene, cam, main)); await Promise.race([Promise.all(all), new Promise(r => setTimeout(r, 4000))]); lights.forEach(l => l.free()); await quiet(R);
    for (const p of [...R.info.programs]) { p.getUniforms(); p.getAttributes(); await pause(); }   // asked here one by one, so that the first picture is quick
  }
  // step says what it needs: false = nothing has changed, .5 = only a slow shimmer, for which every second picture is enough
  // ready: what the first picture has to wait for
  function run(step, ready) {
    let prev = 0, drawn = 0, t = 0, busy = 0, idle = 0, shown = false, hurry = false; addEventListener('scroll', () => { hurry = true; }, { passive: true });
    const go = () => { if (innerWidth !== W || innerHeight !== H) size(); requestAnimationFrame(f); }, f = n => {
      requestAnimationFrame(f); const real = Math.min(.4, (n - prev) / 1000 || 0); prev = n; const dt = Math.min(.05, real); t += dt; const need = step(dt, t), fast = need !== false && need !== .5; let fresh = !shown;
      if (fast) { idle = 0; busy++; if (rest && shown && (hurry || busy > 14)) { rest = false; size(); } else if (!rest && busy > 2 && n > 4000 && tune.add(real)) size(); }
      else { busy = 0; hurry = false; if (!rest && ++idle > 20 && (need === false || !tune.step && dots() < 1.6)) { rest = fresh = true; size(); } }
      if (!fresh && (need === false || need === .5 && n - drawn < 30)) return; render(); drawn = n; if (!shown) { shown = true; document.documentElement.classList.add('drawn'); }
    };
    // on a phone the address bar comes and goes while the page scrolls: that is no new screen, so the exact size waits until the page is quiet
    let later = 0, due = false; const settle = () => { clearTimeout(later); later = setTimeout(() => { due = false; size(); render(); }, 280); }, bar = matchMedia('(hover: none)');
    addEventListener('scroll', () => { if (due) settle(); }, { passive: true });
    addEventListener('resize', () => { if (bar.matches && innerWidth === W && Math.abs(innerHeight - H) < 160) { due = true; canvas.style.height = innerHeight + 'px'; settle(); } else { clearTimeout(later); due = false; size(); } });
    Promise.all([warm(), ready]).then(go, go);
  }
  const at = v => { const p = v.clone().project(cam); return [(p.x + 1) / 2 * W, (1 - p.y) / 2 * H, p.z]; };
  return { R, scene, cam, set: S, run, render, size, warm, onSize: f => on.push(f), at, main, shadows: () => { R.shadowMap.needsUpdate = true; }, get W() { return W; }, get H() { return H; }, get ratio() { return tune.ratio; }, get rest() { return rest; }, tune };
}
