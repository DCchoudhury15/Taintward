// What the visitor can do on the page.
import { openCase, takeOver, PRIVATE, viewOf } from './scene.js';
import { ask } from './ask.js';
const $ = (s, r = document) => r.querySelector(s), $$ = (s, r = document) => [...r.querySelectorAll(s)], esc = s => s.replace(/&/g, '&amp;').replace(/</g, '&lt;');
const clamp = (v, a = 0, b = 1) => Math.max(a, Math.min(b, v)), ease = t => t * t * (3 - 2 * t), Cap = s => s[0].toUpperCase() + s.slice(1);

/* ---------- the message and its four private parts ---------- */
const MESSAGE = ['Hi, I am ', 'badge', '. My card ', 'card', ' was charged twice. Write to ', 'envelope', ' or call ', 'phone', '.'];
const WHAT = { badge: ['Alice Lee', 'a name'], card: ['4111 1111 1111 1111', 'a card number'], envelope: ['alice.lee@example.com', 'an email address'], phone: ['415-555-0132', 'a phone number'] };
// printed by the library itself for this message
const GETS = { model: { badge: '<PERSON_1>', card: '<CARD_1>', envelope: '<EMAIL_1>', phone: '<PHONE_1>' }, api: { badge: '[PII]', card: '[PII]', envelope: '[PII]', phone: '[PII]' }, db: { badge: '74kkc x0k', card: '9641 0427 7510 8158', envelope: 'kjt4m.g6n@db3al1j.cno', phone: '296-088-2352' } };
const line = f => MESSAGE.map(p => WHAT[p] ? f(p) : esc(p)).join(''), sent = to => line(p => `<mark class="${to}">${esc(GETS[to][p])}</mark>`);

/* ---------- the scene; without WebGL the page still works as text ---------- */
let scene = null;
try { scene = await (globalThis.scene || openCase($('#c'))); } catch (e) { console.warn('no 3D here:', e.message); document.documentElement.classList.add('flat'); }
const S = scene || { ...Object.fromEntries(['show', 'turn', 'words', 'to', 'lift', 'hop', 'wake', 'rest', 'look', 'travel'].map(k => [k, () => {}])), things: Object.fromEntries(PRIVATE.map(n => [n, {}])), mood: {}, pick: () => null, box: () => ({ x: 0, y: 0, w: 0, h: 0 }), st: { W: innerWidth, H: innerHeight } }, { st, things, mood } = S;

/* ---------- first screen: find the private things ---------- */
const FINE = { glasses: 'Sunglasses. Every agent has a pair.', pen: 'A pen. It has not written a word.', keys: 'Door keys. They only open a door.', tin: 'Mints. Take one.', duck: 'The duck knows your bugs, not your customers.' };
const NAME = { badge: 'Identity card', card: 'Bank card', envelope: 'Letter', phone: 'Phone', glasses: 'Sunglasses', pen: 'Pen', keys: 'Keys', tin: 'Tin of mints', duck: 'Rubber duck' };
const game = { found: new Set(), time: 0, run: false, done: false }, secs = () => { const n = Math.max(1, Math.round(game.time)); return n + (n === 1 ? ' second' : ' seconds'); };
function write() {
  const n = game.found.size; $('#who').textContent = game.done ? 'What the model gets now:' : 'About to go to the model:';
  $('#msg').innerHTML = game.done ? sent('model') : line(p => game.found.has(p) ? `<mark>${WHAT[p][0]}</mark>` : '<mark class="gap">?</mark>');
  $('#task').innerHTML = game.done ? (n ? `You: ${n} of 4 in ${secs()}.<br>` : '') + 'Taintward: all four in about <b>8 milliseconds</b>.' : n === 4 ? `All four, in ${secs()}. Now do that for every call.` : n ? `<b>${n} of 4.</b> Keep going.` : 'Or do it yourself: click the four private things.';
  $('#check').textContent = game.done ? 'Pack it again' : 'Let Taintward check it';
}
const note = $('#note'); let noteFor = null, noteEnd = 0, over = null, here = 'hero';
function tell(n, words, yes) {
  note.style.width = ''; note.textContent = words; note.className = 'on' + (yes ? ' yes' : ''); const r = document.createRange(); r.selectNodeContents(note); const w = r.getBoundingClientRect().width, c = getComputedStyle(note); note.style.width = Math.ceil(w + parseFloat(c.paddingLeft) + parseFloat(c.paddingRight) + 1) + 'px';
  noteFor = n; noteEnd = performance.now() + (yes ? 1700 : 2900); S.wake(.1);
}
function press(n) {
  if (!n || game.done || here !== 'hero') return; mood.look = n; setTimeout(() => { if (mood.look === n) mood.look = null; }, 1100); const priv = WHAT[n]; S.hop(n); game.run = game.found.size < 4;
  if (!priv) { mood.want = 0; tell(n, FINE[n]); } else { mood.want = 1; if (!game.found.has(n)) { game.found.add(n); things[n].held = true; if (game.found.size === 4) game.run = false; } tell(n, Cap(priv[1]) + '. Private.', true); }
  S.lift(over); write();
}
$('#check').onclick = () => {
  if (game.done) { Object.assign(game, { found: new Set(), time: 0, run: false, done: false }); S.show('real'); mood.want = .4; } else { game.done = true; game.run = false; S.show('model'); mood.want = .8; }
  for (const n of PRIVATE) things[n].held = false; S.lift(null); note.className = ''; noteFor = null; write();
};
const cv = $('#c'), hover = n => { if (n !== over) { over = n; S.lift(n); cv.classList.toggle('over', !!n); } };
cv.addEventListener('pointermove', e => { if (e.pointerType !== 'touch') hover(game.done || here !== 'hero' ? null : S.pick(e.clientX, e.clientY)); }); cv.addEventListener('pointerleave', () => hover(null)); cv.addEventListener('click', e => press(S.pick(e.clientX, e.clientY)));
if (scene) { $('#spots').innerHTML = Object.keys(things).map(n => `<button data-n="${n}" aria-label="${NAME[n]}"></button>`).join(''); }
const spots = $$('#spots button'); spots.forEach(b => { b.onclick = () => press(b.dataset.n); b.onfocus = () => { if (b.matches(':focus-visible')) { over = b.dataset.n; S.lift(over); } }; b.onblur = () => { over = null; S.lift(null); }; });

/* ---------- where the call goes ---------- */
const SAY = { model: '<b>A tag with a name on it.</b> Same person, same tag, so the model can still follow the story. The answer comes home with the real values put back.', api: '<b>Nothing at all.</b> An outside API or a log file does not need to know. It is gone for good, and no key brings it back.', db: '<b>A look-alike.</b> Same shape, same length, so your columns and checks still work. Only your key turns it back.' };
let dest = 'model'; function send(to) { dest = to; $$('#dest button').forEach(b => { const on = b.dataset.to === to; b.classList.toggle('on', on); b.setAttribute('aria-pressed', on); }); $('#destMsg').innerHTML = sent(to); $('#destSay').innerHTML = SAY[to]; if (here === 'who') { S.show(to); S.to(to); mood.want = to === 'db' ? .1 : .7; } }
$('#dest').onclick = e => { const b = e.target.closest('button'); if (b) send(b.dataset.to); };

/* ---------- own words, checked by the real library ---------- */
const SAMPLES = ['Dear Maya Iyer,\nyour card 5555 5555 5555 4444 was charged twice. We will call you on 415-555-0199 and write to maya.iyer@example.com.', 'POST /login 200\nemail: maya.iyer@example.com\npassword: blue-Lantern-42\nduration: 312ms', 'my name is maya iyer, please write to maya at example dot com'];
const PLACE = { PERSON: 'badge', EMAIL_ADDRESS: 'envelope', CREDIT_CARD: 'card', PHONE_NUMBER: 'phone' }, SEAT = ['card', 'envelope', 'phone', 'badge'];
let lib = false, loading = null, asked = 0; const own = $('#own'), need = () => loading ||= ask('library').then(() => { lib = true; check(); return pages(); });   // the library runs in a worker (work.js), so it never holds up the page
async function check() {
  if (!lib) return; const t = own.value, mine = ++asked, { found, out, ms } = await ask('check', t); if (mine !== asked) return;
  $('#ownOut').className = ''; $('#ownWho').textContent = t.trim() ? 'What the model gets:' : ''; $('#ownMsg').innerHTML = esc(out).replace(/&lt;[A-Z][A-Z_]*_\d+>/g, m => `<mark class="model">${m}</mark>`);
  const tags = [...out.matchAll(/<[A-Z][A-Z_]*_\d+>/g)].map(m => m[0]), seat = {}; found.forEach((f, i) => { const n = PLACE[f.entityType]; if (n && !seat[n]) seat[n] = tags[i]; }); found.forEach((f, i) => { if (!Object.values(seat).includes(tags[i])) { const n = SEAT.find(k => !seat[k]); if (n) seat[n] = tags[i]; } });
  const n = new Set(tags).size; $('#ownSay').innerHTML = !t.trim() ? 'Type something, or take one of the three texts above.' : n ? `<b>${n} private ${n === 1 ? 'thing' : 'things'}</b> found in ${ms < 1 ? ms.toFixed(1) : Math.round(ms)} ms, on your own machine.` : t === SAMPLES[2] ? '<b>Nothing found.</b> A name in small letters and a spelled-out address: both slip through today.' : '<b>Nothing found.</b> If something in there is private, it slipped through.';
  if (here === 'yours') PRIVATE.forEach((k, i) => S.words(k, seat[k] || '', 'model')); check.seat = seat; if (here === 'yours') mood.want = n ? .8 : .1; size();
}
const size = () => { own.style.height = '0'; own.style.height = Math.min(own.scrollHeight, innerHeight * .34) + 'px'; }; let later = 0;
own.oninput = () => { $$('.picks button').forEach(b => b.classList.remove('on')); clearTimeout(later); later = setTimeout(check, 160); size(); need(); };
$('.picks').onclick = e => { const b = e.target.closest('button'); if (!b) return; own.value = SAMPLES[b.dataset.s]; $$('.picks button').forEach(x => x.classList.toggle('on', x === b)); need(); check(); size(); }; own.value = SAMPLES[0]; $('.picks button').classList.add('on');

/* ---------- the log: every seal covers its page and the seal before ---------- */
const LOG = [[['email', 'the model', 'model'], ['name', 'the model', 'model']], [['card number', 'an API', 'api'], ['phone', 'an API', 'api']], [['card number', 'the model', 'model'], ['address', 'a log', 'api']], [['email', 'database', 'db'], ['name', 'database', 'db']], [['password', 'the model', 'model'], ['email', 'an API', 'api']]];
let cutAt = -1, seals = null, turned = 0; const chain = cut => ask('seals', LOG.map((p, i) => p.map((r, j) => i === cut && j === 0 ? 'nothing' : r.slice(0, 2))));
async function pages() {
  const mine = ++turned, now = lib ? await chain(cutAt) : null; if (lib && !seals) seals = await chain(-1); if (mine !== turned) return; const f = h => h ? h.slice(0, 4) + ' ' + h.slice(4, 8) : '';
  $('#pages').innerHTML = LOG.map((p, i) => { const bad = cutAt >= 0 && i >= cutAt; return `<li class="${bad ? 'bad' : ''}"><button class="page paper" data-i="${i}" aria-label="Page ${i + 1}${bad ? ', seal broken' : ''}"><h3>Page ${i + 1}<small>went to</small></h3>${p.map((r, j) => `<p class="${i === cutAt && j === 0 ? 'gone' : ''}"><s style="${i === cutAt && j === 0 ? '' : 'background:none;text-decoration:none'}">${r[0]}</s>${i === cutAt && j === 0 ? '<em>nothing</em>' : ''}<i class="${r[2]}">${r[1]}</i></p>`).join('')}<code>${bad ? `was ${f(seals?.[i])}\n<span class="cut">now ${f(now?.[i])}</span>` : `seal\n${f(seals?.[i])}`}</code></button><span class="wax" style="animation-delay:${bad ? (i - cutAt) * 90 : 0}ms"><img src="seal.webp" alt=""><img src="seal-broken.webp" alt=""></span></li>`; }).join('');
  const k = LOG.length - cutAt; $('#verdict').innerHTML = cutAt < 0 ? 'Five pages, five good seals.' : `<b>Caught.</b> You wiped the ${LOG[cutAt][0][0]} from page ${cutAt + 1}, so ${k === 1 ? 'its seal does not fit any more.' : `its seal and the ${k === 2 ? 'one' : ['', '', '', 'two', 'three', 'four'][k]} after it do not fit any more.`}`; $('#restore').hidden = cutAt < 0;
}
$('#pages').onclick = e => { const b = e.target.closest('.page'); if (!b) return; const i = +b.dataset.i; cutAt = cutAt === i ? -1 : i; const go = async () => { await pages(); $$('.page')[i].focus({ preventScroll: true }); }; lib ? go() : need().then(go); }; $('#restore').onclick = () => { cutAt = -1; pages(); };

/* ---------- install ---------- */
const CODE = {
  py: [`pip install "taintward[langchain]"\npython -m spacy download en_core_web_sm\n\n<b>import</b> taintward <b>as</b> tw\n\ntw.init(<s>"my-agent"</s>)\ntools = tw.wrap_langchain_tools(tools)\nmodel = tw.protect_langchain_model(model)`, 'Also for LangGraph, OpenAI Agents SDK, CrewAI, LlamaIndex, Pydantic AI, Google ADK, LiteLLM, and the plain OpenAI and Anthropic clients.', 'https://github.com/DCchoudhury15/Taintward/blob/main/docs/integrations.md'],
  ts: [`<b>import</b> { wrapLanguageModel } <b>from</b> <s>"ai"</s>;\n<b>import</b> { taintwardMiddleware } <b>from</b> <s>"taintward/ai-sdk"</s>;\n\n<b>const</b> model = wrapLanguageModel({\n  model: openai(<s>"gpt-4.1"</s>),\n  middleware: taintwardMiddleware(),\n});`, 'Also for the plain OpenAI and Anthropic clients and for Mastra agents.', 'https://github.com/DCchoudhury15/Taintward/blob/main/packages/taintward-js/README.md'],
  mcp: [`<u># no change to your code: start this in place of your MCP server</u>\npip install "taintward[mcp]"\ntaintward-gateway --config gateway.yaml`, 'The gateway stands in front of any MCP server and checks what goes through.', 'https://github.com/DCchoudhury15/Taintward/blob/main/docs/mcp-gateway.md'],
  k8s: [`git clone https://github.com/DCchoudhury15/Taintward\nhelm install taintward Taintward/deploy/helm/taintward`, 'One chart with the collector, the gateway and key rotation.', 'https://github.com/DCchoudhury15/Taintward/blob/main/docs/deploy-kubernetes.md'] };
function tab(t) { $('#code').innerHTML = CODE[t][0]; $('#works').innerHTML = `${CODE[t][1]} <a class="more" href="${CODE[t][2]}">Read how</a>`; $$('#tabs button').forEach(b => { b.setAttribute('aria-selected', b.dataset.t === t); b.tabIndex = b.dataset.t === t ? 0 : -1; }); }
$('#tabs').onclick = e => { const b = e.target.closest('button'); if (b) tab(b.dataset.t); }; $('#tabs').onkeydown = e => { const d = { ArrowRight: 1, ArrowLeft: -1 }[e.key]; if (!d) return; const l = $$('#tabs button'), n = l[(l.indexOf(document.activeElement) + d + l.length) % l.length]; n.focus(); tab(n.dataset.t); };
$('#copy').onclick = async () => { const c = $('#copy'); try { await navigator.clipboard.writeText($('#code').textContent); c.textContent = 'Copied'; } catch { c.textContent = 'Select and copy'; } setTimeout(() => { c.textContent = 'Copy'; }, 1300); };

/* ---------- scrolling moves the camera ---------- */
const secs_ = $$('main > section'), trip = $('.trip'), steps = $$('.step'); let step = -1;
function enter(to) {
  here = to; mood.look = null; if (to !== 'hero') { hover(null); note.className = ''; noteFor = null; for (const n of PRIVATE) things[n].held = false; S.lift(null); game.run = false; } else for (const n of game.found) things[n].held = !game.done;
  if (to === 'hero') { S.show(game.done ? 'model' : 'real'); S.to('model'); } else if (to === 'trip') { S.show('real'); S.to('model'); } else if (to === 'who') send(dest); else if (to === 'yours') { S.to('model'); need(); check(); } else if (to === 'end') S.to('model');
  if (to !== 'hero') need(); mood.want = to === 'end' ? .2 : .6;
}
function place() {
  const H = innerHeight; let i = 0, k = 1; for (let j = 1; j < secs_.length; j++) { const a = clamp((H * .98 - secs_[j].getBoundingClientRect().top) / (H * .78)); if (a > 0) { i = j; k = a; } }
  const a = viewOf(secs_[Math.max(0, i - (k < 1 ? 1 : 0))].dataset.view), b = viewOf(secs_[i].dataset.view), v = {}, e = ease(k); for (const x in b) v[x] = a[x] + (b[x] - a[x]) * e; S.look(v);
  const r = trip.getBoundingClientRect(), p = clamp(-r.top / (r.height - H)); S.travel(p); const now = secs_[k > .5 ? i : Math.max(0, i - 1)].dataset.view; if (now !== here) enter(now);
  const s = p < .085 ? 0 : p < .47 ? 1 : p < .755 ? 2 : 3; if (s !== step) { step = s; steps.forEach((x, j) => { x.classList.toggle('on', j === s); x.classList.toggle('gone', j < s); }); }
}
addEventListener('scroll', place, { passive: true }); addEventListener('resize', () => { place(); size(); });

if (scene) scene.onStep = dt => {
  if (game.run && !game.done) game.time += dt; if (here !== 'hero') return;
  if (noteFor) { if (performance.now() > noteEnd) { note.classList.remove('on'); noteFor = null; } else { const b = S.box(noteFor), w = note.offsetWidth, h = note.offsetHeight; let y = b.y - h - 10; if (y < 74) y = b.y + b.h + 12; note.style.transform = `translate(${clamp(b.x + b.w / 2 - w / 2, 14, st.W - w - 14).toFixed(1)}px, ${(y + scrollY).toFixed(1)}px)`; S.wake(.1); } }
  for (const b of spots) { const r = S.box(b.dataset.n); b.style.cssText = `width:${r.w.toFixed(0)}px;height:${r.h.toFixed(0)}px;transform:translate(${r.x.toFixed(0)}px,${(r.y + scrollY).toFixed(0)}px)`; }
};
write(); send('model'); tab('py'); pages(); place(); size(); document.documentElement.classList.add('ready');
removeEventListener('click', early); early.on?.isConnected && early.on.click();   // a click that came before all this was ready
if (scene) ['model', 'api', 'db'].forEach((k, i) => setTimeout(() => S.prepare(k), 1300 + i * 700));
Object.assign(window, { __st: st, __scene: S, __press: press, __game: game, __here: () => here });
takeOver();
