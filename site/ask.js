// Gives work to work.js, which runs beside the page. In a browser that cannot do that, the page does it itself.
import { jobs } from './work.js';
// Two of them: one keeps the text library for the whole visit, the other makes the sculpted shapes and is done. index.html starts both, before this file is there.
const open = new Map(), here = async (job, args) => jobs[job](...args); let last = 0;
const crew = (globalThis.crew || []).map(worker => {
  const w = { worker, ids: new Set(), send(id, o) { w.ids.add(id); open.set(id, o); worker.postMessage([id, o.job, o.args]); } }, over = (id, bad, out) => { const o = open.get(id); if (!o) return; open.delete(id); w.ids.delete(id); bad ? here(o.job, o.args).then(o.done, o.fail) : o.done(out); };
  w.giveUp = () => { w.worker = null; for (const id of [...w.ids]) over(id, true); }; worker.onerror = w.giveUp; worker.onmessage = ({ data: [id, out, bad] }) => over(id, bad, out); if (worker.broken) w.giveUp(); return w;
});
const give = (w, job, args) => w?.worker ? new Promise((done, fail) => w.send(++last, { job, args, done, fail })) : here(job, args);
export const ask = (job, ...args) => give(crew[0], job, args);

// what the case needs, asked for before the rest of the page's code has even arrived
export const early = Object.fromEntries(['leather', 'nap', 'brushed', 'rings', 'paper', 'duck', 'bill'].map(job => [job, give(crew[/duck|bill/.test(job) ? 1 : 0], job, [])]));
Promise.allSettled([early.duck, early.bill]).then(() => crew[1]?.worker?.terminate());
