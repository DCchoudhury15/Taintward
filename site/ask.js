// Gives work to work.js, which runs beside the page. In a browser that cannot do that, the page does it itself.
import { jobs } from './work.js';
let worker, last = 0; const open = new Map(), here = async (job, args) => jobs[job](...args), giveUp = () => { worker = null; for (const [id, o] of [...open]) { open.delete(id); here(o.job, o.args).then(o.done, o.fail); } };
try {
  worker = new Worker(new URL('./work.js', import.meta.url), { type: 'module' }); worker.onerror = giveUp;
  worker.onmessage = ({ data: [id, out, bad] }) => { const o = open.get(id); if (!o) return; open.delete(id); bad ? here(o.job, o.args).then(o.done, o.fail) : o.done(out); };
} catch { worker = null; }
export const ask = (job, ...args) => worker ? new Promise((done, fail) => { open.set(++last, { job, args, done, fail }); worker.postMessage([last, job, args]); }) : here(job, args);

// what the case needs, asked for before the rest of the page's code has even arrived
export const early = Object.fromEntries(['leather', 'nap', 'brushed', 'rings', 'paper', 'duck', 'bill'].map(job => [job, ask(job)]));
