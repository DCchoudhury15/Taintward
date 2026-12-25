// OpenAI and Anthropic JS clients: the model sees placeholders, your code
// gets the real values back. The same idea as the Python SDK's
// protect_openai / protect_anthropic.
//
//   import OpenAI from "openai";
//   import { protectOpenAI } from "taintward";
//   const client = protectOpenAI(new OpenAI());
//
// Patched on the client object (other clients are not touched):
//
// * OpenAI: chat.completions.create and responses.create (and so parse(),
//   stream() and runTools(), which call create), responses.compact, the older
//   completions.create, embeddings.create, and the conversations that OpenAI
//   keeps. An answer that is asked for later (responses.retrieve,
//   conversations.items.list, ...) gets the real values, too.
// * Anthropic: messages.create (and so parse(), stream(), message threads and
//   the tool runner).
// * The same on client.beta, and on the client that withOptions() returns.
// * Token counts, moderations and decisions: their answer is a number or a
//   label, so only the request is redacted.
// * Batches: sent with one-way masks, not placeholders. Their answers come
//   back in another call and could not be restored. The first one logs a
//   warning.
//
// In a request, the conversation is redacted (see history.ts, and structure.ts
// for what is text in it), and what stands next to it: metadata, and the ids of
// the end user. (An id that is an e-mail address is personal data, too. An
// opaque one is left as it is.) One line asks the model to copy the
// placeholders.
//
// The answer is restored: its text, the arguments of tool calls
// (JSON-escaped), and the text of a JSON answer (JSON-escaped). A stream hands
// out restored copies of its events. The start of a placeholder that is split
// over two of them is held back for a moment.
//
// Embedding input is masked ([PII]), not given placeholders: see
// docs/integrations.md, "Embeddings and RAG ingestion".
//
// The calls still return the SDK's own promise type (APIPromise), so
// .withResponse() and .asResponse() keep working; .asResponse() gives the
// raw HTTP response, which is not restored.

import { Pieces, reportOn, type ReportOptions } from "./answer.js";
import {
  History,
  goesOnFrom,
  hasSigned,
  isClaude,
  isSummary,
  itemsOf,
  keptAs,
  mapFor,
  redactTalk,
  withNote,
  type Format,
} from "./history.js";
import { answerStrings, type PlaceholderMap, type StreamMode, type StringKind } from "./placeholders.js";
import { redactPayload, wholeWalk } from "./redact.js";
import { asJson, isObject, redactField, redactStructure, restoreStructure } from "./structure.js";

export interface ProtectClientOptions extends ReportOptions {
  /** Send <PERSON_1> style placeholders (default). `false` sends [PII] / [SECRET] masks. */
  placeholders?: boolean;
  /** Add one system line asking the model to copy placeholders exactly (default true). */
  instruction?: boolean;
  /** Also restore placeholders inside link and image addresses (default false, gap G1). */
  restoreInUrls?: boolean;
}

const MARK = Symbol.for("taintward.protected");

type AnyFn = (...args: any[]) => any;
type Json = Record<string, any>;

// --- requests --------------------------------------------------------------------

// These can say who the user is, and go to the provider too.
const BESIDE = ["metadata", "user", "safety_identifier", "prompt_cache_key"];
// Everything in a request that can hold the user's data, per format. The rest
// (model, temperature, tool definitions, ...) is passed through unchanged.
const FIELDS: Record<Format, readonly string[]> = {
  "openai.chat": ["messages", "prediction", ...BESIDE],
  "openai.responses": ["instructions", "input", "prompt", ...BESIDE],
  "openai.completions": ["prompt", "suffix", ...BESIDE],
  "openai.conversations": ["items", ...BESIDE],
  anthropic: ["system", "messages", "compaction", "context_management", ...BESIDE],
};
// The conversation is in these.
const SYSTEM = ["system", "instructions"];
const MESSAGES = ["messages", "input", "items"];

const INPUT_FIELDS = ["input", ...BESIDE]; // embeddings, moderations
const DECISION_FIELDS = ["input", "questions", ...BESIDE];

/** These fields of a request, as the plain data that is sent. */
const pick = (values: Json, names: readonly string[]): Json =>
  Object.fromEntries(Object.entries(values).filter(([k, v]) => names.includes(k) && v !== undefined));

/** A request with one-way masks in these fields. */
function masked(body: Json, fields: readonly string[]): Json {
  return wholeWalk(() => {
    const sent = Object.entries(pick(body, fields)).map(([k, v]) => [k, redactField(k, v, undefined)]);
    return { ...body, ...Object.fromEntries(sent) };
  });
}

/** `line` at the end of the system prompt. */
function withLine(format: Format, body: Json, line: string): Json {
  if (format === "openai.chat") {
    const msgs = [...(body.messages ?? [])];
    const first = msgs[0];
    if (isObject(first) && (first.role === "system" || first.role === "developer") && typeof first.content === "string") {
      msgs[0] = { ...first, content: `${first.content}\n\n${line}` };
    } else {
      msgs.unshift({ role: "system", content: line });
    }
    return { ...body, messages: msgs };
  }
  if (format === "openai.responses") {
    return { ...body, instructions: body.instructions ? `${body.instructions}\n\n${line}` : line };
  }
  if (format === "anthropic") {
    const prev = body.system;
    const system =
      typeof prev === "string" && prev ? `${prev}\n\n${line}` : Array.isArray(prev) ? [...prev, { type: "text", text: line }] : line;
    return { ...body, system };
  }
  return body; // no model reads it: a completion continues the prompt as it is
}

const isJson = (format: any): boolean =>
  isObject(format) && (format.type === "json_schema" || format.type === "json_object");

/** Does the request ask for a JSON answer? Its text is then restored JSON-escaped. */
function jsonAnswer(format: Format, body: Json): boolean {
  if (format === "openai.chat") return isJson(body.response_format);
  if (format === "openai.responses") return isJson(body.text?.format);
  return format === "anthropic" && (isJson(body.output_config?.format) || body.output_format != null);
}

/** One request to a model, and what its answer needs. */
class Call {
  readonly history: History;
  readonly json: boolean;
  private readonly request: Json;

  /** `about`: what the model knows about the request besides its `body`. `counts`: no model reads it. */
  constructor(
    readonly format: Format,
    private readonly body: Json,
    readonly options: ProtectClientOptions,
    about: Json = {},
    private readonly counts = false,
  ) {
    const claude = format === "anthropic";
    this.request = { ...body, ...about };
    this.json = jsonAnswer(format, body);
    this.history = new History(options.placeholders === false ? undefined : mapFor(format, this.request, options.restoreInUrls), {
      to: claude ? "anthropic" : "openai",
      steady: claude || isClaude(body.model),
      after: goesOnFrom(format, this.request),
      keepsSystem: claude,
      counts,
      cut: Boolean(body.compaction),
    });
  }

  get map(): PlaceholderMap | undefined {
    return this.history.map;
  }

  /** The request without the user's data, and with the line that asks the model to copy the placeholders. */
  redact(fields: readonly string[] = FIELDS[this.format]): Json {
    return wholeWalk(() => {
      const given = pick(this.body, fields);
      const talk = redactTalk(this.history, pick(given, SYSTEM), pick(given, MESSAGES));
      const others = Object.entries(given).filter(([k]) => !(k in talk)).map(([k, v]) => [k, redactField(k, v, this.map)]);
      const sent: Json = { ...this.body, ...talk, ...Object.fromEntries(others) };
      const found = this.counts || this.options.instruction === false ? undefined : this.history.line();
      if (!found) return sent;
      const { line, place } = found;
      if (place === undefined) return withLine(this.format, sent, line);
      const name = MESSAGES.find((k) => k in sent)!;
      return { ...sent, [name]: withNote(sent[name], line, place, this.format === "anthropic") };
    });
  }

  /** The answer with the real values. */
  restore(data: unknown): unknown {
    if (!isObject(data)) return data;
    let answer: Json = data;
    if (this.map && !this.map.isBlank) {
      const json = this.json || isJson((data as Json).text?.format); // it can stand in a stored prompt, or an earlier request
      this.report(answerStrings(answerView(this.format, data) ?? data, json));
      answer = restoreStructure(data, this.map, json) as Json;
    }
    const wrote = partLists(data);
    const gave = partLists(answer);
    wrote.forEach((was, n) => this.history.remember(was, gave[n]!));
    this.keep(data, wrote[0], gave[0]);
    return answer;
  }

  /** The provider may keep the conversation with this answer. `wrote`, `gave`: see History.keep. */
  keep(answer: unknown, wrote?: readonly unknown[], gave?: readonly unknown[]): void {
    const about = [this.format, this.request, answer] as const;
    this.history.keep(keptAs(...about), wrote, gave, itemsOf(...about));
  }

  /** Tell about placeholders in the answer that were not copied exactly. */
  report(texts: Iterable<readonly [text: string, kind: StringKind]>, streamed = false): void {
    reportOn(texts, this.map, this.options, streamed);
  }
}

function answerView(format: Format, data: Json): unknown {
  if (format === "openai.chat") return data.choices?.map((c: any) => c.message);
  if (format === "openai.responses") return data.output;
  return data.content;
}

/** The lists of parts in an answer: the content of a message, then LiteLLM's `thinking_blocks` of each choice. */
function partLists(answer: Json): unknown[][] {
  const choices = Array.isArray(answer.choices) ? answer.choices : [];
  return [answer.content, ...choices.map((c) => c?.message?.thinking_blocks)].map((l) => (Array.isArray(l) ? l : []));
}

// --- streams ---------------------------------------------------------------------

interface Handler {
  item(event: any): any[];
  /** What is left when the stream is over. */
  end(): any[];
  /** Every streamed text as the model wrote it, for the placeholder check. */
  texts(): Iterable<readonly [text: string, kind: StringKind]>;
}

// The texts in a piece of a chat answer.
const DELTA_TEXT = ["content", "refusal", "reasoning_content", "reasoning"];
// These are complete in each piece. In the last one LiteLLM puts what has no
// place in OpenAI's format: summaries, citations, results of server tools.
const DELTA_WHOLE = ["annotations", "reasoning_items", "provider_specific_fields"];

/** OpenAI chat completion chunks. Held text goes into the choice's finish_reason chunk, or into one more chunk. */
function chatHandler(call: Call): Handler {
  const p = new Pieces(call.map);
  let last: any;
  // LiteLLM with Claude: the signed thinking blocks of each choice, as the
  // model wrote them and as the application gets them.
  const thinking = new Map<number, { wrote: Json[]; gave: Json[]; now: string }>();

  /** A piece of a thinking block. The last one has the signature. */
  const think = (i: number, block: any): void => {
    const t = thinking.get(i) ?? { wrote: [], gave: [], now: "" };
    thinking.set(i, t);
    if (block.type === "redacted_thinking") {
      t.wrote.push({ ...block });
      t.gave.push({ ...block });
      return;
    }
    const { signature } = block;
    const key = `${i}:thinking:${t.wrote.length}`;
    let text = p.push(key, block.thinking ?? "", "exact");
    if (signature) text += p.flush(key);
    if (text || block.thinking != null) block.thinking = text;
    t.now += text;
    if (!signature) return;
    t.wrote.push({ type: "thinking", signature, thinking: p.raw.get(key)![0] });
    t.gave.push({ type: "thinking", signature, thinking: t.now });
    t.now = "";
  };

  /** Choice `i` is over: its held text goes into `delta`. */
  const flush = (i: number, delta: any): void => {
    const signed = thinking.get(i);
    if (signed) call.history.remember(signed.wrote, signed.gave);
    thinking.delete(i);
    for (const key of p.holding()) {
      const [choice, field, n] = key.split(":") as [string, string, string?];
      const rest = Number(choice) === i ? p.flush(key) : "";
      if (!rest) continue;
      if (field === "tool_calls") {
        const calls: any[] = (delta.tool_calls ??= []);
        const at = calls.findIndex((t, pos) => (t.index ?? pos) === Number(n));
        const tool = calls[at < 0 ? calls.push({ index: Number(n) }) - 1 : at];
        tool.function = { ...tool.function, arguments: (tool.function?.arguments ?? "") + rest };
      } else if (field === "function_call") {
        delta.function_call = { ...delta.function_call, arguments: (delta.function_call?.arguments ?? "") + rest };
      } else if (field === "thinking") { // a block that was cut off
        (delta.thinking_blocks ??= []).push({ type: "thinking", thinking: rest });
      } else {
        delta[field] = (delta[field] ?? "") + rest;
      }
    }
  };

  return {
    item(chunk) {
      if (!chunk?.choices?.length) return [chunk];
      last = structuredClone(chunk);
      last.choices.forEach((c: any, pos: number) => {
        const i: number = c.index ?? pos;
        const d = c.delta;
        if (!d) return;
        for (const f of DELTA_TEXT) {
          if (typeof d[f] === "string" && d[f]) d[f] = p.push(`${i}:${f}`, d[f], f === "content" && call.json ? "json" : "text");
        }
        for (const block of d.thinking_blocks ?? []) think(i, block);
        for (const f of DELTA_WHOLE) {
          if (!d[f]) continue;
          d[f] = p.whole(d[f]);
          // It can hold the same pieces as the delta.
          for (const k of [...DELTA_TEXT, "thinking_blocks"]) if (d[f][k] && d[k]) d[f][k] = d[k];
        }
        (d.tool_calls ?? []).forEach((t: any, n: number) => {
          const args = t.function?.arguments;
          if (typeof args === "string" && args) t.function.arguments = p.push(`${i}:tool_calls:${t.index ?? n}`, args, "json");
        });
        const args = d.function_call?.arguments; // the older functions API
        if (typeof args === "string" && args) d.function_call.arguments = p.push(`${i}:function_call`, args, "json");
        if (c.finish_reason) flush(i, d);
      });
      return [last];
    },
    end() {
      const open = new Set([...p.holding().map((k) => parseInt(k, 10)), ...thinking.keys()]);
      const choices = [...open].map((index) => {
        const delta = {};
        flush(index, delta);
        return { ...last.choices[0], index, delta, finish_reason: null };
      });
      const left = choices.filter((c) => Object.keys(c.delta).length);
      return left.length ? [{ ...last, choices: left, ...("usage" in last ? { usage: null } : {}) }] : [];
    },
    texts: () => p.raw.values(),
  };
}

/** Chunks of the older completions API. Held text goes into the choice's finish_reason chunk, or into one more chunk. */
function completionsHandler(call: Call): Handler {
  const p = new Pieces(call.map);
  let last: any;
  return {
    item(chunk) {
      if (!chunk?.choices?.length) return [chunk];
      const choices = chunk.choices.map((c: any, pos: number) => {
        const key = String(c.index ?? pos);
        const text = typeof c.text === "string" && c.text ? p.push(key, c.text, "text") : c.text;
        const rest = c.finish_reason ? p.flush(key) : "";
        return rest ? { ...c, text: (text ?? "") + rest } : { ...c, text };
      });
      return [(last = { ...chunk, choices })];
    },
    end() {
      const choices = p.holding().map((key) => ({ ...last.choices[0], index: Number(key), text: p.flush(key), finish_reason: null }));
      return choices.length ? [{ ...last, choices }] : [];
    },
    texts: () => p.raw.values(),
  };
}

// Type of an Anthropic delta -> its text, and how that is restored.
const DELTAS: Record<string, [field: string, mode: StreamMode]> = {
  text_delta: ["text", "text"],
  input_json_delta: ["partial_json", "json"],
  thinking_delta: ["thinking", "exact"],
  compaction_delta: ["content", "exact"],
};

/** The content blocks of a streamed Anthropic answer, put together from its events. */
class Blocks {
  readonly all: Json[] = [];

  add({ type, index, content_block, delta }: any): void {
    if (type === "content_block_start") this.all[index] = { ...content_block };
    if (type !== "content_block_delta") return;
    const block = (this.all[index] ??= {});
    if (delta.type === "citations_delta") block.citations = [...(block.citations ?? []), delta.citation];
    else if (delta.type === "signature_delta") block.signature = delta.signature;
    else if (delta.type === "compaction_delta") Object.assign(block, { ...delta, type: block.type });
    else if (DELTAS[delta.type]) {
      const [field] = DELTAS[delta.type]!;
      block[field] = (block[field] ?? "") + (delta[field] ?? "");
    }
  }

  /** Block `index` is complete. */
  stop(index: number): void {
    const { partial_json, ...block } = this.all[index] ?? {};
    if (!partial_json) return;
    try {
      block.input = JSON.parse(partial_json);
    } catch {
      block.input = partial_json; // cut off: the application cannot send it back
    }
    this.all[index] = block;
  }
}

/** Events of an Anthropic message. Held text goes out as one more delta before the block ends. */
function anthropicHandler(call: Call): Handler {
  const p = new Pieces(call.map);
  const [wrote, gave] = [new Blocks(), new Blocks()];
  let signed = -1; // the last signed block
  let message: any;

  const modeOf = (type: string): StreamMode => (type === "text_delta" && call.json ? "json" : DELTAS[type]![1]);
  /** The held text of block `index`, or of all. */
  const held = (index?: number): any[] =>
    p.holding().flatMap((key) => {
      const [at, type] = key.split(":") as [string, string];
      const rest = index === undefined || index === Number(at) ? p.flush(key) : "";
      return rest ? [{ type: "content_block_delta", index: Number(at), delta: { type, [DELTAS[type]![0]]: rest } }] : [];
    });

  /** A block can come whole, or with the start of its text. */
  const start = (index: number, block: any): any => {
    if (isSummary(block)) return { ...block, content: whole(index, block.content) };
    const type = block?.type === "text" ? "text_delta" : block?.type === "thinking" ? "thinking_delta" : undefined;
    if (!type || !block[block.type]) return p.whole(block, call.json);
    return { ...block, [block.type]: p.push(`${index}:${type}`, block[block.type], modeOf(type)) };
  };
  /** A summary is one piece: the SDK does not add up several. */
  const whole = (index: number, text: any): any => {
    const key = `${index}:compaction_delta`;
    return typeof text === "string" && text ? p.push(key, text, "exact") + p.flush(key) : text;
  };

  const next = (ev: any): any[] => {
    const { type, index, delta } = ev ?? {};
    if (type === "message_start") return [p.whole(ev, call.json)];
    if (type === "content_block_start") return [{ ...ev, content_block: start(index, ev.content_block) }];
    if (type === "content_block_stop") return [...held(index), ev];
    if (type === "message_delta" || type === "message_stop") return [...held(), ev]; // not every server sends the event before
    if (type !== "content_block_delta") return [ev];
    if (delta.type === "citations_delta") return [{ ...ev, delta: { ...delta, citation: p.whole(delta.citation) } }];
    if (delta.type === "compaction_delta") return [{ ...ev, delta: { ...delta, content: whole(index, delta.content) } }];
    const [field] = DELTAS[delta.type] ?? [];
    if (!field || typeof delta[field] !== "string" || !delta[field]) return [ev];
    return [{ ...ev, delta: { ...delta, [field]: p.push(`${index}:${delta.type}`, delta[field], modeOf(delta.type)) } }];
  };

  return {
    item(ev) {
      const out = next(ev);
      wrote.add(ev);
      for (const e of out) gave.add(e);
      if (ev.type === "message_start") ({ message } = ev);
      if (ev.type === "content_block_stop") {
        for (const blocks of [wrote, gave]) blocks.stop(ev.index);
        if (hasSigned([wrote.all[ev.index]])) {
          call.history.remember(wrote.all.slice(signed + 1), gave.all.slice(signed + 1));
          signed = ev.index;
        }
      }
      if (ev.type === "message_stop") call.keep(message, wrote.all, gave.all);
      return out;
    },
    end: () => held(),
    texts: () => p.raw.values(),
  };
}

const RESPONSE_END = new Set(["response.completed", "response.incomplete", "response.failed"]);

/**
 * Events of the OpenAI Responses API. Held text goes out as one more delta
 * before the event that ends it: its .done event or, when a server leaves that
 * out, the next one that comes later.
 */
function responsesHandler(call: Call): Handler {
  const p = new Pieces(call.map);
  const last = new Map<string, any>(); // the last delta of each text
  let { json } = call;
  const held = (which: (key: string) => boolean = () => true): any[] =>
    p.holding().filter(which).map((key) => ({ ...last.get(key), delta: p.flush(key) })).filter((ev) => ev.delta);
  return {
    item(ev) {
      const type = String(ev?.type);
      const [, prefix, ending] = /^(.*)\.([^.]*)$/.exec(type) ?? [];
      const key = [prefix, ev.item_id, ev.output_index, ev.content_index, ev.summary_index].join(":");
      const over = RESPONSE_END.has(type);
      json ||= isJson(ev.response?.text?.format); // it says so itself, see Call.restore
      if (type === "response.created" || over) call.keep(ev.response);
      if (type === "response.output_item.done") call.keep({ output: [ev.item] });
      if (ending === "delta" && typeof ev.delta === "string" && type !== "response.audio.delta") {
        const inJson = prefix!.includes("arguments") || (json && prefix === "response.output_text");
        const out = { ...ev, delta: p.push(key, ev.delta, inJson ? "json" : "text") };
        last.set(key, out);
        return [out];
      }
      if (ending !== "done" && ending !== "added" && !over) return [ev];
      const item = type === "response.output_item.done";
      const out = over ? held() : ending === "done" ? held((k) => k === key || (item && last.get(k).output_index === ev.output_index)) : [];
      return [...out, p.whole(ev, json)];
    },
    end: () => held(),
    texts: () => p.raw.values(),
  };
}

const HANDLERS: Record<Format, (call: Call) => Handler> = {
  "openai.chat": chatHandler,
  "openai.responses": responsesHandler,
  "openai.completions": completionsHandler,
  "openai.conversations": responsesHandler,
  anthropic: anthropicHandler,
};

function isStream(v: unknown): v is AsyncIterable<unknown> & { controller: AbortController } {
  return isObject(v) && typeof (v as any)[Symbol.asyncIterator] === "function" && "controller" in v;
}

/** The SDK's own Stream class, handing out restored copies. */
function restoreStream(call: Call, stream: any, span?: any): any {
  const handler = HANDLERS[call.format](call);
  async function* restored(): AsyncGenerator<unknown> {
    withhold(span);
    for await (const event of stream) yield* handler.item(event);
    yield* handler.end();
    call.report(handler.texts(), true);
  }
  return new stream.constructor(() => restored(), stream.controller);
}

/**
 * The Anthropic SDK can write what is said on its own spans (contentMode:
 * "content"). It gets the request without the user's data, but messages.stream()
 * records the answer the way the application gets it: leave that one out.
 */
function withhold(sdkCall: any): void {
  if (sdkCall?.span) sdkCall.span = Object.create(sdkCall.span, { isRecording: { value: () => false } });
}

/** The body of an HTTP response with these events. */
function eventBody(events: AsyncIterable<any>): ReadableStream {
  const it = events[Symbol.asyncIterator]();
  const bytes = new TextEncoder();
  return new ReadableStream(
    {
      async pull(out) {
        const { done, value } = await it.next();
        if (done) out.close();
        else out.enqueue(bytes.encode(`event: ${value.type}\ndata: ${JSON.stringify(value)}\n\n`));
      },
      async cancel() {
        await it.return?.();
      },
    },
    { highWaterMark: 0 }, // read nothing before the application does
  );
}

// --- patching --------------------------------------------------------------------

/**
 * Call `original` with a redacted request. The SDK sends a body from the
 * request options in place of the parameters, so that one is the request then.
 */
function send(original: AnyFn, params: unknown, reqOptions: any, fields: readonly string[], redact: (body: Json) => Json): any {
  if (typeof reqOptions?.then === "function") throw new TypeError(UNREADABLE);
  const request = readBody(params);
  if (!reqOptions?.body) return original(redact(request), reqOptions);
  return original(masked(request, fields), { ...reqOptions, body: redact(readBody(reqOptions.body)) });
}

const UNREADABLE = "taintward: cannot read a request that is not an object; nothing was sent";

/** The request as the SDK writes it in JSON. Bytes, a file, a form or a stream would go out as they are. */
function readBody(body: unknown): Json {
  const raw = (v: object) => ArrayBuffer.isView(v) || v instanceof ArrayBuffer || v instanceof Blob || Symbol.iterator in v || Symbol.asyncIterator in v;
  const json = isObject(body) && !raw(body) ? wholeWalk(() => asJson(body)) : undefined;
  if (!isObject(json)) throw new TypeError(UNREADABLE);
  return json;
}

/** `fn` on the answer. The promise stays the SDK's own. */
function onAnswer(promise: any, fn: (data: unknown, props?: any) => unknown): any {
  return typeof promise?._thenUnwrap === "function" ? promise._thenUnwrap(fn) : Promise.resolve(promise).then((data) => fn(data));
}

/** `ids`: so many arguments stand in front of the request: the id of a conversation. */
function wrapCreate(format: Format, original: AnyFn, options: ProtectClientOptions, ids = 0): AnyFn {
  return (...args) => {
    const [params = {}, reqOptions] = args.slice(ids);
    let call!: Call;
    const promise = send(original.bind(undefined, ...args.slice(0, ids)), params, reqOptions, FIELDS[format], (body) => {
      call = new Call(format, body, options, ids ? { conversation_id: args[0] } : {});
      return call.redact();
    });
    return onAnswer(promise, (data, props) => (isStream(data) ? restoreStream(call, data, props?.options?.__span) : call.restore(data)));
  };
}

/** The SDK's message threads read the events of a stream from the HTTP response: they need one with the real values. */
function restoreResponse(create: AnyFn, client: unknown): AnyFn {
  return (...args) => {
    const promise = create(...args);
    const received = promise?._responseProps?.bind(promise);
    if (received) {
      promise._responseProps = async () => {
        const props = await received();
        if (!props.options?.stream) return props;
        return { ...props, response: new Response(eventBody(await promise.parseResponse(client, props)), props.response) };
      };
    }
    return promise;
  };
}

/**
 * Calls whose answer holds none of the sent text (token counting, moderation)
 * still send it to the provider: redact it the same way, with no line for the
 * model.
 */
function wrapOneWay(format: Format, original: AnyFn, options: ProtectClientOptions, fields = FIELDS[format]): AnyFn {
  return (params = {}, reqOptions) =>
    send(original, params, reqOptions, fields, (body) => new Call(format, body, options, {}, true).redact(fields));
}

/** Requests for later, or with fields that no model reads: with one-way masks. */
function wrapMasked(original: AnyFn, fields: readonly string[], mask = (body: Json) => masked(body, fields)): AnyFn {
  return (params = {}, reqOptions) => send(original, params, reqOptions, fields, mask);
}

/** Lists of token ids cannot be scanned and are sent as they are. */
const isTokens = (value: unknown): boolean => (Array.isArray(value) ? value.every(isTokens) : typeof value === "number");

function maskEmbeddings(body: Json): Json {
  return wholeWalk(() => {
    const texts = Object.entries(pick(body, INPUT_FIELDS)).filter(([, v]) => !isTokens(v));
    return { ...body, ...Object.fromEntries(texts.map(([k, v]) => [k, redactPayload(v, "rag")])) };
  });
}

/**
 * A call that reads what OpenAI has kept: an answer, or a conversation and its
 * items. The id leads to the values, see History.keep. Nothing else is sent.
 */
function wrapLookUp(original: AnyFn, options: ProtectClientOptions, idOf: (args: any[]) => unknown = ([id]) => id): AnyFn {
  return (...args) => {
    const out = original(...args);
    const call = new Call("openai.responses", {}, options, { conversation: idOf(args) });
    const { map } = call;
    if (!map?.size) return out;
    if (typeof out?.[Symbol.asyncIterator] === "function") return restorePages(out, map);
    return onAnswer(out, (data) => {
      if (isStream(data)) return restoreStream(call, data);
      return isObject(data) && data.object === "response" ? call.restore(data) : restoreStructure(data, map);
    });
  };
}

/** The promise of a list, which can be read like the list itself. */
function restorePages(promise: any, map: PlaceholderMap): any {
  const list = promise._thenUnwrap((page: any) => restorePage(page, map));
  list[Symbol.asyncIterator] = async function* () {
    yield* await list;
  };
  return list;
}

/** This page of a list, and those after it. */
function restorePage(page: any, map: PlaceholderMap): any {
  const next = page.getNextPage.bind(page);
  page.data = restoreStructure(page.data, map);
  page.getNextPage = async () => restorePage(await next(), map);
  return page;
}

/** A warning that is given once for each client. */
function warnOnce(text: string): () => void {
  let done = false;
  return () => {
    if (!done) console.warn(text);
    done = true;
  };
}

/** A batch answer comes back later, in another call, so it could not be restored. */
function patchBatches(resource: any, what: string): void {
  const warn = warnOnce(`taintward: ${what} requests are sent with one-way masks ([PII], [SECRET]), not placeholders: a batch answer cannot be restored`);
  patch(resource?.batches, "create", (fn) =>
    wrapMasked(fn, ["requests", ...BESIDE], (body) => {
      const { requests } = body;
      if (!Array.isArray(requests)) return masked(body, ["requests", ...BESIDE]);
      warn();
      const sent = requests.map((r) => (isObject(r) && isObject(r.params) ? { ...r, params: masked(r.params, FIELDS.anthropic) } : r));
      return { ...masked(body, BESIDE), requests: sent };
    }),
  );
}

// An OpenAI batch is a JSONL file uploaded with files.create({ purpose: "batch" }):
// one request per line, { custom_id, method, url, body }. The url says which
// fields of the body are content.
const BATCH_FIELDS: Record<string, readonly string[]> = {
  "/v1/chat/completions": FIELDS["openai.chat"],
  "/v1/responses": FIELDS["openai.responses"],
  "/v1/embeddings": INPUT_FIELDS,
  "/v1/completions": FIELDS["openai.completions"],
  "/v1/moderations": INPUT_FIELDS,
};

/** A batch file Taintward cannot read. It is not sent: sending it as it is would send its content unredacted. */
export class BatchFileError extends Error {
  override name = "BatchFileError";
}

function baseName(p: unknown): string {
  return typeof p === "string" ? (p.split(/[\\/]/).pop() ?? "") : "";
}

/** Name, bytes and type of any file form the OpenAI SDK takes. */
async function readUpload(file: any): Promise<{ name: string; data: Uint8Array; type?: string }> {
  if (file instanceof Blob) {
    return { name: baseName((file as any).name), data: new Uint8Array(await file.arrayBuffer()), type: file.type || undefined };
  }
  if (file instanceof Response) {
    return { name: baseName(file.url ? new URL(file.url).pathname : ""), data: new Uint8Array(await file.arrayBuffer()) };
  }
  // fs.ReadStream, ReadableStream and other async iterables of parts
  if (file && typeof file[Symbol.asyncIterator] === "function") {
    const parts: Uint8Array[] = [];
    for await (const part of file as AsyncIterable<unknown>) {
      if (typeof part === "string") parts.push(new TextEncoder().encode(part));
      else if (part instanceof Uint8Array) parts.push(part);
      else if (part instanceof ArrayBuffer) parts.push(new Uint8Array(part));
      else if (part instanceof Blob) parts.push(new Uint8Array(await part.arrayBuffer()));
      else throw new BatchFileError("taintward: could not read the batch file; it was not sent");
    }
    const data = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
    let at = 0;
    for (const p of parts) {
      data.set(p, at);
      at += p.length;
    }
    return { name: baseName(file.path), data };
  }
  throw new BatchFileError("taintward: cannot read a batch file given in this form; it was not sent");
}

function parseBatchFile(data: Uint8Array): Array<Record<string, any>> {
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(data);
  } catch {
    throw new BatchFileError("taintward: the batch file is not UTF-8 text; it was not sent");
  }
  const requests: Array<Record<string, any>> = [];
  text.split(/\r?\n/).forEach((line, i) => {
    if (!line.trim()) return;
    let item: unknown;
    try {
      item = JSON.parse(line);
    } catch {
      throw new BatchFileError(`taintward: line ${i + 1} of the batch file is not JSON; the file was not sent`);
    }
    if (!isObject(item) || !isObject(item.body)) {
      throw new BatchFileError(`taintward: line ${i + 1} of the batch file has no request body; the file was not sent`);
    }
    if (typeof item.url !== "string" || !(item.url in BATCH_FIELDS)) {
      throw new BatchFileError(
        `taintward: line ${i + 1} of the batch file is for ${JSON.stringify(item.url)}, an endpoint Taintward does not know; the file was not sent`,
      );
    }
    requests.push(item);
  });
  return requests;
}

/**
 * Mask the requests of an OpenAI batch file before it is uploaded. Files for
 * other purposes are passed through. A file it cannot read is not sent.
 */
function patchBatchFiles(files: any): void {
  const warn = warnOnce("taintward: OpenAI batch files are sent with one-way masks ([PII], [SECRET]), not placeholders: a batch answer cannot be restored");
  patch(files, "create", (fn) => (params, reqOptions) => {
    const body = reqOptions?.body ?? params;
    if (!isObject(body) || body.purpose !== "batch" || body.file == null) return fn(params, reqOptions);
    return (async () => {
      const { name, data, type } = await readUpload(body.file);
      const requests = parseBatchFile(data);
      warn();
      const lines = requests.map((r) => JSON.stringify({ ...r, body: masked(r.body, BATCH_FIELDS[r.url]!) }));
      const file = new File([lines.join("\n") + "\n"], name || "batch.jsonl", type ? { type } : undefined);
      const sent = { ...body, file };
      return body === params ? fn(sent, reqOptions) : fn(sent, { ...reqOptions, body: sent });
    })();
  });
}

/**
 * client.uploads sends a file in parts, each one as soon as it is made, so a
 * batch file cannot be masked as a whole first. A batch file is at most
 * 200 MB and files.create takes up to 512 MB: a batch upload is refused with
 * a pointer there (it masks the file).
 */
function patchUploads(uploads: any): void {
  patch(uploads, "create", (fn) => (params, reqOptions) => {
    if ((reqOptions?.body ?? params)?.purpose !== "batch") return fn(params, reqOptions);
    return Promise.reject(
      new BatchFileError(
        'taintward: a batch file uploaded in parts with client.uploads cannot be masked; upload it with client.files.create({ file, purpose: "batch" }), which masks it. Nothing was sent',
      ),
    );
  });
}

function patch(resource: any, name: string, wrap: (fn: AnyFn) => AnyFn): boolean {
  const fn = resource?.[name];
  if (typeof fn !== "function") return false;
  if (!fn[MARK]) resource[name] = Object.assign(wrap(fn.bind(resource)), { [MARK]: true });
  return true;
}

/** Patch an `OpenAI` client object in place and return it. */
export function protectOpenAI<T>(client: T, options: ProtectClientOptions = {}): T {
  const c = client as any;
  const create = (resource: any, format: Format, name = "create", ids = 0) =>
    patch(resource, name, (fn) => wrapCreate(format, fn, options, ids));
  const oneWay = (resource: any, format: Format, name: string, fields?: readonly string[]) =>
    patch(resource, name, (fn) => wrapOneWay(format, fn, options, fields));
  const lookUp = (resource: any, name: string, idOf?: (args: any[]) => unknown) =>
    patch(resource, name, (fn) => wrapLookUp(fn, options, idOf));

  const covered = [
    create(c?.chat?.completions, "openai.chat"),
    create(c?.responses, "openai.responses"),
    create(c?.completions, "openai.completions"),
    patch(c?.embeddings, "create", (fn) => wrapMasked(fn, INPUT_FIELDS, maskEmbeddings)),
  ];
  if (!covered.includes(true)) throw new TypeError("protectOpenAI: client has no chat.completions.create or responses.create");
  // The beta namespace has its own copies of the same endpoints.
  create(c.beta?.chat?.completions, "openai.chat");
  create(c.beta?.responses, "openai.responses");
  for (const responses of [c.responses, c.beta?.responses]) {
    create(responses, "openai.responses", "compact");
    oneWay(responses?.inputTokens, "openai.responses", "count");
    lookUp(responses, "retrieve");
    lookUp(responses, "cancel");
    lookUp(responses?.inputItems, "list");
  }
  const { conversations } = c;
  create(conversations, "openai.conversations");
  create(conversations, "openai.conversations", "update", 1);
  lookUp(conversations, "retrieve");
  create(conversations?.items, "openai.conversations", "create", 1);
  lookUp(conversations?.items, "list");
  for (const name of ["retrieve", "delete"]) lookUp(conversations?.items, name, (args) => args[1]?.conversation_id);
  oneWay(c.moderations, "openai.completions", "create", INPUT_FIELDS);
  oneWay(c.decisions, "openai.completions", "create", DECISION_FIELDS);
  patch(c.batches, "create", (fn) => wrapMasked(fn, BESIDE)); // the requests are in a file
  patch(c.chat?.completions, "update", (fn) => (id, ...rest) => wrapMasked(fn.bind(undefined, id), BESIDE)(...rest));
  patchBatchFiles(c.files);
  patchUploads(c.uploads);
  patch(c, "withOptions", (fn) => (...args) => protectOpenAI(fn(...args), options));
  return client;
}

/** Patch an `Anthropic` client object in place and return it. */
export function protectAnthropic<T>(client: T, options: ProtectClientOptions = {}): T {
  const c = client as any;
  if (typeof c?.messages?.create !== "function") throw new TypeError("protectAnthropic: client has no messages.create");
  // The beta namespace is a second set of the same endpoints.
  for (const [messages, what] of [[c.messages, "messages.batches"], [c.beta?.messages, "beta.messages.batches"]]) {
    patch(messages, "create", (fn) => restoreResponse(wrapCreate("anthropic", fn, options), c));
    patch(messages, "countTokens", (fn) => wrapOneWay("anthropic", fn, options));
    patchBatches(messages, what);
  }
  patch(c, "withOptions", (fn) => (...args) => protectAnthropic(fn(...args), options));
  return client;
}
