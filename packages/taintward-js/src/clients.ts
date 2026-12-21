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
// * OpenAI: chat.completions.create, responses.create (and so their parse()
//   and stream() helpers, which call create), the same on beta.responses,
//   the older completions.create (also streamed), embeddings.create, and
//   moderations.create, decisions.create, responses.compact and
//   responses.inputTokens.count (their answer is a label or a number, so
//   only the request is redacted).
// * Anthropic: messages.create (and so parse()), messages.stream() and
//   messages.countTokens, and the same on client.beta.messages.
// * client.withOptions(...): the client it returns is protected too.
//
// Besides the conversation, these request fields are redacted: prediction,
// the variables of a stored prompt, metadata, and the end user identifiers
// user and safety_identifier (an identifier that is an email address is
// personal data too; an opaque id is left as it is). Anthropic batch
// requests are sent with one-way masks, not placeholders: their answers
// come back in another call and could not be restored. The first one logs
// a warning. OpenAI batches are built from an uploaded file: not covered.
//
// The request's content fields are redacted (messages, system, input,
// instructions; protocol fields such as role, type, ids and tool names are
// left alone), and one system line asks the model to copy the placeholders.
// The answer is restored: message text, tool call arguments (JSON-escaped),
// Anthropic tool_use input, and the text of a JSON answer (JSON-escaped). A
// stream hands out restored copies of its chunks; a placeholder split across
// two chunks is restored whole (the start is held back for a moment).
// Embedding input is masked ([PII]), not given placeholders: see
// docs/integrations.md, "Embeddings and RAG ingestion".
//
// The calls still return the SDK's own promise type (APIPromise), so
// .withResponse() and .asResponse() keep working; .asResponse() gives the
// raw HTTP response, which is not restored.

import { PLACEHOLDER_SOURCE, PlaceholderMap, PlaceholderRestoreError, StreamRestorer, instructionFor, mergeReports, type RestoreReport } from "./placeholders.js";
import { redactPayload, redactString } from "./redact.js";

export interface ProtectClientOptions {
  /** Send <PERSON_1> style placeholders (default). `false` sends [PII] / [SECRET] masks. */
  placeholders?: boolean;
  /** Add one system line asking the model to copy placeholders exactly (default true). */
  instruction?: boolean;
  /** Throw PlaceholderRestoreError when the answer has placeholders that cannot be restored. */
  strict?: boolean;
  /** Also restore placeholders inside link and image addresses (default false, gap G1). */
  restoreInUrls?: boolean;
  /** Called after each answer with the placeholder forms that were repaired, lost, unknown or blocked. */
  onReport?: (report: RestoreReport) => void;
}

const MARK = Symbol.for("taintward.protected");
const MAP_OPTION = "__taintwardMap";
const EXACT_G = new RegExp(PLACEHOLDER_SOURCE, "g");

// Protocol keys. Their value is protocol data when it is a plain value
// ("role": "user", "id": "call_1", "data": "<base64>"), never user content.
const LEAF = new Set([
  "role", "type", "id", "call_id", "tool_call_id", "tool_use_id", "name", "model", "signature",
  "media_type", "data", "file_id", "status", "index", "finish_reason", "stop_reason", "mime_type",
  "detail", "format",
]);
// Protocol keys whose whole value is kept, also when it is an object or an array.
const OPAQUE = new Set(["cache_control", "image_url", "input_audio", "file_data", "response_format", "tool_choice"]);
// Keys that hold free data when their value is an object: the arguments of an
// earlier tool call and structured tool results. Inside them every key is the
// application's own ("name", "id", "data" are fields of a customer record
// there, not protocol), so nothing in them is skipped.
const FREE = new Set([
  "input", "args", "arguments", "response", "output", "result", "parsed", "content", "artifact",
  "structured_content", "structuredContent",
  // request fields that are the application's own data
  "variables", "metadata",
]);
// Every key that is kept as it is (not redacted as data).
const STRUCTURAL = new Set([...LEAF, ...OPAQUE, "source"]);
// The values of "role" and "type" that mark a protocol part or message
// (OpenAI chat and responses, Anthropic, LangChain, the AI SDK). In a list
// under a free key, an object whose role or type is anything else is the
// application's own record ({ role: "manager", name, id }), and all of it is
// redacted. A part type missing here is therefore redacted in full too: only
// values that look like personal data change in it. Same lists as the
// Python SDK (taintward/sdk/integrations/_payload.py).
const PART_ROLES = new Set([
  "ai", "assistant", "chat", "developer", "function", "human", "model", "system", "tool", "user",
]);
const PART_TYPES = new Set([
  "AIMessageChunk", "HumanMessageChunk", "ai", "apply_patch_call", "apply_patch_call_output", "audio",
  "bash_code_execution_tool_result", "chat", "citation", "code_execution_tool_result",
  "code_interpreter_call", "compaction", "computer_call", "computer_call_output", "container_upload",
  "custom_tool_call", "custom_tool_call_output", "document", "file", "file_search_call", "function",
  "function_call", "function_call_output", "human", "image", "image_generation_call", "image_url",
  "input_audio", "input_file", "input_image", "input_text", "invalid_tool_call", "item_reference",
  "local_shell_call", "local_shell_call_output", "mcp_approval_request", "mcp_approval_response", "mcp_call",
  "mcp_list_tools", "mcp_tool_result", "mcp_tool_use", "message", "non_standard", "output_text", "reasoning",
  "reasoning_text", "redacted-reasoning", "redacted_thinking", "refusal", "search_result", "server_tool_call",
  "server_tool_result", "server_tool_use", "shell_call", "shell_call_output", "source", "summary_text",
  "system", "text", "text-plain", "text_editor_code_execution_tool_result", "thinking", "tool",
  "tool-approval-request", "tool-approval-response", "tool-call", "tool-result", "tool_call",
  "tool_call_chunk", "tool_reference", "tool_result", "tool_search_tool_result", "tool_use",
  "web_fetch_tool_result", "web_search_call", "web_search_tool_result",
]);

type Kind = "openai.chat" | "openai.responses" | "openai.completions" | "anthropic";
type AnyFn = (...args: any[]) => any;

function defaultReport(r: RestoreReport): void {
  if (r.lost.length || r.unknown.length) {
    console.warn(
      `taintward: model answer has placeholders that could not be restored (lost: ${r.lost.slice(0, 5).join(", ")}; unknown: ${r.unknown.slice(0, 5).join(", ")})`,
    );
  }
  if (r.blocked.length) {
    console.warn(`taintward: placeholders inside link addresses were not restored: ${r.blocked.slice(0, 5).join(", ")}`);
  }
}

function isObject(v: unknown): v is Record<string, unknown> {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

/** An Anthropic image or document `source`: url, file_id and base64 data are kept, text is content. */
function redactSource(value: unknown, map: PlaceholderMap | undefined, depth: number): unknown {
  if (!isObject(value)) return redactStructure(value, map, "source", depth);
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(value)) {
    out[k] =
      k === "data" && value.type === "text"
        ? redactPayload(v, "llm", { placeholders: map })
        : k === "content"
          ? redactStructure(v, map, k, depth + 1)
          : v;
  }
  return out;
}

/** The value of one key of a protocol object. */
function redactItem(k: string, v: unknown, map: PlaceholderMap | undefined, depth: number): unknown {
  if (OPAQUE.has(k)) return v;
  if (k === "source") return redactSource(v, map, depth + 1);
  const container = v !== null && typeof v === "object";
  // A protocol value is a string or a number. An object or an array under
  // one of these names is the application's data.
  if (LEAF.has(k)) return container ? redactPayload(v, "llm", { placeholders: map }) : v;
  if (FREE.has(k) && isObject(v)) return redactPayload(v, "llm", { placeholders: map });
  if (FREE.has(k) && Array.isArray(v)) {
    // A list here is either protocol parts ([{ type: "text", ... }],
    // [{ role: "user", ... }]) or the application's own records (a tool
    // result given as a list of rows). A record has neither marker, and in
    // it "name" and "id" are data.
    return v.map((x) => (isRecord(x) ? redactPayload(x, "llm", { placeholders: map }) : redactStructure(x, map, k, depth + 1)));
  }
  return redactStructure(v, map, k, depth + 1);
}

/** An object that is not a protocol part: its `type` is not a part type and its `role` is not a message role. */
function isRecord(x: unknown): boolean {
  if (!isObject(x)) return false;
  return !((typeof x.type === "string" && PART_TYPES.has(x.type)) || (typeof x.role === "string" && PART_ROLES.has(x.role)));
}

/**
 * Redact content, leave protocol fields alone. Protocol fields are skipped
 * only where the protocol puts them: a plain value under a protocol key and
 * the few whole values in OPAQUE. The arguments of an earlier tool call and
 * structured tool results are redacted in full.
 */
function redactStructure(value: unknown, map: PlaceholderMap | undefined, key = "", depth = 0): unknown {
  if (depth > 64) return value;
  if (depth === 0) map?.reserve(value); // before any value gets a name
  if (typeof value === "string") return redactString(value, "llm", { placeholders: map, key });
  if (Array.isArray(value)) return value.map((v) => redactStructure(v, map, key, depth + 1));
  if (isObject(value)) {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value)) {
      out[STRUCTURAL.has(k) ? k : redactString(k, "llm", { placeholders: map })] = redactItem(k, v, map, depth);
    }
    return out;
  }
  return value;
}

function placeholdersIn(value: unknown): string[] {
  const seen = new Set<string>();
  for (const m of JSON.stringify(value).matchAll(EXACT_G)) seen.add(`<${m[1]!.toUpperCase()}_${parseInt(m[2]!, 10)}>`);
  return [...seen];
}

// Everything in a request that can hold the user's data. The identifiers at
// the end go to the provider too.
const FIELDS: Record<Kind, readonly string[]> = {
  "openai.chat": ["messages", "prediction", "metadata", "user", "safety_identifier"],
  "openai.responses": ["input", "instructions", "prompt", "metadata", "user", "safety_identifier"],
  "openai.completions": ["prompt", "suffix", "user"],
  anthropic: ["messages", "system", "metadata"],
};
// Calls whose answer holds none of the sent text: the request is redacted,
// the answer is returned as it is.
const MODERATION_FIELDS = ["input"] as const;
const DECISION_FIELDS = ["input", "questions", "safety_identifier"] as const;
// Fields that are the application's own data as a whole: no key in them is
// a protocol key ({ name, id } is a customer record).
const DATA_FIELDS = new Set(["metadata"]);

function withLine(kind: Kind, body: Record<string, any>, line: string): Record<string, any> {
  if (kind === "openai.chat") {
    const msgs = [...(body.messages ?? [])];
    const first = msgs[0];
    if (isObject(first) && (first.role === "system" || first.role === "developer") && typeof first.content === "string") {
      msgs[0] = { ...first, content: `${first.content}\n\n${line}` };
    } else {
      msgs.unshift({ role: "system", content: line });
    }
    return { ...body, messages: msgs };
  }
  if (kind === "openai.responses") {
    return { ...body, instructions: body.instructions ? `${body.instructions}\n\n${line}` : line };
  }
  // A completion continues the prompt as it is: no line is added.
  if (kind === "openai.completions") return body;
  const prev = body.system;
  const system =
    typeof prev === "string" && prev ? `${prev}\n\n${line}` : Array.isArray(prev) ? [...prev, { type: "text", text: line }] : line;
  return { ...body, system };
}

/** Does the request ask for a JSON answer? Its text is then restored JSON-escaped. */
function jsonAnswer(kind: Kind, body: Record<string, any>): boolean {
  const isJson = (f: any) => isObject(f) && (f.type === "json_schema" || f.type === "json_object");
  if (kind === "openai.chat") return isJson(body.response_format);
  if (kind === "openai.responses") return isJson(body.text?.format);
  if (kind === "openai.completions") return false;
  return isJson(body.output_config?.format) || body.output_format !== undefined;
}

interface Call {
  kind: Kind;
  map: PlaceholderMap | undefined;
  json: boolean;
  options: ProtectClientOptions;
}

function redactRequest(
  kind: Kind,
  body: Record<string, any>,
  call: Call,
  fields: readonly string[] = FIELDS[kind],
): Record<string, any> {
  let sent: Record<string, any> = { ...body };
  for (const f of fields) {
    if (!(f in body)) continue;
    sent[f] =
      DATA_FIELDS.has(f) && isObject(body[f])
        ? redactPayload(body[f], "llm", { placeholders: call.map })
        : redactStructure(body[f], call.map);
  }
  if (call.map && call.map.size > 0 && call.options.instruction !== false) {
    const names = placeholdersIn(fields.map((f) => sent[f]));
    if (names.length) sent = withLine(kind, sent, instructionFor(names));
  }
  return sent;
}

/**
 * Restored copy of a value; `arguments` / `partial_json` and JSON answers are
 * JSON-escaped. `free`: inside tool arguments or a structured result, where
 * no key is a protocol key.
 */
function restoreDeep(v: unknown, call: Call, key = "", depth = 0, free = false): unknown {
  const map = call.map!;
  if (depth > 64) return v;
  if (typeof v === "string") {
    const json = key === "arguments" || key === "partial_json" || (call.json && (key === "content" || key === "text" || key === "output_text"));
    return json ? map.restoreJsonFragment(v) : map.restoreText(v);
  }
  // A record in a list under a data key is the application's data, as in redactItem.
  if (Array.isArray(v)) return v.map((x) => restoreDeep(x, call, key, depth + 1, free || (FREE.has(key) && isRecord(x))));
  if (isObject(v)) {
    const out: Record<string, unknown> = Object.create(Object.getPrototypeOf(v));
    for (const [k, x] of Object.entries(v)) {
      const container = x !== null && typeof x === "object";
      if (free) out[k] = restoreDeep(x, call, k, depth + 1, true);
      // Only a plain protocol value is skipped: an object under "input" or
      // "data" holds placeholders the caller needs back.
      else if (OPAQUE.has(k) || (LEAF.has(k) && !container)) out[k] = x;
      else out[k] = restoreDeep(x, call, k, depth + 1, (LEAF.has(k) && container) || (FREE.has(k) && isObject(x)));
    }
    return out;
  }
  return v;
}

function finishReport(call: Call, texts: string[]): void {
  if (!call.map || call.map.size === 0) return;
  const report = mergeReports(texts.map((t) => call.map!.diagnose(t)));
  if (call.options.strict && (report.lost.length || report.unknown.length)) {
    throw new PlaceholderRestoreError(report.lost, report.unknown);
  }
  (call.options.onReport ?? defaultReport)(report);
}

function answerView(kind: Kind, data: Record<string, any>): unknown {
  if (kind === "openai.chat") return data.choices?.map((c: any) => c.message);
  if (kind === "openai.responses") return data.output;
  return data.content;
}

function restoreAnswer(call: Call, data: unknown): unknown {
  if (!call.map || call.map.size === 0 || !isObject(data)) return data;
  finishReport(call, [JSON.stringify(answerView(call.kind, data) ?? data)]);
  return restoreDeep(data, call);
}

// --- streams -----------------------------------------------------------------

/** Restorers keyed by the text they restore (a choice's content, one tool call's arguments, ...). */
class Pieces {
  private readonly restorers = new Map<string, StreamRestorer>();
  readonly raw = new Map<string, string>();
  constructor(private readonly map: PlaceholderMap) {}

  push(key: string, text: string, mode: "text" | "json"): string {
    let r = this.restorers.get(key);
    if (!r) {
      r = new StreamRestorer(this.map, mode);
      this.restorers.set(key, r);
    }
    this.raw.set(key, (this.raw.get(key) ?? "") + text);
    return r.push(text);
  }

  flush(key: string): string {
    const r = this.restorers.get(key);
    return r ? r.flush() : "";
  }

  keys(): string[] {
    return [...this.restorers.keys()];
  }
}

interface Handler {
  item(chunk: any): any[];
  end(): any[];
  /** Every streamed text as the model wrote it, for the placeholder check. */
  texts(): string[];
}

const clone = <T>(v: T): T => structuredClone(v);

/** OpenAI chat completion chunks. Held text goes into the choice's finish_reason chunk. */
function chatHandler(call: Call): Handler {
  const p = new Pieces(call.map!);
  let last: any = null;
  const textMode = call.json ? "json" : "text";
  const flushChoice = (out: any, idx: number) => {
    const choice = out.choices.find((c: any) => c.index === idx);
    for (const field of ["content", "refusal"]) {
      const rest = p.flush(`${idx}:${field}`);
      if (rest) choice.delta[field] = (choice.delta[field] ?? "") + rest;
    }
    for (const key of p.keys().filter((k) => k.startsWith(`${idx}:tool:`))) {
      const rest = p.flush(key);
      if (!rest) continue;
      const tIdx = Number(key.split(":")[2]);
      choice.delta.tool_calls ??= [];
      let tc = choice.delta.tool_calls.find((t: any) => t.index === tIdx);
      if (!tc) choice.delta.tool_calls.push((tc = { index: tIdx, function: {} }));
      tc.function ??= {};
      tc.function.arguments = (tc.function.arguments ?? "") + rest;
    }
  };
  return {
    item(chunk) {
      const out = clone(chunk);
      for (const c of out.choices ?? []) {
        const d = c.delta ?? {};
        for (const field of ["content", "refusal"]) {
          if (typeof d[field] === "string" && d[field]) d[field] = p.push(`${c.index}:${field}`, d[field], textMode);
        }
        for (const tc of d.tool_calls ?? []) {
          const a = tc.function?.arguments;
          if (typeof a === "string" && a) tc.function.arguments = p.push(`${c.index}:tool:${tc.index}`, a, "json");
        }
        if (c.finish_reason) flushChoice(out, c.index);
      }
      if ((out.choices ?? []).length) last = out;
      return [out];
    },
    end() {
      if (!last) return [];
      const extra = clone(last);
      for (const c of extra.choices) {
        c.delta = {};
        c.finish_reason = c.finish_reason ?? null;
        flushChoice(extra, c.index);
      }
      const any = extra.choices.some((c: any) => Object.keys(c.delta).length > 0);
      return any ? [extra] : [];
    },
    texts: () => [...p.raw.values()],
  };
}

/** OpenAI legacy completion chunks. Held text goes into the choice's finish_reason chunk. */
function completionsHandler(call: Call): Handler {
  const p = new Pieces(call.map!);
  let last: any = null;
  return {
    item(chunk) {
      const out = clone(chunk);
      for (const c of out.choices ?? []) {
        if (typeof c.text === "string" && c.text) c.text = p.push(String(c.index), c.text, "text");
        if (c.finish_reason) c.text = (c.text ?? "") + p.flush(String(c.index));
      }
      if ((out.choices ?? []).length) last = out;
      return [out];
    },
    end() {
      if (!last) return [];
      const extra = clone(last);
      extra.choices = extra.choices
        .map((c: any) => ({ ...c, text: p.flush(String(c.index)), finish_reason: null }))
        .filter((c: any) => c.text);
      return extra.choices.length ? [extra] : [];
    },
    texts: () => [...p.raw.values()],
  };
}

/** Anthropic message stream events. Held text goes out as one extra delta before content_block_stop. */
function anthropicHandler(call: Call): Handler {
  const p = new Pieces(call.map!);
  const lastDelta = new Map<string, any>();
  const fields: Record<string, [string, "text" | "json"]> = {
    text_delta: ["text", call.json ? "json" : "text"],
    input_json_delta: ["partial_json", "json"],
    thinking_delta: ["thinking", "text"],
  };
  const extras = (index: number) => {
    const out: any[] = [];
    for (const field of ["text", "partial_json", "thinking"]) {
      const key = `${index}:${field}`;
      const rest = p.flush(key);
      const ev = lastDelta.get(key);
      if (rest && ev) {
        const extra = clone(ev);
        extra.delta[field] = rest;
        out.push(extra);
      }
    }
    return out;
  };
  return {
    item(ev) {
      if (ev?.type === "content_block_delta") {
        const spec = fields[ev.delta?.type];
        const value = spec ? ev.delta[spec[0]] : undefined;
        if (spec && typeof value === "string" && value) {
          const out = clone(ev);
          const key = `${ev.index}:${spec[0]}`;
          out.delta[spec[0]] = p.push(key, value, spec[1]);
          lastDelta.set(key, out);
          return [out];
        }
      }
      if (ev?.type === "content_block_stop") return [...extras(ev.index), ev];
      if (ev?.type === "content_block_start" || ev?.type === "message_start") return [restoreDeep(ev, call)];
      return [ev];
    },
    end() {
      const idx = new Set(p.keys().map((k) => Number(k.split(":")[0])));
      return [...idx].flatMap((i) => extras(i));
    },
    texts: () => [...p.raw.values()],
  };
}

/** OpenAI Responses API events. Held text goes out as one extra delta before the matching .done event. */
function responsesHandler(call: Call): Handler {
  const p = new Pieces(call.map!);
  const lastDelta = new Map<string, any>();
  const keyOf = (ev: any, prefix: string) =>
    [prefix, ev.item_id, ev.output_index, ev.content_index, ev.summary_index].join(":");
  return {
    item(ev) {
      const t: string = ev?.type ?? "";
      if (t.endsWith(".delta") && typeof ev.delta === "string" && t !== "response.audio.delta") {
        const prefix = t.slice(0, -".delta".length);
        const json = prefix.includes("arguments") || (call.json && prefix === "response.output_text");
        const out = clone(ev);
        const key = keyOf(ev, prefix);
        out.delta = p.push(key, ev.delta, json ? "json" : "text");
        lastDelta.set(key, out);
        return [out];
      }
      const out: any[] = [];
      if (t.endsWith(".done")) {
        const key = keyOf(ev, t.slice(0, -".done".length));
        const rest = p.flush(key);
        const lastEv = lastDelta.get(key);
        if (rest && lastEv) out.push({ ...clone(lastEv), delta: rest });
      }
      const done = t.endsWith(".done") || t === "response.completed" || t === "response.incomplete" || t === "response.failed";
      out.push(done ? restoreDeep(ev, call) : ev);
      return out;
    },
    end() {
      return [];
    },
    texts: () => [...p.raw.values()],
  };
}

function handlerFor(call: Call): Handler {
  if (call.kind === "openai.chat") return chatHandler(call);
  if (call.kind === "openai.responses") return responsesHandler(call);
  if (call.kind === "openai.completions") return completionsHandler(call);
  return anthropicHandler(call);
}

function isStream(v: unknown): v is AsyncIterable<unknown> & { controller: AbortController } {
  return isObject(v) && typeof (v as any)[Symbol.asyncIterator] === "function" && "controller" in v;
}

/** The SDK's own Stream class, handing out restored copies. */
function restoreStream(call: Call, stream: any): any {
  const handler = handlerFor(call);
  async function* restored(): AsyncGenerator<unknown> {
    for await (const chunk of stream) for (const out of handler.item(chunk)) yield out;
    for (const out of handler.end()) yield out;
    finishReport(call, handler.texts());
  }
  const Ctor = stream.constructor;
  return new Ctor(() => restored()[Symbol.asyncIterator](), stream.controller);
}

// --- patching ------------------------------------------------------------------

function wrapCreate(kind: Kind, original: AnyFn, options: ProtectClientOptions): AnyFn {
  const wrapped = function (this: unknown, body: any, reqOptions?: any) {
    if (!isObject(body)) return original.call(this, body, reqOptions);
    const given = isObject(reqOptions) ? (reqOptions[MAP_OPTION] as PlaceholderMap | undefined) : undefined;
    const map =
      given ?? (options.placeholders === false ? undefined : new PlaceholderMap({ restoreInUrls: options.restoreInUrls }));
    const call: Call = { kind, map, json: jsonAnswer(kind, body), options };
    let sendOptions = reqOptions;
    if (given) {
      const { [MAP_OPTION]: _drop, ...rest } = reqOptions;
      sendOptions = rest;
    }
    const sent = given ? body : redactRequest(kind, body, call);
    const promise = original.call(this, sent, sendOptions);
    const transform = (data: unknown) => {
      if (!call.map || call.map.size === 0) return data;
      return isStream(data) ? restoreStream(call, data) : restoreAnswer(call, data);
    };
    return typeof promise?._thenUnwrap === "function" ? promise._thenUnwrap(transform) : Promise.resolve(promise).then(transform);
  };
  (wrapped as any)[MARK] = true;
  return wrapped;
}

function wrapEmbeddings(original: AnyFn): AnyFn {
  const wrapped = function (this: unknown, body: any, reqOptions?: any) {
    if (!isObject(body)) return original.call(this, body, reqOptions);
    const input = body.input;
    const text = typeof input === "string" || (Array.isArray(input) && input.every((x) => typeof x === "string"));
    return original.call(this, text ? { ...body, input: redactPayload(input, "rag") } : body, reqOptions);
  };
  (wrapped as any)[MARK] = true;
  return wrapped;
}

/** Anthropic messages.stream(): redact here, so the SDK's own tracing gets the redacted request too. */
function wrapMessageStream(original: AnyFn, options: ProtectClientOptions): AnyFn {
  const wrapped = function (this: unknown, body: any, reqOptions?: any) {
    if (!isObject(body) || options.placeholders === false) return original.call(this, body, reqOptions);
    const map = new PlaceholderMap({ restoreInUrls: options.restoreInUrls });
    const sent = redactRequest("anthropic", body, { kind: "anthropic", map, json: false, options });
    return original.call(this, sent, { ...(reqOptions ?? {}), [MAP_OPTION]: map });
  };
  (wrapped as any)[MARK] = true;
  return wrapped;
}

/**
 * Calls whose answer holds none of the sent text (token counting,
 * moderation, compaction) still send it to the provider: redact it, with no
 * placeholder line. The answer is returned as it is.
 */
function wrapCountTokens(
  original: AnyFn,
  options: ProtectClientOptions,
  kind: Kind = "anthropic",
  fields: readonly string[] = FIELDS[kind],
): AnyFn {
  const wrapped = function (this: unknown, body: any, reqOptions?: any) {
    if (!isObject(body)) return original.call(this, body, reqOptions);
    const map = options.placeholders === false ? undefined : new PlaceholderMap({ restoreInUrls: options.restoreInUrls });
    const call: Call = { kind, map, json: false, options: { ...options, instruction: false } };
    return original.call(this, redactRequest(kind, body, call, fields), reqOptions);
  };
  (wrapped as any)[MARK] = true;
  return wrapped;
}

/**
 * A batch answer comes back later, in another call, so it could not be
 * restored. The requests are sent with one-way masks instead of
 * placeholders, and the first call says so.
 */
function patchBatches(resource: any, what: string, options: ProtectClientOptions): void {
  let warned = false;
  patch(resource?.batches, "create", (fn) => {
    const wrapped = function (this: unknown, body: any, reqOptions?: any) {
      if (!isObject(body) || !Array.isArray(body.requests)) return fn.call(this, body, reqOptions);
      if (!warned) {
        warned = true;
        console.warn(`taintward: ${what} requests are sent with one-way masks ([PII], [SECRET]), not placeholders: a batch answer cannot be restored`);
      }
      const call: Call = { kind: "anthropic", map: undefined, json: false, options: { ...options, instruction: false } };
      const requests = body.requests.map((r: any) =>
        isObject(r) && isObject(r.params) ? { ...r, params: redactRequest("anthropic", r.params, call) } : r,
      );
      return fn.call(this, { ...body, requests }, reqOptions);
    };
    (wrapped as any)[MARK] = true;
    return wrapped;
  });
}

// An OpenAI batch is a JSONL file uploaded with files.create({ purpose: "batch" }):
// one request per line, { custom_id, method, url, body }. The url says which
// fields of the body are content.
const BATCH_FIELDS: Record<string, readonly string[]> = {
  "/v1/chat/completions": FIELDS["openai.chat"],
  "/v1/responses": FIELDS["openai.responses"],
  "/v1/embeddings": ["input", "user"],
  "/v1/completions": ["prompt", "suffix", "user"],
  "/v1/moderations": ["input"],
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

/** One-way masks on the content fields of a request body (no placeholder map). */
function maskFields(body: Record<string, any>, fields: readonly string[]): Record<string, any> {
  const out = { ...body };
  for (const f of fields) {
    if (!(f in body)) continue;
    out[f] = DATA_FIELDS.has(f) && isObject(body[f]) ? redactPayload(body[f], "llm", {}) : redactStructure(body[f], undefined);
  }
  return out;
}

/**
 * Mask the requests of an OpenAI batch file before it is uploaded. Files for
 * other purposes are passed through. A file it cannot read is not sent.
 */
function patchBatchFiles(files: any): void {
  let warned = false;
  patch(files, "create", (fn) => {
    const wrapped = function (this: unknown, body: any, reqOptions?: any) {
      if (!isObject(body) || body.purpose !== "batch" || body.file == null) return fn.call(this, body, reqOptions);
      return (async () => {
        const { name, data, type } = await readUpload(body.file);
        const requests = parseBatchFile(data);
        if (!warned) {
          warned = true;
          console.warn("taintward: OpenAI batch files are sent with one-way masks ([PII], [SECRET]), not placeholders: a batch answer cannot be restored");
        }
        const lines = requests.map((r) => JSON.stringify({ ...r, body: maskFields(r.body, BATCH_FIELDS[r.url]!) }));
        const file = new File([lines.join("\n") + "\n"], name || "batch.jsonl", type ? { type } : undefined);
        return fn.call(this, { ...body, file }, reqOptions);
      })();
    };
    (wrapped as any)[MARK] = true;
    return wrapped;
  });
}

/**
 * client.uploads sends a file in parts, each one as soon as it is made, so a
 * batch file cannot be masked as a whole first. A batch file is at most
 * 200 MB and files.create takes up to 512 MB: a batch upload is refused with
 * a pointer there (it masks the file).
 */
function patchUploads(uploads: any): void {
  patch(uploads, "create", (fn) => {
    const wrapped = function (this: unknown, body: any, reqOptions?: any) {
      if (isObject(body) && body.purpose === "batch") {
        return Promise.reject(
          new BatchFileError(
            'taintward: a batch file uploaded in parts with client.uploads cannot be masked; upload it with client.files.create({ file, purpose: "batch" }), which masks it. Nothing was sent',
          ),
        );
      }
      return fn.call(this, body, reqOptions);
    };
    (wrapped as any)[MARK] = true;
    return wrapped;
  });
}

/** client.withOptions(...) builds a new client object: protect that one too. */
function patchCopies(client: any, protect: (c: any, o: ProtectClientOptions) => any, options: ProtectClientOptions): void {
  patch(client, "withOptions", (fn) => {
    const wrapped = (...args: any[]) => protect(fn(...args), options);
    (wrapped as any)[MARK] = true;
    return wrapped;
  });
}

function patch(resource: any, name: string, wrap: (fn: AnyFn) => AnyFn): boolean {
  const fn = resource?.[name];
  if (typeof fn !== "function") return false;
  if (fn[MARK]) return true;
  resource[name] = wrap(fn.bind(resource));
  return true;
}

/** Patch an `OpenAI` client object in place and return it. */
export function protectOpenAI<T>(client: T, options: ProtectClientOptions = {}): T {
  const c = client as any;
  let ok = patch(c?.chat?.completions, "create", (fn) => wrapCreate("openai.chat", fn, options));
  ok = patch(c?.responses, "create", (fn) => wrapCreate("openai.responses", fn, options)) || ok;
  ok = patch(c?.embeddings, "create", wrapEmbeddings) || ok;
  ok = patch(c?.completions, "create", (fn) => wrapCreate("openai.completions", fn, options)) || ok;
  if (!ok) throw new TypeError("protectOpenAI: client has no chat.completions.create or responses.create");
  // The beta namespace has its own copies of the same endpoints.
  patch(c.beta?.chat?.completions, "create", (fn) => wrapCreate("openai.chat", fn, options));
  patch(c.beta?.responses, "create", (fn) => wrapCreate("openai.responses", fn, options));
  for (const responses of [c.responses, c.beta?.responses]) {
    patch(responses, "compact", (fn) => wrapCountTokens(fn, options, "openai.responses"));
    patch(responses?.inputTokens, "count", (fn) => wrapCountTokens(fn, options, "openai.responses"));
  }
  patch(c.moderations, "create", (fn) => wrapCountTokens(fn, options, "openai.responses", MODERATION_FIELDS));
  patch(c.decisions, "create", (fn) => wrapCountTokens(fn, options, "openai.responses", DECISION_FIELDS));
  patchBatchFiles(c.files);
  patchUploads(c.uploads);
  patchCopies(c, protectOpenAI, options);
  return client;
}

/** Patch an `Anthropic` client object in place and return it. */
export function protectAnthropic<T>(client: T, options: ProtectClientOptions = {}): T {
  const c = client as any;
  if (!patch(c?.messages, "create", (fn) => wrapCreate("anthropic", fn, options))) {
    throw new TypeError("protectAnthropic: client has no messages.create");
  }
  patch(c.messages, "stream", (fn) => wrapMessageStream(fn, options));
  patch(c.messages, "countTokens", (fn) => wrapCountTokens(fn, options));
  patchBatches(c.messages, "messages.batches", options);
  // The beta namespace is a second set of the same endpoints.
  const beta = c.beta?.messages;
  if (beta) {
    patch(beta, "create", (fn) => wrapCreate("anthropic", fn, options));
    patch(beta, "stream", (fn) => wrapMessageStream(fn, options));
    patch(beta, "countTokens", (fn) => wrapCountTokens(fn, options));
    patchBatches(beta, "beta.messages.batches", options);
  }
  patchCopies(c, protectAnthropic, options);
  return client;
}
