// A Messages API and a Responses API for the tests, behind a client's `fetch`.
//
// They apply the documented rules for signed thinking blocks, message threads,
// summaries and stored conversations. So when Taintward changes a text that was
// already sent, or gives a name twice, a test fails the way it would fail in
// production. The same checks as in the Python tests (test_thinking_history.py,
// test_stored_conversations.py and test_compaction.py).

import { createHash } from "node:crypto";
import Anthropic from "@anthropic-ai/sdk";
import OpenAI from "openai";
import { expect } from "vitest";
import { protectAnthropic, protectOpenAI, type ProtectClientOptions } from "../src/index.js";

export const BOB = "bob@example.com";
export const ALICE = "alice@example.com";
export const CAROL = "carol@example.com";
export const SSN = "234-12-1234";
export const MADE_UP = "234-12-1235"; // looks like private data, but the model wrote it
export const RAW = [BOB, ALICE, CAROL, SSN];
export const LINE = "Copy each placeholder exactly";

export type Block = Record<string, any>;
export type Message = { role: string; content: string | Block[] };

/** An answer of the AI SDK without the marks on its parts (src/marks.ts). Adds them to `marks`. */
export function shown(answer: any, marks: Block[] = []): any {
  if (Array.isArray(answer)) return answer.map((v) => shown(v, marks));
  if (answer === null || typeof answer !== "object" || ArrayBuffer.isView(answer) || answer instanceof URL) return answer;
  const { taintward, ...rest } = answer;
  if (taintward) marks.push(taintward);
  return Object.fromEntries(Object.entries(rest).map(([k, v]) => [k, shown(v, marks)]));
}
type Body = Record<string, any>;

const text = (v: unknown) => JSON.stringify(v) ?? "";

/** The blocks of a message. */
export function blocksOf(message: Message): Block[] {
  return Array.isArray(message.content) ? message.content : [{ type: "text", text: message.content }];
}

function sorted(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(sorted).join(",")}]`;
  if (value === null || typeof value !== "object") return text(value) || "null";
  const entries = Object.entries(value).sort(([a], [b]) => (a < b ? -1 : 1));
  return `{${entries.map(([k, v]) => `${text(k)}:${sorted(v)}`).join(",")}}`;
}

const hash = (value: unknown) => createHash("sha256").update(sorted(value)).digest("hex").slice(0, 20);

/** What the check compares: no cache marks, no caller, no empty fields (but all of a tool call's arguments). */
function compared(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(compared);
  if (value === null || typeof value !== "object") return value;
  return Object.fromEntries(
    Object.entries(value)
      .filter(([k, v]) => k !== "cache_control" && k !== "caller" && v !== null)
      .map(([k, v]) => [k, k === "input" ? v : compared(v)]),
  );
}

const noThinking = (blocks: Block[]) => (compared(blocks) as Block[]).filter((b) => b.type !== "thinking");

/** `before`: the blocks of the same message in front of the thinking. */
function signature(body: Body, messages: Message[], before: Block[], thinking: string): string {
  const turns: [string, Block[]][] = [];
  for (const m of messages) {
    // Neighbours with the same role are the same as one message.
    if (turns.at(-1)?.[0] !== m.role) turns.push([m.role, []]);
    turns.at(-1)![1].push(...noThinking(blocksOf(m)));
  }
  return `${hash([compared(body.system ?? null), compared(body.tools ?? null), turns, noThinking(before)])}.${hash(thinking)}`;
}

/**
 * What is wrong with the thinking blocks of a request. `conversations`: its
 * messages. More than one: the same with other messages at the start.
 */
function misfit(body: Body, conversations: Message[][]): string | undefined {
  const messages = conversations[0]!;
  for (const [i, m] of messages.entries()) {
    const blocks = blocksOf(m);
    for (const [j, b] of blocks.entries()) {
      if (b.type !== "thinking") continue;
      const want = conversations.map((c) => {
        const at = c.length - messages.length + i;
        return signature(body, c.slice(0, at), blocksOf(c[at]!).slice(0, j - blocks.length), b.thinking).split(".");
      });
      const [prefix, thinking] = String(b.signature).split(".");
      if (thinking !== want[0]![1]) return `messages.${i}.content.${j}: \`thinking\` blocks cannot be modified`;
      if (!want.some((w) => w[0] === prefix)) return `messages.${i}.content.${j}: bound to a different conversation`;
    }
  }
  return undefined;
}

const sse = (events: Block[]) =>
  new Response(events.map((e) => `event: ${e.type}\ndata: ${text(e)}\n\n`).join(""), {
    headers: { "content-type": "text/event-stream" },
  });

const pieces = (s: string) => s.match(/[^]{1,4}/g) ?? [];

function anthropicEvents(answer: Block): Block[] {
  const events: Block[] = [{ type: "message_start", message: { ...answer, content: [], stop_reason: null } }];
  answer.content.forEach((b: Block, index: number) => {
    const delta = (d: Block) => events.push({ type: "content_block_delta", index, delta: d });
    if (b.type === "compaction") {
      // One with a signature comes whole.
      const whole = "signature" in b;
      events.push({ type: "content_block_start", index, content_block: whole ? b : { ...b, content: null } });
      if (!whole) delta({ type: "compaction_delta", content: b.content });
    } else {
      const { citations = [], ...block } = b;
      const empty: Block = {
        thinking: { thinking: "", signature: "" }, text: { text: "" }, tool_use: { input: {} }, server_tool_use: { input: {} },
      }[b.type as "text"] ?? {};
      events.push({ type: "content_block_start", index, content_block: { ...block, ...empty } });
      if (b.type.endsWith("tool_use")) for (const p of pieces(text(b.input))) delta({ type: "input_json_delta", partial_json: p });
      else for (const p of pieces(b[b.type] ?? "")) delta({ type: `${b.type}_delta`, [b.type]: p });
      for (const citation of citations) delta({ type: "citations_delta", citation });
      if (b.type === "thinking") delta({ type: "signature_delta", signature: b.signature });
    }
    events.push({ type: "content_block_stop", index });
  });
  events.push({ type: "message_delta", delta: { stop_reason: answer.stop_reason, stop_sequence: null }, usage: { output_tokens: 1 } });
  events.push({ type: "message_stop" });
  return events;
}

/**
 * A Messages API with scripted answers. It checks thinking blocks, writes
 * summaries and keeps message threads.
 */
export class MessagesApi {
  /** Each request as it was sent. */
  readonly sent: Body[] = [];
  /** Each request as the model sees it, with all messages of its thread. */
  readonly bodies: Body[] = [];
  readonly counted: Body[] = [];
  readonly errors: string[] = [];
  readonly kept = new Map<string, Body>();
  answers: Block[][];
  /** An older model: it does not check what is in front of its thinking. */
  old = false;
  // A summary that was asked for, and the messages that it replaced: as they
  // were, and with the ones that an earlier summary had replaced.
  private readonly signed = new Map<string, { block: string; replaced: Message[][] }>();

  /** `lost`: the numbers of the requests that find their thread gone. */
  constructor(answers: Block[][], private readonly lost: number[] = []) {
    this.answers = [...answers];
  }

  readonly fetch = async (url: unknown, init?: { body?: unknown }): Promise<Response> => {
    const body: Body = JSON.parse(String(init?.body));
    if (String(url).includes("count_tokens")) {
      this.counted.push(body);
      return Response.json({ input_tokens: 1 });
    }
    const [status, answer] = this.answer(body);
    if (status === 200 && body.stream) return sse(anthropicEvents(answer));
    return Response.json(answer, { status });
  };

  private refuse(message: string, status = 400, details?: Block): [number, Block] {
    if (!details) this.errors.push(message);
    return [status, { type: "error", error: { type: status === 404 ? "not_found_error" : "invalid_request_error", message, details } }];
  }

  private answer(body: Body): [number, Block] {
    this.sent.push(body);
    const thread = body.thread;
    if (thread && body.compaction) {
      return this.refuse("not in a thread", 400, { error_code: "thread_unsupported_request", unsupported: ["compaction"] });
    }
    if (thread?.type === "continue") {
      if ("system" in body || "tools" in body) return this.refuse("`system` and `tools` are only for a request that creates a thread");
      const kept = this.kept.get(thread.previous_message_id);
      this.kept.delete(thread.previous_message_id);
      if (!kept || this.lost.includes(this.sent.length)) {
        return this.refuse("The thread was not found", 404, { error_code: "thread_not_found" });
      }
      body = { ...kept, ...body, messages: [...kept.messages, ...body.messages] };
    }
    const [status, answer] = this.next(body);
    if (status !== 200) return [status, answer];
    answer.id = `msg_${this.sent.length}`;
    // At a token threshold a thread ends with the summary, and does not store it.
    if (thread && !answer.content.some((b: Block) => b.type === "compaction")) {
      const { system, tools, messages } = body;
      this.kept.set(answer.id, {
        ...(system === undefined ? {} : { system }),
        ...(tools === undefined ? {} : { tools }),
        messages: [...messages, { role: "assistant", content: answer.content }],
      });
    }
    return [status, answer];
  }

  private next(body: Body): [number, Block] {
    this.bodies.push(body);
    let messages: Message[] = body.messages;
    let others: Message[][] = [];
    const places = messages.flatMap((m, i) => blocksOf(m).flatMap((b, j) => (b.type === "compaction" ? [[i, j] as const] : [])));
    if (places.length) {
      const [i, j] = places.at(-1)!;
      const blocks = blocksOf(messages[i]!);
      const block = Object.fromEntries(Object.entries(blocks[j]!).filter(([k, v]) => k !== "cache_control" && v !== null));
      if ("signature" in block) {
        if (text(places) !== "[[0,0]]") return this.refuse("compaction_block_misplaced");
        const was = this.signed.get(block.signature);
        if (sorted(block) !== was?.block) return this.refuse(`compaction_content_mismatch: ${sorted(block)} was ${was?.block}`);
        const rest = blocks.length > 1 ? [{ ...messages[0]!, content: blocks.slice(1) }] : [];
        others = was.replaced.map((replaced) => [...replaced, ...rest, ...messages.slice(1)]);
      } else {
        messages = [{ ...messages[i]!, content: blocks.slice(j) }, ...messages.slice(i + 1)];
      }
    }
    const wrong = this.old ? undefined : misfit(body, [messages, ...others]);
    if (wrong) return this.refuse(wrong);

    const blocks = this.answers.shift()!.map((b) => ({ ...b }));
    let start = 0;
    let before = messages;
    blocks.forEach((b: Block, j) => {
      if (b.type === "compaction") [before, start] = [[], j]; // it replaces everything before it
      if (b.type === "thinking") {
        b.signature = `${signature(body, before, blocks.slice(start, j), b.thinking)}.${this.bodies.length}-${j}`;
      }
    });
    const answer: Block = {
      id: "m", type: "message", role: "assistant", model: "claude-test", content: blocks,
      stop_reason: blocks.some((b: Block) => b.type === "tool_use") ? "tool_use" : "end_turn",
      stop_sequence: null, usage: { input_tokens: 1, output_tokens: 1 },
    };
    if (body.compaction) {
      const [block] = blocks as [Block];
      block.signature = `signature-${this.bodies.length}`;
      this.signed.set(block.signature, { block: sorted(block), replaced: [messages, ...others] });
      answer.stop_reason = "compaction";
    }
    return [200, answer];
  }

  /** Where the line for the model is in each request. */
  lines(): Array<Array<"system" | number>> {
    return this.bodies.map((b) => [
      ...(text(b.system).includes(LINE) ? ["system" as const] : []),
      ...b.messages.flatMap((m: Message, i: number) => (text(m).includes(LINE) ? [i] : [])),
    ]);
  }

  check(requests: number, raw: readonly string[] = RAW): void {
    expect(this.errors).toEqual([]);
    expect(this.bodies.length).toBe(requests);
    expect(this.answers).toEqual([]);
    for (const v of raw) expect(text([this.sent, this.counted])).not.toContain(v);
  }

  client(options: ProtectClientOptions = {}): Anthropic {
    return protectAnthropic(
      new Anthropic({ apiKey: "t", baseURL: "http://fake.local", fetch: this.fetch as any, maxRetries: 0 }),
      { onReport: () => {}, ...options },
    );
  }
}

export const T = (thinking = ""): Block => ({ type: "thinking", thinking });
export const X = (s: string): Block => ({ type: "text", text: s });
export const U = (id: string, input: Block): Block => ({ type: "tool_use", id, name: "lookup", input });
export const C = (content: string): Block => ({ type: "compaction", content });
export const user = (content: string): Message => ({ role: "user", content });
export const result = (id: string, content: string): Message => ({
  role: "user", content: [{ type: "tool_result", tool_use_id: id, content }],
});
export const TOOLS = [{ name: "lookup", description: "Look something up", input_schema: { type: "object" as const } }];

/** The user's first words, the answers of the model, and what the application sends after each. */
export const FLOWS: Record<string, { ask: string; answers: Block[][]; more: Message[] }> = {
  "the first value comes from a tool": {
    ask: "Look up customer 42.",
    answers: [[T(), U("t1", { id: 42 })], [T(), U("t2", { q: "<EMAIL_1>" })], [T(), X("It is <EMAIL_1>.")]],
    more: [result("t1", `{"email": "${BOB}"}`), result("t2", "found")],
  },
  "more values come later": {
    ask: `Write to ${BOB}.`,
    answers: [[T(), U("t1", { to: "<EMAIL_1>" })], [T(), X("Done.")], [T(), X("Yes, <SSN_1>.")]],
    more: [result("t1", "sent"), user(`Mine is SSN ${SSN}. Did you get it?`)],
  },
  "thinking without the angle brackets": {
    ask: `Write to ${BOB}.`,
    answers: [[T("The user gave EMAIL_1, [EMAIL_1] or `<email 1>`."), U("t1", { to: "<EMAIL_1>" })], [X("Done.")]],
    more: [result("t1", "sent")],
  },
  "thinking with a number of its own": {
    ask: "Hello",
    answers: [[T(`An SSN looks like 900-12-3456 or ${MADE_UP}.`), X("Hi")], [T(), X("Fine.")]],
    more: [user("How are you?")],
  },
  "text and a call in front of a thinking block": {
    ask: `Write to ${BOB}.`,
    answers: [
      [T(), X("I write to EMAIL_1."), T("ok"), U("t0", { to: "EMAIL_1" }), T("and EMAIL_1"), U("t1", { to: "<EMAIL_1>" })],
      [T(), X("Done.")],
    ],
    more: [{ role: "user", content: [...blocksOf(result("t0", "sent")), ...blocksOf(result("t1", "sent"))] }],
  },
  "a value is recognized later": { // by its key
    ask: "Look for 234121999.",
    answers: [[T(), U("t1", { id: 1 })], [T(), X("I see.")], [T(), X("Yes.")]],
    more: [result("t1", '{"ssn": "234121999"}'), user("Do you know 234121999 now?")],
  },
  "a call with an empty argument": {
    ask: `Write to ${BOB}.`,
    answers: [
      [T(), U("t0", { to: "<EMAIL_1>", cc: null, extra: { note: null } }), T("and"), U("t1", { cc: null })],
      [T(), X("Done.")],
      [X("Yes.")],
    ],
    more: [{ role: "user", content: [...blocksOf(result("t0", "sent")), ...blocksOf(result("t1", "sent"))] }, user("Thanks")],
  },
  "a search that the provider runs": {
    ask: `Who is ${BOB}?`,
    answers: [
      [
        T("I search for EMAIL_1"), { type: "server_tool_use", id: "s1", name: "web_search", input: { query: "<EMAIL_1> or EMAIL_1" } },
        {
          type: "web_search_tool_result", tool_use_id: "s1",
          content: [{ type: "web_search_result", url: "https://ok.example/", title: `[EMAIL_1], ${MADE_UP}`, encrypted_content: "sealed==", page_age: "May" }],
        },
        T(),
        {
          ...X("Bob is a cook."),
          citations: [{
            type: "web_search_result_location", url: "https://ok.example/", title: "<EMAIL_1>", encrypted_index: "sealed", cited_text: `EMAIL_1: ${MADE_UP}`,
          }],
        },
        T(),
      ],
      [T(), X("Yes, <EMAIL_1>.")], [X("Bye.")],
    ],
    more: [user("Sure?"), user("Thanks")],
  },
  "no personal data": { ask: "Hello", answers: [[T(), X("Hi")], [X("Fine.")]], more: [user("How are you?")] },
};

/** The content blocks of a streamed answer, put together from its events. */
export function readBlocks(events: Block[]): Block[] {
  const blocks: Block[] = [];
  for (const e of events) {
    if (e.type === "content_block_start") blocks[e.index] = { ...e.content_block };
    if (e.type === "content_block_delta") {
      const { type, citation, ...fields } = e.delta;
      const block = blocks[e.index]!;
      if (citation) block.citations = [...(block.citations ?? []), citation];
      for (const [k, v] of Object.entries(fields)) {
        block[k] = type === "signature_delta" || type === "compaction_delta" ? v : (block[k] ?? "") + v;
      }
    }
    if (e.type === "content_block_stop" && blocks[e.index]!.partial_json !== undefined) {
      const { partial_json, ...block } = blocks[e.index]!;
      blocks[e.index] = { ...block, input: JSON.parse(partial_json) };
    }
  }
  return blocks;
}

/**
 * A Responses API that keeps answers and conversations, and writes encrypted
 * summaries. An answer can be a function of what the model sees.
 */
export class ResponsesApi {
  readonly sent: Body[] = [];
  /** What the model gets with each request. */
  readonly seen: Array<{ instructions?: string; input: Block[] }> = [];
  /** The items of each conversation, also of the one that ends with an answer. */
  readonly kept = new Map<string, Block[]>();
  /** Finished answers. */
  readonly later = new Map<string, Block>();
  readonly raw: string[] = [];
  /** The items of its answers, by their id. */
  readonly stored = new Map<string, Block>();
  private readonly metadata = new Map<string, Block>();
  private readonly sealed = new Map<string, unknown>();
  answers: Array<string | Block[] | ((seen: { input: Block[] }, api: ResponsesApi) => string | Block[])>;

  constructor(...answers: ResponsesApi["answers"]) {
    this.answers = answers;
  }

  /** An encrypted item: only the model can read what is in it. */
  seal(type: "compaction" | "reasoning", content: string): Block {
    const n = this.sealed.size / 2;
    const encrypted = `sealed-${n}-${hash(content)}`;
    const id = `item_${n + 1}`;
    this.sealed.set(encrypted, content).set(id, content);
    return { id, type, encrypted_content: encrypted, ...(type === "reasoning" ? { summary: [] } : {}) };
  }

  readonly fetch = async (input: unknown, init?: { method?: string; body?: unknown }): Promise<Response> => {
    const url = new URL(String(input));
    const path = url.pathname.replace("/v1/", "").split("/");
    this.raw.push(String(init?.body ?? ""));
    const body: Body = init?.body ? JSON.parse(String(init.body)) : {};
    const method = (init?.method ?? "GET").toUpperCase();
    if (path[0] === "conversations") return Response.json(this.conversation(method, path.slice(1), body, url.searchParams));
    if (path.length === 1) return this.respond(body);
    if (path[1] === "compact") return this.compact(body);
    const [, id, more] = path as [string, string, string?];
    if (more === "input_items") return Response.json(this.page(this.items(this.kept.get(id)!.slice(0, -1)), url.searchParams));
    const answer = this.later.get(id)!;
    if (more === "cancel") return Response.json({ ...answer, status: "cancelled" });
    return url.searchParams.get("stream") === "true" ? sse(this.events(answer)) : Response.json(answer);
  };

  /** What an encrypted item says, for the model. */
  private read(items: Block[]): Block[] {
    return items.map((i) => {
      const says = this.sealed.get(i.encrypted_content ?? i.id);
      return says === undefined ? i : { ...i, encrypted_content: undefined, says };
    });
  }

  private compact(body: Body): Response {
    this.sent.push(body);
    const items: Block[] = typeof body.input === "string" ? [{ role: "user", content: body.input }] : body.input;
    const seen = { instructions: body.instructions, input: this.read(items) };
    this.seen.push(seen);
    const answer = this.answers.shift()!;
    const says = typeof answer === "function" ? answer(seen, this) : answer;
    const users = items.filter((i) => i.role === "user").map((i, n) => ({ id: `u${n}`, type: "message", status: "completed", ...i }));
    return Response.json({
      id: `resp_${this.sent.length}`, object: "response.compaction", created_at: 1,
      output: [...users, this.seal("compaction", String(says))],
      usage: { input_tokens: 1, output_tokens: 1, total_tokens: 2 },
    });
  }

  private respond(body: Body): Response {
    this.sent.push(body);
    const conversation: string | undefined = typeof body.conversation === "object" ? body.conversation?.id : body.conversation;
    const after = body.previous_response_id ?? conversation;
    const given: Block[] = Array.isArray(body.input) ? body.input : [{ role: "user", content: body.input }];
    const refers = (i: Block) => i.type === "item_reference" || !Object.keys(i).some((k) => k !== "id") || (i.type === "reasoning" && !i.encrypted_content);
    const lost = given.find((i) => refers(i) && !this.stored.has(i.id));
    if (lost) return Response.json({ error: { message: `Item with id '${lost.id}' not found.`, type: "invalid_request_error" } }, { status: 404 });
    const input = given.map((i) => (refers(i) ? this.stored.get(i.id)! : i));
    const items = [...(this.kept.get(after) ?? []), ...input];
    // The instructions of an earlier request do not count any more.
    const seen = { instructions: body.instructions, input: this.read(items) };
    this.seen.push(seen);
    const next = this.answers.shift()!;
    const says = typeof next === "function" ? next(seen, this) : next;
    const written: Block[] = typeof says === "string" ? [message(says)] : says;
    const output = written.map((item, i) => (item.id === "o" ? { ...item, id: `msg_${this.sent.length}_${i}` } : item));
    const id = `resp_${this.sent.length}`;
    if (body.store !== false) this.kept.set(id, [...items, ...output]);
    if (body.store !== false) for (const item of output) this.stored.set(item.id, item);
    if (conversation) this.kept.set(conversation, [...items, ...output]);
    const answer: Block = {
      id, object: "response", created_at: 1, model: "m", status: "completed", output, parallel_tool_calls: true,
      tool_choice: "auto", tools: [], store: body.store ?? true, conversation: conversation ? { id: conversation } : null,
      text: body.text ?? { format: { type: "text" } },
      usage: { input_tokens: 1, output_tokens: 1, total_tokens: 2 },
    };
    this.later.set(id, answer);
    const now = body.background ? { ...answer, status: "queued", output: [] } : answer;
    return body.stream ? sse(this.events(now)) : Response.json(now);
  }

  private events(answer: Block): Block[] {
    const events: Block[] = [{ type: "response.created", response: { ...answer, status: "in_progress", output: [] } }];
    answer.output.forEach((item: Block, output_index: number) => {
      events.push({ type: "response.output_item.added", output_index, item: { ...item, ...(item.content ? { content: [] } : {}) } });
      for (const [content_index, part] of (item.content ?? []).entries()) {
        const at = { item_id: item.id, output_index, content_index };
        events.push({ type: "response.content_part.added", ...at, part: { ...part, text: "" } });
        for (const delta of pieces(part.text)) events.push({ type: "response.output_text.delta", delta, logprobs: [], ...at });
        events.push({ type: "response.output_text.done", text: part.text, logprobs: [], ...at });
        events.push({ type: "response.content_part.done", ...at, part });
      }
      events.push({ type: "response.output_item.done", output_index, item });
    });
    events.push({ type: "response.completed", response: answer });
    return events.map((e, sequence_number) => ({ ...e, sequence_number }));
  }

  private conversation(method: string, path: string[], body: Body, query: URLSearchParams): Block {
    const id = path[0] ?? `conv_${this.kept.size + 1}`;
    if (!path.length) this.kept.set(id, [...(body.items ?? [])]);
    if (path.length < 2) {
      if (method === "POST") this.metadata.set(id, body.metadata ?? {});
      return { id, object: "conversation", created_at: 1, metadata: this.metadata.get(id) ?? {} };
    }
    if (method === "POST") {
      this.kept.set(id, [...(this.kept.get(id) ?? []), ...body.items]);
      return this.page(this.items(body.items), new URLSearchParams());
    }
    const items = this.items(this.kept.get(id)!);
    return path.length === 2 ? this.page(items, query) : items.find((i) => i.id === path[2])!;
  }

  private items(items: Block[]): Block[] {
    return items.map((i, n) => ({
      type: "message", status: "completed", role: i.role, id: `item_${n}`,
      content: typeof i.content === "string" ? [{ type: "input_text", text: i.content }] : i.content,
    }));
  }

  /** Two items on a page. */
  private page(items: Block[], query: URLSearchParams): Block {
    const start = items.findIndex((i) => i.id === query.get("after")) + 1;
    const data = items.slice(start, start + 2);
    return { object: "list", data, has_more: start + 2 < items.length, first_id: data[0]?.id ?? null, last_id: data.at(-1)?.id ?? null };
  }

  client(options: ProtectClientOptions = {}): OpenAI {
    return protectOpenAI(
      new OpenAI({ apiKey: "t", baseURL: "http://fake.local/v1", fetch: this.fetch as any, maxRetries: 0 }),
      { onReport: () => {}, ...options },
    );
  }
}

/** `id`: a new one for each answer. */
export const message = (s: string): Block => ({
  id: "o", type: "message", role: "assistant", status: "completed", content: [{ type: "output_text", text: s, annotations: [] }],
});

/** The placeholders of e-mail addresses in what the model sees, in order. */
export function mails(seen: { input: Block[] }): string[] {
  return [...new Set(text(seen.input).match(/<EMAIL_\d+>/g) ?? [])];
}
