// Random conversations whose old messages get lost, changed or mixed.
//
// Each value has a number: "#3=p3@example.com". The model reads "#3=<EMAIL_1>"
// in the messages and in its own hidden thoughts, and writes such pairs again.
// In what the application gets, #3 is p3 or a placeholder, never another
// person. And a name in a message never means somebody else in the thoughts.
//
// For a longer run: TAINTWARD_TALKS=2000 npx vitest run test/random-conversations.test.ts

import Anthropic from "@anthropic-ai/sdk";
import OpenAI from "openai";
import { afterEach, expect, it } from "vitest";
import { forgetConversations } from "../src/history.js";
import { protectAnthropic, protectOpenAI } from "../src/index.js";
import type { Block } from "./fake-api.js";

afterEach(forgetConversations);

const TALKS = Number(process.env.TAINTWARD_TALKS ?? 60);
const valueOf = (i: number) => (i % 3 ? `p${i}@example.com` : `234-12-${1000 + i}`);
const pairsIn = (text: string) => [...text.matchAll(/#(\d+)=(<[A-Z_]+_\d+>|[^\s"\\,;]+)/g)].map((m) => [Number(m[1]), m[2]!] as const);
const json = (value: unknown) => JSON.stringify(value) ?? "";

/** The same numbers for the same seed (mulberry32). */
function dice(seed: number) {
  let a = seed * 7919 + 1;
  const next = () => {
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  const upTo = (n: number) => Math.floor(next() * (n + 1));
  return { chance: (p: number) => next() < p, upTo, one: <T>(list: readonly T[]): T => list[upTo(list.length - 1)]! };
}
type Dice = ReturnType<typeof dice>;

/** What the model knows and says, and what went wrong. */
class Model {
  readonly wrong: string[] = [];
  restored = 0;
  left = 0;
  constructor(readonly r: Dice) {}

  /** `own`: what the model wrote itself in the messages. A name can stand there that nobody could restore. */
  read(visible: string, hidden: string, own: string): string[] {
    const seen = pairsIn(visible);
    const thoughts = pairsIn(hidden);
    const wrote = pairsIn(own);
    for (const [i, name] of seen) {
      if (!name.startsWith("<")) this.wrong.push(`raw #${i}=${name}`);
      if (wrote.some(([k, n]) => k === i && n === name)) continue;
      const others = thoughts.filter(([k, n]) => n === name && k !== i).map(([k]) => k);
      if (others.length) this.wrong.push(`${name} is #${i} in a message and #${others} in the thoughts`);
    }
    const known = [...seen, ...thoughts];
    return known.length ? Array.from({ length: this.r.upTo(4) }, () => this.r.one(known)).map(([i, name]) => `#${i}=${name}`) : [];
  }

  /** What the application has now. */
  gave(text: string): void {
    for (const [i, value] of pairsIn(text)) {
      if (value.startsWith("<")) this.left++;
      else if (value !== valueOf(i)) this.wrong.push(`WRONG PERSON #${i}=${value}`);
      else this.restored++;
    }
  }
}

type Api = { ask(messages: Block[]): Promise<Block[]>; side(text: string): Promise<void> };

/** Its thoughts are in the answer, or only as a signature. */
function claude(model: Model): Api {
  const { r } = model;
  const thoughts = new Map<string, string>();
  const empty = r.chance(0.7);
  let n = 0;
  const fetch = async (_url: unknown, init?: { body?: unknown }) => {
    const { messages } = JSON.parse(String(init?.body)) as { messages: Block[] };
    let content: Block[] = [{ type: "text", text: "ok" }];
    if (!json(messages).includes("SIDE")) {
      const blocks: Block[] = messages.flatMap((m) => (typeof m.content === "string" ? [{ type: "text", text: m.content }] : m.content));
      const hidden = blocks.filter((b) => b.type === "thinking").map((b) => `${b.thinking} ${thoughts.get(b.signature)}`).join(" ");
      const own = json(messages.filter((m) => m.role === "assistant"));
      const said = model.read(json(blocks.filter((b) => b.type !== "thinking")), hidden, own);
      const k = r.upTo(said.length);
      content = [{ type: "text", text: `So ${said.slice(k).join(" and ")} .` }];
      if (r.chance(0.85)) content.unshift({ type: "thinking", thinking: `I think ${said.slice(0, k).join(", ")}` });
      if (r.chance(0.3)) content.splice(1, 0, { type: "text", text: `First ${said.slice(k).join(" ")}` });
      if (r.chance(0.2)) content.push({ type: "thinking", thinking: "hm" });
    }
    n++;
    for (const [j, b] of content.entries()) {
      if (b.type !== "thinking") continue;
      b.signature = `sig-${n}-${j}`;
      thoughts.set(b.signature, b.thinking);
      if (empty) b.thinking = "";
    }
    return Response.json({
      id: `msg_${n}`, type: "message", role: "assistant", model: "claude-test", content,
      stop_reason: "end_turn", stop_sequence: null, usage: { input_tokens: 1, output_tokens: 1 },
    });
  };
  const client = protectAnthropic(new Anthropic({ apiKey: "test", baseURL: "http://fake.local", maxRetries: 0, fetch }));
  const send = (messages: Block[]) => client.messages.create({ model: "claude-test", max_tokens: 9, messages: messages as any });
  return {
    async ask(messages) {
      const { content } = await send(messages);
      model.gave(content.map((b) => (b.type === "text" ? b.text : "")).join(" "));
      return [{ role: "assistant", content }];
    },
    side: async (text) => void (await send([{ role: "user", content: `SIDE ${text}` }])),
  };
}

/** The reasoning comes back encrypted. Or only by its id, and then a message can be just an id, too. */
const openai = (byId: boolean) => (model: Model): Api => {
  const { r } = model;
  const thoughts = new Map<string, string>();
  const items = new Map<string, Block>();
  let n = 0;
  const fetch = async (_url: unknown, init?: { body?: unknown }) => {
    const { input } = JSON.parse(String(init?.body));
    const output: Block[] = [];
    let words = "ok";
    n++;
    if (!json(input).includes("SIDE")) {
      const sent: Block[] = Array.isArray(input) ? input : [];
      const hidden = sent.map((i) => thoughts.get(i.encrypted_content ?? i.id) ?? (i.type === "item_reference" ? json(items.get(i.id)) : "")).join(" ");
      const said = model.read(json(input), hidden, json(sent.filter((i) => i.role === "assistant")));
      const k = r.upTo(said.length);
      if (r.chance(0.85)) {
        const key = byId ? `rs_a${n}` : `gAAAA-${n}`;
        thoughts.set(key, `I think ${said.slice(0, k).join(", ")}`);
        output.push({ type: "reasoning", id: `rs_a${n}`, summary: [], ...(byId ? {} : { encrypted_content: key }) });
      }
      words = `So ${said.slice(k).join(" and ")}`;
    }
    const message = {
      type: "message", id: `msg_a${n}`, role: "assistant", status: "completed",
      content: [{ type: "output_text", text: words, annotations: [] }],
    };
    items.set(message.id, message);
    output.push(message);
    return Response.json({
      id: `resp_a${n}`, object: "response", created_at: 1, model: "gpt-test", output,
      parallel_tool_calls: true, tool_choice: "auto", tools: [], status: "completed",
    });
  };
  const client = protectOpenAI(new OpenAI({ apiKey: "test", baseURL: "http://fake.local", maxRetries: 0, fetch }));
  const kept = byId ? {} : { store: false, include: ["reasoning.encrypted_content"] };
  return {
    async ask(messages) {
      const answer = await client.responses.create({ model: "gpt-test", input: messages, ...kept } as any);
      model.gave(answer.output_text);
      if (byId && r.chance(0.4)) return answer.output.map((i) => ({ type: "item_reference", id: i.id }));
      return answer.output as Block[];
    },
    side: async (text) => void (await client.responses.create({ model: "gpt-test", input: `SIDE ${text}`, store: false })),
  };
};

/** One application with a few conversations, which it doesn't keep in order. */
async function talk(seed: number, make: (model: Model) => Api): Promise<Model> {
  const r = dice(seed);
  const model = new Model(r);
  const api = make(model);
  const chats: Block[][] = [[]];
  const used: number[] = [];
  const words = () => {
    const pairs = Array.from({ length: r.one([0, 1, 1, 2, 3]) }, () => {
      const i = used.length && r.chance(0.35) ? r.one(used) : used.length + 1;
      if (!used.includes(i)) used.push(i);
      return `#${i}=${valueOf(i)}`;
    });
    return `Write to ${pairs.join(" , ")} now`;
  };
  for (let step = 3 + r.upTo(11); step > 0; step--) {
    if (r.chance(0.12)) chats.push([]);
    const chat = r.one(chats);
    const starts = () => chat.flatMap((m, i) => (m.role === "user" ? [i] : []));
    const other = r.one(chats);
    if (r.chance(0.07) && other !== chat) chat.unshift(...other); // two conversations in one
    if (chat.length && r.chance(0.35)) chat.splice(0, r.one(starts())); // the window moves
    if (starts().length > 1 && r.chance(0.15)) chat.splice(starts().at(-1)!); // the user changes the last message
    if (chat.length && r.chance(0.1)) chat[r.one(starts())] = { role: "user", content: "..." }; // an old message is gone
    chat.push({ role: "user", content: words() });
    if (r.chance(0.3)) await api.side(words());
    chat.push(...(await api.ask([...chat])));
  }
  return model;
}

it.each([["Claude", claude], ["OpenAI, encrypted", openai(false)], ["OpenAI, by id", openai(true)]] as const)(
  "nobody gets the value of another person: %s",
  async (_name, make) => {
    const wrong: string[] = [];
    let restored = 0;
    let left = 0;
    for (let seed = 0; seed < TALKS; seed++) {
      const model = await talk(seed, make);
      wrong.push(...model.wrong.map((w) => `conversation ${seed}: ${w}`));
      restored += model.restored;
      left += model.left;
      forgetConversations();
    }
    expect(wrong).toEqual([]);
    // Most of them come back. The rest are values that no message has any more.
    expect(restored).toBeGreaterThan(left * 3);
  },
  30_000 + TALKS * 50,
);
