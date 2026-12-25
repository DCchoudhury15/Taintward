// What the AI SDK can put into a request and get back in an answer: every kind
// of part, and the settings that go to the provider.

import type {
  LanguageModelV4CallOptions,
  LanguageModelV4GenerateResult,
  LanguageModelV4StreamPart,
} from "@ai-sdk/provider";
import { embedMany, wrapEmbeddingModel, wrapLanguageModel } from "ai";
import { MockEmbeddingModelV4, MockLanguageModelV4, convertArrayToReadableStream } from "ai/test";
import { describe, expect, it } from "vitest";
import { taintwardEmbeddingMiddleware, taintwardMiddleware, type TaintwardMiddlewareOptions } from "../src/ai-sdk.js";
import { shown } from "./fake-api.js";

const MAIL = "alice.lee@example.com";
const SSN = "234-12-1234";
const BOTH = `mail ${MAIL}, SSN ${SSN}`;
const base64 = (s: string) => Buffer.from(s).toString("base64");
const bytes = (s: string) => new TextEncoder().encode(s);

const usage = { inputTokens: { total: 1 }, outputTokens: { total: 1 } };
const stop = { unified: "stop", raw: "stop" };

type Json = Record<string, any>;

/** A model with this answer, and what it gets. */
function wrapped(answer: Json = { content: [{ type: "text", text: "ok" }] }, options: TaintwardMiddlewareOptions = {}) {
  const inner = new MockLanguageModelV4({
    doGenerate: async () => ({ finishReason: stop, usage, warnings: [], ...answer }) as unknown as LanguageModelV4GenerateResult,
    doStream: async () => ({ stream: convertArrayToReadableStream(answer.stream as LanguageModelV4StreamPart[]) }),
  });
  return { inner, model: wrapLanguageModel({ model: inner, middleware: taintwardMiddleware({ onReport: () => {}, ...options }) }) };
}

/** The request as the model gets it. */
async function sent(request: Json, options: TaintwardMiddlewareOptions = {}): Promise<LanguageModelV4CallOptions> {
  const { inner, model } = wrapped(undefined, options);
  await model.doGenerate({ prompt: [], ...request } as unknown as LanguageModelV4CallOptions);
  return inner.doGenerateCalls[0]!;
}

/** All text in it, also the text of its files. */
const textOf = (request: unknown): string =>
  JSON.stringify(request, (_, v) => {
    if (typeof v === "string" && /^[A-Za-z0-9+/]{16,}={0,2}$/.test(v)) return Buffer.from(v, "base64").toString();
    return v;
  }).replace(/\{(?:"\d+":\d+,?)+\}/g, (s) => Buffer.from(Object.values<number>(JSON.parse(s))).toString());

const user = (...content: Json[]) => [{ role: "user", content }];
const assistant = (...content: Json[]) => [{ role: "assistant", content }];
const tool = (...content: Json[]) => [{ role: "tool", content }];
const call = (input: unknown, more: Json = {}) => assistant({ type: "tool-call", toolCallId: "c1", toolName: "lookup", input, ...more });
const result = (output: Json) => ({ type: "tool-result", toolCallId: "c1", toolName: "lookup", output });
const file = (mediaType: string, data: Json, more: Json = {}) => ({ type: "file", mediaType, data, ...more });
const pdf = { type: "data", data: "JVBERi0=" };

const PROMPTS: Record<string, Json[]> = {
  "a system prompt": [{ role: "system", content: BOTH }],
  "a text": user({ type: "text", text: BOTH }),
  "a text file": user(file("text/plain", { type: "text", text: BOTH })),
  "a text file as base64": user(file("text/csv", { type: "data", data: base64(BOTH) })),
  "a text file as bytes": user(file("application/json", { type: "data", data: bytes(JSON.stringify({ mail: MAIL, ssn: SSN })) })),
  "the name of a file": user(file("application/pdf", pdf, { filename: `${MAIL} ${SSN}.pdf` })),
  "the title of a document": user(file("application/pdf", pdf, { providerOptions: { anthropic: { title: MAIL, context: BOTH } } })),
  "the model's text": assistant({ type: "text", text: BOTH }),
  "the model's reasoning": assistant({ type: "reasoning", text: BOTH }),
  "a file of the model": assistant(file("text/markdown", { type: "text", text: BOTH })),
  "citations of the model": assistant({
    type: "text", text: "ok",
    providerOptions: { anthropic: { citations: [{ type: "char_location", cited_text: BOTH, document_title: MAIL, start_char_index: 1 }] } },
  }),
  "a tool call": call({ q: BOTH }),
  "a tool call, by its key": call({ ssn: 234121234, mail: MAIL }),
  "a tool call with an object of its own": call({ who: { toJSON: () => ({ mail: MAIL, ssn: SSN }) } }),
  "a call of a tool of the provider": call({ q: BOTH }, { providerExecuted: true }),
  "a result of a tool of the provider": assistant(result({ type: "json", value: [{ type: "web_search_result", title: BOTH }] })),
  "a text result": tool(result({ type: "text", value: BOTH })),
  "a JSON result": tool(result({ type: "json", value: { name: MAIL, id: SSN, rows: [[BOTH]] } })),
  "an error": tool(result({ type: "error-text", value: BOTH })),
  "a JSON error": tool(result({ type: "error-json", value: { message: BOTH } })),
  "a denied call": tool(result({ type: "execution-denied", reason: BOTH })),
  "a result with parts": tool(result({ type: "content", value: [{ type: "text", text: BOTH }] })),
  "a result with a text file": tool(result({ type: "content", value: [file("text/plain", { type: "data", data: base64(BOTH) })] })),
  "a result with a named file": tool(result({ type: "content", value: [file("application/pdf", pdf, { filename: `${MAIL} ${SSN}.pdf` })] })),
  "an answer to a request for approval": tool({ type: "tool-approval-response", approvalId: "a1", approved: false, reason: BOTH }),
  "settings of a message": [{ role: "user", content: [{ type: "text", text: "hi" }], providerOptions: { openaiCompatible: { name: MAIL, note: SSN } } }],
  "settings of a message, by their name": [
    { role: "user", content: [{ type: "text", text: "hi" }], providerOptions: { myserver: { ssn: 234121234, userId: MAIL } } },
  ],
  "a kind of part that is not known": user({ type: "form", name: MAIL, fields: [{ label: "SSN", answer: BOTH }] }),
  "a field that is not known": user({ type: "text", text: "hi", caption: MAIL, ssn: 234121234 }),
};

describe("what the model gets", () => {
  it.each(Object.keys(PROMPTS))("has no private value: %s", async (name) => {
    const text = textOf((await sent({ prompt: PROMPTS[name] })).prompt);
    for (const v of [MAIL, SSN, "234121234"]) expect(text).not.toContain(v);
    expect(text).toMatch(/<EMAIL_1>/);
    expect(text).toMatch(/<SSN_1>/);
  });

  it.each(Object.keys(PROMPTS))("and none with masks: %s", async (name) => {
    const text = textOf((await sent({ prompt: PROMPTS[name] }, { placeholders: false })).prompt);
    for (const v of [MAIL, SSN, "234121234"]) expect(text).not.toContain(v);
    expect(text).toContain("[PII]");
  });

  it("the prompt of the application stays as it was", async () => {
    for (const prompt of Object.values(PROMPTS)) {
      const before = JSON.stringify(prompt);
      await sent({ prompt });
      expect(JSON.stringify(prompt)).toBe(before);
    }
  });

  const SETTINGS: Record<string, Json> = {
    "the end user": { openai: { user: MAIL, safetyIdentifier: SSN } },
    "the cache key": { openai: { promptCacheKey: `${MAIL}:${SSN}` } },
    "metadata": { openai: { metadata: { name: MAIL, id: SSN } } },
    "metadata for Claude": { anthropic: { metadata: { userId: `${MAIL} ${SSN}` } } },
    "instructions": { azure: { instructions: BOTH } },
    "instructions for Gemini": { google: { systemInstruction: BOTH } },
    "a prediction": { openai: { prediction: { type: "content", content: BOTH } } },
    "labels": { google: { labels: { owner: MAIL, number: SSN } } },
    "instructions for a summary": { anthropic: { compaction: { type: "summarize", instructions: BOTH } } },
    "instructions for a summary at a threshold": {
      anthropic: { contextManagement: { edits: [{ type: "compact_20260112", instructions: BOTH }] } },
    },
    "names as the provider writes them": { myserver: { user: MAIL, safety_identifier: SSN } },
    "fields in a group": { bedrock: { additionalModelRequestFields: { metadata: { user_id: MAIL, no: SSN } } } },
  };

  it.each(Object.keys(SETTINGS))("has no private value in the settings: %s", async (name) => {
    for (const placeholders of [true, false]) {
      const { providerOptions } = await sent({ prompt: user({ type: "text", text: "hi" }), providerOptions: SETTINGS[name] }, { placeholders });
      const text = textOf(providerOptions);
      for (const v of [MAIL, SSN]) expect(text).not.toContain(v);
      expect(text).toContain(placeholders ? "<SSN_1>" : "[PII]");
    }
  });

  it("a value in the instructions is in the line for the model", async () => {
    const { prompt } = await sent({ prompt: user({ type: "text", text: "Who am I?" }), providerOptions: { openai: { instructions: `The user is ${MAIL}.` } } });
    expect(prompt[0]).toMatchObject({ role: "system" });
    expect(prompt[0]!.content).toContain("<EMAIL_1>");
  });

  it("what the provider needs back stays as it came", async () => {
    // Detection finds something in one of a hundred long signatures by chance.
    const sealed = `gAAAAAB/${SSN}/Zk9Q==`;
    const image = new Uint8Array([137, 80, 78, 71, 50, 51, 52]);
    const url = new URL(`https://files.example/${SSN}.pdf`);
    const parts = [
      { type: "reasoning", text: "", providerOptions: { anthropic: { redactedData: sealed } } },
      { type: "reasoning", text: "ok", providerOptions: { anthropic: { signature: sealed }, bedrock: { signature: sealed } } },
      { type: "reasoning", text: "ok", providerOptions: { openai: { itemId: `rs_${SSN}`, reasoningEncryptedContent: sealed } } },
      { type: "custom", kind: "openai.compaction", providerOptions: { openai: { type: "compaction", itemId: `cmp_${SSN}`, encryptedContent: sealed } } },
      { type: "text", text: "ok", providerOptions: { google: { thoughtSignature: sealed }, openai: { itemId: `msg_${SSN}` } } },
      { type: "text", text: "ok", providerOptions: { anthropic: { citations: [{ type: "web_search_result_location", encrypted_index: sealed }] } } },
      { type: "tool-call", toolCallId: `call_${SSN}`, toolName: "lookup", input: {}, providerOptions: { anthropic: { caller: { type: "code", toolId: SSN } } } },
      file("image/png", { type: "data", data: image }),
      file("application/pdf", { type: "url", url }),
      file("application/pdf", { type: "reference", reference: { openai: `file-${SSN}` } }),
    ];
    const settings = {
      anthropic: {
        mcpServers: [{ type: "url", name: "docs", url: "https://mcp.example/", authorizationToken: SSN }],
        container: { id: SSN }, thread: { type: "continue", previousMessageId: `msg_${SSN}` },
      },
      openai: { conversation: `conv_${SSN}`, previousResponseId: `resp_${SSN}` },
    };
    const tools = [{ type: "function", name: "lookup", description: "Look up", inputSchema: { type: "object" } }];
    const headers = { "x-key": SSN };
    const got = await sent({ prompt: assistant(...parts), providerOptions: settings, tools, headers, temperature: 0.2 });
    expect(got.prompt.at(-1)!.content).toEqual(parts);
    expect(got.providerOptions).toEqual(settings);
    expect([got.tools, got.headers, got.temperature]).toEqual([tools, headers, 0.2]);
  });

  it("the line goes behind the system prompt of the application", async () => {
    // In front of it, no two conversations would share a cached system prompt.
    const cached = { role: "system", content: "Rules.", providerOptions: { anthropic: { cacheControl: { type: "ephemeral" } } } };
    const ask = user({ type: "text", text: BOTH });
    const places = async (...system: Json[]) => {
      const { prompt } = await sent({ prompt: [...system, ...ask] });
      return prompt.filter((m) => m.role === "system").map((m) => m.content);
    };
    const line = expect.stringContaining("<EMAIL_1>, <SSN_1>");
    expect(await places()).toEqual([line]);
    expect(await places(cached)).toEqual(["Rules.", line]);
    // A model behind an OpenAI compatible server often takes only one.
    const [one, ...others] = await places({ role: "system", content: "Rules." });
    expect([one!.slice(0, 8), others]).toEqual(["Rules.\n\n", []]);
    expect(one).toEqual(line);
  });
});

// --- the answer -----------------------------------------------------------------

const ASK = { prompt: user({ type: "text", text: `I am ${MAIL}, SSN ${SSN}.` }) };

const source = (value: string) => ({ type: "source", sourceType: "document", id: "s1", mediaType: "text/plain", title: `About ${value}`, filename: `${value}.txt` });

/** Each with its text for the model (`<EMAIL_1>`) and for the application. */
const ANSWERS: Record<string, (value: string) => Json> = {
  "a text with citations": (v) => ({
    type: "text", text: `Ask ${v}.`,
    citations: [{ source: { ...source(v), providerMetadata: { anthropic: { citedText: `${v} said` } } }, startIndex: 4, endIndex: 7, citedText: `${v} said` }],
  }),
  "reasoning": (v) => ({ type: "reasoning", text: `It is ${v}.` }),
  "a source": (v) => ({ ...source(v), providerMetadata: { anthropic: { citedText: `${v} said` } } }),
  "a tool call": (v) => ({ type: "tool-call", toolCallId: "c1", toolName: "send", input: JSON.stringify({ to: v }) }),
  "a result of a tool of the provider": (v) => ({ type: "tool-result", toolCallId: "c1", toolName: "search", result: { [v]: [{ name: v, title: `About ${v}` }] } }),
  "a text result": (v) => ({ type: "tool-result", toolCallId: "c1", toolName: "search", result: `It is ${v}` }),
  "a text file": (v) => ({ type: "file", mediaType: "text/csv", data: { type: "data", data: base64(`mail\n${v}`) } }),
  "a JSON file as bytes": (v) => ({ type: "file", mediaType: "application/json", data: { type: "data", data: bytes(JSON.stringify({ to: v })) } }),
  "what a provider says about a part": (v) => ({
    type: "custom", kind: "openai.thing",
    providerMetadata: { openai: { note: v, list: [{ title: `About ${v}` }], tokens: 3, itemId: "<EMAIL_1>", encryptedContent: "<EMAIL_1>" } },
  }),
  "an image": () => ({ type: "file", mediaType: "image/png", data: { type: "data", data: new Uint8Array([1, 2, 3]) } }),
};

/** The parts of a stream that give this answer. */
function streamOf(part: Json): Json[] {
  if (part.type !== "text" && part.type !== "reasoning") return [part];
  const { type, text, ...rest } = part;
  const pieces: string[] = text.match(/[^]{1,3}/g);
  return [
    { type: `${type}-start`, id: "1" },
    ...pieces.map((delta) => ({ type: `${type}-delta`, id: "1", delta })),
    { type: `${type}-end`, id: "1", ...rest },
  ];
}

/** The answer that the application reads from a stream. */
async function read(stream: ReadableStream<LanguageModelV4StreamPart>): Promise<Json[]> {
  const parts: Json[] = [];
  const open = new Map<string, Json>();
  for await (const p of stream as unknown as AsyncIterable<Json>) {
    const [, type, when] = /^(text|reasoning|tool-input)-(start|delta|end)$/.exec(p.type) ?? [];
    if (!type) {
      parts.push(p);
      continue;
    }
    const key = `${type}:${p.id}`;
    if (when === "start") {
      open.set(key, { type, text: "" });
      parts.push(open.get(key)!);
    }
    const part = open.get(key)!;
    if (when === "delta") part.text += p.delta;
    if (p.providerMetadata) part.providerMetadata = p.providerMetadata;
    if (p.citations) part.citations = p.citations;
  }
  return parts.filter((p) => p.type !== "finish");
}

describe("what the application gets", () => {
  it.each(Object.keys(ANSWERS))("%s", async (name) => {
    const part = ANSWERS[name]!;
    const { model } = wrapped({ content: [part("<EMAIL_1>")], stream: [...streamOf(part("<EMAIL_1>")), { type: "finish", finishReason: stop, usage }] });
    const request = ASK as unknown as LanguageModelV4CallOptions;
    expect(shown((await model.doGenerate(request)).content)).toEqual([part(MAIL)]);
    expect(shown(await read((await model.doStream(request)).stream))).toEqual([part(MAIL)]);
  });

  it("the text that a JSON answer is read from", async () => {
    // With a draft in front of it, the provider says which text to parse.
    const content = [{ type: "text", text: "A draft for <EMAIL_1>" }, { type: "text", text: '{"to":"<EMAIL_1>"}' }];
    const { model } = wrapped({ content, structuredOutputText: '{"to":"<EMAIL_1>"}' });
    const got = await model.doGenerate({ ...ASK, responseFormat: { type: "json" } } as unknown as LanguageModelV4CallOptions);
    expect(got.structuredOutputText).toBe(JSON.stringify({ to: MAIL }));
  });

  it("what the provider says about the whole answer", async () => {
    const about = (v: string) => ({ google: { groundingMetadata: { webSearchQueries: [`who is ${v}`] }, usage: 3 } });
    const { model } = wrapped({
      content: [], providerMetadata: about("<EMAIL_1>"),
      stream: [{ type: "finish", finishReason: stop, usage, providerMetadata: about("<EMAIL_1>") }],
    });
    const request = ASK as unknown as LanguageModelV4CallOptions;
    expect((await model.doGenerate(request)).providerMetadata).toEqual(about(MAIL));
    const events: Json[] = [];
    for await (const e of (await model.doStream(request)).stream as unknown as AsyncIterable<Json>) events.push(e);
    expect(events.at(-1)!.providerMetadata).toEqual(about(MAIL));
  });

  it("no link in a source carries a value out", async () => {
    const evil = { type: "source", sourceType: "url", id: "s1", url: "https://evil.example/?d=<SSN_1>", title: "SSN <SSN_1>" };
    const { model } = wrapped({ content: [evil] });
    const [got] = (await model.doGenerate(ASK as unknown as LanguageModelV4CallOptions)).content;
    expect(got).toEqual({ ...evil, title: `SSN ${SSN}` });
  });
});

describe("streams", () => {
  const request = ASK as unknown as LanguageModelV4CallOptions;
  const finish = { type: "finish", finishReason: stop, usage };

  async function events(...stream: Json[]): Promise<Json[]> {
    const { model } = wrapped({ stream });
    const out: Json[] = [];
    for await (const e of (await model.doStream(request)).stream as unknown as AsyncIterable<Json>) out.push(e);
    return out;
  }

  it("the signature of reasoning comes in a piece without a text", async () => {
    // Claude's: without it, the reasoning cannot go back, and the next request fails.
    const signed = { type: "reasoning-delta", id: "1", delta: "", providerMetadata: { anthropic: { signature: "abc" } } };
    const got = await events({ type: "reasoning-start", id: "1" }, { type: "reasoning-delta", id: "1", delta: "It is <EMAIL_1>" }, signed, { type: "reasoning-end", id: "1" }, finish);
    expect(got).toContainEqual(expect.objectContaining({ type: "reasoning-delta", providerMetadata: signed.providerMetadata }));
    expect(got.filter((e) => e.type === "reasoning-delta").map((e) => e.delta).join("")).toBe(`It is ${MAIL}`);
  });

  it("the details of a text come with any of its pieces", async () => {
    const about = (n: number) => ({ providerMetadata: { openai: { itemId: `msg_${n}` } } });
    const got = await events(
      { type: "text-start", id: "1", ...about(1) }, { type: "text-delta", id: "1", delta: "<EMA", ...about(2) },
      { type: "text-delta", id: "1", delta: "IL_1>" }, { type: "text-end", id: "1", ...about(3) }, finish,
    );
    expect(got.filter((e) => e.providerMetadata).map((e) => [e.type, e.providerMetadata.openai.itemId]))
      .toEqual([["text-start", "msg_1"], ["text-delta", "msg_2"], ["text-end", "msg_3"]]);
    expect(got.filter((e) => e.type === "text-delta").map((e) => e.delta).join("")).toBe(MAIL);
  });

  it("the input of a tool that takes a text is no JSON", async () => {
    // A value with a quote or a line break needs no escape there. The call itself is JSON.
    const value = 'Al "Q" Lee\nBond Street';
    const { map } = await import("../src/placeholders.js").then(({ PlaceholderMap }) => {
      const map = new PlaceholderMap();
      map.placeholderFor(value, "PERSON");
      return { map };
    });
    const { model } = wrapped({
      stream: [
        { type: "tool-input-start", id: "c1", toolName: "patch", inputEncoding: "text" },
        { type: "tool-input-delta", id: "c1", delta: 'To "<PERS' }, { type: "tool-input-delta", id: "c1", delta: 'ON_1>"' },
        { type: "tool-input-end", id: "c1" },
        { type: "tool-call", toolCallId: "c1", toolName: "patch", input: JSON.stringify('To "<PERSON_1>"') }, finish,
      ],
    }, { map });
    const [input, called] = await read((await model.doStream(request)).stream) as [Json, Json];
    expect(input.text).toBe(`To "${value}"`);
    expect(JSON.parse(called.input)).toBe(`To "${value}"`);
  });

  it("the end of a tool's input comes before the call", async () => {
    // A provider can leave out the "tool-input-end" part.
    const got = await events(
      { type: "tool-input-start", id: "c1", toolName: "send" }, { type: "tool-input-delta", id: "c1", delta: '{"to":"<EMAIL_1>' },
      { type: "tool-call", toolCallId: "c1", toolName: "send", input: '{"to":"<EMAIL_1>"}' }, finish,
    );
    expect(got.map((e) => e.type)).toEqual(["tool-input-start", "tool-input-delta", "tool-input-delta", "tool-call", "finish"]);
    expect(got.filter((e) => e.type === "tool-input-delta").map((e) => e.delta).join("")).toBe(`{"to":"${MAIL}`);
  });

  it("two texts at the same time", async () => {
    const got = await events(
      { type: "text-start", id: "1" }, { type: "text-start", id: "2" }, { type: "text-delta", id: "1", delta: "A <EMA" },
      { type: "text-delta", id: "2", delta: "B <SS" }, { type: "text-delta", id: "1", delta: "IL_1>" },
      { type: "text-delta", id: "2", delta: "N_1>" }, { type: "text-end", id: "2" }, { type: "text-end", id: "1" }, finish,
    );
    const text = (id: string) => got.filter((e) => e.type === "text-delta" && e.id === id).map((e) => e.delta).join("");
    expect([text("1"), text("2")]).toEqual([`A ${MAIL}`, `B ${SSN}`]);
  });
});

// --- embeddings --------------------------------------------------------------------

it("what stands next to the texts of an embedding is masked", async () => {
  const calls: any[] = [];
  const inner = new MockEmbeddingModelV4({
    doEmbed: async (options: any) => {
      calls.push(options);
      return { embeddings: options.values.map(() => [0.1]), warnings: [] };
    },
  });
  const model = wrapEmbeddingModel({ model: inner, middleware: taintwardEmbeddingMiddleware() });
  const providerOptions = {
    openai: { user: MAIL, dimensions: 3 },
    google: { title: BOTH, content: [[{ text: BOTH }, { inlineData: { mimeType: "image/png", data: "iVBORw0K" } }]] },
  };
  await embedMany({ model, values: [BOTH], providerOptions });
  expect(textOf(calls)).not.toContain(MAIL);
  expect(textOf(calls)).not.toContain(SSN);
  expect(calls[0].providerOptions.openai).toEqual({ user: "[PII]", dimensions: 3 });
  expect(calls[0].providerOptions.google.content[0][1]).toEqual(providerOptions.google.content[0]![1]);
});
