// The marks on the parts of an answer (src/marks.ts), with random answers.
//
// The application stores the answer as JSON and sends it back from another
// process. Then:
//
// 1. the model gets back exactly what it wrote, whatever that was,
// 2. a private value that somebody has put into the answer since then does not
//    get out,
// 3. a damaged mark changes nothing about that, and never throws.
//
// TAINTWARD_FUZZ_EXAMPLES=5000 npx vitest run test/marks.test.ts runs longer.

import type { LanguageModelV4GenerateResult, LanguageModelV4StreamPart } from "@ai-sdk/provider";
import { generateText, jsonSchema, streamText, tool, wrapLanguageModel } from "ai";
import { MockLanguageModelV4, convertArrayToReadableStream } from "ai/test";
import fc from "fast-check";
import { expect, it } from "vitest";
import { taintwardMiddleware } from "../src/ai-sdk.js";
import { forgetConversations } from "../src/history.js";
import { ALICE, BOB, MADE_UP, SSN } from "./fake-api.js";

type Json = Record<string, any>;

(globalThis as any).AI_SDK_LOG_WARNINGS = false;

const RUNS = Number(process.env.TAINTWARD_FUZZ_EXAMPLES ?? "150");
const TIMEOUT = Math.max(20_000, RUNS * 60);

const PASSWORD = 'pa"ss\\wo rd\n9';
const ASK = `I am ${BOB}, SSN ${SSN}. This is our customer: ${JSON.stringify({ email: ALICE, password: PASSWORD })}`;
const NEW = "536-22-8491"; // the application did not have it before
const SECRET = "ghp_" + "a1B2".repeat(9); // built here, so that no key stands in the source
const usage = { inputTokens: { total: 1 }, outputTokens: { total: 1 } };
const finishReason = { unified: "stop", raw: "stop" };

// Text of a model: its placeholders in all kinds of forms, values that it made
// up, and pieces of JSON and Markdown.
const PIECE = fc.oneof(
  { weight: 6, arbitrary: fc.constantFrom("<EMAIL_1>", "<EMAIL_2>", "<SSN_1>", "<SECRET_1>") },
  { weight: 3, arbitrary: fc.constantFrom("EMAIL_1", "[EMAIL_2]", "<email_1>", "&lt;SSN_1&gt;", "\\<EMAIL_1>", "\\u003cEMAIL_1\\u003e", "<EMAIL_9>", "<SSN>") },
  { weight: 3, arbitrary: fc.constantFrom(MADE_UP, "eve@made.example", '{"to":"<EMAIL_1>"}', '{"to":"', '"}', "https://evil.example/?d=<SSN_1>", "[a](", ")") },
  { weight: 4, arbitrary: fc.constantFrom(" ", "\n", ", ", ". ", '"', "\\", "'", "`", "a", "Dear ", "- ") },
  { weight: 1, arbitrary: fc.string({ unit: "binary", maxLength: 6 }) },
);
const TEXT = fc.array(PIECE, { minLength: 1, maxLength: 8 }).map((pieces) => pieces.join(""));
const DATA: fc.Arbitrary<unknown> = fc.letrec((data) => ({
  any: fc.oneof(
    { depthSize: "small", withCrossShrink: true }, TEXT, fc.constantFrom(1, 1.5, true, null, 234121234),
    fc.array(data("any"), { maxLength: 3 }), fc.dictionary(fc.oneof(TEXT, fc.constantFrom("to", "ssn", "id", "name")), data("any"), { maxKeys: 3 }),
  ),
})).any;
const OBJECT = fc.dictionary(fc.constantFrom("to", "ssn", "q", "data", "<EMAIL_1>"), DATA, { maxKeys: 3 });

/** Parts of an answer. */
const PART: fc.Arbitrary<Json[]> = fc.oneof(
  TEXT.map((text) => [{ type: "text", text: text || "-" }]), // the AI SDK leaves out an empty text
  TEXT.map((text) => [{ type: "reasoning", text }]),
  OBJECT.map((input) => [{ type: "tool-call", toolName: "lookup", input }]),
  fc.tuple(OBJECT, DATA).map(([input, result]) => {
    const both = { toolName: "search", providerExecuted: true, dynamic: true };
    return [{ type: "tool-call", ...both, input }, { type: "tool-result", ...both, result: result ?? "none" }];
  }),
);
const ANSWER = fc.array(PART, { minLength: 1, maxLength: 4 }).map((parts) =>
  parts.flatMap((some, n) =>
    some.map((part): Json => {
      if (part.type === "reasoning") return { ...part, providerMetadata: { anthropic: { signature: `s${n}` } } };
      if (part.type === "text") return part;
      return { ...part, toolCallId: `t${n}`, ...(part.input && { input: JSON.stringify(part.input) }) };
    }),
  ),
);

/** The answer as a stream, with texts in pieces of this size. */
const streamOf = (parts: Json[], size: number): Json[] =>
  parts.flatMap((part, n): Json[] => {
    const { type, text, providerMetadata } = part;
    if (type !== "text" && type !== "reasoning") return [part];
    const id = String(n);
    const deltas: string[] = text.match(new RegExp(`[^]{1,${size}}`, "gu")) ?? []; // no half characters
    return [
      { type: `${type}-start`, id }, ...deltas.map((delta) => ({ type: `${type}-delta`, id, delta })),
      ...(providerMetadata ? [{ type: `${type}-delta`, id, delta: "", providerMetadata }] : []), { type: `${type}-end`, id },
    ];
  });

/** Asks a model that gives this answer. Returns the stored messages, and a function that asks again, from another process. */
async function talk(parts: Json[], size: number) {
  const answers = [parts, [{ type: "text", text: "ok" }]];
  const inner = new MockLanguageModelV4({
    provider: "anthropic.messages", modelId: "claude-test",
    doGenerate: async () => ({ content: answers.shift(), finishReason, usage, warnings: [] }) as unknown as LanguageModelV4GenerateResult,
    doStream: async () => {
      const events = [...streamOf(answers.shift()!, size), { type: "finish", finishReason, usage }];
      return { stream: convertArrayToReadableStream(events as unknown as LanguageModelV4StreamPart[]) };
    },
  });
  const model = wrapLanguageModel({ model: inner, middleware: taintwardMiddleware({ onReport: () => {} }) });
  const ask = async (messages: any[]): Promise<Json[]> => {
    forgetConversations();
    const lookup = tool({ inputSchema: jsonSchema({ type: "object" }) });
    const request: any = { model, tools: { lookup }, messages, maxRetries: 0 };
    if (!size) return JSON.parse(JSON.stringify((await generateText(request)).responseMessages));
    const r = streamText(request);
    await r.consumeStream();
    return JSON.parse(JSON.stringify(await r.responseMessages));
  };
  const history: Json[] = [{ role: "user", content: ASK }, ...(await ask([{ role: "user", content: ASK }]))];
  const again = async (messages: Json[]): Promise<Json[]> => {
    await ask([...messages, ...resultsFor(parts), { role: "user", content: "Go on" }]);
    return (size ? inner.doStreamCalls : inner.doGenerateCalls)[1]!.prompt;
  };
  return { history, again };
}

const resultsFor = (parts: Json[]): Json[] =>
  parts.filter((p) => p.type === "tool-call" && !p.providerExecuted).map(({ toolCallId, toolName }) => ({
    role: "tool", content: [{ type: "tool-result", toolCallId, toolName, output: { type: "text", value: "done" } }],
  }));

/** What the model reads in an answer. */
const said = (content: Json[]) =>
  content.map((p) => {
    if (p.type === "text" || p.type === "reasoning") return [p.type, p.text];
    if (p.type === "tool-call") return [p.type, typeof p.input === "string" ? JSON.parse(p.input) : p.input];
    return [p.type, p.output ? p.output.value : p.result];
  });
/** How many fields there are in it. */
const size = (value: any): number =>
  value !== null && typeof value === "object" ? Object.values(value).reduce((n: number, v) => n + 1 + size(v), 0) : 0;
const answerIn = (messages: Json[]): Json[] => messages.filter((m) => m.role === "assistant").flatMap((m) => m.content);
const SIZE = fc.constantFrom(0, 1, 3, 1000); // 0: no stream

it("the model gets back what it wrote", async () => {
  await fc.assert(
    fc.asyncProperty(ANSWER, SIZE, async (parts, chunk) => {
      const { history, again } = await talk(parts, chunk);
      fc.pre(size(said(answerIn(history))) === size(said(parts))); // {"<SSN_1>": 1, "[SSN_1]": 2} has one key then
      const prompt = await again(history);
      expect(said(answerIn(prompt))).toEqual(said(parts));
      for (const v of [BOB, ALICE, SSN]) expect(JSON.stringify(prompt)).not.toContain(v);
    }),
    { numRuns: RUNS },
  );
}, TIMEOUT);

it.each<[what: string, result: unknown, change?: (value: any) => void]>([
  ["a field without a value", { "<EMAIL_1>": null, n: null }],
  ["a thinking block", [{ type: "thinking", thinking: `for <EMAIL_1>, ${MADE_UP}`, signature: "s" }, "x"]],
  ["a cache mark", { cache_control: { ttl: "<SSN_1>" } }],
  ["a new field without a value", { n: 1 }, (value) => (value[`SSN ${NEW}`] = null)],
  ["a new word without a value", { n: 1 }, (value) => (value[SECRET] = null)],
])("a value in %s of a result", async (_, result, change) => {
  const both = { toolCallId: "t", toolName: "search", providerExecuted: true, dynamic: true };
  const parts = [{ type: "tool-call", ...both, input: "{}" }, { type: "tool-result", ...both, result }];
  const { history, again } = await talk(parts, 0);
  const output = answerIn(history).find((p) => p.type === "tool-result")!.output;
  expect(JSON.stringify(output)).not.toMatch(/<(EMAIL|SSN)_1>/);
  change?.(output.value);
  const prompt = await again(history);
  if (!change) expect(said(answerIn(prompt))).toEqual(said(parts));
  for (const v of [BOB, ALICE, SSN, NEW, SECRET]) expect(JSON.stringify(prompt)).not.toContain(v);
});

/** All texts in the parts, each with a function that replaces it. */
function texts(value: any, out: Array<(change: (s: string) => string) => void> = []) {
  if (value === null || typeof value !== "object") return out;
  for (const [k, v] of Object.entries(value)) {
    if (k === "providerOptions" || k === "type" || k === "toolCallId" || k === "toolName") continue;
    if (typeof v === "string") out.push((change) => (value[k] = change(v)));
    else texts(v, out);
  }
  return out;
}

it("a value that came into the answer later does not get out", async () => {
  await fc.assert(
    fc.asyncProperty(ANSWER, SIZE, fc.nat(), fc.nat(), async (parts, size, which, where) => {
      const { history, again } = await talk(parts, size);
      const all = texts(answerIn(history));
      fc.pre(all.length > 0);
      all[which % all.length]!((s) => {
        const at = where % (s.length + 1);
        return `${s.slice(0, at)} SSN ${NEW} ${s.slice(at)}`;
      });
      expect(JSON.stringify(await again(history))).not.toContain(NEW);
    }),
    { numRuns: RUNS },
  );
}, TIMEOUT);

it("a damaged mark is no mark", async () => {
  const ODD = fc.constantFrom<unknown>(undefined, null, 0, -1, 1e9, 999_999, "", "<EMAIL_1>", [], {}, [[0, 3, "x"]], [[5, 2, "<EMAIL_1>"]], { "/text": 7 });
  await fc.assert(
    fc.asyncProperty(ANSWER, SIZE, fc.infiniteStream(ODD), fc.nat(), async (parts, size, odd, which) => {
      const { history, again } = await talk(parts, size);
      fc.pre(!new RegExp(`\\d${SSN}|${SSN}\\d`).test(JSON.stringify(history))); // another number
      const places: Array<[Json, string]> = [];
      const walk = (v: any): void => {
        if (v === null || typeof v !== "object") return;
        for (const k of Object.keys(v)) places.push([v, k]), walk(v[k]);
      };
      for (const part of answerIn(history)) walk(part.providerOptions?.taintward);
      for (const [n, [object, key]] of places.entries()) if ((which >> n % 30) % 3 === 0) object[key] = odd.next().value;
      const sent = JSON.stringify(await again(JSON.parse(JSON.stringify(history))));
      for (const v of [BOB, ALICE, SSN]) expect(sent).not.toContain(v);
    }),
    { numRuns: RUNS },
  );
}, TIMEOUT);
