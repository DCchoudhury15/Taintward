// The Anthropic SDK makes OpenTelemetry spans of its own. With contentMode
// "content" they hold what is said. The real values must not get there: a span
// goes to a tracing backend, which is one more place that would have them.

import Anthropic from "@anthropic-ai/sdk";
import { expect, it, vi } from "vitest";
import { protectAnthropic, type ProtectClientOptions } from "../src/index.js";

const SSN = "234-12-1234";
const ASK = [{ role: "user" as const, content: `my ssn is ${SSN}` }];
const CALL = { model: "m", max_tokens: 50, messages: ASK };

const START = { id: "m1", type: "message", role: "assistant", model: "m", stop_sequence: null, usage: { input_tokens: 1, output_tokens: 1 } };
const TEXT = [{ type: "text", text: "Hi <SSN_1> bye" }];

function events(block: any, stop_reason: string): any[] {
  const delta = block.type === "text" ? { type: "text_delta", text: block.text } : { type: "input_json_delta", partial_json: JSON.stringify(block.input) };
  return [
    { type: "message_start", message: { ...START, content: [], stop_reason: null } },
    { type: "content_block_start", index: 0, content_block: block.type === "text" ? { type: "text", text: "" } : { ...block, input: {} } },
    { type: "content_block_delta", index: 0, delta },
    { type: "content_block_stop", index: 0 },
    { type: "message_delta", delta: { stop_reason, stop_sequence: null }, usage: { output_tokens: 1 } },
    { type: "message_stop" },
  ];
}

/** A client that records its spans, and an API that gives these answers. */
function traced(options: ProtectClientOptions = {}, answers: any[][] = [TEXT]) {
  const spans: any[] = [];
  const startSpan = (name: string, { attributes }: any = {}) => {
    const span: any = {
      name, attributes: { ...attributes }, ends: 0,
      setAttribute: (k: string, v: unknown) => ((span.attributes[k] = v), span),
      setAttributes: (all: object) => (Object.assign(span.attributes, all), span),
      isRecording: () => !span.ends,
      end: () => void span.ends++,
      spanContext: () => ({ traceId: "1".repeat(32), spanId: "2".repeat(16), traceFlags: 1 }),
    };
    for (const m of ["addEvent", "addLink", "addLinks", "setStatus", "updateName", "recordException"]) span[m] = () => span;
    spans.push(span);
    return span;
  };
  const tracer = { startSpan, startActiveSpan: (name: string, ...rest: any[]) => rest.at(-1)(startSpan(name, rest[0])) };
  const fetch = async (_url: unknown, init?: { body?: unknown }) => {
    const [block] = answers.shift()!;
    const stop = block.type === "text" ? "end_turn" : "tool_use";
    if (!JSON.parse(String(init?.body)).stream) return Response.json({ ...START, content: [block], stop_reason: stop });
    const sse = events(block, stop).map((e) => `event: ${e.type}\ndata: ${JSON.stringify(e)}\n\n`);
    return new Response(sse.join(""), { headers: { "content-type": "text/event-stream" } });
  };
  const client = new Anthropic({
    apiKey: "test", baseURL: "http://fake.local", fetch: fetch as any, maxRetries: 0,
    openTelemetry: { tracerProvider: { getTracer: () => tracer } as any, traces: { contentMode: "content" } },
  });
  return { client: protectAnthropic(client, { onReport: () => {}, ...options }), spans };
}

const textOf = (m: any) => m.content[0].text;
async function read(stream: AsyncIterable<any>, until = "") {
  let text = "";
  for await (const e of stream) {
    if (e.type === "content_block_delta") text += e.delta.text;
    if (e.type === until) break;
  }
  return text;
}

const WAYS: Record<string, (c: Anthropic) => Promise<string>> = {
  create: async (c) => textOf(await c.messages.create(CALL)),
  "create, streamed": async (c) => read(await c.messages.create({ ...CALL, stream: true })),
  stream: async (c) => textOf(await c.messages.stream(CALL).finalMessage()),
  "stream, left before its end": (c) => read(c.messages.stream(CALL), "content_block_stop"),
  "beta stream": async (c) => textOf(await c.beta.messages.stream(CALL).finalMessage()),
  "a thread": async (c) => textOf(await c.beta.messages.thread({ model: "m", max_tokens: 50 }).send(ASK)),
  "a streamed thread": async (c) => textOf(await c.beta.messages.thread({ model: "m", max_tokens: 50 }).stream(ASK).finalMessage()),
};

it.each(Object.entries(WAYS).flatMap(([how, ask]) => [
  [how, "placeholders", ask] as const,
  [how, "masks", ask] as const,
]))("%s, with %s: the SDK's spans have no real value", async (_how, kind, ask) => {
  const { client, spans } = traced({ placeholders: kind === "placeholders" });
  expect(await ask(client)).toBe(kind === "masks" ? "Hi <SSN_1> bye" : `Hi ${SSN} bye`);
  await vi.waitFor(() => expect(spans.map((s) => s.ends)).toEqual([1]));
  const written = JSON.stringify(spans.map((s) => s.attributes));
  expect(written).toContain(kind === "masks" ? "[PII]" : "my ssn is <SSN_1>"); // the request is there, so content mode is on
  expect(written).not.toContain(SSN);
});

it("messages.stream() shows the application its own words", async () => {
  const stream = traced().client.messages.stream(CALL);
  await stream.finalMessage();
  expect(stream.messages.map((m) => (typeof m.content === "string" ? m.content : textOf(m)))).toEqual([ASK[0]!.content, `Hi ${SSN} bye`]);
});
