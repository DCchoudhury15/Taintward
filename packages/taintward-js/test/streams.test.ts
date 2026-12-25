// What a stream of the OpenAI and Anthropic clients holds besides the pieces of
// a text, and when the end of a text comes out that was held back (it could be
// the start of a placeholder). The same checks as in tests/test_stream_restore.py.

import Anthropic from "@anthropic-ai/sdk";
import OpenAI from "openai";
import { describe, expect, it } from "vitest";
import { protectAnthropic, protectOpenAI } from "../src/index.js";

const SSN = "234-12-1234";
const ASK = `my ssn is ${SSN}`;
const LAST = "It is <SSN"; // this could go on as a placeholder

type Event = Record<string, any>;
/** A fake API that answers with these events. */
const api = (events: Event[]) => async () =>
  new Response(events.map((e) => (e.type ? `event: ${e.type}\n` : "") + `data: ${JSON.stringify(e)}\n\n`).join(""), {
    headers: { "content-type": "text/event-stream" },
  });
const options = (events: Event[]) => ({ apiKey: "test", baseURL: "http://fake.local/v1", fetch: api(events) as any, maxRetries: 0 });
const claude = (events: Event[]) => protectAnthropic(new Anthropic(options(events)), { onReport: () => {} });
const openai = (events: Event[]) => protectOpenAI(new OpenAI(options(events)), { onReport: () => {} });

async function all(stream: AsyncIterable<any>): Promise<any[]> {
  const out: any[] = [];
  for await (const e of stream) out.push(e);
  return out;
}

const CALL = { model: "claude-test", max_tokens: 50, messages: [{ role: "user" as const, content: ASK }] };
const START = {
  type: "message_start",
  message: { id: "m", type: "message", role: "assistant", model: "claude-test", content: [], stop_reason: null, stop_sequence: null, usage: { input_tokens: 9, output_tokens: 1 } },
};
const DELTA = { type: "message_delta", delta: { stop_reason: "end_turn", stop_sequence: null }, usage: { output_tokens: 12 } };
const STOP = { type: "message_stop" };

// What does not come in pieces: results of tools that the provider runs, and citations.
const WHOLE: Event[] = [
  { type: "server_tool_use", id: "s1", name: "web_search", input: { query: "<SSN_1>" } },
  { type: "web_search_tool_result", tool_use_id: "s1", content: [{ type: "web_search_result", title: "About <SSN_1>", url: "https://ok.example/", page_age: null, encrypted_content: "gAAAA-1" }] },
  { type: "code_execution_tool_result", tool_use_id: "s2", content: { type: "code_execution_result", stdout: "found <SSN_1>", stderr: "", return_code: 0, content: [] } },
  { type: "mcp_tool_result", tool_use_id: "s3", is_error: false, content: [{ type: "text", text: "row <SSN_1>", citations: null }] },
  { type: "text", text: "It is <SSN_1>.", citations: [{ type: "char_location", cited_text: "my ssn is <SSN_1>", document_index: 0, document_title: "<SSN_1>.txt", file_id: null, start_char_index: 0, end_char_index: 9 }] },
];

describe("Anthropic", () => {
  it("what does not come in pieces is restored", async () => {
    const events = WHOLE.flatMap((block, index) => [
      { type: "content_block_start", index, content_block: block.type === "text" ? { type: "text", text: "", citations: [] } : block },
      ...(block.type !== "text" ? [] : [
        { type: "content_block_delta", index, delta: { type: "citations_delta", citation: block.citations[0] } },
        { type: "content_block_delta", index, delta: { type: "text_delta", text: block.text } },
      ]),
      { type: "content_block_stop", index },
    ]);
    const final = await claude([START, ...events, DELTA, STOP]).beta.messages.stream(CALL).finalMessage();
    expect(JSON.parse(JSON.stringify(final.content))).toEqual(JSON.parse(JSON.stringify(WHOLE).replaceAll("<SSN_1>", SSN)));
  });

  it("a block can start with a text", async () => {
    const events = [
      { type: "content_block_start", index: 0, content_block: { type: "text", text: "It is <SS" } },
      { type: "content_block_delta", index: 0, delta: { type: "text_delta", text: "N_1>." } },
      { type: "content_block_stop", index: 0 },
    ];
    const final = await claude([START, ...events, DELTA, STOP]).messages.stream(CALL).finalMessage();
    expect((final.content[0] as any).text).toBe(`It is ${SSN}.`);
  });

  it.each([{ type: "content_block_stop", index: 0 }, DELTA, STOP])("held text comes before the event that ends it: $type", async (end) => {
    const text = [
      { type: "content_block_start", index: 0, content_block: { type: "text", text: "" } },
      { type: "content_block_delta", index: 0, delta: { type: "text_delta", text: LAST } },
    ];
    const out = await all(await claude([START, ...text, end]).messages.create({ ...CALL, stream: true }));
    expect(out.at(-1).type).toBe(end.type);
    const deltas = out.slice(2, -1);
    expect(deltas.map((e) => [e.type, e.index, e.delta.type])).toEqual(deltas.map(() => ["content_block_delta", 0, "text_delta"]));
    expect(deltas.map((e) => e.delta.text).join("")).toBe(LAST);
  });
});

describe("OpenAI Responses", () => {
  const AT = { item_id: "m1", output_index: 0, content_index: 0 };
  const RESPONSE = { id: "r", object: "response", output: [] };
  const ask = (events: Event[]) => openai(events).responses.create({ model: "m", input: ASK, stream: true }).then(all);

  it.each<[string, Event]>([
    ["response.output_text.done", { text: LAST, ...AT }],
    ["response.output_item.done", { output_index: 0, item: { id: "m1", type: "message", content: [] } }],
    ["response.completed", { response: RESPONSE }],
    ["response.incomplete", { response: RESPONSE }],
    ["response.failed", { response: RESPONSE }],
  ])("held text comes before the event that ends it: %s", async (type, end) => {
    const out = await ask([{ type: "response.output_text.delta", delta: LAST, ...AT }, { type, ...end }]);
    expect(out.at(-1).type).toBe(type);
    expect(out.slice(0, -1).map((e) => e.delta).join("")).toBe(LAST);
    expect(out.slice(0, -1).every((e) => e.type === "response.output_text.delta" && e.item_id === "m1")).toBe(true);
  });

  it("the end of another text does not bring it out", async () => {
    const other = { item_id: "m2", output_index: 1, content_index: 0 };
    const out = await ask([
      { type: "response.output_text.delta", delta: "It is <SSN", ...AT },
      { type: "response.output_text.done", text: "Hi", ...other },
      { type: "response.output_text.delta", delta: "_1>.", ...AT },
      { type: "response.output_text.done", text: "It is <SSN_1>.", ...AT },
    ]);
    expect(out.filter((e) => e.item_id === "m1" && "delta" in e).map((e) => e.delta).join("")).toBe(`It is ${SSN}.`);
  });

  it("an annotation is restored", async () => {
    const annotation = { type: "file_citation", file_id: "f1", filename: "<SSN_1>.txt", index: 3 };
    const [out] = await ask([{ type: "response.output_text.annotation.added", annotation_index: 0, annotation, ...AT }]);
    expect(out.annotation).toEqual({ ...annotation, filename: `${SSN}.txt` });
  });
});

describe("LiteLLM's additions to OpenAI's format", () => {
  const chunk = (delta: Event, finish_reason: string | null = null) => ({ id: "c", object: "chat.completion.chunk", created: 1, model: "m", choices: [{ index: 0, delta, finish_reason }] });

  it("thinking, citations and results of tools are restored", async () => {
    const found = [{ type: "code_execution_tool_result", content: { stdout: "found <SSN_1>" } }];
    const out = await all(await openai([
      chunk({ reasoning_content: "They are <SS", thinking_blocks: [{ type: "thinking", thinking: "They are <SS" }] }),
      chunk({ reasoning_content: "N_1>", thinking_blocks: [{ type: "thinking", thinking: "N_1>", signature: null }] }),
      chunk({ thinking_blocks: [{ type: "thinking", thinking: "", signature: "sig" }] }),
      chunk({ content: "Hi <SSN_1>", provider_specific_fields: { content: "Hi <SSN_1>", code_execution_results: found } }),
      chunk({ content: " bye <SSN" }),
      chunk({}, "stop"),
    ]).chat.completions.create({ model: "m", messages: CALL.messages, stream: true }));
    const deltas = out.map((c) => c.choices[0].delta);
    expect(deltas.map((d) => d.reasoning_content ?? "").join("")).toBe(`They are ${SSN}`);
    expect(deltas.flatMap((d) => d.thinking_blocks ?? []).map((b) => b.thinking).join("")).toBe(`They are ${SSN}`);
    expect(deltas.map((d) => d.content ?? "").join("")).toBe(`Hi ${SSN} bye <SSN`);
    const { content, provider_specific_fields: extra } = deltas.find((d) => d.provider_specific_fields);
    expect(extra).toEqual({ content, code_execution_results: [{ type: "code_execution_tool_result", content: { stdout: `found ${SSN}` } }] });
    expect(out.at(-1).choices[0].finish_reason).toBe("stop"); // the held text is in the last chunk, not behind it
  });
});
