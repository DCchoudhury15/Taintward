import type { LanguageModelV4GenerateResult, LanguageModelV4StreamPart, LanguageModelV4Usage } from "@ai-sdk/provider";
import { Output, embedMany, generateText, streamText, tool, wrapEmbeddingModel, wrapLanguageModel } from "ai";
import { MockEmbeddingModelV4, MockLanguageModelV4, convertArrayToReadableStream } from "ai/test";
import { describe, expect, it, vi } from "vitest";
import { z } from "zod";
import { PlaceholderMap, PlaceholderRestoreError, taintwardEmbeddingMiddleware, taintwardMiddleware } from "../src/ai-sdk.js";

const usage: LanguageModelV4Usage = {
  inputTokens: { total: 1, noCache: 1, cacheRead: 0, cacheWrite: 0 },
  outputTokens: { total: 1, text: 1, reasoning: 0 },
} as LanguageModelV4Usage;
const stop = { unified: "stop", raw: "stop" } as const;

const SSN = "234-12-1234";
const EMAIL = "alice.lee@example.com";
const ASK = `Remind the owner of ${EMAIL} (SSN ${SSN}) about the form.`;

function textModel(answer: (prompt: string) => string) {
  return new MockLanguageModelV4({
    doGenerate: async (params) =>
      ({
        content: [{ type: "text", text: answer(JSON.stringify(params.prompt)) }],
        finishReason: stop,
        usage,
        warnings: [],
      }) as unknown as LanguageModelV4GenerateResult,
  });
}

describe("generate", () => {
  it("sends placeholders and restores the answer", async () => {
    const inner = textModel(() => "I will email <EMAIL_1> about SSN <SSN_1>.");
    const model = wrapLanguageModel({ model: inner, middleware: taintwardMiddleware() });
    const { text } = await generateText({ model, prompt: ASK });

    const sent = JSON.stringify(inner.doGenerateCalls[0]!.prompt);
    expect(sent).not.toContain(SSN);
    expect(sent).not.toContain(EMAIL);
    expect(sent).toContain("<EMAIL_1>");
    expect(sent).toContain("<SSN_1>");
    expect(text).toBe(`I will email ${EMAIL} about SSN ${SSN}.`);
  });

  it("adds one system line naming the placeholders", async () => {
    const inner = textModel(() => "ok");
    const model = wrapLanguageModel({ model: inner, middleware: taintwardMiddleware() });
    await generateText({ model, system: "You are helpful.", prompt: ASK });
    // Behind the application's own text: conversations with the same start
    // share it in the provider's prompt cache. And no second message, which
    // some servers refuse.
    const [system, ...others] = inner.doGenerateCalls[0]!.prompt;
    expect(system!.role).toBe("system");
    expect(system!.content).toMatch(/^You are helpful\.\n\n/);
    expect(system!.content).toContain("<EMAIL_1>, <SSN_1>");
    expect(others.map((m) => m.role)).toEqual(["user"]);
  });

  it("no instruction and no change when there is nothing sensitive", async () => {
    const inner = textModel(() => "4");
    const model = wrapLanguageModel({ model: inner, middleware: taintwardMiddleware() });
    const { text } = await generateText({ model, prompt: "What is 2 + 2?" });
    expect(inner.doGenerateCalls[0]!.prompt).toHaveLength(1);
    expect(text).toBe("4");
  });

  it("encrypted text of the provider goes back as it came, the rest of its search result is redacted", async () => {
    // Detection finds something in one of a hundred long ones by chance.
    const sealed = `gAAAAAB/${SSN}/Zk9Q==`;
    const inner = textModel(() => "ok");
    const model = wrapLanguageModel({ model: inner, middleware: taintwardMiddleware() });
    const options = { google: { thoughtSignature: sealed } };
    const row = { type: "web_search_result", url: "https://ok.example/", title: `about ${SSN}`, encryptedContent: sealed };
    const result = (value: object) => ({
      type: "tool-result" as const, toolCallId: "c1", toolName: "search", output: { type: "json" as const, value: value as any },
    });
    await generateText({
      model,
      messages: [
        { role: "user", content: ASK },
        {
          role: "assistant",
          content: [
            { type: "reasoning", text: `the SSN is ${SSN}`, providerOptions: options },
            { type: "tool-call", toolCallId: "c1", toolName: "search", input: { q: SSN }, providerExecuted: true, providerOptions: options },
            result([row]),
            { type: "tool-call", toolCallId: "c2", toolName: "own", input: {} },
          ],
        },
        { role: "tool", content: [{ ...result([row]), toolCallId: "c2", toolName: "own" }] },
      ],
    });
    const prompt = inner.doGenerateCalls[0]!.prompt;
    const [reasoning, call, found] = prompt.find((m) => m.role === "assistant")!.content as any[];
    expect([reasoning.providerOptions, call.providerOptions]).toEqual([options, options]);
    expect(found.output.value).toEqual([{ ...row, title: "about <SSN_1>" }]);
    // the result of the app's own tool is data
    expect(JSON.stringify(prompt.filter((m) => m.role === "tool"))).not.toContain(SSN);
    expect(JSON.stringify(prompt).replaceAll(sealed, "")).not.toContain(SSN);
  });

  it("instruction can be turned off", async () => {
    const inner = textModel(() => "ok");
    const model = wrapLanguageModel({ model: inner, middleware: taintwardMiddleware({ instruction: false }) });
    await generateText({ model, prompt: ASK });
    expect(inner.doGenerateCalls[0]!.prompt.every((m) => m.role !== "system")).toBe(true);
  });

  it("masks instead of placeholders", async () => {
    const inner = textModel(() => "ok");
    const model = wrapLanguageModel({ model: inner, middleware: taintwardMiddleware({ placeholders: false }) });
    await generateText({ model, prompt: ASK });
    const sent = JSON.stringify(inner.doGenerateCalls[0]!.prompt);
    expect(sent).toContain("[PII]");
    expect(sent).not.toContain("<SSN_1>");
    expect(sent).not.toContain(SSN);
  });

  it("restores rewritten forms and reports them", async () => {
    const onReport = vi.fn();
    const inner = textModel(() => "Emailed [EMAIL_1] and EMAIL_1.");
    const model = wrapLanguageModel({ model: inner, middleware: taintwardMiddleware({ onReport }) });
    const { text } = await generateText({ model, prompt: ASK });
    expect(text).toBe(`Emailed ${EMAIL} and ${EMAIL}.`);
    expect(onReport.mock.calls[0]![0].repaired).toEqual(["[EMAIL_1]", "EMAIL_1"]);
  });

  it("strict mode throws on an invented placeholder", async () => {
    const inner = textModel(() => "Also cc <EMAIL_7>.");
    const model = wrapLanguageModel({ model: inner, middleware: taintwardMiddleware({ strict: true }) });
    await expect(generateText({ model, prompt: ASK })).rejects.toBeInstanceOf(PlaceholderRestoreError);
  });

  it("restores tool call arguments, also with an escaped <", async () => {
    let received: unknown;
    const inner = new MockLanguageModelV4({
      doGenerate: [
        {
          content: [
            { type: "tool-call", toolCallId: "c1", toolName: "send_email", input: '{"to":"\\u003cEMAIL_1\\u003e","body":"hi"}' },
          ],
          finishReason: { unified: "tool-calls", raw: "tool_calls" },
          usage,
          warnings: [],
        } as unknown as LanguageModelV4GenerateResult,
      ],
    });
    const model = wrapLanguageModel({ model: inner, middleware: taintwardMiddleware() });
    await generateText({
      model,
      prompt: ASK,
      tools: {
        send_email: tool({
          inputSchema: z.object({ to: z.string(), body: z.string() }),
          execute: async (input) => {
            received = input;
            return "sent";
          },
        }),
      },
    });
    expect(received).toEqual({ to: EMAIL, body: "hi" });
  });

  it("redacts tool results in the next request", async () => {
    const inner = textModel(() => "done");
    const model = wrapLanguageModel({ model: inner, middleware: taintwardMiddleware() });
    await generateText({
      model,
      messages: [
        { role: "user", content: "look up customer 7" },
        { role: "assistant", content: [{ type: "tool-call", toolCallId: "c1", toolName: "lookup", input: { id: 7 } }] },
        {
          role: "tool",
          content: [{ type: "tool-result", toolCallId: "c1", toolName: "lookup", output: { type: "json", value: { email: EMAIL, ssn: SSN } } }],
        },
      ],
    });
    const sent = JSON.stringify(inner.doGenerateCalls[0]!.prompt);
    expect(sent).not.toContain(EMAIL);
    expect(sent).not.toContain(SSN);
    expect(sent).toContain("<EMAIL_1>");
  });

  it("a shared map keeps numbering across calls", async () => {
    const map = new PlaceholderMap();
    const inner = textModel(() => "ok");
    const model = wrapLanguageModel({ model: inner, middleware: taintwardMiddleware({ map }) });
    await generateText({ model, prompt: `first ${EMAIL}` });
    await generateText({ model, prompt: `second bob@example.org then ${EMAIL}` });
    const sent = JSON.stringify(inner.doGenerateCalls[1]!.prompt);
    expect(sent).toContain("<EMAIL_2> then <EMAIL_1>");
  });
});

describe("stream", () => {
  function streamModel(parts: LanguageModelV4StreamPart[]) {
    return new MockLanguageModelV4({ doStream: async () => ({ stream: convertArrayToReadableStream(parts) }) });
  }

  it("restores a placeholder split across chunks", async () => {
    const deltas = ["Mail sent to <EM", "AIL", "_1", "> and [SSN", "_1]", " ok"];
    const inner = streamModel([
      { type: "text-start", id: "t" },
      ...deltas.map((delta) => ({ type: "text-delta", id: "t", delta }) as LanguageModelV4StreamPart),
      { type: "text-end", id: "t" },
      { type: "finish", finishReason: stop, usage },
    ]);
    const model = wrapLanguageModel({ model: inner, middleware: taintwardMiddleware() });
    const result = streamText({ model, prompt: ASK });
    let out = "";
    for await (const t of result.textStream) out += t;
    expect(out).toBe(`Mail sent to ${EMAIL} and ${SSN} ok`);
  });

  it("an answer in a JSON format that was asked for stays valid JSON", async () => {
    // Its text is JSON for a program: a value with a quote needs its escape,
    // and a link in one string does not go on into the next.
    const map = new PlaceholderMap();
    map.placeholderFor('Al "Q" Lee', "PERSON");
    const answer = '{"site":"https://ok.example/","name":"<PERSON_1>","mail":"<EMAIL_1>"}';
    const want = { site: "https://ok.example/", name: 'Al "Q" Lee', mail: EMAIL };
    const output = Output.object({ schema: z.object({ site: z.string(), name: z.string(), mail: z.string() }) });
    const prompt = `I am Al "Q" Lee, ${EMAIL}`;

    const whole = wrapLanguageModel({ model: textModel(() => answer), middleware: taintwardMiddleware({ map }) });
    const { text, output: object } = await generateText({ model: whole, prompt, output });
    expect(object).toEqual(want);
    expect(text).toBe(JSON.stringify(want));

    const inner = streamModel([
      { type: "text-start", id: "t" },
      ...answer.match(/.{1,5}/g)!.map((delta) => ({ type: "text-delta", id: "t", delta }) as LanguageModelV4StreamPart),
      { type: "text-end", id: "t" },
      { type: "finish", finishReason: stop, usage },
    ]);
    const result = streamText({ model: wrapLanguageModel({ model: inner, middleware: taintwardMiddleware({ map }) }), prompt, output });
    let out = "";
    for await (const t of result.textStream) out += t;
    expect(out).toBe(JSON.stringify(want));
    expect(await result.output).toEqual(want);
  });

  it("emits held text when the stream has no text-end part", async () => {
    // The last delta ends in "<EMAIL_1>" plus a short word run, which the
    // restorer holds back until it knows more. Without a "text-end" part it
    // used to be dropped.
    const inner = streamModel([
      { type: "text-start", id: "t" },
      { type: "text-delta", id: "t", delta: "Mail sent to " },
      { type: "text-delta", id: "t", delta: "<EMAIL_1> ok" },
      { type: "finish", finishReason: stop, usage },
    ]);
    const model = wrapLanguageModel({ model: inner, middleware: taintwardMiddleware() });
    const result = streamText({ model, prompt: ASK });
    let out = "";
    for await (const t of result.textStream) out += t;
    expect(out).toBe(`Mail sent to ${EMAIL} ok`);
  });

  it("emits held text when the stream ends with no finish part", async () => {
    const mw = taintwardMiddleware();
    const params = (await mw.transformParams!({ type: "stream", params: { prompt: [{ role: "user", content: [{ type: "text", text: ASK }] }] } as any, model: {} as any })) as any;
    const parts: LanguageModelV4StreamPart[] = [
      { type: "text-start", id: "t" },
      { type: "text-delta", id: "t", delta: "Mail sent to <EMAIL_1> ok" },
    ];
    const { stream } = await mw.wrapStream!({
      doStream: async () => ({ stream: convertArrayToReadableStream(parts) }) as any,
      doGenerate: async () => ({}) as any,
      params,
      model: {} as any,
    });
    let out = "";
    for await (const p of stream as any) if (p.type === "text-delta") out += p.delta;
    expect(out).toBe(`Mail sent to ${EMAIL} ok`);
  });

  it("restores streamed tool input", async () => {
    let received: unknown;
    const inner = streamModel([
      { type: "tool-input-start", id: "c1", toolName: "send_email" },
      { type: "tool-input-delta", id: "c1", delta: '{"to":"<EMA' },
      { type: "tool-input-delta", id: "c1", delta: 'IL_1>"}' },
      { type: "tool-input-end", id: "c1" },
      { type: "tool-call", toolCallId: "c1", toolName: "send_email", input: '{"to":"<EMAIL_1>"}' },
      { type: "finish", finishReason: { unified: "tool-calls", raw: "tool_calls" }, usage },
    ]);
    const model = wrapLanguageModel({ model: inner, middleware: taintwardMiddleware() });
    const result = streamText({
      model,
      prompt: ASK,
      tools: {
        send_email: tool({
          inputSchema: z.object({ to: z.string() }),
          execute: async (input) => {
            received = input;
            return "sent";
          },
        }),
      },
    });
    await result.consumeStream();
    expect(received).toEqual({ to: EMAIL });
  });
});

describe("embedding middleware", () => {
  it("masks the texts sent to the embedding model", async () => {
    const seen: string[][] = [];
    const inner = new MockEmbeddingModelV4({
      doEmbed: async ({ values }: { values: string[] }) => {
        seen.push(values);
        return { embeddings: values.map(() => [0.1, 0.2]), warnings: [] };
      },
    });
    const model = wrapEmbeddingModel({ model: inner, middleware: taintwardEmbeddingMiddleware() });
    const { embeddings } = await embedMany({ model, values: ["mail alice.lee@example.com", "plain text"] });
    expect(embeddings).toHaveLength(2);
    expect(seen.flat()).toEqual(["mail [PII]", "plain text"]); // the mock embeds one value per call
  });
});
