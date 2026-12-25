// The OpenAI calls protectOpenAI covers besides chat, responses and
// embeddings: beta.responses, the older completions API (whole and
// streamed), moderations, decisions, responses.compact and
// responses.inputTokens.count. The same list as the Python SDK
// (tests/test_more_client_calls.py).

import OpenAI from "openai";
import { describe, expect, it } from "vitest";
import { protectOpenAI } from "../src/index.js";

const SSN = "234-12-1234";
const ASK = `my ssn is ${SSN}`;

const COMPLETION = {
  id: "t", object: "text_completion", created: 1, model: "m",
  choices: [{ index: 0, text: " got <SSN_1>", finish_reason: "stop", logprobs: null }],
};
const RESPONSE = {
  id: "r", object: "response", created_at: 1, model: "m", status: "completed",
  output: [{ id: "o", type: "message", role: "assistant", status: "completed", content: [{ type: "output_text", text: "got <SSN_1>", annotations: [] }] }],
};
const COMPACTION = {
  id: "cmp", object: "response.compaction", created_at: 1,
  output: [
    { id: "o", type: "message", role: "user", status: "completed", content: [{ type: "input_text", text: "my ssn is <SSN_1>" }] },
    { id: "s", type: "compaction", encrypted_content: "gAAAA-1" },
  ],
};
const MODERATION = { id: "mod", model: "m", results: [{ flagged: false, categories: {}, category_scores: {} }] };

function chunks(texts: string[], finish = true): string {
  const out = texts.map((t, i) => {
    const last = finish && i === texts.length - 1;
    const chunk = { id: "t", object: "text_completion", created: 1, model: "m", choices: [{ index: 0, text: t, logprobs: null, finish_reason: last ? "stop" : null }] };
    return `data: ${JSON.stringify(chunk)}\n\n`;
  });
  return out.join("") + "data: [DONE]\n\n";
}

type Sent = Array<{ path: string; text: string }>;

function client(sent: Sent, stream = "") {
  const fetch = async (url: unknown, init?: { body?: unknown }) => {
    const path = new URL(String(url)).pathname;
    const text = String(init?.body);
    sent.push({ path, text });
    if (JSON.parse(text).stream) return new Response(stream, { headers: { "content-type": "text/event-stream" } });
    if (path.endsWith("/completions")) return Response.json(COMPLETION);
    if (path.endsWith("/moderations")) return Response.json(MODERATION);
    if (path.endsWith("/input_tokens")) return Response.json({ object: "response.input_tokens", input_tokens: 9 });
    if (path.endsWith("/responses")) return Response.json(RESPONSE);
    if (path.endsWith("/compact")) return Response.json(COMPACTION);
    return Response.json({});
  };
  return protectOpenAI(new OpenAI({ apiKey: "test", baseURL: "http://fake.local/v1", fetch: fetch as any, maxRetries: 0 }), {
    onReport: () => {},
  });
}

const last = (sent: Sent) => sent[sent.length - 1]!;

describe("more OpenAI calls", () => {
  it("beta.responses.create is redacted and restored", async () => {
    const sent: Sent = [];
    const out: any = await (client(sent) as any).beta.responses.create({ model: "m", input: ASK });
    expect(last(sent).text).not.toContain(SSN);
    expect(last(sent).text).toContain("<SSN_1>");
    expect(out.output[0].content[0].text).toBe(`got ${SSN}`);
  });

  it("the older completions API is redacted and restored, with no placeholder line", async () => {
    const sent: Sent = [];
    const out = await client(sent).completions.create({ model: "m", prompt: ASK, suffix: `(${SSN})` });
    expect(last(sent).text).not.toContain(SSN);
    expect(JSON.parse(last(sent).text).prompt).toBe("my ssn is <SSN_1>");
    expect(last(sent).text.toLowerCase()).not.toContain("placeholder");
    expect(out.choices[0]!.text).toBe(` got ${SSN}`);
  });

  it("a streamed completion is restored across chunks", async () => {
    const sent: Sent = [];
    const stream = await client(sent, chunks([" got <SS", "N_1>", " ok"])).completions.create({ model: "m", prompt: ASK, stream: true });
    const texts: string[] = [];
    for await (const c of stream) texts.push(c.choices[0]!.text);
    expect(last(sent).text).not.toContain(SSN);
    expect(texts.join("")).toBe(` got ${SSN} ok`);
    expect(texts.some((t) => t.includes("<SS") || t.includes("N_1>"))).toBe(false);
  });

  it("held text goes into the finish chunk, or one extra chunk when there is none", async () => {
    let sent: Sent = [];
    let texts: string[] = [];
    for await (const c of await client(sent, chunks([" got <SS", "N"])).completions.create({ model: "m", prompt: ASK, stream: true })) {
      texts.push(c.choices[0]!.text);
    }
    expect(texts).toEqual([" got ", "<SSN"]);
    sent = [];
    texts = [];
    for await (const c of await client(sent, chunks([" got <SS"], false)).completions.create({ model: "m", prompt: ASK, stream: true })) {
      texts.push(c.choices[0]!.text);
    }
    expect(texts).toEqual([" got ", "<SS"]);
  });

  it("moderations, decisions and input token counts are redacted, with no placeholder line", async () => {
    const sent: Sent = [];
    const c: any = client(sent);
    const res = await c.moderations.create({ input: ASK });
    expect(res.results[0].flagged).toBe(false);
    const calls = [
      () => c.moderations.create({ input: ASK }),
      () => c.responses.inputTokens.count({ model: "m", input: ASK }),
      () => c.beta.responses.inputTokens.count({ model: "m", input: ASK }),
      () => c.decisions.create({ model: "m", input: ASK, questions: [] }),
    ];
    for (const call of calls) {
      const before = sent.length;
      await Promise.resolve(call()).catch(() => {});
      expect(sent.length).toBe(before + 1);
      expect(last(sent).text).not.toContain(SSN);
      expect(last(sent).text).toContain("<SSN_1>");
      expect(last(sent).text.toLowerCase()).not.toContain("placeholder");
    }
  });

  // The answer has all messages of the user in it, and a summary that the
  // model wrote: it is told to keep the placeholders there.
  it.each([false, true])("a compaction is redacted and restored (beta: %s)", async (beta) => {
    const sent: Sent = [];
    const c: any = client(sent);
    const { output } = await (beta ? c.beta : c).responses.compact({ model: "m", input: ASK, instructions: "Be short" });
    const body = JSON.parse(last(sent).text);
    expect(body.input).toBe("my ssn is <SSN_1>");
    expect(body.instructions).toMatch(/^Be short\n\n.*placeholders: <SSN_1>\./);
    expect(output[0].content[0].text).toBe(ASK);
    expect(output[1].encrypted_content).toBe("gAAAA-1");
  });

  it("the questions of decisions.create are redacted too", async () => {
    const sent: Sent = [];
    const questions = [{ type: "predicate", instructions: `Is the SSN ${SSN} on the list?` }];
    await Promise.resolve((client(sent) as any).decisions.create({ model: "m", input: "hello", questions })).catch(() => {});
    expect(last(sent).text).not.toContain(SSN);
    expect(JSON.parse(last(sent).text).questions[0].type).toBe("predicate");
  });

  it("new metadata of a stored answer is masked", async () => {
    const sent: Sent = [];
    await client(sent).chat.completions.update("c1", { metadata: { customer: ASK, plan: "pro" } });
    expect(sent.map((s) => s.path)).toEqual(["/v1/chat/completions/c1"]);
    expect(JSON.parse(last(sent).text)).toEqual({ metadata: { customer: "my ssn is [PII]", plan: "pro" } });
  });

  it("a copy made with withOptions() covers them too", async () => {
    const sent: Sent = [];
    const copy = client(sent).withOptions({ timeout: 5000 });
    await copy.completions.create({ model: "m", prompt: ASK });
    await copy.moderations.create({ input: ASK });
    expect(sent.length).toBe(2);
    expect(sent.every((s) => !s.text.includes(SSN))).toBe(true);
  });
});
