// Values in places that are easy to miss: deep in a payload, behind a toJSON,
// inside a text file. And what cannot be read is not sent.

import Anthropic from "@anthropic-ai/sdk";
import OpenAI from "openai";
import { describe, expect, it } from "vitest";
import { PlaceholderMap, protectAnthropic, protectOpenAI, redactPayload } from "../src/index.js";
import { redactStructure } from "../src/structure.js";

const SSN = "234-12-1234";
const TEXT = `SSN ${SSN}`;

/** `levels` objects or lists around a value. */
function nested(value: unknown, levels: number, wrap: (v: unknown) => unknown): unknown {
  for (let i = 0; i < levels; i++) value = wrap(value);
  return value;
}
const WRAPS: Record<string, (v: unknown) => unknown> = { object: (v) => ({ a: v }), list: (v) => [v] };
const PAYLOADS: [string, unknown][] = [["a text", TEXT], ["a value under its key", { ssn: 234121234 }], ["a key", { [TEXT]: 1 }]];

/** A client whose requests are only recorded. */
function clients() {
  const sent: string[] = [];
  const fetch = (async (_url: string, init: any) => {
    sent.push(String(init.body));
    return new Response(JSON.stringify({ object: "list", data: [], content: [], choices: [], output: [] }), {
      headers: { "content-type": "application/json" },
    });
  }) as any;
  const options = { apiKey: "test", baseURL: "http://fake.local/v1", fetch, maxRetries: 0 };
  return {
    sent,
    body: () => JSON.parse(sent.at(-1)!),
    openai: protectOpenAI(new OpenAI(options), { onReport: () => {} }),
    anthropic: protectAnthropic(new Anthropic(options), { onReport: () => {} }),
  };
}
const ask = (content: any) => ({ model: "m", max_tokens: 9, messages: [{ role: "user" as const, content }] });

describe("nesting", () => {
  // The first version stopped looking at level 64, and passed on the rest.
  it.each([1, 62, 63, 64, 65, 66, 70, 500])("a value %d levels deep is found, for every destination", (levels) => {
    for (const wrap of Object.values(WRAPS)) {
      for (const [, value] of PAYLOADS) {
        const payload = nested(value, levels, wrap);
        for (const destination of ["llm", "external", "rag", "internal"]) {
          expect(JSON.stringify(redactPayload(payload, destination))).not.toMatch(/234-12-1234|234121234/);
        }
        for (const out of [redactPayload(payload, "llm", { placeholders: new PlaceholderMap() }), redactStructure(payload, new PlaceholderMap())]) {
          expect(JSON.stringify(out)).toContain("<SSN_1>");
          expect(JSON.stringify(out)).not.toMatch(/234-12-1234|234121234/);
        }
      }
    }
  });

  it("a deep tool call is restored in the answer", () => {
    const map = new PlaceholderMap();
    const payload = nested(TEXT, 300, WRAPS.object!);
    expect(map.restore(redactPayload(payload, "llm", { placeholders: map }))).toEqual(payload);
  });

  const circular: Record<string, unknown> = { text: TEXT };
  circular.self = circular;
  const TOO_DEEP: [string, unknown][] = [["contains itself", circular], ["is 100,000 levels deep", nested(TEXT, 100_000, WRAPS.object!)]];

  it.each(TOO_DEEP)("a payload that %s is refused, not passed on", async (_, payload) => {
    const refused = "taintward: payload contains itself or is nested too deep to redact";
    expect(() => redactPayload(payload, "external")).toThrow(new RangeError(refused));
    expect(() => redactStructure(payload, new PlaceholderMap())).toThrow(new RangeError(refused));
    const { sent, openai, anthropic } = clients();
    const calls: [string, () => Promise<unknown>][] = [
      ["chat", async () => openai.chat.completions.create(ask([payload]))],
      ["responses", async () => openai.responses.create({ model: "m", input: [payload] as any })],
      ["embeddings", async () => openai.embeddings.create({ model: "m", input: payload as any })],
      ["moderations", async () => openai.moderations.create({ input: payload as any })],
      ["anthropic", async () => anthropic.messages.create(ask([{ type: "tool_use", id: "t", name: "f", input: payload }]))],
      ["count", async () => anthropic.messages.countTokens(ask([{ type: "tool_use", id: "t", name: "f", input: payload }]))],
      ["batch", async () => anthropic.messages.batches.create({ requests: [{ custom_id: "a", params: ask([payload]) }] })],
    ];
    for (const [name, call] of calls) await expect(call(), name).rejects.toThrow(RangeError);
    expect(sent).toEqual([]);
  });
});

describe("objects that say themselves what they consist of", () => {
  class Customer {
    #ssn = SSN;
    note = "kept out of the request";
    toJSON() {
      return { name: "a", ssn: this.#ssn };
    }
  }
  const VALUES: [string, unknown, unknown][] = [
    ["a URL", new URL(`https://ok.example/?ssn=${SSN}`), "https://ok.example/?ssn=<SSN_1>"],
    ["a class instance", new Customer(), { name: "a", ssn: "<SSN_1>" }],
    ["a list of them", [new Customer()], [{ name: "a", ssn: "<SSN_1>" }]],
    ["a boxed text", new String(TEXT), "SSN <SSN_1>"],
    ["a date", new Date(0), "1970-01-01T00:00:00.000Z"],
  ];

  it.each(VALUES)("%s in the arguments of an earlier tool call", async (_, value, want) => {
    const { body, openai, anthropic } = clients();
    const block = { type: "tool_use" as const, id: "t", name: "f", input: { value } };
    await anthropic.messages.create({ ...ask("Hi"), messages: [{ role: "assistant", content: [block] }] });
    expect(body().messages[0].content[0].input).toEqual({ value: want });
    await openai.moderations.create({ input: [{ value }] as any });
    expect(body()).toEqual({ input: [{ value: want }] });
  });

  it("a request that is one", async () => {
    const { body, openai } = clients();
    const request = { toJSON: () => ask(TEXT), stream: false, model: "m", messages: [] };
    await openai.chat.completions.create(request as any);
    expect(JSON.stringify(body())).not.toContain(SSN);
    expect(body().messages.at(-1).content).toBe("SSN <SSN_1>");
  });
});

const b64 = (data: string | Uint8Array) => Buffer.from(data as string).toString("base64");

describe("files in a message", () => {
  // The ways to put a file into a message: OpenAI, and LangChain old and new.
  const FILES: Record<string, (mime: string, data: string) => any> = {
    openai: (mime, data) => ({ type: "file", file: { filename: "a", file_data: `data:${mime};base64,${data}` } }),
    "langchain v0": (mime, data) => ({ type: "file", source_type: "base64", mime_type: mime, data }),
    "langchain v1": (mime, data) => ({ type: "file", mime_type: mime, base64: data }),
  };
  const redacted = (part: unknown): any => (redactStructure([{ role: "user", content: [part] }], new PlaceholderMap()) as any)[0].content[0];

  it.each(Object.entries(FILES))("a text file is read like text (%s)", (_, file) => {
    const json = "application/json; charset=utf-8";
    expect(redacted(file("text/csv", b64(TEXT)))).toEqual(file("text/csv", b64("SSN <SSN_1>")));
    expect(redacted(file(json, b64(`{"ssn": "${SSN}"}`)))).toEqual(file(json, b64('{"ssn": "<SSN_1>"}')));
    expect(redacted(file("application/pdf", b64(`%PDF ${SSN}`)))).toEqual(file("application/pdf", b64(`%PDF ${SSN}`)));
  });

  it.each([
    ["UTF-8 with a mark", Buffer.from(`\ufeffSSN é ${SSN}`), Buffer.from("\ufeffSSN é <SSN_1>")],
    ["UTF-16", Buffer.from(`\ufeff${TEXT}`, "utf16le"), Buffer.from("\ufeffSSN <SSN_1>", "utf16le")],
    ["UTF-16, big end first", Buffer.from(`\ufeff${TEXT}`, "utf16le").swap16(), Buffer.from("\ufeffSSN <SSN_1>", "utf16le").swap16()],
    ["Latin-1", Buffer.from(`caf\xe9 ${SSN}`, "latin1"), Buffer.from("caf\xe9 <SSN_1>", "latin1")],
  ])("a text file in %s", (_, data, want) => {
    expect(redacted(FILES.openai!("text/plain", b64(data)))).toEqual(FILES.openai!("text/plain", b64(want)));
  });

  it.each<[string, string]>([[TEXT, "SSN <SSN_1>"], [SSN, "<SSN_1>"], ["+14155550123", "<PHONE_1>"], [b64("nothing in it"), b64("nothing in it")], ["", ""]])(
    "a text under a file key that is no base64: %s",
    (text, want) => {
      const part = { type: "file", mime_type: "text/plain", data: text };
      expect(redacted(part)).toEqual({ ...part, data: want });
    },
  );

  // Base64 of an image has something that looks like a phone number every few
  // hundred kilobytes. A change there breaks the picture.
  it.each<any>([
    ...Object.values(FILES).map((file) => file("application/pdf", "////+14155550123")),
    { type: "image", mime_type: "image/png", base64: "////+14155550123" },
    { type: "audio", mime_type: "audio/wav", base64: "////+14155550123" },
    { type: "image_url", image_url: { url: "data:image/png;base64,////+14155550123" } },
    { type: "image", source: { type: "base64", media_type: "image/png", data: "////+14155550123" } },
  ])("images and other files are not changed: $type $mime_type", (part) => {
    expect(redactStructure("call ////+14155550123", new PlaceholderMap())).toBe("call ////<PHONE_1>");
    expect(redacted(part)).toEqual(part);
  });
});

describe("embeddings", () => {
  it.each<[string, any, any]>([
    ["one text", TEXT, "SSN [PII]"],
    ["a list", [TEXT, "Hi"], ["SSN [PII]", "Hi"]],
    ["token ids", [234121234, 5], [234121234, 5]],
    ["lists of token ids", [[234121234], [5]], [[234121234], [5]]],
    ["texts and numbers", [TEXT, 5], ["SSN [PII]", 5]],
    ["a value that only its key gives away", [{ ssn: 234121234 }], [{ ssn: "[PII]" }]],
  ])("%s", async (_, input, want) => {
    const { body, openai } = clients();
    await openai.embeddings.create({ model: "m", input, encoding_format: "float", user: `me ${SSN}` });
    expect(body()).toEqual({ model: "m", input: want, encoding_format: "float", user: "me [PII]" });
  });
});

describe("request options", () => {
  it("a promise in place of the options is refused: its body could not be read", async () => {
    const { sent, openai, anthropic } = clients();
    const options = Promise.resolve({ body: ask(TEXT) }) as any;
    await expect((async () => openai.chat.completions.create(ask("Hi"), options))()).rejects.toThrow(TypeError);
    await expect((async () => anthropic.messages.create(ask("Hi"), options))()).rejects.toThrow(TypeError);
    expect(sent).toEqual([]);
  });

  const bytes = new TextEncoder().encode(JSON.stringify(ask(TEXT)));
  it.each<[string, () => unknown]>([
    ["bytes", () => bytes],
    ["a buffer", () => bytes.buffer],
    ["a file", () => new Blob([bytes])],
    ["a stream", () => new Blob([bytes]).stream()],
    ["a form", () => new URLSearchParams({ text: TEXT })],
    ["a text", () => TEXT],
    ["a generator", function* () { yield bytes; }],
  ])("a body that cannot be read is refused: %s", async (_, make) => {
    const { sent, openai, anthropic } = clients();
    const calls: ((options: any) => Promise<unknown>)[] = [
      async (options) => openai.chat.completions.create(ask("Hi"), options),
      async (options) => openai.embeddings.create({ model: "m", input: "Hi" }, options),
      async (options) => openai.moderations.create({ input: "Hi" }, options),
      async (options) => openai.conversations.update("c", { metadata: {} }, options),
      async (options) => anthropic.messages.create(ask("Hi"), options),
      async (options) => anthropic.messages.batches.create({ requests: [] }, options),
    ];
    for (const call of calls) await expect(call({ body: make() })).rejects.toThrow("taintward: cannot read a request that is not an object; nothing was sent");
    expect(sent).toEqual([]);
  });

  it("a body in the options takes the place of the request", async () => {
    const { body, openai, anthropic } = clients();
    await openai.chat.completions.create(ask("Hi"), { body: ask(TEXT) });
    expect(body().messages.at(-1).content).toBe("SSN <SSN_1>");
    await anthropic.messages.create(ask("Hi"), { body: ask(TEXT) });
    expect(body().messages.at(-1).content).toBe("SSN <SSN_1>");
  });
});
