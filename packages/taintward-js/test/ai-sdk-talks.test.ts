// Conversations through the AI SDK: its functions and its provider packages as
// they are, over the fake APIs. What an answer turns into on its way into the
// next request is up to them.

import { createAnthropic } from "@ai-sdk/anthropic";
import { createOpenAI } from "@ai-sdk/openai";
import {
  convertToModelMessages, generateText, isStepCount, jsonSchema, pruneMessages, readUIMessageStream, streamText, tool, wrapLanguageModel,
  type ModelMessage, type UIMessage,
} from "ai";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { taintwardMiddleware, type TaintwardMiddlewareOptions } from "../src/ai-sdk.js";
import { forgetConversations } from "../src/history.js";
import {
  ALICE, BOB, C, CAROL, FLOWS, LINE, MADE_UP, MessagesApi, RAW, ResponsesApi, SSN, T, U, X, blocksOf, mails, message, shown,
  type Block, type Message,
} from "./fake-api.js";

(globalThis as any).AI_SDK_LOG_WARNINGS = false; // about models that it does not know

afterEach(forgetConversations); // the tests send the same messages

/** Each request comes to another process, which knows nothing of the ones before. */
let apart = false;
const HOW = [["generateText", false, false], ["streamText", true, false], ["generateText in other processes", false, true], ["streamText in other processes", true, true]] as const;

type Json = Record<string, any>;

const tools = { lookup: tool({ description: "Look something up", inputSchema: jsonSchema<Json>({ type: "object" }) }) };
const user = (content: string): ModelMessage => ({ role: "user", content });
const results = (...blocks: Block[]): ModelMessage => ({
  role: "tool",
  content: blocks.map((b) => ({ type: "tool-result", toolCallId: b.tool_use_id, toolName: "lookup", output: { type: "text", value: b.content } })),
});
const result = (id: string, content: string) => results({ tool_use_id: id, content });
/** A message of FLOWS for the AI SDK. */
const modelMessage = (m: Message) => (typeof m.content === "string" ? user(m.content) : results(...m.content));

const plain = <T>(value: T): T => JSON.parse(JSON.stringify(value));
const guard = (model: any, options: TaintwardMiddlewareOptions = {}) =>
  wrapLanguageModel({ model, middleware: taintwardMiddleware({ onReport: () => {}, ...options }) });
const claude = (api: MessagesApi, options?: TaintwardMiddlewareOptions) =>
  guard(createAnthropic({ apiKey: "t", baseURL: "http://fake.local/v1", fetch: api.fetch as any })("claude-test"), options);
const openai = (api: ResponsesApi, model = "gpt-test") =>
  guard(createOpenAI({ apiKey: "t", baseURL: "http://fake.local/v1", fetch: api.fetch as any })(model));

/** An application that keeps the history as JSON. */
class Chat {
  history: ModelMessage[] = [];
  /** The last answer. */
  last: { id?: string; metadata?: Json } = {};

  constructor(readonly model: any, readonly stream = false, readonly settings: Json = {}) {}

  async ask(messages: ModelMessage[], providerOptions?: Json): Promise<ModelMessage[]> {
    if (apart) forgetConversations();
    const request: any = { model: this.model, messages, tools, maxOutputTokens: 9, maxRetries: 0, ...this.settings, ...(providerOptions && { providerOptions }) };
    const r: any = this.stream ? streamText({ ...request, onError: () => {} }) : await generateText(request);
    if (this.stream) await r.consumeStream();
    this.last = { id: (await r.response).id, metadata: await r.providerMetadata };
    const got: ModelMessage[] = plain(await r.responseMessages);
    const marks: Json[] = [];
    shown(got, marks);
    for (const v of RAW) expect(JSON.stringify(marks)).not.toContain(v);
    return got;
  }

  /** Send a message. Returns the text of the answer. */
  async say(next: ModelMessage | string, providerOptions?: Json): Promise<string> {
    this.history.push(typeof next === "string" ? user(next) : next);
    const got = await this.ask(plain(this.history), providerOptions);
    this.history.push(...got);
    return textOf(got);
  }
}

const partsOf = (messages: ModelMessage[]) =>
  messages.flatMap((m): Json[] => (typeof m.content === "string" ? [{ type: "text", text: m.content }] : m.content));
/** All text but summaries. */
const textOf = (messages: ModelMessage[]): string =>
  partsOf(messages).filter((p) => p.type === "text" && p.providerOptions?.anthropic?.type !== "compaction").map((p) => p.text).join("");

describe.each(HOW)("Claude, %s", (_, stream, other) => {
  beforeEach(() => void (apart = other));

  it.each(Object.keys(FLOWS))("the conversation stays valid: %s", async (name) => {
    const { ask, answers, more } = FLOWS[name]!;
    const api = new MessagesApi(answers);
    const chat = new Chat(claude(api), stream, { system: "You help." });
    for (const next of [user(ask), ...more.map(modelMessage)]) await chat.say(next);
    api.check(answers.length);
    const answered = shown(partsOf(chat.history.filter((m) => m.role === "assistant"))) as Json[];
    expect(JSON.stringify(answered)).not.toContain("<EMAIL_1>");
    expect(JSON.stringify(answered.filter((p) => p.type !== "reasoning"))).not.toContain("EMAIL_1");
  });

  it.each(Object.keys(FLOWS))("old reasoning can be left out: %s", async (name) => {
    const flow = FLOWS[name]!;
    const answers = [...flow.answers, [T(), X("And <EMAIL_1>.")], [X("Bye.")]];
    const api = new MessagesApi(answers);
    const chat = new Chat(claude(api), stream);
    for (const next of [user(flow.ask), ...flow.more.map(modelMessage), user("Next"), user("Last")]) {
      const last = chat.history.findLastIndex((m) => m.role === "assistant");
      const [old, newest] = [chat.history.slice(0, last + 1), chat.history.slice(last + 1)];
      chat.history = [...pruneMessages({ messages: old, reasoning: "before-last-message" }), ...newest];
      await chat.say(next);
    }
    api.check(answers.length);
  });

  it("a mark for the cache that moves", async () => {
    // Anthropic's own advice for long conversations: mark the newest message.
    const { ask, answers, more } = FLOWS["a value is recognized later"]!;
    const api = new MessagesApi(answers);
    const chat = new Chat(claude(api), stream, {
      system: { role: "system", content: "You help.", providerOptions: { anthropic: { cacheControl: { type: "ephemeral" } } } },
    });
    for (const next of [user(ask), ...more.map(modelMessage)]) {
      const messages = plain([...chat.history, next]);
      messages.at(-1)!.providerOptions = { anthropic: { cacheControl: { type: "ephemeral" } } };
      chat.history.push(next, ...(await chat.ask(messages)));
    }
    api.check(3);
    expect(api.bodies.map((b) => JSON.stringify(b).split("cache_control").length - 1)).toEqual([2, 2, 2]);
  });

  it("the line for the model stays where it was", async () => {
    const { ask, answers, more } = FLOWS["the first value comes from a tool"]!;
    const api = new MessagesApi([...answers, [X("Yes.")]]);
    const chat = new Chat(claude(api), stream, { system: "You help." });
    for (const next of [user(ask), ...more.map(modelMessage), user("Sure?")]) await chat.say(next);
    api.check(4);
    expect(api.bodies.map((b) => b.system.map((s: Block) => s.text))).toEqual(Array(4).fill(["You help."]));
    expect(api.lines()).toEqual([[], [2], [2], [2]]); // behind the first result that has a placeholder
    expect(blocksOf(api.bodies[2]!.messages[2]).map((b) => b.type)).toEqual(["tool_result", "text"]);
  });

  it("an agent that uses tools on its own", async () => {
    // All steps in one call: the SDK sends the answers and the results back.
    const got: unknown[] = [];
    const lookup = tool({
      description: "Look something up", inputSchema: jsonSchema<Json>({ type: "object" }),
      execute: async (input) => {
        got.push(input);
        return got.length === 1 ? { name: "the boss", email: ALICE } : `sent to ${ALICE}, SSN ${SSN}`;
      },
    });
    const api = new MessagesApi([
      [T("I look up <EMAIL_1>, or EMAIL_1"), U("t1", { q: "<EMAIL_1>" })], [T(), X("Now I write."), T("ok"), U("t2", { to: "<EMAIL_2>", cc: null })],
      [T("Done"), X("<EMAIL_2> (<SSN_1>) has it, <EMAIL_1>.")],
    ]);
    const chat = new Chat(claude(api), stream, { tools: { lookup }, stopWhen: isStepCount(5) });
    expect(await chat.say(`I am ${BOB}. Write to my boss.`)).toBe(`Now I write.${ALICE} (${SSN}) has it, ${BOB}.`);
    expect(got).toEqual([{ q: BOB }, { to: ALICE, cc: null }]);
    api.check(3);
    api.answers = [[X("To <EMAIL_2>.")]];
    expect(await chat.say("To whom?")).toBe(`To ${ALICE}.`);
    api.check(4);
  });

  it("a result that must stand alone gets no text", async () => {
    // After a call from code that runs at the provider, a text next to the
    // results is refused. The next message takes the line.
    const call = { ...U("t1", { id: 42 }), caller: { type: "code_execution_20260120", tool_id: "srv1" } };
    const api = new MessagesApi([[T(), call], [T(), X("It is <EMAIL_1>.")], [X("Fine.")]]);
    const chat = new Chat(claude(api), stream);
    for (const next of [user("Look up customer 42."), result("t1", BOB), user("Thanks")]) await chat.say(next);
    api.check(3);
    const kinds = api.bodies[2]!.messages.map((m: Message) => blocksOf(m).map((b) => b.type));
    expect([kinds[2], kinds[4]]).toEqual([["tool_result"], ["text", "text"]]);
  });

  it("with masks, reasoning goes back as the model wrote it", async () => {
    const api = new MessagesApi([[T(`An SSN looks like ${MADE_UP}.`), X("Hi")], [X("Fine.")]]);
    const chat = new Chat(claude(api, { placeholders: false }), stream);
    await chat.say(`I am ${BOB}`);
    await chat.say("How are you?");
    api.check(2);
    expect(JSON.stringify(api.bodies[1])).toContain(MADE_UP);
    expect(JSON.stringify(api.bodies[1])).toContain("[PII]");
  });

  it("reasoning that the application wrote is redacted", async () => {
    const api = new MessagesApi([[T("The mail is <EMAIL_1>."), X("ok")], [X("ok")]]);
    const chat = new Chat(claude(api), stream);
    await chat.say(BOB);
    const reasoning = partsOf(chat.history).find((p) => p.type === "reasoning")!;
    expect(reasoning.text).toBe(`The mail is ${BOB}.`);
    reasoning.text += ` SSN ${SSN}`;
    await expect(chat.say("go on")).rejects.toThrow();
    expect(api.errors[0]).toContain("cannot be modified"); // the provider's own rule
    const sent = JSON.stringify(api.sent);
    for (const v of [BOB, SSN]) expect(sent).not.toContain(v);
    expect(sent).toContain("SSN <SSN_1>");
  });

  it("an older model reads its thinking when older messages are gone", async () => {
    // It has the names of that time in it, which nobody else can read.
    const api = new MessagesApi([[T(), X("Hello.")], [T(), X("I write to <EMAIL_2>.")], [T(), X("<EMAIL_1> wrote to <EMAIL_2>.")]]);
    api.old = true;
    const chat = new Chat(claude(api), stream);
    await chat.say(`I am ${BOB}`);
    await chat.say(`Write to ${ALICE}`);
    chat.history = chat.history.slice(-2);
    // The second name stands in the text of an answer that is left, too.
    expect(await chat.say(`And to ${CAROL}`)).toBe(`<EMAIL_1> wrote to ${ALICE}.`);
    api.check(3, [BOB, ALICE, CAROL]);
  });

  // --- summaries ---

  it("a summary on demand", async () => {
    // It names the second value first, and has text in it that would not come
    // out the same way if it was read again.
    const api = new MessagesApi([
      [X("Hello <EMAIL_1>.")], [X("I wrote to <EMAIL_2>.")],
      [C(`They wrote to <EMAIL_2>. The user is <EMAIL_1>, or EMAIL_1. An SSN looks like ${MADE_UP}.`)],
      [T(), X("You are <EMAIL_1>, that was <EMAIL_2>.")],
      [T("It is <EMAIL_1>."), X("<EMAIL_3> is new. You are <EMAIL_1>.")],
      [X("Bye <EMAIL_1>.")],
    ]);
    const chat = new Chat(claude(api), stream, { system: "You help." });
    expect(await chat.say(`I am ${BOB}`)).toBe(`Hello ${BOB}.`);
    expect(await chat.say(`Write to ${ALICE}`)).toBe(`I wrote to ${ALICE}.`);
    chat.history = await chat.ask(chat.history, { anthropic: { compaction: { type: "summarize" } } });
    expect(partsOf(chat.history).filter((p) => p.type === "text").map((p) => p.text)).toEqual([
      `They wrote to ${ALICE}. The user is ${BOB}, or EMAIL_1. An SSN looks like ${MADE_UP}.`,
    ]);
    expect(await chat.say("Who am I?")).toBe(`You are ${BOB}, that was ${ALICE}.`);
    expect(await chat.say(`Write to ${CAROL}`)).toBe(`${CAROL} is new. You are ${BOB}.`);
    expect(await chat.say("Bye")).toBe(`Bye ${BOB}.`);
    api.check(6, [BOB, ALICE, CAROL]);
    expect(api.lines()).toEqual(Array(6).fill(["system"])); // it was there from the start
    expect(new Set(api.bodies.map((b) => JSON.stringify(b.system))).size).toBe(1);
  });

  it.each([3, 5, 7])("messages behind a summary stay as they were (%i)", async (cut) => {
    // Recent messages can be kept word for word, with their reasoning. The
    // number is no private data before the fourth question gives it away.
    const api = new MessagesApi([
      [T(), U("t1", { id: 1 })], [T("EMAIL_2 it is"), X("It is alice.")], [T(), X("Do you mean 234121999?")],
      [T(), X("<SSN_1> it is.")], [C(cut > 6 ? "They look for <SSN_1>." : "They look for something.")],
      [T(), X("Fine, <SSN_1>.")], [T(), X("Yes, <SSN_1>.")],
    ]);
    const chat = new Chat(claude(api), stream);
    for (const m of [user(`Look for 234121999, I am ${BOB}.`), result("t1", JSON.stringify({ email: ALICE })), user("Thanks"), user('{"ssn": "234121999"}')]) await chat.say(m);
    const summary = await chat.ask(chat.history.slice(0, cut), { anthropic: { compaction: { type: "summarize" } } });
    chat.history = [...summary, ...chat.history.slice(cut)];
    expect(await chat.say("Go on")).toBe("Fine, 234121999.");
    expect(await chat.say("Sure?")).toBe("Yes, 234121999.");
    api.check(7, [BOB, ALICE]);
  });

  it.each(["all messages", "from the summary on"])("a summary at a threshold, the application keeps %s", async (keeps) => {
    const api = new MessagesApi([
      [T(), U("t1", { id: 1 })], [T(), X("I wrote to <EMAIL_2>, not to <EMAIL_1>.")],
      [C("They wrote to <EMAIL_2>. The user is <EMAIL_1>."), T("First <EMAIL_2>"), X("Hello <EMAIL_1>.")],
      [T(), X("To <EMAIL_2>.")], [T(), X("<EMAIL_3> is new, <EMAIL_2> is not.")], [X("Bye <EMAIL_1>.")],
    ]);
    const chat = new Chat(claude(api), stream, { providerOptions: { anthropic: { contextManagement: { edits: [{ type: "compact_20260112" }] } } } });
    await chat.say("Look up customer 42.");
    await chat.say(result("t1", `The boss is ${ALICE}, the user is ${BOB}`));
    expect(await chat.say("Who am I?")).toBe(`Hello ${BOB}.`);
    if (keeps !== "all messages") chat.history = chat.history.slice(-1);
    expect(await chat.say("To whom?")).toBe(`To ${ALICE}.`);
    expect(await chat.say(`Write to ${CAROL}`)).toBe(`${CAROL} is new, ${ALICE} is not.`);
    expect(await chat.say("Bye")).toBe(`Bye ${BOB}.`);
    api.check(6);
    const at = keeps === "all messages" ? 6 : 1;
    expect(api.lines().map((n) => n.slice(-1))).toEqual([[], [2], [2], [at], [at], [at]]);
  });

  // --- message threads ---

  it.skipIf(other).each(Object.keys(FLOWS))("a thread that the provider keeps: %s", async (name) => {
    // Each request has only the new messages.
    const { ask, answers, more } = FLOWS[name]!;
    const api = new MessagesApi(answers);
    const chat = new Chat(claude(api), stream);
    for (const [n, next] of [user(ask), ...more.map(modelMessage)].entries()) {
      const first = { system: "You help.", tools };
      Object.assign(chat.settings, n ? { system: undefined, tools: undefined } : first);
      const thread = n ? { type: "continue", previousMessageId: chat.last.id } : { type: "create" };
      const got = await chat.ask([next], { anthropic: { thread } });
      expect(JSON.stringify(shown(partsOf(got).filter((p) => p.type !== "reasoning")))).not.toContain("EMAIL_1");
    }
    api.check(answers.length);
    expect(api.sent.slice(1).every((b) => b.messages.length < 3 && !("system" in b))).toBe(true);
    const seen = JSON.stringify(api.bodies.at(-1));
    expect(seen.split(LINE).length - 1).toBe(/<[A-Z]+_1>/.test(seen) ? 1 : 0);
  });
});

describe.each([["one process", false], ["other processes", true]])("a chat in the browser, %s", (_, other) => it.each(Object.keys(FLOWS))("%s", async (name) => {
  // useChat: the messages of the user interface go to the server as JSON, and
  // the server makes model messages of them again.
  const { ask, answers } = FLOWS[name]!;
  const found = FLOWS[name]!.more.flatMap((m) => blocksOf(m).filter((b) => b.type === "tool_result").map((b) => b.content));
  const words = [ask, ...FLOWS[name]!.more.filter((m) => typeof m.content === "string").map((m) => m.content as string)];
  const api = new MessagesApi(answers);
  const lookup = tool({ description: "Look something up", inputSchema: jsonSchema<Json>({ type: "object" }), execute: async () => found.shift()! });
  const web_search = createAnthropic({ apiKey: "t" }).tools.webSearch_20250305();
  let ui: UIMessage[] = [];
  for (const [n, text] of words.entries()) {
    if (other) forgetConversations();
    ui.push({ id: `u${n}`, role: "user", parts: [{ type: "text", text }] });
    const r = streamText({
      model: claude(api), system: "You help.", tools: { lookup, web_search }, stopWhen: isStepCount(5), maxOutputTokens: 9, maxRetries: 0,
      messages: await convertToModelMessages(ui), onError: () => {},
    });
    let answer: UIMessage | undefined;
    for await (const m of readUIMessageStream({ stream: r.toUIMessageStream({ sendReasoning: true }) })) answer = m;
    ui = plain([...ui, { ...answer!, id: `a${n}` }]);
  }
  api.check(answers.length);
  expect(JSON.stringify(shown(ui.map((m) => m.parts.filter((p) => p.type !== "reasoning"))))).not.toContain("EMAIL_1");
}));

// --- OpenAI --------------------------------------------------------------------

const reasoning = (api: ResponsesApi, says: string): Block => ({ ...api.seal("reasoning", says), summary: [{ type: "summary_text", text: says }] });

describe.each(HOW)("OpenAI, %s", (_, stream, other) => {
  beforeEach(() => void (apart = other));

  const flow = async (chat: Chat, options: (n: number) => Json | undefined, cut: (history: ModelMessage[]) => ModelMessage[] = (h) => h) => {
    const got: string[] = [];
    for (const [n, text] of [`I am ${BOB}`, `Write to ${ALICE}`, "What is my mail?"].entries()) {
      chat.history = cut([...chat.history, user(text)]);
      const answer = await chat.ask(plain(chat.history), options(n));
      chat.history.push(...answer);
      got.push(textOf(answer));
    }
    return got;
  };
  /** The first one is the user's, the second the other. */
  const answers: ResponsesApi["answers"] = [
    (s) => `Hello ${mails(s)[0]}`, (s) => `${mails(s)[0]} to ${mails(s)[1]}`, (s) => `It is ${mails(s)[0]}, not ${mails(s)[1]}.`,
  ];
  const want = [`Hello ${BOB}`, `${BOB} to ${ALICE}`, `It is ${BOB}, not ${ALICE}.`];

  it.each(["the whole history", "store: false", ...(other ? [] : ["previousResponseId", "conversation"])])("%s", async (how) => {
    const api = new ResponsesApi(...answers);
    const chat = new Chat(openai(api), stream, { system: "You help." });
    const kept = how === "previousResponseId" || how === "conversation";
    const got = await flow(chat, (n) => {
      if (how === "store: false") return { openai: { store: false } };
      if (how === "conversation") return { openai: { conversation: "conv_1" } };
      return how === "previousResponseId" && n ? { openai: { previousResponseId: chat.last.metadata!.openai.responseId } } : undefined;
    }, kept ? (h) => h.slice(-1) : undefined);
    expect(got).toEqual(want);
    for (const v of RAW) expect(api.raw.join()).not.toContain(v);
    expect(mails(api.seen.at(-1)!).length).toBe(2);
    // OpenAI does not carry the system prompt over: the line comes with every request.
    for (const { input } of api.seen) expect(JSON.stringify(input.filter((i) => i.role !== "user" && i.role !== "assistant").at(-1))).toContain(LINE);
  });

  it("an encrypted summary", async () => {
    const api = new ResponsesApi(
      "Hello <EMAIL_1>.",
      (_, a) => [a.seal("compaction", "<EMAIL_1> writes to <EMAIL_2>"), message("Done, <EMAIL_1>.")],
      "You are <EMAIL_1>, that was <EMAIL_2>.", "<EMAIL_3> is new, not <EMAIL_2>.",
    );
    const chat = new Chat(openai(api), stream, { providerOptions: { openai: { store: false, contextManagement: [{ type: "compaction", compactThreshold: 1000 }] } } });
    await chat.say(`I am ${BOB}`);
    expect(await chat.say(`Write to ${ALICE}`)).toBe(`Done, ${BOB}.`);
    chat.history = chat.history.slice(-1); // from the summary on
    // Another process can not read which value the second name in it had.
    const second = other ? "<EMAIL_2>" : ALICE;
    expect(await chat.say("Who am I?")).toBe(`You are ${BOB}, that was ${second}.`);
    expect(await chat.say(`Write to ${CAROL}`)).toBe(`${CAROL} is new, not ${second}.`);
    for (const v of RAW) expect(api.raw.join()).not.toContain(v);
  });

  it.each([true, false])("an application that leaves out old messages (store: %s)", async (store) => {
    // OpenAI has the answers that it stored with the placeholders of that
    // time, and only the model can read its encrypted reasoning. So the names
    // must not start again with the messages that are left.
    const api = new ResponsesApi(
      (_, a) => [reasoning(a, "It is <EMAIL_1>"), message("Hello <EMAIL_1>")],
      (_, a) => [reasoning(a, "<EMAIL_1> to <EMAIL_2>"), message("I wrote to <EMAIL_2> for <EMAIL_1>")],
      "I wrote to <EMAIL_2>, now to <EMAIL_3>.",
    );
    const chat = new Chat(openai(api, "gpt-5"), stream, { providerOptions: { openai: { store, include: ["reasoning.encrypted_content"] } } });
    await chat.say(`I am ${BOB}`);
    await chat.say(`Write to ${ALICE}`);
    chat.history = chat.history.slice(-1); // only the last answer
    expect(await chat.say(`And to ${CAROL}`)).toBe(`I wrote to ${ALICE}, now to ${CAROL}.`);
    for (const v of RAW) expect(api.raw.join()).not.toContain(v);
  });
});

describe.each(HOW)("OpenAI has stored answers with names, %s", (_, stream, other) => {
  beforeEach(() => void (apart = other));
  const settings = { providerOptions: { openai: { include: ["reasoning.encrypted_content"] } } };
  /** The model reads the names in its stored reasoning only. It says nothing about them. */
  const thinks = (says: string) => (_: unknown, a: ResponsesApi) => [{ ...a.seal("reasoning", says), summary: [] }, message("ok")];

  it("both values stand in the message that is left", async () => {
    // Read alone, the message would give the two names the other way round.
    const api = new ResponsesApi(thinks("<EMAIL_1> is the user"), thinks("<EMAIL_1> writes to <EMAIL_2>"), "I wrote to <EMAIL_2> for <EMAIL_1>.");
    const chat = new Chat(openai(api, "gpt-5"), stream, settings);
    await chat.say(`I am ${BOB}`);
    await chat.say(`From ${BOB} to ${ALICE}`);
    chat.history = chat.history.slice(-2);
    const said = await chat.say("Did you do it?");
    if (other) expect(said).toBe("I wrote to <EMAIL_2> for <EMAIL_1>."); // nobody knows what these are
    else expect(said).toBe(`I wrote to ${ALICE} for ${BOB}.`);
  });

  it("the user has an address as id", async () => {
    // It gets a number, too, but it is no part of the conversation.
    const api = new ResponsesApi(thinks("<EMAIL_1> is the user"), thinks("<EMAIL_1> writes to <EMAIL_3>"), "I wrote to <EMAIL_3> for <EMAIL_1>.");
    const chat = new Chat(openai(api, "gpt-5"), stream, { providerOptions: { openai: { ...settings.providerOptions.openai, user: CAROL } } });
    await chat.say(`I am ${BOB}`);
    await chat.say(`Write to ${ALICE}`);
    expect(await chat.say("Did you do it?")).toBe(`I wrote to ${ALICE} for ${BOB}.`);
    for (const v of RAW) expect(api.raw.join()).not.toContain(v);
  });
});

describe.each([["generateText", false], ["streamText", true]])("another process goes on by the id of an answer, %s", (_, stream) => {
  // The request has only the new messages, so nobody can tell what the old names
  // stand for. They stay in the answer, and no new value gets one of them.
  beforeEach(() => void (apart = true));

  it("a thread of Claude", async () => {
    const api = new MessagesApi([[X("Hello <EMAIL_1>.")], [X("<EMAIL_1> or <EMAIL_2>?")]]);
    const chat = new Chat(claude(api), stream);
    const first = await chat.ask([user(`I am ${BOB}`)], { anthropic: { thread: { type: "create" } } });
    expect(textOf(first)).toBe(`Hello ${BOB}.`);
    const next = await chat.ask([user(`Write to ${ALICE}`)], { anthropic: { thread: { type: "continue", previousMessageId: chat.last.id } } });
    expect(textOf(next)).toBe("<EMAIL_1> or <EMAIL_2>?");
    api.check(2, [BOB, ALICE]);
  });

  it.each(["previousResponseId", "conversation"])("OpenAI: %s", async (how) => {
    const api = new ResponsesApi((s) => `Hello ${mails(s)[0]}`, (s) => `${mails(s)[0]} to ${mails(s)[1]}`);
    const chat = new Chat(openai(api), stream);
    const options = () => ({ openai: how === "conversation" ? { conversation: "conv_1" } : { previousResponseId: chat.last.metadata?.openai.responseId } });
    expect(textOf(await chat.ask([user(`I am ${BOB}`)], options()))).toBe(`Hello ${BOB}`);
    expect(textOf(await chat.ask([user(`Write to ${ALICE}`)], options()))).toMatch(/^<EMAIL_\d+> to alice@example.com$/);
    for (const v of RAW) expect(api.raw.join()).not.toContain(v);
  });
});
