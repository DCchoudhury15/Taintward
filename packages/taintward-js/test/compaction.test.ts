// Summaries that Claude writes of a long conversation (compaction).
//
// A summary stands for the messages before it, so the model can know a
// placeholder that is in no message of the request any more. A summary on
// demand is signed: it has to go back exactly as it came, and the messages
// behind it exactly as they were.

import { betaZodTool } from "@anthropic-ai/sdk/helpers/beta/zod";
import { afterEach, describe, expect, it } from "vitest";
import { z } from "zod";
import { forgetConversations } from "../src/history.js";
import { ALICE, BOB, C, CAROL, MADE_UP, MessagesApi, T, TOOLS, U, X, readBlocks, result, user, type Block, type Message } from "./fake-api.js";

const REQUEST = { model: "claude-test", max_tokens: 9, system: "You help.", tools: TOOLS };
const EDIT = { context_management: { edits: [{ type: "compact_20260112" }] } };
const MINE = [BOB, ALICE, CAROL]; // MADE_UP is the model's

afterEach(forgetConversations); // the tests send the same messages

/** An application that keeps the history of a conversation itself. */
class Chat {
  messages: Message[] = [];
  readonly client;
  constructor(readonly api: MessagesApi, private readonly how = "create") {
    this.client = api.client().beta.messages;
  }

  async ask(request: object): Promise<Block[]> {
    const body: any = { ...REQUEST, ...request };
    if (this.how === "create") return (await this.client.create(body) as any).content;
    if (this.how === "stream()") return JSON.parse(JSON.stringify((await this.client.stream(body).finalMessage()).content));
    const events: Block[] = [];
    for await (const e of (await this.client.create({ ...body, stream: true })) as any) events.push(e);
    return readBlocks(events);
  }

  /** Send a message. Returns the text of the answer. */
  async say(message: Message, more: object = {}): Promise<string> {
    this.messages.push(message);
    const content = await this.ask({ messages: this.messages, ...more });
    this.messages.push({ role: "assistant", content });
    return content.filter((b) => b.type === "text").map((b) => b.text).join("");
  }

  async summarize(messages: Message[]): Promise<Message> {
    const content = await this.ask({ messages, compaction: { type: "summarize" } });
    expect(content.map((b) => b.type)).toEqual(["compaction"]);
    return { role: "assistant", content };
  }
}

const HOWS = ["create", "stream()", "events"];

it.each(HOWS)("a summary on demand: %s", async (how) => {
  // It names the second value first, and has text in it that would not come
  // out the same way if it was read again.
  const api = new MessagesApi([
    [X("Hello <EMAIL_1>.")], [X("I wrote to <EMAIL_2>.")],
    [C(`They wrote to <EMAIL_2>. The user is <EMAIL_1>, or EMAIL_1. An SSN looks like ${MADE_UP}.`)],
    [T(), X("You are <EMAIL_1>, that was <EMAIL_2>.")],
    [T("It is <EMAIL_1>."), X("<EMAIL_3> is new. You are <EMAIL_1>.")],
    [X("Bye <EMAIL_1>.")],
  ]);
  const chat = new Chat(api, how);
  expect(await chat.say(user(`I am ${BOB}`))).toBe(`Hello ${BOB}.`);
  expect(await chat.say(user(`Write to ${ALICE}`))).toBe(`I wrote to ${ALICE}.`);
  const summary = await chat.summarize(chat.messages);
  expect((summary.content as Block[])[0]!.content).toBe(
    `They wrote to ${ALICE}. The user is ${BOB}, or EMAIL_1. An SSN looks like ${MADE_UP}.`);
  chat.messages = [summary];
  expect(await chat.say(user("Who am I?"))).toBe(`You are ${BOB}, that was ${ALICE}.`);
  expect(await chat.say(user(`Write to ${CAROL}`))).toBe(`${CAROL} is new. You are ${BOB}.`);
  expect(await chat.say(user("Bye"))).toBe(`Bye ${BOB}.`);
  api.check(6, MINE);
  expect(api.lines()).toEqual(Array(6).fill(["system"])); // it was there from the start
  expect(new Set(api.bodies.map((b) => b.system)).size).toBe(1);
});

describe.each([[`Look for 234121999, I am ${BOB}.`], ["Look for 234121999."]])("%s", (ask) => {
  it.each([3, 4, 5, 6, 7, 8])("messages behind the summary stay as they were (%i)", async (cut) => {
    // Recent messages can be kept word for word, with their thinking. The
    // number is no private data before the fourth question gives it away.
    const api = new MessagesApi([
      [T(), U("t1", { id: 1 })], [T("EMAIL_2 it is"), X("It is alice.")], [T(), X("Do you mean 234121999?")],
      [T(), X("<SSN_1> it is.")], [C(cut > 6 ? "They look for <SSN_1>." : "They look for something.")],
      [T(), X("Fine, <SSN_1>.")], [T(), X("Yes, <SSN_1>.")], [X("Bye.")],
    ]);
    const chat = new Chat(api);
    for (const m of [user(ask), result("t1", JSON.stringify({ email: ALICE })), user("Thanks"), user('{"ssn": "234121999"}')]) await chat.say(m);
    chat.messages = [await chat.summarize(chat.messages.slice(0, cut)), ...chat.messages.slice(cut)];
    expect(await chat.say(user("Go on"))).toBe("Fine, 234121999.");
    expect(await chat.say(user("Sure?"))).toBe("Yes, 234121999.");
    await chat.say(user("Bye"));
    api.check(8, MINE);
  });
});

it.each([0, 1, 2, 3])("the line for the model comes again (%i messages kept)", async (kept) => {
  // The first value came from a tool, so the line was behind that result, and
  // the summary has replaced it. It goes behind the first new message.
  const api = new MessagesApi([
    [T(), U("t1", { id: 1 })], [T(), X("It is <EMAIL_1>.")], [T(), X("Yes.")], [C("It is <EMAIL_1>.")],
    [T(), X("Yes, <EMAIL_1>.")], [T(), X("Yes.")], [X("Yes.")],
  ]);
  const chat = new Chat(api);
  for (const m of [user("Look up customer 42."), result("t1", `mail: ${BOB}`), user("Sure?")]) await chat.say(m);
  const cut = chat.messages.length - kept;
  chat.messages = [await chat.summarize(chat.messages.slice(0, cut)), ...chat.messages.slice(cut)];
  expect(await chat.say(user("Really?"))).toBe(`Yes, ${BOB}.`);
  await chat.say(user("Really, really?"));
  await chat.say(user("Good"));
  api.check(7);
  expect(api.lines()).toEqual([[], [2], [2], [2], [kept + 1], [kept + 1], [kept + 1]]);
});

it("tokens are counted before each request", async () => {
  // Counting changes nothing: the line for the model comes with the request
  // after it, and stays there.
  const api = new MessagesApi([
    [T(), U("t1", { id: 1 })], [T(), X("It is <EMAIL_1>.")], [C("It is <EMAIL_1>.")],
    [T(), X("Yes, <EMAIL_1>, and <EMAIL_2>.")], [T(), X("To <EMAIL_2>.")],
  ]);
  const chat = new Chat(api);
  const say = async (message: Message) => {
    const { max_tokens: _, ...rest } = REQUEST;
    await chat.client.countTokens({ ...rest, messages: [...chat.messages, message] as any });
    return chat.say(message);
  };
  await say(user("Look up customer 42."));
  await say(result("t1", `mail: ${BOB}`));
  chat.messages = [await chat.summarize(chat.messages)];
  expect(await say(user(`Really? And ${ALICE}?`))).toBe(`Yes, ${BOB}, and ${ALICE}.`);
  expect(await say(user("To whom?"))).toBe(`To ${ALICE}.`);
  api.check(5);
  expect(api.lines()).toEqual([[], [2], [2], [1], [1]]);
  expect(api.counted.length).toBe(4);
});

it("two summaries, each with a question in the same message", async () => {
  // The block can be the first part of the user's message. The next summary
  // replaces it.
  const api = new MessagesApi([
    [X("Hello <EMAIL_1>.")], [C("It is <EMAIL_1>.")], [T(), X("Hi <EMAIL_1>, I wrote to <EMAIL_2>.")],
    [C("<EMAIL_1> wrote to <EMAIL_2>.")], [T(), X("To <EMAIL_2>.")], [X("You are <EMAIL_1>.")],
  ]);
  const chat = new Chat(api);
  const goOn = async (s: string) => {
    const [block] = (await chat.summarize(chat.messages)).content as [Block];
    chat.messages = [];
    return chat.say({ role: "user", content: [block, X(s)] });
  };
  await chat.say(user(`I am ${BOB}`));
  expect(await goOn(`Write to ${ALICE}`)).toBe(`Hi ${BOB}, I wrote to ${ALICE}.`);
  expect(await goOn("To whom?")).toBe(`To ${ALICE}.`);
  expect(await chat.say(user("Who am I?"))).toBe(`You are ${BOB}.`);
  api.check(6);
});

it("a placeholder that is no value", async () => {
  // The user wrote the first one, the model made up the second. No value gets
  // their names, also when only the summary has them.
  const api = new MessagesApi([
    [X("Do you mean <EMAIL_2>?"), T()], [C("They ask what <EMAIL_1> means, I said <EMAIL_2>.")],
    [T(), X("You are <EMAIL_3>, not <EMAIL_1> or <EMAIL_2>.")],
  ]);
  const chat = new Chat(api);
  await chat.say(user("What does <EMAIL_1> mean?"));
  chat.messages = [await chat.summarize(chat.messages)];
  expect(await chat.say(user(`I am ${BOB}`))).toBe(`You are ${BOB}, not <EMAIL_1> or <EMAIL_2>.`);
  api.check(3);
});

describe.each(["all messages", "from the summary on"])("a summary at a threshold, the application keeps %s", (keeps) => {
  it.each(HOWS)("%s", async (how) => {
    const api = new MessagesApi([
      [T(), U("t1", { id: 1 })], [T(), X("I wrote to <EMAIL_2>, not to <EMAIL_1>.")],
      [C("They wrote to <EMAIL_2>. The user is <EMAIL_1>."), T("First <EMAIL_2>"), X("Hello <EMAIL_1>.")],
      [T(), X("To <EMAIL_2>.")], [T(), X("<EMAIL_3> is new, <EMAIL_2> is not.")], [X("Bye <EMAIL_1>.")],
    ]);
    const chat = new Chat(api, how);
    await chat.say(user("Look up customer 42."), EDIT);
    await chat.say(result("t1", `The boss is ${ALICE}, the user is ${BOB}`), EDIT);
    expect(await chat.say(user("Who am I?"), EDIT)).toBe(`Hello ${BOB}.`);
    if (keeps !== "all messages") chat.messages = chat.messages.slice(-1);
    expect(await chat.say(user("To whom?"), EDIT)).toBe(`To ${ALICE}.`);
    expect(await chat.say(user(`Write to ${CAROL}`), EDIT)).toBe(`${CAROL} is new, ${ALICE} is not.`);
    expect(await chat.say(user("Bye"), EDIT)).toBe(`Bye ${BOB}.`);
    api.check(6);
    const at = keeps === "all messages" ? 6 : 1;
    expect(api.lines().map((n) => n.slice(-1))).toEqual([[], [2], [2], [at], [at], [at]]);
  });
});

it("the text of a summary comes in one event of a stream", async () => {
  const api = new MessagesApi([[C("It is <EMAIL_1>."), X("Hello <EMAIL_1>.")]]);
  const deltas: any[] = [];
  const stream = await api.client().beta.messages.create({
    model: "claude-test", max_tokens: 9, stream: true, ...(EDIT as any), messages: [{ role: "user", content: `I am ${BOB}` }],
  });
  for await (const e of stream as any) if (e.type === "content_block_delta") deltas.push(e.delta);
  expect(deltas.filter((d) => d.type === "compaction_delta").map((d) => d.content)).toEqual([`It is ${BOB}.`]);
  expect(deltas.filter((d) => d.type === "text_delta").map((d) => d.text).join("")).toBe(`Hello ${BOB}.`);
});

it.each([
  ["on demand", { compaction: { type: "summarize", instructions: `Keep what ${BOB} said` } }],
  ["threshold", {
    context_management: {
      edits: [
        { type: "clear_tool_uses_20250919", exclude_tools: ["lookup"] },
        { type: "compact_20260112", trigger: { type: "input_tokens", value: 150000 }, instructions: `Keep what ${BOB} said` },
      ],
    },
  }],
])("the instructions for a summary are redacted: %s", async (_, field) => {
  const api = new MessagesApi([[C("ok")]]);
  await api.client().beta.messages.create({ model: "claude-test", max_tokens: 9, messages: [{ role: "user", content: "Hello" }], ...(field as any) });
  const [[name, value]] = Object.entries(field) as [[string, unknown]];
  expect(api.bodies[0]![name]).toEqual(JSON.parse(JSON.stringify(value).replace(BOB, "<EMAIL_1>")));
});

it.each([false, true])("the tool runner asks for a summary (in a thread: %s)", async (threads) => {
  // It goes on from it. By default it uses a thread, until the provider
  // refuses that request in one.
  const api = new MessagesApi([
    [T(), U("t1", { id: "42" })], [C("They ask for customer 42. It is <EMAIL_1>.")],
    [T(), U("t2", { id: "<EMAIL_1>" })], [T(), X("It is <EMAIL_1>.")],
  ]);
  const got: string[] = [];
  const lookup = betaZodTool({
    name: "lookup", description: "Look something up.", inputSchema: z.object({ id: z.string() }),
    run: ({ id }) => {
      got.push(id);
      if (got.length === 1) runner.compactBeforeNextTurn();
      return `mail: ${BOB}`;
    },
  });
  const runner: any = api.client().beta.messages.toolRunner({
    model: "claude-test", max_tokens: 9, tools: [lookup], messages: [{ role: "user", content: "Look up customer 42." }],
    betas: ["compact-2026-09-04"], ...(threads ? {} : { thread: false }),
  } as any);
  const last: any = await runner.runUntilDone();
  expect(last.content.at(-1).text).toBe(`It is ${BOB}.`);
  expect(got).toEqual(["42", BOB]);
  api.check(4);
  expect(Boolean(api.sent[0]!.thread)).toBe(threads);
});

it("a summary of another process is read like all other text", async () => {
  const api = new MessagesApi([[X("Hello <EMAIL_1>.")], [C("It is <EMAIL_1>.")], [X("You are <EMAIL_1>.")]]);
  const chat = new Chat(api);
  await chat.say(user(`I am ${BOB}`));
  const summary = await chat.summarize(chat.messages);
  forgetConversations();
  const next = new Chat(api);
  next.messages = [JSON.parse(JSON.stringify(summary))];
  expect(await next.say(user("Who am I?"))).toBe(`You are ${BOB}.`); // the same number again: one value
  api.check(3);
});

it("a summary up to a message that was not sent", async () => {
  // It is made in the background, and the user adds something to the same
  // turn. The line for the model stays where the summary was asked for.
  const api = new MessagesApi([
    [U("t1", { id: 1 })], [C("Customer 1 is <EMAIL_1>.")], [T(), X("Found <EMAIL_1>.")], [T(), X("Yes, <EMAIL_1>.")],
  ]);
  const chat = new Chat(api);
  await chat.say(user("Look for customer 1"));
  chat.messages.push(result("t1", BOB));
  const summary = await chat.summarize(chat.messages);
  expect(await chat.say(user("Be quick"))).toBe(`Found ${BOB}.`);
  chat.messages = [summary, ...chat.messages.slice(3)];
  expect(await chat.say(user("Is that right?"))).toBe(`Yes, ${BOB}.`);
  api.check(4);
  expect(api.lines()).toEqual([[], [2], [2], [3]]);
});
