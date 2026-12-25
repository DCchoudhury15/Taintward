// Conversations with thinking blocks (Claude).
//
// Claude signs a thinking block together with everything before it: the system
// prompt, the tools and all earlier messages. A request that sends the block
// back after any of that changed is refused with a 400 error, and so is every
// later request of the conversation. The fake API runs that check.

import type Anthropic from "@anthropic-ai/sdk";
import { afterEach, describe, expect, it } from "vitest";
import { forgetConversations } from "../src/history.js";
import {
  ALICE, BOB, CAROL, FLOWS, LINE, MADE_UP, MessagesApi, SSN, T, TOOLS, U, X, blocksOf, readBlocks, result, user,
  type Block, type Message,
} from "./fake-api.js";

const REQUEST = { model: "claude-test", max_tokens: 9 };

afterEach(forgetConversations); // the tests send the same messages

async function collect(events: AsyncIterable<unknown>): Promise<Block[]> {
  const out: Block[] = [];
  for await (const e of events) out.push(e as Block);
  return out;
}

const HOWS: Record<string, (client: Anthropic, request: any) => Promise<Block[]>> = {
  create: async (client, request) => (await client.messages.create(request)).content,
  "stream()": async (client, request) => (await client.messages.stream(request).finalMessage()).content,
  events: async (client, request) => readBlocks(await collect(await client.messages.create({ ...request, stream: true }) as any)),
  beta: async (client, request) => (await client.beta.messages.create(request)).content,
  "beta stream()": async (client, request) => (await client.beta.messages.stream(request).finalMessage()).content,
};

describe.each(Object.keys(HOWS))("a conversation with %s", (how) => {
  it.each(Object.keys(FLOWS))("stays valid: %s", async (name) => {
    const { ask, answers, more } = FLOWS[name]!;
    const api = new MessagesApi(answers);
    const client = api.client();
    const messages: Message[] = [user(ask)];
    for (const [k] of answers.entries()) {
      const content = await HOWS[how]!(client, { ...REQUEST, system: "You help.", tools: TOOLS, messages });
      // Restored for the application. In thinking text only the exact form is:
      // there, the way back has to be certain.
      expect(JSON.stringify(content)).not.toContain("<EMAIL_1>");
      expect(JSON.stringify(content.filter((b) => b.type !== "thinking"))).not.toContain("EMAIL_1");
      messages.push({ role: "assistant", content }, ...more.slice(k, k + 1));
    }
    api.check(answers.length);
  });
});

it.each(Object.keys(FLOWS))("apps can leave out old thinking: %s", async (name) => {
  // A common way to save tokens: only the newest answer keeps its thinking
  // blocks. What is in front of them must still go out the way it did.
  const flow = FLOWS[name]!;
  const answers = [...flow.answers, [T(), X("And <EMAIL_1>.")], [X("Bye.")]];
  const more = [...flow.more, user("Next"), user("Last")];
  const api = new MessagesApi(answers);
  const client = api.client();
  const messages: Message[] = [user(flow.ask)];
  for (const [k] of answers.entries()) {
    const r = await client.messages.create({ ...REQUEST, messages: messages as any });
    for (const m of messages) if (m.role === "assistant") m.content = blocksOf(m).filter((b) => b.type !== "thinking");
    messages.push({ role: "assistant", content: r.content }, ...more.slice(k, k + 1));
  }
  api.check(answers.length);
});

it.each(Object.keys(HOWS))("an older model reads its thinking when older messages are gone: %s", async (how) => {
  // It has the names of that time in it, which nobody else can read. So they
  // still mean the same values, and a new value does not get one.
  const api = new MessagesApi([[T(), X("Hello.")], [T(), X("Done.")], [X("I wrote to <EMAIL_2>.")]]);
  api.old = true;
  const client = api.client();
  let messages: Message[] = [];
  const say = async (text: string) => {
    messages.push(user(text));
    const content = await HOWS[how]!(client, { ...REQUEST, messages });
    messages.push({ role: "assistant", content });
    return content.at(-1)!.text;
  };
  await say(`I am ${BOB}`);
  await say(`Write to ${ALICE}`);
  messages = messages.slice(-2);
  expect(await say(`And to ${CAROL}`)).toBe(`I wrote to ${ALICE}.`);
  api.check(3, [BOB, ALICE, CAROL]);
});

describe("names of earlier requests", () => {
  const mails = (body: unknown) => JSON.stringify(body).match(/(?<=to )<EMAIL_\d+>/g) ?? [];
  /** A model that does not check where its thinking blocks stand, but reads them. */
  const old = (...answers: Block[][]) => Object.assign(new MessagesApi(answers), { old: true });
  const ask = async (client: Anthropic, messages: Message[]) => {
    const { content } = await client.messages.create({ ...REQUEST, messages: messages as any });
    return { answer: { role: "assistant", content }, said: (content.at(-1) as Block).text };
  };

  it("stay when the window moves with each message", async () => {
    // Many applications send only the last messages. A value keeps its name as
    // long as the model can know it, so its cache and its thoughts stay right.
    const people = ["ann", "ben", "cid", "dan", "eve", "fay"].map((name) => `${name}@example.com`);
    const names = people.map((_, i) => `<EMAIL_${i + 1}>`);
    const api = old(...names.slice(0, 5).map((name) => [T(`This one is ${name}.`), X("Noted.")]), [X("<EMAIL_1>, <EMAIL_5>, <EMAIL_6>")]);
    const client = api.client();
    let messages: Message[] = [];
    let last = "";
    for (const person of people) {
      messages = [...messages.slice(-4), user(`Write to ${person}`)];
      const { answer, said } = await ask(client, messages);
      messages.push(answer);
      last = said;
    }
    expect(api.bodies.map((b) => mails(b.messages))).toEqual(people.map((_, i) => names.slice(Math.max(0, i - 2), i + 1)));
    // The first one was in no message any more. Nobody else has its name.
    expect(last).toBe("<EMAIL_1>, eve@example.com, fay@example.com");
    api.check(6, people);
  });

  it("a value that only the model's answer still has", async () => {
    const api = old([T("Hm."), X("I wrote to <EMAIL_1>.")], [X("To <EMAIL_1>, and now to <EMAIL_2>.")]);
    const client = api.client();
    const first = await ask(client, [user(`Write to ${BOB}`)]);
    const { said } = await ask(client, [user("Go on"), first.answer, user(`And to ${CAROL}`)]);
    expect(said).toBe(`To ${BOB}, and now to ${CAROL}.`);
    api.check(2);
  });

  it("a number that only its key gave away, and only the model's answer still has", async () => {
    // What stands in front of a thinking block goes back as the model wrote it.
    const api = old([T("Hm."), X("It is <SSN_1>."), T("Done.")], [X("Yes, <SSN_1>.")]);
    const client = api.client();
    const first = await ask(client, [user('{"ssn": "234121999"}')]);
    expect(JSON.stringify(first.answer)).toContain("It is 234121999.");
    const { said } = await ask(client, [user("Is 234121999 ok?"), first.answer, user("Is it 234121999?")]);
    expect(said).toBe("Yes, 234121999.");
    api.check(2, ["234121999"]);
  });

  it("a name with two meanings means nobody", async () => {
    // An application puts two conversations together. In the thinking of
    // each, <EMAIL_1> is another person.
    const api = old([T("It is <EMAIL_1>."), X("Ok.")], [T("It is <EMAIL_1>."), X("Ok.")], [X("<EMAIL_1>")]);
    const client = api.client();
    const messages: Message[] = [];
    for (const person of [ALICE, BOB]) {
      const asked = user(`Write to ${person}`);
      messages.push(asked, (await ask(client, [asked])).answer);
    }
    const { said } = await ask(client, [...messages, user("Who was it?")]);
    expect(said).toBe("<EMAIL_1>");
    const names = mails(api.bodies.at(-1)!.messages);
    expect(new Set(names).size).toBe(2);
    expect(names).not.toContain("<EMAIL_1>");
    api.check(3);
  });

  it("a message that is changed later", async () => {
    // The model did not see the first version, so the names are the same as
    // in a process that knows nothing of it.
    const api = new MessagesApi([[T(), X("Hi.")], [T(), X("Ok.")], [X("Ok.")], [X("Ok.")]]);
    const client = api.client();
    const messages = [user(`I am ${BOB}`)];
    messages.push((await ask(client, messages)).answer);
    await ask(client, [...messages, user(`Write to ${ALICE}`)]);
    await ask(client, [...messages, user(`Write to ${CAROL}`)]);
    forgetConversations();
    await ask(client, [...messages, user(`Write to ${CAROL}`)]);
    expect(mails(api.bodies[2]!.messages)).toEqual(["<EMAIL_2>"]);
    expect(api.bodies[3]).toEqual(api.bodies[2]);
    api.check(4);
  });
});

it("an application stores two messages as one", async () => {
  // To the provider that is the same conversation.
  const api = new MessagesApi([[T(), X("Fine.")], [T(), X("To <EMAIL_1>.")], [X("Bye.")]]);
  const client = api.client();
  const first = { type: "text", text: `I am ${BOB}` };
  const second = { type: "text", text: `${BOB} writes to ${ALICE}` };
  const history: Message[] = [{ role: "user", content: [first] }, { role: "user", content: [second] }];
  for (const next of ["To whom?", "Thanks"]) {
    const { content } = await client.messages.create({ ...REQUEST, messages: history as any });
    history.splice(0, history[1]!.role === "user" ? 2 : 1, { role: "user", content: [first, second] });
    history.push({ role: "assistant", content }, user(next));
  }
  await client.messages.create({ ...REQUEST, messages: history as any });
  api.check(3, [BOB, ALICE]);
});

it("a stored history with a cache mark that moves", async () => {
  // Applications store the history as JSON, and mark the newest message for
  // the cache on each request. The marks are no change, and an old one must
  // not come back (more than four are refused).
  const { ask, answers, more } = FLOWS["a value is recognized later"]!;
  const api = new MessagesApi(answers);
  const client = api.client();
  const history: Message[] = [user(ask)];
  for (const [k] of answers.entries()) {
    const messages: Message[] = JSON.parse(JSON.stringify(history));
    const last = messages.at(-1)!;
    last.content = blocksOf(last).map((b) => ({ ...b, cache_control: { type: "ephemeral" } }));
    const r = await client.messages.create({ ...REQUEST, messages: messages as any });
    history.push({ role: "assistant", content: JSON.parse(JSON.stringify(r.content)) }, ...more.slice(k, k + 1));
  }
  api.check(3);
  expect(api.bodies.map((b) => JSON.stringify(b).split("cache_control").length - 1)).toEqual([1, 1, 1]);
});

it("the line for the model stays where it was", async () => {
  const { ask, answers, more } = FLOWS["the first value comes from a tool"]!;
  const api = new MessagesApi(answers);
  const client = api.client();
  const messages: any[] = [user(ask)];
  for (const [k] of answers.entries()) {
    const r = await client.messages.create({ ...REQUEST, system: "You help.", tools: TOOLS, messages });
    messages.push({ role: "assistant", content: r.content }, ...more.slice(k, k + 1));
  }
  expect(api.bodies.map((b) => b.system)).toEqual(["You help.", "You help.", "You help."]);
  expect(api.lines()).toEqual([[], [2], [2]]); // behind the first result that has a placeholder
  const block = api.bodies[2]!.messages[2].content;
  expect(block.map((b: Block) => b.type)).toEqual(["tool_result", "text"]);
  expect(block[1].text).toContain("<EMAIL_1>");
});

it("a result that must stand alone gets no text", async () => {
  // After a call from code that runs at the provider, the message may hold
  // tool results only: a text in it is refused. The next message takes the line.
  const call = { ...U("t1", { id: 42 }), caller: { type: "code_execution_20260120", tool_id: "srv1" } };
  const api = new MessagesApi([[T(), call], [T(), X("It is <EMAIL_1>.")], [X("Fine.")]]);
  const client = api.client();
  const messages: any[] = [user("Look up customer 42.")];
  for (const more of [result("t1", BOB), user("Thanks"), undefined]) {
    const r = await client.messages.create({ ...REQUEST, messages });
    messages.push({ role: "assistant", content: r.content }, ...(more ? [more] : []));
  }
  api.check(3);
  const kinds = api.bodies[2]!.messages.map((m: Message) => blocksOf(m).map((b) => b.type));
  expect([kinds[2], kinds[4]]).toEqual([["tool_result"], ["text", "text"]]);
});

it.each(["SDK objects", "stored as JSON"])("empty arguments of a call are kept (%s)", async (how) => {
  // {"cc": null} is not {}: the check compares the arguments whole.
  const want = { to: "<EMAIL_1>", cc: null, extra: { note: null }, all: [null, { a: null }] };
  const api = new MessagesApi([[U("t1", want)], [X("Done.")]]);
  const client = api.client();
  const r = await client.messages.create({ ...REQUEST, messages: [{ role: "user", content: BOB }] });
  expect((r.content[0] as any).input).toEqual({ ...want, to: BOB });
  const content = how === "SDK objects" ? r.content : JSON.parse(JSON.stringify(r.content));
  await client.messages.create({ ...REQUEST, messages: [user(BOB), { role: "assistant", content }, result("t1", "sent")] as any });
  expect(api.bodies[1]!.messages[1].content[0].input).toEqual(want);
});

it("no value gets the name of a placeholder that the model made up", async () => {
  const api = new MessagesApi([[X("Is <EMAIL_2> yours, too?"), T()], [X("Ok, <EMAIL_3> is hers.")]]);
  const client = api.client();
  const messages: any[] = [user(`I am ${BOB}`)];
  const first = await client.messages.create({ ...REQUEST, messages });
  expect((first.content[0] as any).text).toBe("Is <EMAIL_2> yours, too?");
  messages.push({ role: "assistant", content: first.content }, user("No, my boss is alice@example.com"));
  const second = await client.messages.create({ ...REQUEST, messages });
  expect((second.content[0] as any).text).toBe("Ok, alice@example.com is hers.");
  api.check(2);
});

it("thinking that the application wrote is redacted", async () => {
  // Only text that came from the provider with this signature goes back as it
  // was. Anything else in a thinking block is read like all other text.
  const api = new MessagesApi([[T("The mail is <EMAIL_1>."), X("ok")], [X("ok")]]);
  const client = api.client();
  const r = await client.messages.create({ ...REQUEST, messages: [{ role: "user", content: BOB }] });
  const thinking = { ...(r.content[0] as any) };
  expect(thinking.thinking).toBe(`The mail is ${BOB}.`);
  thinking.thinking += ` SSN ${SSN}`;
  await expect(
    client.messages.create({ ...REQUEST, messages: [user(BOB), { role: "assistant", content: [thinking, X("ok")] }, user("go on")] as any }),
  ).rejects.toThrow("cannot be modified");
  const sent = JSON.stringify(api.sent);
  for (const v of [BOB, SSN]) expect(sent).not.toContain(v);
  expect(sent).toContain("SSN <SSN_1>");
});

it("with masks, thinking goes back as the model wrote it", async () => {
  const api = new MessagesApi([[T(`An SSN looks like ${MADE_UP}.`), X("Hi")], [X("Fine.")]]);
  const client = api.client({ placeholders: false });
  const messages: any[] = [user(`I am ${BOB}`)];
  const r = await client.messages.create({ ...REQUEST, messages });
  await client.messages.create({ ...REQUEST, messages: [...messages, { role: "assistant", content: r.content }, user("How are you?")] });
  api.check(2);
  expect(JSON.stringify(api.bodies[1])).toContain(MADE_UP);
  expect(JSON.stringify(api.bodies[1])).toContain("[PII]");
});

it("a model of another provider sees every known value replaced, also in earlier messages", async () => {
  // Without a signature nothing has to stay the same, so the model never
  // sees a value that a later message gives away.
  const api = new MessagesApi([[X("ok")]]);
  const client = api.client();
  const sent: any[] = [];
  const { default: OpenAI } = await import("openai");
  const { protectOpenAI } = await import("../src/index.js");
  const openai = protectOpenAI(new OpenAI({
    apiKey: "t", baseURL: "http://fake.local/v1", maxRetries: 0,
    fetch: (async (_: unknown, init: any) => {
      sent.push(JSON.parse(init.body));
      return Response.json({ id: "c", object: "chat.completion", created: 1, model: "m", choices: [] });
    }) as any,
  }), { onReport: () => {} });
  const messages: any[] = [user("Look for 234121999."), { role: "assistant", content: "Why?" }, user('{"ssn": "234121999"}')];
  await openai.chat.completions.create({ model: "gpt-test", messages });
  expect(JSON.stringify(sent)).not.toContain("234121999");
  expect(sent[0].messages[0].content).toContain(LINE);
  // For Claude the first message was already sent like that.
  await client.messages.create({ ...REQUEST, messages });
  expect(api.bodies[0]!.messages.map((m: Message) => JSON.stringify(m.content).includes("234121999"))).toEqual([true, false, false]);
});
