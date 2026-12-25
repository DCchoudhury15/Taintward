// Every call of the OpenAI and Anthropic SDKs that takes user content,
// checked on the wire. The same test as tests/test_sdk_surface.py.
//
// The test walks a protected client together with the SDK's types, calls each
// method once for every content field that it takes, with an e-mail address and
// an SSN in that field, and looks at what goes out (a fake fetch). A call that
// sends them raw leaks. It must then be in NOT_COVERED, with the reason. A new
// SDK version that adds such a call, or a call on the list that no longer leaks,
// fails this test: so a new way around the protection cannot appear unnoticed.

import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import Anthropic from "@anthropic-ai/sdk";
import OpenAI from "openai";
import ts from "typescript";
import { describe, expect, it } from "vitest";
import { protectAnthropic, protectOpenAI } from "../src/index.js";

const EMAIL = "jo.fox@example.com";
const SSN = "234-12-1234";
const TEXT = `Please write to Jo Fox at ${EMAIL}, my ssn is ${SSN}.`;
const ASK = [{ role: "user", content: TEXT }];

type Sdk = "openai" | "anthropic";
const upload = () => new File([TEXT], "note.txt", { type: "text/plain" });
// Fields that carry user content. ("text" is left out: in these APIs it holds
// output format settings.)
const CONTENT: Record<string, () => unknown> = {
  ...Object.fromEntries(["input", "prompt", "instructions", "system", "content", "query", "suffix"].map((f) => [f, () => TEXT])),
  messages: () => ASK,
  documents: () => [TEXT],
  requests: () => [{ custom_id: "a", params: { model: "m", max_tokens: 1, messages: ASK } }],
  items: () => [{ type: "message", ...ASK[0] }],
  questions: () => [{ type: "predicate", instructions: TEXT }],
  file: upload,
  files: () => [upload()],
};
// Fields next to the content that can say who the user is.
const IDENTIFIERS: Record<string, () => unknown> = {
  metadata: () => ({ user_id: EMAIL }),
  ...Object.fromEntries(["user", "safety_identifier", "prompt_cache_key"].map((f) => [f, () => EMAIL])),
};

// Why calls are not covered.
const STORED = "stores data with the provider for later use, so placeholders could not be restored";
const MEDIA = "audio, image and video prompts and files are not redacted";
const REALTIME = "realtime sessions run over a connection that Taintward does not see";
const NOT_COVERED: Record<Sdk, Record<string, string[]>> = {
  openai: {
    [MEDIA]: [
      "audio.speech.create input", "audio.speech.create instructions", "audio.transcriptions.create file",
      "audio.transcriptions.create prompt", "audio.translations.create file", "audio.translations.create prompt",
      "audio.voices.create prompt", "contentProvenanceChecks.create file", "images.edit prompt", "images.generate prompt",
      "videos.create prompt", "videos.edit prompt", "videos.extend prompt", "videos.remix prompt",
    ],
    [REALTIME]: ["beta.realtime.sessions.create instructions", "realtime.calls.accept instructions", "realtime.calls.accept prompt"],
    "a name suffix for the new model, not user content": ["fineTuning.jobs.create suffix"],
    [`only files with purpose batch are masked; ${STORED}`]: ["files.create file"],
    [STORED]: [
      "beta.agents.create instructions", "beta.agents.memoryStores.notes.create content", "beta.agents.memoryStores.notes.update content",
      "beta.agents.sessions.create input", "beta.agents.update instructions", "beta.assistants.create instructions",
      "beta.assistants.update instructions", "beta.threads.create messages", "beta.threads.createAndRun instructions",
      "beta.threads.createAndRunPoll instructions", "beta.threads.createAndRunStream instructions", "beta.threads.messages.create content",
      "beta.threads.runs.create instructions", "beta.threads.runs.createAndPoll instructions", "beta.threads.runs.createAndStream instructions",
      "beta.threads.runs.stream instructions", "containers.files.create file", "skills.create files", "skills.versions.create files",
      "vectorStores.fileBatches.uploadAndPoll files", "vectorStores.files.upload file", "vectorStores.files.uploadAndPoll file",
      "vectorStores.search query",
    ],
  },
  anthropic: {
    [STORED]: [
      "beta.agents.create system", "beta.agents.update system", "beta.dreams.create instructions", "beta.files.upload file",
      "beta.memoryStores.memories.create content", "beta.memoryStores.memories.update content",
      "beta.organization.claudeTag.bundles.create instructions", "beta.organization.claudeTag.bundles.update instructions",
      "beta.organization.plugins.create files", "beta.organization.plugins.versions.create files", "beta.skills.create files",
      "beta.skills.versions.create files", "files.upload file", "organization.plugins.create files",
      "organization.plugins.versions.create files", "skills.create files", "skills.versions.create files",
    ],
  },
};
// Calls that this test cannot make send the field.
const CANNOT_CALL: Record<Sdk, Record<string, string[]>> = {
  openai: {
    "takes file ids": [
      "beta.agents.environments.templates.create files", "beta.agents.environments.templates.update files",
      "vectorStores.fileBatches.create files", "vectorStores.fileBatches.createAndPoll files",
    ],
    "takes a mapping of paths": ["beta.agents.environments.files.prepare files"],
    "needs an absolute agent path": ["beta.agents.environments.files.upload file"],
    "opens the stream of the session's events first": ["beta.agents.sessions.stream input"],
    "sends nothing": ["beta.agents.sessions.artifacts.forResult messages"],
  },
  anthropic: {},
};
// The calls that people use most must be among the checked, safe ones.
const MUST: Record<Sdk, string[]> = {
  openai: [
    "chat.completions.create messages", "chat.completions.stream messages", "chat.completions.parse messages",
    "chat.completions.runTools messages", "responses.create input", "responses.create instructions", "responses.stream input",
    "completions.create prompt", "embeddings.create input", "moderations.create input", "conversations.items.create items",
  ],
  anthropic: [
    "messages.create messages", "messages.create system", "messages.stream messages", "messages.countTokens messages",
    "messages.batches.create requests", "beta.messages.create messages", "beta.messages.thread messages",
    "beta.messages.thread system", "beta.messages.toolRunner messages",
  ],
};

interface Param { name: string; fields: string[]; required: string[] } // no fields: a text
interface Method { path: string; call: (...args: any[]) => any; params: Param[] }

/** The type of the SDK's client. */
function clientType(sdk: Sdk): [ts.TypeChecker, ts.Type] {
  const [pkg, name] = sdk === "openai" ? ["openai", "OpenAI"] : ["@anthropic-ai/sdk", "Anthropic"];
  const file = join(dirname(createRequire(import.meta.url).resolve(pkg)), "client.d.ts");
  const program = ts.createProgram([file], { strict: true, target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.NodeNext });
  const checker = program.getTypeChecker();
  const all = checker.getExportsOfModule(checker.getSymbolAtLocation(program.getSourceFile(file)!)!);
  return [checker, checker.getDeclaredTypeOfSymbol(all.find((s) => s.name === name)!)];
}
const TYPES = { openai: clientType("openai"), anthropic: clientType("anthropic") };

/** Every method of the client, with the fields that its parameters have. */
function methods(client: any, sdk: Sdk): Method[] {
  const [checker, type] = TYPES[sdk];
  /** The fields of a parameter. A type can have several forms. */
  const formsOf = (t: ts.Type): ts.Symbol[][] => {
    const real = checker.getNonNullableType(checker.getBaseConstraintOfType(t) ?? t);
    if (real.flags & ts.TypeFlags.StringLike) return [[]]; // the id of something
    if (real.isUnion()) return real.types.flatMap(formsOf);
    // without those that must not be given
    return [checker.getPropertiesOfType(real).filter((f) => !(checker.getNonNullableType(checker.getTypeOfSymbol(f)).flags & ts.TypeFlags.Never))];
  };
  /** The parameters of a method, over all its signatures. The request options are left out. */
  const paramsOf = (signatures: readonly ts.Signature[]): Param[] => {
    const forms = new Map<string, ts.Symbol[][]>();
    for (const p of signatures.flatMap((s) => s.parameters)) {
      if (p.name === "options") continue;
      forms.set(p.name, [...(forms.get(p.name) ?? []), ...formsOf(checker.getTypeOfSymbol(p))]);
    }
    return [...forms].map(([name, all]) => {
      if (name === "file" || name === "files") return { name, fields: [name], required: [] };
      const fields = [...new Set(all.flat().map((f) => f.name))];
      const needs = (f: string) => all.every((form) => form.some((x) => x.name === f && !(x.flags & ts.SymbolFlags.Optional)));
      return { name, fields, required: fields.filter(needs) };
    });
  };
  const out: Method[] = [];
  const walk = (value: any, type: ts.Type, path: string[]): void => {
    for (const p of checker.getPropertiesOfType(type)) {
      if (p.name.startsWith("_") || p.name === "constructor") continue;
      const member = checker.getTypeOfSymbol(p);
      const signatures = member.getCallSignatures();
      if (!signatures.length) {
        if (value[p.name] && typeof value[p.name] === "object" && "_client" in value[p.name]) walk(value[p.name], member, [...path, p.name]);
      } else if (path.length) { // the raw HTTP helpers of the client itself send whatever they are given
        out.push({ path: [...path, p.name].join("."), call: value[p.name].bind(value), params: paramsOf(signatures) });
      }
    }
  };
  walk(client, type, []);
  return out;
}

async function bodyText(body: any): Promise<string> {
  if (!(body instanceof FormData)) return body == null ? "" : new Response(body).text();
  return (await Promise.all([...body.values()].map((v) => (typeof v === "string" ? v : v.text())))).join("\n");
}

type Found = Record<string, "leak" | "safe" | "not sent">;

/** Calls every method once for each of these fields. `inOptions`: with the request in the body of the request options. */
async function survey(sdk: Sdk, values: typeof CONTENT, inOptions = false): Promise<Found> {
  let sent = "";
  const fetch: any = async (url: unknown, init?: { body?: unknown }) => {
    sent += `${decodeURIComponent(String(url))}\n${await bodyText(init?.body)}\n`;
    return Response.json({ error: { message: "test", type: "test" } }, { status: 500 });
  };
  const options = { apiKey: "test", baseURL: "http://fake.local/v1", fetch, maxRetries: 0 };
  const quiet = { onReport: () => {} };
  const client = sdk === "openai" ? protectOpenAI(new OpenAI(options), quiet) : protectAnthropic(new Anthropic(options), quiet);
  const found: Found = {};
  for (const { path, call, params } of methods(client, sdk)) {
    for (const field of Object.keys(values).filter((f) => params.some((p) => p.fields.includes(f)))) {
      const value = values[field]!();
      const args = params.map(({ name, fields, required }): any => {
        if (name === field && field.startsWith("file")) return value;
        if (!fields.length) return "x1";
        const ids = Object.fromEntries(required.filter((f) => f.endsWith("_id")).map((f) => [f, "x1"]));
        return { ...FILLER, tools: [], ...ids, ...(fields.includes(field) && !inOptions ? { [field]: value } : {}) };
      });
      if (inOptions) args.push({ body: { ...FILLER, [field]: value } });
      sent = "";
      try {
        const out: any = await call(...args);
        if (typeof out?.send === "function") await out.send(field === "messages" ? ASK : FILLER.messages); // a thread
        else if (typeof out?.done === "function") await out.done(); // a stream helper, or a runner
        else if (typeof out?.[Symbol.asyncIterator] === "function") for await (const _ of out) break;
      } catch {
        // the fake server answers 500
      }
      const raw = sent.includes(EMAIL) || sent.includes(SSN);
      found[`${path} ${field}`] = raw ? "leak" : /<EMAIL_\d+>|\[PII\]/.test(sent) ? "safe" : "not sent";
    }
  }
  return found;
}

const FILLER = { model: "m", max_tokens: 1, messages: [{ role: "user", content: "hi" }] };

const having = (found: Found, what: string) => Object.keys(found).filter((k) => found[k] === what).sort();

describe.each(["openai", "anthropic"] as const)("the %s SDK", (sdk) => {
  it("every call that takes user content is covered or listed", async () => {
    const found = await survey(sdk, CONTENT);
    expect(having(found, "leak")).toEqual(Object.values(NOT_COVERED[sdk]).flat().sort());
    expect(having(found, "not sent")).toEqual(Object.values(CANNOT_CALL[sdk]).flat().sort());
    expect(having(found, "safe")).toEqual(expect.arrayContaining(MUST[sdk]));
  }, 60_000);

  // For each call whose content is covered:
  it.each([
    ["what stands next to the content is covered", IDENTIFIERS, false],
    ["a request in the body of the request options is covered", { ...CONTENT, ...IDENTIFIERS }, true],
  ] as const)("%s", async (_name, values, inOptions) => {
    const pathOf = (key: string) => key.split(" ")[0]!;
    const content = await survey(sdk, CONTENT);
    const covered = new Set(having(content, "safe").map(pathOf));
    const found = await survey(sdk, values, inOptions);
    const checked = Object.entries(found).filter(([key]) => covered.has(pathOf(key)));
    expect(checked.length).toBeGreaterThan(5);
    expect(checked.filter(([, what]) => what !== "safe")).toEqual([]);
  }, 60_000);
});
