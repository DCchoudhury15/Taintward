// The prompt, the answer and the settings of a call of the Vercel AI SDK: what
// in them is text for a model, and the form in which history.ts compares them.

import { createHash } from "node:crypto";
import { leafText } from "./detect/index.js";
import { isKnown, leftKey, plainPart, resultsAlone, sealedKey, signedKey, type Earlier, type Turn } from "./history.js";
import { MARK, readMark } from "./marks.js";
import { placeholdersIn, type PlaceholderMap, type Placeholders } from "./placeholders.js";
import { redactItemData, redactPayload, redactString } from "./redact.js";
import { asJson, isObject, isTextFile, mapBase64, mapTextFile, redactField } from "./structure.js";

/** A message, a part of one, or a part of an answer. */
export type Part = Record<string, any>;
type Json = Record<string, unknown>;
type Names = Placeholders | undefined;

// Fields that are no text for the model. All others hold the user's data.
const PROTOCOL = new Set([
  "role", "type", "kind", "toolCallId", "toolName", "mediaType", "approvalId", "approved", "providerExecuted",
]);
// In the details that a provider gives with a part: what it needs back as it
// was. A signature, an encrypted text, the id of something that it has stored.
const SEALED = /[sS]ignature$|[eE]ncrypted|^redacted(?:_d|D)ata$|^id$|(?<![uU]ser)(?:Id|_id)$/;
// And what is no change to the part.
const CACHE_MARKS = new Set(["cacheControl", "cache_control", "cachePoint", "promptCacheBreakpoint"]);

/** The details of all providers in one object. */
function detailsOf(part: Part): Part {
  const details = part.providerOptions ?? part.providerMetadata;
  if (!isObject(details)) return {};
  return Object.assign({}, ...Object.entries(details).flatMap(([provider, v]) => (provider !== MARK && isObject(v) ? [v] : [])));
}

/** The details without cache marks, to compare them. */
function plainDetails({ providerOptions: details }: Part): Json | undefined {
  if (!isObject(details)) return undefined;
  const said = Object.entries(details).flatMap(([provider, v]) => {
    const rest = Object.entries(isObject(v) && provider !== MARK ? v : {}).filter(([k, x]) => x != null && !CACHE_MARKS.has(k));
    return rest.length ? [[provider, Object.fromEntries(rest)]] : [];
  });
  return said.length ? Object.fromEntries(said) : undefined;
}

/** The details with `fn` of each text in them that is not sealed. */
export function mapDetails(details: unknown, fn: (text: string, key: string) => string, key = ""): unknown {
  if (Array.isArray(details)) return details.map((v) => mapDetails(v, fn, key));
  if (isObject(details)) return Object.fromEntries(Object.entries(details).map(([k, v]) => [k, mapDetails(v, fn, k)]));
  const text = SEALED.test(key) ? null : leafText(details);
  if (text === null) return details;
  const out = fn(text, key);
  return out === text ? details : out; // a number stays one
}

const redactDetails = (details: unknown, map: Names) =>
  mapDetails(asJson(withoutMark(details)), (text, key) => redactString(text, "llm", { placeholders: map, key }));

function withoutMark(details: unknown): unknown {
  if (!isObject(details) || !(MARK in details)) return details;
  const { [MARK]: _, ...rest } = details;
  return rest;
}

/** The data of a file part with `fn` of its text. Only a text file has one: an image, an address or an id is kept. */
export function mapFile(data: unknown, mediaType: unknown, fn: (text: string) => string): unknown {
  if (!isObject(data)) return data;
  if (data.type === "text") return { ...data, text: fn(String(data.text)) };
  if (data.type !== "data" || !isTextFile(mediaType)) return data;
  const content = data.data;
  return { ...data, data: typeof content === "string" ? mapBase64(content, fn) : mapTextFile(content as Uint8Array, fn) };
}

/** A field of the application. Its name can tell what is in it. */
const redactNamed = (name: string, value: unknown, map: Names): unknown =>
  Object.values(redactPayload({ [name]: asJson(value) }, "llm", { placeholders: map }))[0];

// --- the prompt ------------------------------------------------------------------

/**
 * A part the way the providers write it, which is what history.ts knows: a
 * signature or a summary stands in the provider's details here.
 */
function asBlock(part: Part): Json {
  const { text } = part;
  const own = detailsOf(part);
  const extras = plainDetails(part);
  switch (part.type) {
    case "reasoning":
      if (own.redactedData) return { type: "redacted_thinking", data: own.redactedData, thinking: text, extras };
      return { type: "thinking", thinking: text, signature: own.signature, extras };
    case "text":
      if (isSummaryPart(part)) return { type: "compaction", content: text, signature: own.signature, extras };
      return { type: "text", text, extras };
    case "tool-call":
      return {
        type: part.providerExecuted ? "server_tool_use" : "tool_use",
        id: part.toolCallId, name: part.toolName, input: asJson(part.input), caller: own.caller, extras,
      };
    case "tool-result":
      return { type: "tool_result", tool_use_id: part.toolCallId, output: plainOutput(part.output), extras };
    default: {
      const { providerOptions: _, ...rest } = part;
      return { ...rest, data: plainFile(part), extras };
    }
  }
}

/** A summary of the conversation that Claude wrote. */
export const isSummaryPart = (part: Part): boolean => part.type === "text" && detailsOf(part).type === "compaction";

/** The text of a text file. Of any other file, a hash: nobody has to look for names in an image. */
function plainFile({ data, mediaType }: Part): unknown {
  let text: string | undefined;
  mapFile(data, mediaType, (t) => (text = t));
  const bytes = isObject(data) ? data.data : undefined;
  if (text !== undefined || (typeof bytes !== "string" && !ArrayBuffer.isView(bytes))) return text ?? asJson(data);
  return createHash("sha256").update(typeof bytes === "string" ? bytes : Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength)).digest("hex");
}

const plainOutput = (output: Part): unknown =>
  output?.type === "content" && Array.isArray(output.value) ? { ...output, value: output.value.map(asBlock) } : asJson(output);

function plainMessage(message: Part): Json {
  const { content, providerOptions: _, ...rest } = message;
  return { ...rest, content: Array.isArray(content) ? content.map(asBlock) : content, extras: plainDetails(message) };
}

/** `hosted`: it is a result of a tool that the provider ran, with encrypted texts that it needs back. */
function redactOutput(output: unknown, map: Names, hosted: boolean): unknown {
  if (!isObject(output)) return redactNamed("output", output, map);
  const { type } = output;
  return mapFields(output, (k, v) => {
    if (k === "providerOptions") return redactDetails(v, map);
    if (k !== "value") return PROTOCOL.has(k) ? v : redactNamed(k, v, map);
    if (type === "content" && Array.isArray(v)) return v.map((item) => redactPart(item, map, hosted));
    return (hosted ? redactItemData : redactPayload)(asJson(v), "llm", { placeholders: map });
  });
}

/** `own`: fields that go back as the model wrote them, in the form of asBlock. They are not read. */
function redactPart(part: unknown, map: Names, hosted: boolean, own: Json = {}): unknown {
  if (!isObject(part)) return redactPayload(asJson(part), "llm", { placeholders: map });
  return mapFields(part, (k, v) => {
    if (PROTOCOL.has(k)) return v;
    if (k === "providerOptions") return "extras" in own ? withDetails(v, own.extras) : redactDetails(v, map);
    if (k === "text") return own.text ?? own.thinking ?? own.content ?? redactString(String(v), "llm", { placeholders: map });
    if (k === "input") return own.input ?? redactPayload(asJson(v), "llm", { placeholders: map });
    if (k === "output") return own.output ?? redactOutput(v, map, hosted);
    if (k === "data") return mapFile(v, part.mediaType, (text) => redactString(text, "llm", { placeholders: map }));
    return redactNamed(k, v, map);
  });
}

/** The details that the model wrote, with the cache marks of the application. */
const withDetails = (details: unknown, own: unknown): Part =>
  mapFields(withoutMark(details) as Part, (provider, v) => (isObject(own) && isObject(own[provider]) ? { ...v, ...own[provider] } : v));

const mapFields = (value: Part, fn: (key: string, value: any) => unknown): Part =>
  Object.fromEntries(Object.entries(value).map(([k, v]) => [k, v === undefined ? v : fn(k, v)]));

/** A message for the history. `to`: the provider. */
function messageTurn(message: Part, to: string): Turn {
  const { role, content } = message;
  const answer = role === "assistant";
  const redact: Turn["redact"] = (map, own) =>
    mapFields(message, (k, v) => {
      if (PROTOCOL.has(k)) return v;
      if (k === "providerOptions") return redactDetails(v, map);
      if (k !== "content") return redactNamed(k, v, map);
      return Array.isArray(v) ? v.map((part, i) => redactPart(part, map, answer, own.get(i))) : redactString(String(v), "llm", { placeholders: map });
    });
  if (!answer) return { plain: plainMessage(message), view: plainMessage, redact, noNote: role === "system", results: role === "tool" };
  const parts: Json[] = content.map(asBlock);
  const marks = (content as Part[]).map((part, i) =>
    readMark(to, plainPart(parts[i]), part.providerOptions?.[MARK], isSummaryPart(part) || Boolean(detailsOf(part).encryptedContent)),
  );
  const { content: _, ...plain } = plainMessage({ ...message, content: [] });
  const hidden = content.flatMap(hiddenIn).map(({ key }: Earlier) => key);
  return { plain, parts, marks, hidden, view: plainMessage, redact, answer, closed: resultsAlone(parts) };
}

/**
 * Has the provider stored this answer with names that mean something else, or
 * nothing, in this call? `sent`: the answer, redacted.
 */
function isStale({ marks = [] }: Turn, sent: Part, map: PlaceholderMap): boolean {
  if (sent.role !== "assistant") return false;
  const stored = (sent.content as Part[]).map((part, i) => ({ part, mark: marks[i], id: detailsOf(part).itemId })).filter(({ id }) => typeof id === "string");
  if (stored.some(({ id }) => isKnown(id, map))) return false;
  return stored.some(({ part, mark }) =>
    mark ? mark.names.some(([name, value]) => map.lookup(name) !== value) : placeholdersIn(part).some((name) => map.has(name)),
  );
}

/**
 * An answer (OpenAI) that the provider reads from the request, not from what it
 * has stored. Reasoning, and tools that the provider ran, are only there.
 */
function withoutItems(message: Part): Part {
  const content = (message.content as Part[]).filter(({ type, providerExecuted }) => !(type === "reasoning" || type === "tool-result" || providerExecuted));
  const withoutId = ({ itemId, ...rest }: Part): Part => rest;
  return {
    ...message,
    content: content.map((part) =>
      part.providerOptions && part.type !== "custom"
        ? { ...part, providerOptions: mapFields(part.providerOptions, (_, v) => (isObject(v) ? withoutId(v) : v)) }
        : part,
    ),
  };
}

/**
 * The messages for the history. One with a summary in it: what is before the
 * summary, the summary, and what is behind it, each as a message of its own.
 * `join` puts them together again. `map`: if the provider can have stored them.
 */
export function promptTurns(prompt: readonly Part[], to: string): { turns: Turn[]; join(sent: unknown[], map?: PlaceholderMap): Part[] } {
  const pieces = prompt.map((message) => {
    const { role, content } = message;
    const at = role === "assistant" ? content.findLastIndex((part: Part) => isSummaryPart(part) && part.text) : -1;
    if (at < 0) return [messageTurn(message, to)];
    // In a stream, a part of the package itself stands in front of the answer.
    const from = content.slice(0, at).every((part: Part) => part.type === "custom") ? 0 : at;
    const some = [content.slice(0, from), content.slice(from, at + 1), content.slice(at + 1)].filter((list) => list.length);
    return some.map((list, n): Turn => ({ ...messageTurn({ ...message, content: list }, to), more: n < some.length - 1 }));
  });
  return {
    turns: pieces.flat(),
    join(sent, map) {
      const next = sent.values() as IterableIterator<Part>;
      return pieces.map((some) => {
        const each = some.map((turn) => {
          const message = next.next().value as Part;
          return map?.size && isStale(turn, message, map) ? withoutItems(message) : message;
        });
        return each.length > 1 ? { ...each[0], content: each.flatMap((m) => m.content) } : each[0]!;
      });
    },
  };
}

// --- the answer --------------------------------------------------------------------

/** The input of a tool in an answer. */
export function parsed(input: unknown): unknown {
  if (typeof input !== "string") return input;
  try {
    return JSON.parse(input.trim() || "{}");
  } catch {
    return input;
  }
}

/** Is this part of an answer in the prompt of the next call, too? */
export const goesBack = ({ type, text, providerMetadata }: Part): boolean =>
  type !== "source" && type !== "tool-approval-request" && (type !== "text" || text !== "" || Boolean(providerMetadata));

/** A part of an answer the way it stands in the prompt of the next call, in the form of asBlock. */
export function answerBlock({ providerMetadata, result, isError, ...part }: Part): Json {
  if (part.type === "tool-call") part.input = parsed(part.input);
  if (part.type === "tool-result") {
    part.output = isError ? { type: "error-json", value: result } : { type: typeof result === "string" ? "text" : "json", value: result };
  }
  return asBlock({ ...part, providerOptions: providerMetadata });
}

// --- the settings --------------------------------------------------------------------

// The settings of a call that go to the provider with the user's data in them.
// Everything else there (effort, tools, access tokens) is passed on unchanged.
const SYSTEM = new Set(["instructions", "system_instruction"]);
const TEXTS = new Set([
  ...SYSTEM, "metadata", "request_metadata", "labels", "tags", "user", "safety_identifier", "prompt_cache_key", "prediction",
  "compaction", "context_management", "safeguards", "environment",
  "title", "content", // of an embedding, next to its texts
]);
const GROUPS = new Set(["extra_body", "additional_model_request_fields"]);

const snake = (name: string): string => name.replace(/[A-Z]/g, (c) => `_${c.toLowerCase()}`);

/** `fn` of each of these settings, for all providers. `system`: only the system prompts in them, or only the others. */
export function mapSettings(options: Part, fn: (name: string, value: unknown) => unknown, system?: boolean): Part {
  const inside = (group: Part): Part =>
    mapFields(group, (k, v) => {
      const name = snake(k);
      if (GROUPS.has(name) && isObject(v)) return inside(v);
      return TEXTS.has(name) && v !== null && (system ?? SYSTEM.has(name)) === SYSTEM.has(name) ? fn(name, v) : v;
    });
  return mapFields(options, (_, group) => (isObject(group) ? inside(group) : group));
}

/** The settings with their text redacted. */
export const redactSettings = (options: Part, map: Names, system?: boolean): Part =>
  mapSettings(options, (name, v) => redactField(name, asJson(v), map), system);

/** What the settings say about a conversation that the provider keeps. */
export interface Kept {
  /** The answer or conversation that the call goes on from. */
  after: string | undefined;
  /** The conversation that the answer becomes a part of. */
  conversation: unknown;
  /** A message thread: the provider also keeps the system prompt. */
  thread: boolean;
  /** Does the provider keep the answer? */
  stores: boolean;
  /** The answer will be a summary. */
  summary: boolean;
}

export function keptBy(options: unknown): Kept {
  const own = detailsOf({ providerOptions: options });
  const thread = isObject(own.thread) ? own.thread : undefined;
  const after = thread ? thread.previousMessageId : own.previousResponseId || own.conversation || own.previousInteractionId;
  return {
    after: typeof after === "string" ? after : undefined,
    conversation: own.conversation,
    thread: Boolean(thread),
    stores: own.store !== false,
    summary: Boolean(own.compaction),
  };
}

/** What only the model can read, and can have placeholders in it: a summary, or its reasoning. */
const sealedIn = (own: Part): unknown => own.encryptedContent ?? own.reasoningEncryptedContent ?? own.thoughtSignature;

/** Does the provider need this part of an answer again, or does it have it in its store? */
export const isKeptThere = (part: Part): boolean => {
  const own = detailsOf(part);
  return Boolean(own.itemId || sealedIn(own) || own.signature);
};

/** What only the model or the provider can read in a part of an answer. */
function hiddenIn(part: Part): Earlier[] {
  const { itemId, encryptedContent, ...rest } = detailsOf(part);
  const signed = part.type === "reasoning" || isSummaryPart(part) ? signedKey(asBlock(part)) : undefined;
  const sealed = sealedKey(sealedIn({ encryptedContent, ...rest }));
  return [
    ...(signed ? [{ key: signed }] : []),
    ...(typeof itemId === "string" ? [{ key: itemId }] : []),
    // Without a mark, nobody can tell which placeholders are in an encrypted summary.
    ...(sealed ? [{ key: sealed, unseen: part.providerOptions?.[MARK] ? undefined : encryptedContent }] : []),
  ];
}

/** The answers of this prompt that the call goes on from, the newest first. */
export function earlierIn(prompt: readonly Part[]): Earlier[] {
  const parts = prompt.flatMap(({ role, content }) => (role === "assistant" ? (content as Part[]) : []));
  const from = parts.findLastIndex((part) => isSummaryPart(part) && part.text); // it stands in place of all that is before it
  return parts.slice(Math.max(from, 0)).toReversed().flatMap((part) => {
    const left = leftKey(part.text);
    return [...(left ? [{ key: left }] : []), ...hiddenIn(part)];
  });
}

/** The ids of the parts of an answer that the provider keeps, see History.keep. */
export const itemsOf = (kept: Kept, content: readonly Part[]): unknown[] => (kept.stores ? content.map((part) => detailsOf(part).itemId) : []);

/** The keys under which the provider keeps the conversation with an answer: its ids, and what it encrypted in it. */
export function keysOf(kept: Kept, id: unknown, about: unknown, content: readonly Part[]): unknown[] {
  const details = [...content.map(detailsOf), detailsOf({ providerMetadata: about })];
  const stored = details.flatMap((d) => [d.responseId, d.interactionId]);
  return [
    ...(kept.thread ? [id] : []),
    ...(kept.stores ? [kept.conversation, ...stored] : []),
    ...details.map((own) => sealedKey(sealedIn(own))),
  ];
}
