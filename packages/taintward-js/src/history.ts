// One conversation in an LLM request: a port of
// taintward/sdk/integrations/_history.py.
//
// What was sent for a message has to stay the same when the conversation goes
// on. A provider's prompt cache starts over from the first message that
// changed. Claude signs its thinking blocks together with everything in front
// of them, and refuses a request (a 400 error, then on every later request of
// the conversation) when the system prompt or an earlier message is not what
// it was. So, for Claude (`steady`):
//
// * A message is redacted with what is known up to its own turn. Nothing that
//   comes later in the conversation changes it.
// * The parts of an answer up to its last signed thinking block go back as the
//   model wrote them, when the application sends back what it got (see
//   History.remember). If it changed them, or if another process got the
//   answer, they are redacted like all other text: Taintward cannot know then
//   who wrote what is in them.
// * The line that asks the model to copy placeholders stays in one place.
//
// For other providers, everything that is known in a request is replaced in
// all of its messages.
//
// The model can also know placeholders that a request does not show: from its
// own thoughts, or from messages that the application has left out since then.
// So each value has to keep its name, and no other value can get that one. For
// each answer with a signed or encrypted part, this process remembers the names
// of that moment (NAMES). The values are not in there, only a hash of each. A
// later request with that answer in it goes on from there (mapAfter).
//
// A provider can also keep the conversation itself. A request then holds only
// the new messages and the id of the answer that it goes on from, so this
// process remembers the map with that id, with the values (History.keep).
//
// It can also write a summary of a long conversation (compaction), which then
// stands in place of the messages. Claude's goes back as the model wrote it,
// and messages that are kept behind it stay as they were (History.remember).
// OpenAI encrypts its summaries, and the model's reasoning: only the model can
// read which placeholders are in them.
//
// Each call has a map of its own here, so there are no runs and no vault as in
// the Python SDK. With the AI SDK, the messages themselves tell another process
// what it needs to know, see marks.ts.

import { createHash, createHmac, randomBytes, randomInt } from "node:crypto";
import { withDetectionCache } from "./detect/index.js";
import { placesIn, seenNames, takeBack, writeMark, type Line, type Mark, type Pairs, type Places } from "./marks.js";
import {
  KnownValues, PlaceholderMap, everyPlaceholder, instructionFor, noteFor, placeholdersIn, type Names, type Placeholders,
} from "./placeholders.js";
import { isObject, redactStructure, restoreStructure } from "./structure.js";

type Json = Record<string, unknown>;

/** The format of a request. */
export type Format = "openai.chat" | "openai.responses" | "openai.completions" | "openai.conversations" | "anthropic";

const ANSWER_ROLES = new Set<unknown>(["assistant", "ai", "model"]);

/** By the model's name. undefined: it can be an alias. */
export function isClaude(model: unknown): boolean | undefined {
  const name = String(model ?? "").toLowerCase();
  return name.includes("claude") ? true : name.includes("gemini") ? false : undefined;
}

// --- Parts of an answer --------------------------------------------------------

const text = (v: unknown): string | undefined => (typeof v === "string" && v ? v : undefined);

/** The provider's signature of a thinking block. */
export function signatureOf(part: unknown): string | undefined {
  if (!isObject(part)) return undefined;
  if (part.type === "thinking") return text(part.signature);
  if (part.type === "redacted_thinking") return text(part.data);
  if (part.type === "reasoning" && isObject(part.extras)) return text(part.extras.signature); // LangChain
  return undefined;
}

/**
 * Is it a summary that stands in place of the messages before it? One without
 * a text has failed: the provider ignores it.
 */
export function isSummary(part: unknown): part is Json {
  return isObject(part) && part.type === "compaction" && Boolean(part.content || part.encrypted_content);
}

function lastSummary(parts: unknown): number {
  return Array.isArray(parts) ? parts.findLastIndex(isSummary) : -1;
}

/**
 * What tells a signed part from all others: its signature. A summary without
 * one: its text, as the application has it.
 */
function markOf(part: unknown): unknown {
  if (!isSummary(part)) return signatureOf(part);
  return part.signature || ["compaction", part.content, part.encrypted_content];
}

/** Is there a signed thinking block or a summary in the parts of an answer? */
export function hasSigned(parts: unknown): boolean {
  return Array.isArray(parts) && parts.some((p) => markOf(p) !== undefined);
}

// What a model writes in a part of its answer.
const WRITTEN = [
  "text", "thinking", "reasoning", "signature", "data", "input", "args", "arguments", "partial_json", "content",
  "output", "citations", "extras",
];

function written(part: unknown): Json {
  if (!isObject(part)) return {};
  const summary = isSummary(part); // it goes back as a whole
  return Object.fromEntries(
    Object.entries(part).filter(([k, v]) => (summary ? v != null && k !== "type" && k !== "cache_control" : WRITTEN.includes(k))),
  );
}

function without(part: unknown, fields: Json | undefined): unknown {
  return fields && isObject(part) ? Object.fromEntries(Object.entries(part).filter(([k]) => !(k in fields))) : part;
}

// --- Digests ---------------------------------------------------------------------

const KEY = randomBytes(32);

/**
 * A hash of plain data. The key is random, so nobody can find a short value
 * again from its hash. No id of a provider starts with "#".
 */
function digest(value: unknown, before = ""): string {
  let data: string;
  try {
    data = canonical(value, false);
  } catch {
    data = randomBytes(16).toString("hex"); // equal to nothing
  }
  return "#" + createHmac("sha256", KEY).update(`${before}\u0000`).update(data).digest("base64");
}

/**
 * `value` without what is no change to a message: the order of the fields,
 * cache markers, empty fields that a stored copy of an SDK object leaves out,
 * and thinking blocks (an application can leave them out later). `keep`: the
 * arguments of a tool call, where all of that is data. (A key that is no name
 * of a field is data, too: it can be a private value.)
 */
export function canonical(value: unknown, keep: boolean): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value) ?? "null";
  if (ArrayBuffer.isView(value)) return `bytes:${createHash("sha256").update(Buffer.from(value.buffer, value.byteOffset, value.byteLength)).digest("hex")}`;
  if (Array.isArray(value)) {
    const items = keep ? value : value.filter((v) => signatureOf(v) === undefined);
    return `[${items.map((v) => canonical(v, keep)).join(",")}]`;
  }
  const fields = Object.entries(value)
    .filter(([k, v]) => v !== undefined && (keep || (k !== "cache_control" && !(v === null && /^[a-z]\w*$/.test(k)))))
    .sort(([a], [b]) => (a < b ? -1 : 1));
  return `{${fields.map(([k, v]) => `${JSON.stringify(k)}:${canonical(v, keep || k === "input" || k === "args")}`).join(",")}}`;
}

/** What a part says, as data that can be compared. */
export function plainPart(part: unknown): Json {
  if (!isObject(part)) return { part };
  return { type: part.type, ...Object.fromEntries(Object.entries(written(part)).filter(([, v]) => v !== null)) };
}

// --- Memory of this process --------------------------------------------------------

/** A map that forgets what was not used for the longest time. */
class Memory<T> {
  private readonly items = new Map<string, { value: T; size: number }>();
  private size = 0;

  constructor(private readonly most: number) {}

  get(key: string): T | undefined {
    const hit = this.items.get(key);
    if (hit) {
      this.items.delete(key);
      this.items.set(key, hit);
    }
    return hit?.value;
  }

  put(key: string, value: T, size: number): void {
    this.size += size - (this.items.get(key)?.size ?? 0);
    this.items.delete(key);
    this.items.set(key, { value, size });
    for (const [old, item] of this.items) {
      if (this.size <= this.most) break;
      this.items.delete(old);
      this.size -= item.size;
    }
  }

  clear(): void {
    this.items.clear();
    this.size = 0;
  }
}

/** A part that goes back as the provider wrote it. */
interface Kept {
  /** A hash of the part as the application has it. */
  digest: string;
  /** What the provider wrote. undefined: the same. */
  fields: Json | undefined;
  /** Where the values stand in the part of the application. */
  places?: Places | undefined;
}

/** How a message was sent. */
interface Sent {
  /** Its placeholders. */
  names: readonly string[];
  digest: string;
  /** The parts that went back as the model wrote them. */
  own: readonly Kept[];
  /** The names in the line behind it, if it is there. */
  line: readonly string[];
}

/** A conversation that the provider keeps, up to an answer. Or the one that a summary stands for. */
interface Conversation {
  map: PlaceholderMap;
  size: number; // of the map
  at: string; // a hash of its messages
  told: Told;
  seen: string;
  names: Names;
}

const SENT = new Memory<Sent>(20_000_000); // about bytes, for 50,000 messages
const ANSWERS = new Memory<readonly Kept[]>(10_000_000);
const KEPT = new Memory<Conversation>(50_000_000); // the only one with real values
const NAMES = new Memory<Names>(20_000_000);

/** Forget all conversations. @internal */
export function forgetConversations(): void {
  for (const memory of [SENT, ANSWERS, KEPT, NAMES]) memory.clear();
}

function keepNames(key: string, map: PlaceholderMap): void {
  const names = map.names();
  NAMES.put(key, names, names.weight);
}

/** The names at the time of the answer that is kept as `key`. undefined: this process does not know it. */
const namesAt = (key: string): Names | undefined => KEPT.get(key)?.names ?? NAMES.get(key);

const weightOf = (kept: readonly Kept[]) =>
  kept.reduce((n, { fields, places }) => n + 100 + (fields ? JSON.stringify([fields, places]).length : 0), 0);

function keepSent(key: string, sent: Sent): void {
  SENT.put(key, sent, 400 + 60 * (sent.names.length + sent.line.length) + weightOf(sent.own));
}

// --- Turns -------------------------------------------------------------------------

type Own = ReadonlyMap<number, Json>; // position of a part -> what the provider wrote in it

/** One message of a request, or its system prompt. */
export interface Turn {
  /** The message as plain data, without its `parts`. */
  plain: unknown;
  /** The redacted message. A field in `own` is not read: it goes into the message the way it stands there. */
  redact(map: Placeholders | undefined, own: Own): unknown;
  /** The parts of an answer, as plain data. */
  parts?: readonly unknown[];
  /** And what the mark on each of them says, if it has one. */
  marks?: readonly (Mark | undefined)[];
  /** The keys of what is in the answer that only the model or the provider can read, see mapAfter. */
  hidden?: readonly string[];
  /** The model wrote it. */
  answer?: boolean;
  /** An answer after which only tool results can follow. */
  closed?: boolean;
  /** The line for the model can not go behind it. */
  noNote?: boolean;
  /** It has results of tools, see hasResults. */
  results?: boolean;
  /** The next turn is in the same message. */
  more?: boolean;
  /** The redacted message as plain data. */
  view?(sent: any): unknown;
}

const EARLIER = -1000; // the place of a message that is not in this request

/**
 * What the model is told about placeholders, and where. Both depend only on
 * the start of the conversation, so they stay when it goes on.
 */
class Told {
  names = new Set<string>();
  /** The message that the line goes behind. undefined: the system prompt. */
  place: number | undefined;
  /** The model has answered. */
  started = false;
  /** Only tool results can follow its last answer. */
  closed = false;
  /** Nothing that comes later changes it. */
  fixed = false;
  /** A summary has replaced the message with the line. */
  lost = false;

  copy(): Told {
    return Object.assign(new Told(), this, { names: new Set(this.names) });
  }

  /** What was told before an answer, when only its mark is left of that. */
  static before(line: Line | undefined): Told {
    const told = new Told();
    told.names = new Set(line?.names);
    told.fixed = line !== undefined;
    if (line?.back === null) return told; // in the system prompt
    told.started = true;
    if (line) told.place = EARLIER;
    return told;
  }

  /**
   * A summary with these placeholders stands in place of all messages so far.
   * In the system prompt the line stays. Behind one of those messages it is
   * gone, so it is needed again.
   */
  summarized(names: readonly string[]): void {
    if (this.place === undefined && this.names.size) return;
    this.names = new Set(names);
    this.lost ||= this.place !== undefined || names.length > 0;
    this.place = undefined;
    this.fixed = false;
  }

  /**
   * Message `i` of the request, with these placeholders in it. `before`: how
   * it was sent earlier, if it has to stay like that.
   *
   * `steady`: a system prompt that was sent without the line stays as it is.
   * The line then goes behind the first message with a placeholder, whatever
   * comes next. When a summary has replaced that one: behind the first message
   * that is new, because the ones that were kept have to stay as they were.
   */
  read(i: number, turn: Turn, names: readonly string[], steady: boolean, before?: Pick<Sent, "line">): void {
    if (this.fixed) return;
    if (turn.answer) {
      if (this.place !== undefined || (this.names.size && !(this.started && steady))) this.fixed = true;
      else [this.started, this.closed] = [true, Boolean(turn.closed)];
      return;
    }
    if (this.place !== undefined && !turn.results) return;
    for (const name of names) this.names.add(name);
    if (!(steady && this.names.size && this.started && !this.closed && !turn.noNote)) return;
    if (before && !before.line.length) return;
    if (before) this.names = new Set(before.line);
    this.place = i; // so far: more results can follow
  }
}

/** One message on its way out. */
class Item {
  sent: unknown;
  readonly own: Own;
  /** What is read: all but the parts that go back as the provider wrote them. */
  readonly text: unknown[];
  private readonly parts: readonly unknown[];

  /** `told`: see History.key. `before`: how the message was sent. `kept`: the parts that go back as the provider wrote them. */
  constructor(
    readonly turn: Turn,
    private readonly key: string,
    readonly told: Told | undefined,
    readonly before: Sent | undefined,
    private readonly kept: ReadonlyMap<number, Kept>,
  ) {
    this.parts = turn.parts ?? [];
    this.own = new Map([...kept].map(([i, { fields }]) => [i, written(fields ?? this.parts[i])]));
    this.text = [turn.plain, ...this.parts.map((p, i) => without(p, this.own.get(i)))];
  }

  redact(map: Placeholders | undefined): void {
    this.sent = this.turn.redact(map, this.own);
  }

  /** Redact the message the way it was sent before, if it was. */
  again(map: PlaceholderMap): boolean {
    if (!this.before) return false;
    this.redact(new KnownValues(map, new Set(this.before.names)));
    // Another map can have other numbers: then this is a new message.
    return digest(this.view()) === this.before.digest;
  }

  /** Its placeholders, in order. */
  every(map: PlaceholderMap | undefined): string[] {
    return map ? everyPlaceholder(this.view()).filter((name) => map.has(name)) : [];
  }

  names(map: PlaceholderMap | undefined): string[] {
    return [...new Set(this.every(map))];
  }

  keep(names: readonly string[], line: readonly string[]): void {
    const own = [...this.kept].sort(([a], [b]) => a - b).filter(([i]) => signatureOf(this.parts[i]) === undefined);
    keepSent(this.key, { names, digest: digest(this.view()), own: own.map(([, kept]) => kept), line });
  }

  private view(): unknown {
    return this.turn.view ? this.turn.view(this.sent) : this.sent;
  }
}

export interface HistoryOptions {
  /** The provider. */
  to: string;
  /** Does it need the earlier messages unchanged? undefined: if there is a signed thinking block in them. */
  steady?: boolean | undefined;
  /** The provider keeps the earlier messages, see goesOnFrom. */
  after?: string | undefined;
  /** And the system prompt. */
  keepsSystem?: boolean;
  /** The messages are only counted, the model does not see them. */
  counts?: boolean;
  /**
   * The request asks for a summary of the messages. They can be the start of a
   * longer conversation, so the last ones can have been sent, too.
   */
  cut?: boolean;
}

/** Redacts the messages of one request. */
export class History {
  private steady: boolean | undefined;
  private told = new Told();
  private at: string; // a hash of the messages so far
  private count = 0;
  private basis: string | undefined; // the entry in KEPT that this request goes on from
  /** The placeholders in the messages so far: no answers, no system prompt, and nothing before a summary. */
  private seen = ""; // see seenNames
  private shortened = false; // by a summary
  /** What the answers so far tell of their placeholders. */
  private learned: Array<{ names: Pairs; known: Record<string, number> }> = [];
  /**
   * A placeholder can stand for another value than when the model wrote one of
   * the answers: older messages are gone, for example.
   */
  private moved = false;
  /** An answer has a value in it that no message before it gives away. */
  private late = false;

  /** `map` can become another one while the messages are redacted. */
  constructor(
    public map: PlaceholderMap | undefined,
    private readonly options: HistoryOptions,
  ) {
    const { to, steady, after } = options;
    this.steady = steady;
    this.at = digest([to, after]);
    this.told.started = after !== undefined;
    const kept = after === undefined ? undefined : this.goOn(after);
    if (kept) {
      this.told = kept.told.copy();
      this.seen = kept.seen;
      if (this.told.place !== undefined) this.told.place = EARLIER;
    }
  }

  /**
   * The redacted messages, in order. `before`: so many of the first ones are
   * no messages, but a system prompt.
   */
  redact(turns: readonly Turn[], before = 0): unknown[] {
    const { map } = this;
    const start = map?.names();
    const had = map?.pairs() ?? [];
    let done = this.redactAll(turns, before);
    if (map && (this.moved || (this.late && this.steady))) {
      // Again, with all that the answers tell from the start: an earlier
      // message can have such a value in it.
      if (this.moved) this.map = this.renumbered(map, start!, had);
      const again = new History(this.map, this.options);
      done = again.redactAll(turns, before);
      Object.assign(this, again);
    }
    if (this.map && this.steady && !this.options.counts) {
      for (const [i, item, names] of done) item.keep(names, i === this.told.place ? [...this.told.names] : []);
    }
    return done.map(([, item]) => item.sent);
  }

  /**
   * The model may know old names from what it stored, encrypted or signed. So
   * all that the answers tell is taken over first, and any other value gets a
   * number that was never used. `start`, `had`: the names of `map` before this
   * request, and its values.
   */
  private renumbered(map: PlaceholderMap, start: Names, had: Pairs): PlaceholderMap {
    const other = had.length ? new PlaceholderMap({ restoreInUrls: map.restoreInUrls }) : map;
    if (other === map) map.clear();
    const told = [{ names: had, known: {} }, ...this.learned];
    const each = told.map(({ names, known }) => {
      const then = new PlaceholderMap();
      for (const [name, value] of names) then.adopt(name, value);
      then.countOn(Object.entries(known));
      return then.names();
    });
    other.goOnFrom([...each.reverse(), start]);
    for (const { names } of told) for (const [name, value] of names) other.adopt(name, value);
    return other;
  }

  private redactAll(turns: readonly Turn[], before: number): Array<readonly [i: number, item: Item, names: string[]]> {
    this.count -= before;
    this.steady ??= turns.some((turn) => hasSigned(turn.parts));
    const items = this.groups(turns).flatMap((group) => this.redactGroup(group));
    const last = turns.findLastIndex((turn) => turn.answer);
    const lineAt = this.lineOf(turns);
    const done = items.map((item, n) => {
      const names = item.names(this.map);
      const i = this.count;
      this.read(item, names, Boolean(this.options.cut) || n < last, lineAt(i));
      return [i, item, names] as const;
    });
    this.countMap();
    return done;
  }

  /**
   * Stands for the conversation up to this message. And what the model was
   * told in the messages that a summary in this one replaced.
   */
  private key(turn: Turn): [string, Told | undefined] {
    const parts = turn.parts ?? [];
    const hash = (some: readonly unknown[]) => digest([Boolean(turn.answer), turn.plain, some], this.at);
    const summaryAt = lastSummary(parts);
    if (summaryAt < 0) return [(this.at = hash(parts)), undefined];
    // The messages behind a summary go on from the ones that it replaced, so
    // those that were kept have the same key as before.
    const summary = signedKey(parts[summaryAt])!;
    const kept = this.goOn(summary);
    if (!kept) this.at = startAt(summary);
    const key = hash(parts);
    const rest = parts.slice(summaryAt + 1);
    if (rest.length) this.at = hash(rest);
    return [key, kept?.told.copy()];
  }

  /** Go on from an entry in KEPT, if it has the same numbers. */
  private goOn(key: string): Conversation | undefined {
    const kept = KEPT.get(key);
    if (!kept || (kept.size && !isKnown(key, this.map))) return undefined;
    this.map?.reserveNames(kept.names.reserved);
    this.countMap(500);
    [this.basis, this.at] = [key, kept.at];
    return kept;
  }

  /** `sent`: the message was sent before, if it is known here. `line`: what a mark says about the line behind it. */
  private read(item: Item, names: readonly string[], sent: boolean, line: readonly string[] | undefined): void {
    const { turn } = item;
    if (item.told) this.told = item.told;
    if (this.steady && lastSummary(turn.parts) >= 0) {
      const mark = turn.marks?.find(Boolean);
      const first = !this.told.started && !this.told.fixed; // the messages before it are gone
      if (!item.told && first && mark) this.told = Told.before(mark.line);
      this.told.summarized(names);
    }
    const before = item.before ?? (line && { line });
    this.told.read(this.count, turn, names, Boolean(this.steady), this.told.lost && sent ? before : undefined);
    if (!turn.more) this.count++;
  }

  /** The line behind each message, as the newest mark tells it. Of a message that is newer: undefined. */
  private lineOf(turns: readonly Turn[]): (i: number) => readonly string[] | undefined {
    const newest = turns.findLastIndex((turn) => turn.marks?.some(Boolean));
    if (newest < 0) return () => undefined;
    const at = this.count + turns.slice(0, newest).filter((turn) => !turn.more).length;
    const { line } = turns[newest]!.marks!.find(Boolean)!;
    const place = line && line.back !== null ? at - line.back : undefined;
    return (i) => (i >= at ? undefined : i === place ? line!.names : []);
  }

  /** What the marks on an earlier answer tell of its placeholders. */
  private goOnWith({ answer, marks = [], parts = [], hidden = [] }: Turn): void {
    if (!this.map || !answer) return;
    const summary = marks.some((mark) => mark?.summary) || lastSummary(parts) >= 0;
    // Claude can have a summary of messages that were followed by this answer.
    // And this process may know all names of that time, see mapAfter.
    const comparable = !summary && !(this.steady && this.shortened) && !hidden.every(namesAt);
    for (const mark of marks) {
      if (!mark) continue;
      if (comparable && mark.after !== this.seen) this.moved = true;
      this.learn(mark.names, mark.known);
    }
    if (summary) [this.seen, this.shortened] = ["", true];
  }

  /** An answer has these placeholders in it. `known`: and the model knew names up to these numbers. */
  private learn(names: Pairs, known: Record<string, number> = {}): void {
    if (!this.map || !(names.length || Object.keys(known).length)) return;
    for (const [name, value] of names) {
      const here = this.map.adopt(name, value);
      if (here === "other") this.moved = true;
      if (here === "new") this.late = true;
    }
    this.map.countOn(Object.entries(known));
    this.learned.push({ names, known });
  }

  private item(turn: Turn): Item {
    const [key, told] = this.key(turn);
    const { parts = [], marks } = turn;
    const before = this.steady ? SENT.get(key) : undefined;
    const kept = originals(parts, before?.own ?? [], this.steady ? marks : undefined);
    // These parts are not read. But a value can stand there and nowhere else,
    // and the model can name it again.
    for (const [i, { fields, places }] of kept) if (fields && places) this.learn(valuesIn(parts[i], fields, places));
    for (const [i, { fields, digest }] of kept) {
      if (fields && !(this.map && means(fields, digest, this.map))) kept.delete(i);
    }
    return new Item(turn, key, told, before, kept);
  }

  private saw(item: Item): void {
    if (!item.turn.answer && !item.turn.noNote) this.seen = seenNames(this.seen, item.every(this.map));
  }

  /**
   * Count the map of an earlier entry in KEPT with the size that it has now.
   * Or with `size`, when a newer entry counts it.
   */
  private countMap(size?: number): void {
    const kept = this.basis === undefined ? undefined : KEPT.get(this.basis);
    if (kept && this.map?.isSame(kept.map)) KEPT.put(this.basis!, kept, size ?? weigh(kept));
  }

  /** Messages that are sent for the first time together. */
  private groups(turns: readonly Turn[]): Turn[][] {
    if (!this.steady) return turns.length ? [[...turns]] : [];
    const groups: Turn[][] = [];
    for (const turn of turns) {
      const last = groups.at(-1);
      if (last && !turn.answer && !last.at(-1)!.answer) last.push(turn);
      else groups.push([turn]);
    }
    return groups;
  }

  private redactGroup(turns: readonly Turn[]): Item[] {
    const map = this.map;
    if (this.steady) for (const turn of turns) this.goOnWith(turn); // to compare its parts
    const items = turns.map((turn) => this.item(turn));
    // Each group on its own: a value that its key gives away here
    // ({ ssn: 234121234 }) is no hit in an earlier message.
    withDetectionCache(() => {
      if (!map) {
        for (const item of items) item.redact(undefined);
        return;
      }
      map.reserve(items.map((item) => [item.text, ...item.own.values()])); // before any value gets a name
      const before = map.size;
      const fresh = items.filter((item) => !item.again(map));
      for (const item of fresh) {
        if (!this.steady) this.goOnWith(item.turn);
        item.redact(map);
        // Before a later message can change it: an earlier request did not have that one.
        if (!this.steady) this.saw(item);
      }
      // A value found in one message is replaced in all of them.
      if (map.size !== before) for (const item of fresh) item.redact(map);
      if (this.steady) for (const item of items) this.saw(item);
    });
    return items;
  }

  /**
   * The line that asks the model to copy the placeholders, and its place:
   * undefined for the system prompt, or the number of the message that it goes
   * behind. No result: the model does not need it, or has it already.
   */
  line(): { line: string; place: number | undefined } | undefined {
    const { names, place, started } = this.told;
    if (!names.size) return undefined;
    const has =
      place !== undefined ? place < 0
      : this.options.after !== undefined && this.options.keepsSystem ? true
      : Boolean(this.steady) && started;
    return has ? undefined : { line: instructionFor([...names]), place };
  }

  /** The mark for a part of the answer, see writeMark. */
  mark(wrote: unknown, gave: unknown): Json | undefined {
    const { names, place } = this.told;
    const line = this.steady && names.size ? { names: [...names], back: place === undefined ? null : this.count - place } : undefined;
    return writeMark(this.options.to, plainPart(wrote), plainPart(gave), this.map, this.seen, line);
  }

  /**
   * The provider keeps the conversation with this answer: remember what a
   * request that goes on from it needs. `ids`: see keptAs. `wrote`, `gave`: the
   * parts of the answer, see `remember`. If the application sends the whole
   * conversation again, they go back as the model wrote them.
   *
   * `items`: the ids of the parts that the provider keeps. A later request can
   * have just the id of one. The values are not kept with these, because some
   * servers give the same id to parts of several conversations.
   */
  keep(ids: readonly unknown[], wrote: readonly unknown[] = [], gave: readonly unknown[] = [], items: readonly unknown[] = []): void {
    if (!this.map) return;
    for (const id of items) if (isId(id)) keepNames(id, this.map);
    const keys = ids.filter((id) => typeof id === "string");
    if (!keys.length) return;
    const turn = messageTurn({ role: "assistant", content: [...gave] });
    const at = digest([true, turn.plain, turn.parts], this.at);
    if (wrote.length) {
      const own = compare(wrote, gave, this.map).filter((_, i) => signatureOf(wrote[i]) === undefined);
      keepSent(at, { names: [], digest: "", own, line: [] });
    }
    const told = this.told.copy();
    told.read(this.count, turn, [], Boolean(this.steady));
    for (const key of keys) this.keepAs(key, at, told);
  }

  /**
   * Remember the signed parts of an answer. `wrote`: as the provider sent
   * them, `gave`: as the application got them (with the real values).
   *
   * Only a hash is kept of a part without a placeholder. No real value is
   * kept: a part with a placeholder is kept as the provider sent it. For a
   * summary, also what a request needs that has it in place of the messages.
   */
  remember(wrote: readonly unknown[], gave: readonly unknown[]): void {
    let start = 0;
    gave.forEach((part, i) => {
      const mark = markOf(part);
      if (mark === undefined) return;
      const key = digest(mark);
      const kept = compare(wrote.slice(start, i + 1), gave.slice(start, i + 1), this.map);
      ANSWERS.put(key, kept, 200 + weightOf(kept));
      start = i + 1;
      if (!this.map) return;
      keepNames(key, this.map);
      // Only behind one with a signature can earlier messages stand.
      if (isSummary(part)) this.keepAs(key, part.signature ? this.at : startAt(key), this.told.copy());
    });
  }

  private keepAs(key: string, at: string, told: Told): void {
    const map = this.map!;
    this.countMap(500);
    this.basis = key;
    const kept = { map, size: map.size, at, told, seen: this.seen, names: map.names() };
    KEPT.put(key, kept, weigh(kept));
    keepNames(key, map);
  }
}

const weigh = (kept: Conversation) => 500 + kept.map.weight() + 100 * kept.names.reserved.size;

/** Not just the name of a field, which some packages put there. */
const isId = (value: unknown): value is string => typeof value === "string" && /\d/.test(value);

/**
 * History.at behind a summary when nothing else is known: the same if the
 * application leaves out the messages before it.
 */
const startAt = (summary: string) => digest(["compaction", summary]);

/** In every field: a value can have been restored in any of them. */
const isEqual = (a: unknown, b: unknown): boolean => canonical(a, true) === canonical(b, true);

function compare(wrote: readonly unknown[], gave: readonly unknown[], map: PlaceholderMap | undefined): Kept[] {
  return gave.slice(0, wrote.length).map((now, i) => {
    const was = wrote[i];
    const part = plainPart(now);
    if (isEqual(was, now)) return { digest: digest(part), fields: undefined };
    const fields = { type: (was as Json).type, ...written(was) };
    return { digest: digest(part), fields, places: placesIn(plainPart(fields), part, map) };
  });
}

/** The placeholders that stood in this part, and their values. `wrote`: what the model wrote. */
function valuesIn(part: unknown, wrote: Json, places: Places): Pairs {
  const back = takeBack(plainPart(part), places);
  return back && isEqual(back.wrote, plainPart(wrote)) ? back.names : [];
}

/**
 * Which parts of an answer the provider can have written, by position. Those
 * are the ones with a mark, and the parts up to a signed thinking block or a
 * summary. `before`: the ones that went back as it wrote them earlier. They
 * still do when the application has left out the thinking block since then.
 */
function originals(parts: readonly unknown[], before: readonly Kept[], marks: Turn["marks"] = []): Map<number, Kept> {
  const own = new Map<number, Kept>();
  marks.forEach((mark, i) => {
    if (!mark) return;
    const part = plainPart(parts[i]);
    own.set(i, { digest: digest(part), fields: isEqual(mark.wrote, part) ? undefined : mark.wrote });
  });
  const match = (places: readonly number[], kept: readonly Kept[]) => {
    let at = 0;
    for (const i of kept.length ? places : []) {
      const hash = digest(plainPart(parts[i]));
      const hit = kept.findIndex((k, n) => n >= at && k.digest === hash);
      if (hit < 0) continue;
      at = hit + 1;
      own.set(i, kept[hit]!);
    }
  };
  let start = 0;
  parts.forEach((part, i) => {
    const mark = markOf(part);
    if (mark === undefined) return;
    match(Array.from({ length: i + 1 - start }, (_, n) => start + n), ANSWERS.get(digest(mark)) ?? []);
    start = i + 1;
  });
  const left = [...before];
  for (const kept of own.values()) {
    const id = JSON.stringify(kept);
    const at = left.findIndex((k) => JSON.stringify(k) === id);
    if (at >= 0) left.splice(at, 1);
  }
  match([...parts.keys()].filter((i) => !own.has(i)), left);
  return own;
}

/** Do the placeholders in it still stand for the values that the application has? */
function means(fields: Json, hash: string, map: PlaceholderMap): boolean {
  return [false, true].some((json) => digest(plainPart(restoreStructure(fields, map, json))) === hash);
}

// --- API requests --------------------------------------------------------------------

const PARTS = ["thinking_blocks", "content"] as const; // the first: LiteLLM

/** A message, a system prompt or an item of a Responses API input. */
export function messageTurn(message: unknown): Turn {
  const fields = isObject(message) ? message : {};
  // A summary can stand in a user's message, but the model wrote it.
  const answer = isAnswer(message) || lastSummary(fields.content) === 0;
  if (!answer) {
    return { plain: asBlocks(message), redact: (map) => redactStructure(message, map), noNote: fields.role === "system", results: hasResults(message), view: asBlocks };
  }
  const lists = PARTS.filter((k) => Array.isArray(fields[k]));
  const parts = lists.flatMap((k) => fields[k] as unknown[]);

  /** The message with `fn` of each part, which gets its position. */
  const withParts = (value: Json, fn: (part: any, i: number) => unknown): Json => {
    let n = 0;
    const changed = lists.map((k) => [k, (value[k] as unknown[]).map((p) => fn(p, n++))]);
    return { ...value, ...Object.fromEntries(changed) };
  };
  return {
    plain: without(message, Object.fromEntries(lists.map((k) => [k, true]))),
    parts,
    answer,
    closed: resultsAlone(fields.content) || resultsAlone(fields.tool_calls),
    redact(map, own) {
      if (!own.size) return redactStructure(message, map);
      const sent = redactStructure(withParts(fields, (p, i) => without(p, own.get(i))), map) as Json;
      return withParts(sent, (p, i) => (own.has(i) ? { ...p, ...own.get(i) } : p));
    },
  };
}

/**
 * A text and an array with one text block are the same message. (To mark a
 * message for the cache, an application has to send the second.)
 */
function asBlocks(message: unknown): unknown {
  if (!isObject(message) || typeof message.content !== "string") return message;
  return { ...message, content: [{ type: "text", text: message.content }] };
}

function isAnswer(message: unknown): boolean {
  if (!isObject(message)) return false;
  const { role, type } = message;
  if (typeof role === "string") return ANSWER_ROLES.has(role);
  return typeof type === "string" && (type === "reasoning" || type.endsWith("_call"));
}

/** Are there results of tools in it? They can come in several messages, and nothing can stand between them. */
function hasResults(message: unknown): boolean {
  if (!isObject(message)) return false;
  const { role, type, content } = message;
  return (
    role === "tool" || role === "function" || String(type).endsWith("_output") ||
    (Array.isArray(content) && content.some((p) => isObject(p) && p.type === "tool_result"))
  );
}

/**
 * Must the message after an answer with these parts hold tool results only?
 * With a call from code that runs at the provider, or a call that the provider
 * still works on, a text in it is refused.
 */
export function resultsAlone(value: unknown): boolean {
  const parts = Array.isArray(value) ? value.filter(isObject) : [];
  const done = new Set(parts.map((p) => p.tool_use_id));
  return parts.some((p) => {
    const server = p.type === "server_tool_use";
    return (isObject(p.caller) && p.caller.type !== "direct" && !server) || (server && !done.has(p.id));
  });
}

/**
 * The message as turns. With a summary in it: what is before the summary, the
 * summary, and what is behind it, each as a message of its own.
 */
function split(message: unknown): Turn[] {
  const at = isObject(message) ? lastSummary(message.content) : -1;
  if (at < 0) return [messageTurn(message)];
  const { content, ...rest } = message as { content: unknown[] };
  const pieces = [content.slice(0, at), content.slice(at, at + 1), content.slice(at + 1)].filter((p) => p.length);
  return pieces.map((piece, n) => ({ ...messageTurn({ ...rest, content: piece }), more: n < pieces.length - 1 }));
}

const join = (pieces: Json[]): Json => ({ ...pieces[0], content: pieces.flatMap((p) => p.content as unknown[]) });

/** The system prompt and the messages of a request, redacted. */
export function redactTalk(history: History, system: Json, messages: Json): Json {
  const turnsOf = (value: unknown) => (Array.isArray(value) ? value : [value]).map(split);
  const fields = [
    ...Object.entries(system).map(([k, v]) => [k, v, [[{ ...messageTurn(v), noNote: true }]]] as const),
    ...Object.entries(messages).map(([k, v]) => [k, v, turnsOf(v)] as const),
  ];
  const sent = history.redact(fields.flatMap(([, , each]) => each.flat()), Object.keys(system).length).values();
  const next = () => sent.next().value as Json;
  return Object.fromEntries(
    fields.map(([k, v, each]) => {
      const out = each.map((pieces) => (pieces.length > 1 ? join(pieces.map(next)) : next()));
      return [k, k in messages && Array.isArray(v) ? out : out[0]];
    }),
  );
}

/**
 * History.line as a text of its own behind a message. `inside`: as a part of
 * that message (the Messages API: a message with tool results can end with a
 * text). Else as a user message.
 */
export function withNote(messages: unknown, line: string, place: number, inside: boolean): unknown[] {
  const out: any[] = Array.isArray(messages) ? [...messages] : [{ role: "user", content: messages }];
  const note = noteFor(line);
  if (inside) {
    const { content } = out[place];
    const parts = typeof content === "string" ? [{ type: "text", text: content }] : (content ?? []);
    out[place] = { ...out[place], content: [...parts, { type: "text", text: note }] };
  } else {
    out.splice(place + 1, 0, { role: "user", content: note });
  }
  return out;
}

// --- Conversations that the provider keeps ------------------------------------------

const idOf = (value: unknown): unknown => (isObject(value) ? value.id : value);

/** The id of the answer or conversation that a request goes on from, when the provider keeps the earlier messages. */
export function goesOnFrom(format: Format, request: Json): string | undefined {
  const { thread } = request;
  const id =
    format === "openai.conversations" ? request.conversation_id
    : format === "anthropic" ? (isObject(thread) ? thread.previous_message_id : undefined)
    : format === "openai.responses" ? request.previous_response_id || idOf(request.conversation)
    : undefined;
  return typeof id === "string" ? id : undefined;
}

/**
 * The ids under which the provider keeps the conversation with this answer,
 * and the keys of what it encrypted in it for a later request.
 */
export function keptAs(format: Format, request: Json, answer: unknown): unknown[] {
  if (!isObject(answer)) return [];
  if (format === "anthropic") return request.thread ? [answer.id] : [];
  if (format === "openai.conversations") return [request.conversation_id || answer.id];
  if (format !== "openai.responses") return [];
  const ids = request.store === false ? [] : [answer.id, idOf(request.conversation)];
  const sealed = Array.isArray(answer.output) ? answer.output.map((item) => sealedKey(item?.encrypted_content)) : [];
  return [...ids, ...sealed].filter((key) => key !== undefined);
}

/** The key of what an encrypted text says that only the model can read (OpenAI): a summary, or reasoning. */
export function sealedKey(encrypted: unknown): string | undefined {
  return typeof encrypted === "string" && encrypted ? digest(["sealed", encrypted]) : undefined;
}

/** The ids of the parts of this answer that the provider keeps (OpenAI), see History.keep. */
export function itemsOf(format: Format, request: Json, answer: unknown): unknown[] {
  if (format !== "openai.responses" || request.store === false || !isObject(answer)) return [];
  return Array.isArray(answer.output) ? answer.output.map((item) => item?.id) : [];
}

/** Does this process know the placeholders of the answer that is kept as `key`, and are they the ones of `map`? */
export function isKnown(key: string, map: PlaceholderMap | undefined): boolean {
  const then = namesAt(key);
  return Boolean(map && then && (KEPT.get(key)?.map.isSame(map) || map.names().goesOnFrom(then)));
}

/** The key of a signed thinking block, or of what a summary of Claude stands for. */
export function signedKey(part: unknown): string | undefined {
  const mark = markOf(part);
  return mark === undefined ? undefined : digest(mark);
}

/** The key of a text that still has a placeholder in it, see keepLeft. */
export const leftKey = (value: unknown): string | undefined =>
  typeof value === "string" && placeholdersIn(value).length ? digest(value) : undefined;

/**
 * Remember the texts of an answer that still have a placeholder in them when
 * the application gets them: it can send them again when another value would
 * get that name.
 */
export function keepLeft(texts: Iterable<string>, map: PlaceholderMap): void {
  for (const text of texts) {
    const key = leftKey(text);
    if (key) keepNames(key, map);
  }
}

/** Where a request goes on: the key in NAMES and KEPT, and what tells its numbers apart when nothing is known. */
export interface Earlier {
  key: string;
  /** An id or a text, if the model reads placeholders there that are not in the request. */
  unseen?: string | undefined;
}

/** The answers that a request goes on from, the newest first. */
function earlier(format: Format, request: Json): Earlier[] {
  const after = goesOnFrom(format, request);
  if (after !== undefined) return [{ key: after, unseen: after }];
  const found: Earlier[] = [];
  const messages = format === "openai.responses" ? request.input : request.messages;
  const list = Array.isArray(messages) ? messages.filter(isObject) : [];
  const parts = list.flatMap((m) => [m, ...PARTS.flatMap((k) => (Array.isArray(m[k]) ? m[k].filter(isObject) : []))]);
  for (const part of parts.toReversed()) {
    for (const k of ["text", "content", "arguments"]) {
      const key = leftKey(part[k]);
      if (key) found.push({ key });
    }
    if (format === "openai.responses") {
      const { type, id, encrypted_content: encrypted } = part;
      const key = sealedKey(encrypted);
      // Without its text, an item stands for what the provider has stored.
      const refers = type === "item_reference" || type === "reasoning" || Object.keys(part).every((k) => k === "id" || k === "type");
      if (key) found.push({ key, unseen: type === "compaction" ? String(encrypted) : undefined });
      else if (refers && isId(id)) found.push({ key: id, unseen: type === "reasoning" ? undefined : id });
      continue;
    }
    const key = signedKey(part);
    if (key) found.push({ key });
    if (isSummary(part)) break; // it stands in place of all that is before it
  }
  return found;
}

/** The placeholder map for one request. */
export function mapFor(format: Format, request: Json, restoreInUrls: boolean | undefined): PlaceholderMap {
  return mapAfter(earlier(format, request), restoreInUrls);
}

/**
 * The placeholder map for a request that goes on from these answers, the newest
 * first. `given`: the map of the application.
 *
 * The model can know the placeholders of that time: from its own thoughts, a
 * summary, or messages that only the provider still has. A value gets the same
 * one again, and no other value does. When this process does not know them (any
 * more), new values get other numbers.
 */
export function mapAfter(before: readonly Earlier[], restoreInUrls: boolean | undefined, given?: PlaceholderMap): PlaceholderMap {
  const setting = given?.restoreInUrls ?? restoreInUrls;
  const own = () => new PlaceholderMap(setting === undefined ? {} : { restoreInUrls: setting });
  const names: Names[] = [];
  let values: PlaceholderMap | undefined;
  let unknown: Earlier | undefined; // newer than all that is known here
  for (const { key, unseen } of before) {
    const then = namesAt(key);
    if (then) names.push(then);
    else if (unseen !== undefined && !names.length) unknown ??= { key, unseen };
    const kept = KEPT.get(key);
    if (kept?.size && kept.map.size >= kept.size) values ??= kept.map; // an application can clear its own map
  }
  let map = given ?? own();
  if (!given && values) map = values.withSetting(map.restoreInUrls);
  if ((unknown && map.size) || !map.goOnFrom(names)) { // it has names of another conversation
    map = own();
    map.goOnFrom(names);
  }
  if (unknown) map.startAfter(numberAfter(unknown));
  return map;
}

/** New values are numbered from here when the numbers of the earlier ones are not known. */
function numberAfter({ key, unseen }: Earlier): number {
  if (key === unseen) return randomInt(100_000, 900_000); // only the provider has these messages
  // The request has all messages behind this summary. Every process has to give
  // them the same numbers: the model's encrypted items have them, too.
  return 100_000 + (createHash("sha256").update(unseen!).digest().readUInt32BE(0) % 800_000);
}
