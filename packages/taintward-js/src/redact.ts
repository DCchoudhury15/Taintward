// Destination-aware redaction.
//
// The same sensitive value is treated differently depending on where it is
// going:
//
//   external / log / rag -> one-way mask [PII] / [SECRET]
//   llm                  -> placeholder <SSN_1> when a PlaceholderMap is
//                           given, else the mask
//   internal             -> the mask by default, a reversible FF1 token
//                           with internal: "token" (the same token as the
//                           Python SDK for the same key), or the raw value
//                           with internal: "raw"

import {
  MASK_TOKEN,
  collectLeaves,
  detectPayload,
  detectText,
  isWalkableObject,
  isWholeValue,
  leafText,
  type Detection,
  type Sensitivity,
} from "./detect/index.js";
import { around, readings, realValues, writeToken } from "./detect/escapes.js";
import { bareNumbers, isNumber, jsonParts, looksLikeJson, place, quoted, type Part } from "./detect/jsondoc.js";
import { DEST_INTERNAL, DEST_LLM } from "./destinations.js";
import type { KnownSpan, Placeholders } from "./placeholders.js";
import { Tokenizer } from "./tokens.js";

export type InternalMode = "mask" | "raw" | "token";

export interface RedactOptions {
  /** For the llm destination: placeholders instead of masks. For every
   * destination: values the map knows are redacted even when not detected. */
  placeholders?: Placeholders | undefined;
  /**
   * What an internal sink gets: "mask" (default), "token" (a reversible FF1
   * token, see `Tokenizer`) or "raw".
   */
  internal?: InternalMode | undefined;
  /** The tokenizer for internal: "token". Default: one keyed by TAINTWARD_FPE_KEY. */
  tokenizer?: Tokenizer | undefined;
}

let defaultTokenizer: Tokenizer | null = null;

/** The tokenizer keyed by TAINTWARD_FPE_KEY (made on first use). */
export function getTokenizer(): Tokenizer {
  defaultTokenizer ??= new Tokenizer();
  return defaultTokenizer;
}

type Span = Detection | KnownSpan;

/** Redact one value for a destination. */
export function redactValue(value: string, sensitivity: Sensitivity, destination: string, opts: RedactOptions = {}): string {
  if (!value) return value;
  if (destination === DEST_INTERNAL && opts.internal === "raw") return value;
  if (destination === DEST_INTERNAL && opts.internal === "token") {
    const token = (opts.tokenizer ?? getTokenizer()).token(value);
    if (token !== null) return token;
  }
  return MASK_TOKEN[sensitivity] ?? "[REDACTED]";
}

/**
 * Apply redaction to the given spans of `text`. Overlapping spans keep the
 * longest; for equal length a secret wins over PII, then the higher score.
 * Two spans that only partly overlap are redacted together as one value.
 */
export function redactText(text: string, spans: readonly Span[], destination: string, opts: RedactOptions = {}): string {
  if (!text) return text;
  if (opts.placeholders && destination === DEST_LLM) opts.placeholders.reserve(text);
  const sorted = [...spans].sort(
    (a, b) =>
      a.start - b.start ||
      b.end - b.start - (a.end - a.start) ||
      Number(a.sensitivity !== "secret") - Number(b.sensitivity !== "secret") ||
      b.score - a.score ||
      (a.level ?? 0) - (b.level ?? 0),
  );
  // A span that starts inside the previous one is dropped when it also ends
  // inside it. When it reaches past its end, the two are redacted as one
  // value, so no part of either stays.
  const kept: Span[] = [];
  for (const d of sorted) {
    const last = kept[kept.length - 1];
    if (last && d.start < last.end) {
      if (d.end > last.end) kept[kept.length - 1] = joined(last, d);
      continue;
    }
    kept.push(d);
  }
  const spansOut = text.includes("\\") ? wholeEscapes(text, kept) : kept;
  const llm = opts.placeholders && destination === DEST_LLM ? opts.placeholders : null;
  const bare = bareNumbers(text, spansOut);
  // The values themselves, where the text has them with escapes.
  const real = llm || destination === DEST_INTERNAL ? realValues(text, spansOut) : null;
  // Replacements are worked out from the last span to the first (placeholders
  // are numbered in that order) and put together in one pass: replacing span
  // by span copied the whole text each time.
  const pieces: string[] = [];
  let next = text.length;
  for (const d of spansOut.reverse()) {
    const id = `${d.start}:${d.end}`;
    const decoded = real?.get(id);
    const original = decoded?.text ?? text.slice(d.start, d.end);
    // A value that was not scanned (too large, or a recognizer threw on it)
    // is masked, never passed raw or turned into an FF1 token as a whole.
    let redacted = llm
      ? llm.placeholderFor(original, d.entityType, d.sensitivity)
      : isWholeValue(d.entityType)
        ? MASK_TOKEN.secret
        : redactValue(original, d.sensitivity, destination, opts);
    if (!llm && decoded) redacted = redacted === original ? text.slice(d.start, d.end) : writeToken(text, decoded, redacted);
    const level = bare.get(id);
    if (level !== undefined && !isNumber(redacted)) redacted = quoted(redacted, level); // {"ssn": "[PII]"}
    pieces.push(text.slice(d.end, next), redacted);
    next = d.start;
  }
  pieces.push(text.slice(0, next));
  return pieces.reverse().join("");
}

/** `last` and `d`, which starts inside it, as one span. */
function joined(last: Span, d: Span): Span {
  const secret = d.sensitivity === "secret" && last.sensitivity !== "secret";
  const level = Math.max(last.level ?? 0, d.level ?? 0);
  return { ...(secret ? d : last), start: last.start, end: Math.max(last.end, d.end), level };
}

/**
 * Widen spans that would cut an escape of a string ("\\n", "\\u00e9") in
 * two. A span ending inside one left a backslash in the value; one starting
 * inside one left "\\<SSN_1>", which is not valid JSON.
 */
function wholeEscapes(text: string, kept: Span[]): Span[] {
  const merged: Span[] = [];
  for (const d of kept) {
    const [start, end] = around(text, d.start, d.end);
    const wide = start === d.start && end === d.end ? d : { ...d, start, end };
    const last = merged[merged.length - 1];
    if (last && start < last.end) merged[merged.length - 1] = joined(last, wide);
    else merged.push(wide);
  }
  return merged;
}

/**
 * Where `text` holds values the map already knows. A value can be written with
 * escapes (Python's json.dumps writes "José" as "Jos\\u00e9"), so the strings
 * of a JSON document and the text around escapes (see detect/escapes.ts) are
 * looked at decoded, too.
 */
function knownSpans(text: string, map: Placeholders): KnownSpan[] {
  if (map.size === 0) return [];
  let spans = map.findKnown(text);
  const doc = looksLikeJson(text) ? jsonParts(text, "") : null;
  if (text.includes("\\")) {
    // "row\\tom" does not hold "tom"
    spans = spans.filter((s) => {
      const [start, end] = around(text, s.start, s.end);
      return start === s.start && end === s.end;
    });
  }
  for (const p of doc ?? [{ text, key: "", start: 0, pos: null } satisfies Part]) {
    const at = (s: KnownSpan, a: number, b: number, level?: number) => {
      const [start, end] = place(p, a, b);
      spans.push({ ...s, start, end, level });
    };
    if (p.pos !== null) for (const s of map.findKnown(p.text)) at(s, s.start, s.end);
    for (const r of readings(p.text)) for (const s of map.findKnown(r.text)) at(s, r.place(s.start), r.place(s.end), r.level);
  }
  return spans;
}

/** Detect and redact one string. `key` is its JSON key (context). */
export function redactString(text: string, destination: string, opts: RedactOptions & { key?: string } = {}): string {
  return redactWithFound(text, detectText(text, { key: opts.key ?? "" }), destination, opts);
}

function redactWithFound(text: string, found: readonly Detection[], destination: string, opts: RedactOptions): string {
  let spans: Span[] = found as Span[];
  if (opts.placeholders) spans = [...spans, ...knownSpans(text, opts.placeholders)];
  if (spans.length === 0) return text;
  return redactText(text, spans, destination, opts);
}

function uniqueKey(used: Set<string>, k: string): string {
  if (!used.has(k)) return k;
  let n = 2;
  while (used.has(`${k}_${n}`)) n++;
  return `${k}_${n}`;
}

function walk(value: unknown, destination: string, opts: RedactOptions, found: Map<string, Detection[]>): unknown {
  const leaf = (s: string) => redactWithFound(s, found.get(s) ?? detectText(s), destination, opts);
  if (Array.isArray(value)) return value.map((v) => walk(v, destination, opts, found));
  if (value instanceof Set) return new Set([...value].map((v) => walk(v, destination, opts, found)));
  if (value instanceof Map) {
    const out = new Map();
    for (const [k, v] of value) out.set(typeof k === "string" ? leaf(k) : k, walk(v, destination, opts, found));
    return out;
  }
  if (isWalkableObject(value)) {
    const entries = Object.entries(value);
    const unchanged = new Set<string>();
    const newKeys = entries.map(([k]) => {
      const nk = leaf(k);
      if (nk === k) unchanged.add(k);
      return nk;
    });
    // A redacted key that clashes with another key gets a suffix:
    // [PII], [PII]_2. Keys that did not change keep their name.
    const used = new Set(unchanged);
    const out: Record<string, unknown> = {};
    entries.forEach(([k, v], i) => {
      let nk = newKeys[i]!;
      if (nk !== k) {
        nk = uniqueKey(used, nk);
        used.add(nk);
      }
      out[nk] = walk(v, destination, opts, found);
    });
    return out;
  }
  if (typeof value === "string") return leaf(value);
  const t = leafText(value);
  if (t !== null) {
    // A sensitive number is replaced by the redacted string.
    const r = leaf(t);
    return r === t ? value : r;
  }
  return value;
}

/**
 * Redact every sensitive value in a JSON-like payload for `destination`.
 * Structure and clean values are kept. JSON keys count as context, so
 * `{ ssn: "536228491" }` is caught, and a value flagged anywhere in the
 * payload is redacted everywhere in it. Object keys are redacted like values.
 * A payload that contains itself, or is nested too deep to walk, throws a
 * RangeError: it is never passed on unchecked.
 */
export function redactPayload<T>(value: T, destination: string, opts: RedactOptions = {}): T {
  return wholeWalk(() => {
    // before any value gets a name
    if (opts.placeholders && destination === DEST_LLM) opts.placeholders.reserve(value);
    const found = detectPayload(value);
    return walk(value, destination, opts, found) as T;
  });
}

/** Call `fn`, which walks a payload to its end. @internal */
export function wholeWalk<T>(fn: () => T): T {
  try {
    return fn();
  } catch (e) {
    if (e instanceof RangeError) throw new RangeError("taintward: payload contains itself or is nested too deep to redact");
    throw e;
  }
}

/**
 * Fields that the provider encrypted or signed. It refuses them when one
 * character is different, and detection finds something in them by chance.
 * @internal
 */
export const SEALED_KEYS = [
  "encrypted_content", "encryptedContent", "encrypted_index", "encrypted_stdout", "thought_signature", "fingerprint",
];
// Items with such a field that are data in all else: results of tools that the
// provider runs itself, and a program the model wrote. No tool argument is one.
const SEALED_ITEMS = new Set<unknown>([
  "web_search_result", "encrypted_code_execution_result", "advisor_redacted_result", "program",
]);
const isSealed = (v: unknown): v is Record<string, unknown> =>
  v !== null && typeof v === "object" && SEALED_ITEMS.has((v as { type?: unknown }).type);

/** redactPayload, but for a field that the provider sealed (`SEALED_ITEMS`). @internal */
export function redactItemData(value: unknown, destination: string, opts: RedactOptions = {}): unknown {
  if (Array.isArray(value) && value.some(isSealed)) return value.map((v) => redactItemData(v, destination, opts));
  if (!isSealed(value)) return redactPayload(value, destination, opts);
  const sealed: Record<string, unknown> = {};
  const rest: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(value)) (SEALED_KEYS.includes(k) && typeof v === "string" ? sealed : rest)[k] = v;
  return { ...redactPayload(rest, destination, opts), ...sealed };
}

/** Mask a payload (for span attributes): [PII] / [SECRET] everywhere. */
export function maskPayload<T>(value: T): T {
  return redactPayload(value, "log");
}

export { collectLeaves };
