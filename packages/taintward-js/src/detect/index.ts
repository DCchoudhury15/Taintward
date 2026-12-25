// Sensitive-data detection: regexes and checksums, no NER.
//
// A port of the pattern and context recognizers of the Python SDK
// (taintward/sdk/detect.py). Person names and places need named-entity
// recognition, which only the Python SDK and the gateway do for now.

import { createHash } from "node:crypto";
import { CONTEXT_RECOGNIZERS, quotedPair } from "./context.js";
import { hit, readings, settle, valueAt, type Reading } from "./escapes.js";
import { bareNumbers, jsonParts, looksLikeJson, place, quoted, valueKey, type Part } from "./jsondoc.js";
import { normalizeForDetection, type Normalized } from "./normalize.js";
import { EXACT_SECRET_TYPES, PATTERN_RECOGNIZERS, SECRET_TYPES, type RawHit } from "./patterns.js";
import { findSplit, type SplitGroup } from "./split.js";

export type Sensitivity = "pii" | "secret";

/** One detected sensitive span. Offsets are UTF-16 indexes into the text. */
export interface Detection {
  entityType: string;
  start: number;
  end: number;
  score: number;
  sensitivity: Sensitivity;
  /** First 8 hex chars of sha256(value). Never the value itself. */
  fingerprint: string;
  /**
   * How often the text was decoded to read the value ("bob%40example.com",
   * "Jos\\u00e9" in a log line), when it was. See escapes.ts.
   */
  level?: number | undefined;
}

export const THRESHOLD = 0.5;

const CONTEXT_WORD = /[A-Za-z][A-Za-z0-9#]*/g;
const KEY_SPLIT = /[^A-Za-z0-9#]+/;
const CONTEXT_CHARS = 64;
const CONTEXT_WORDS = 5;
const CONTEXT_BOOST = 0.35;
const CONTEXT_MIN = 0.4;

// Never part of a sensitive value but can end up on the edge of a span.
const SPAN_EDGE_TRIM = new Set(["'", '"', "`", " ", "\t", "\r", "\n"]);

// Types an id found by an id word does not give way to: itself and phone
// number guesses (names and places come from NER in Python, not here).
const ID_BEATS: ReadonlySet<string> = new Set(["ID_NUMBER", "PERSON", "LOCATION", "PHONE_NUMBER"]);

/** Short, non-reversible sha256 fingerprint of a matched value. */
export function fingerprint(value: string): string {
  return createHash("sha256").update(value, "utf8").digest("hex").slice(0, 8);
}

/** A value longer than the size limit: not scanned, treated as one secret. */
export const OVERSIZE = "OVERSIZE_VALUE";
/** A value a recognizer threw on: not fully scanned, treated as one secret. */
export const UNSCANNED = "UNSCANNED_VALUE";
const MAX_CHARS_DEFAULT = 500_000;

/**
 * Longest value that is scanned (TAINTWARD_DETECT_MAX_CHARS, default 500000,
 * 0 = no limit), the same setting as the Python SDK. Read on each call.
 */
export function maxChars(): number {
  const raw = typeof process !== "undefined" ? process.env?.TAINTWARD_DETECT_MAX_CHARS : undefined;
  if (!raw) return MAX_CHARS_DEFAULT;
  const n = Number(raw.trim());
  return Number.isInteger(n) ? n : MAX_CHARS_DEFAULT;
}

/** True for the two "whole value" types above. */
export function isWholeValue(entityType: string | undefined): boolean {
  return entityType === OVERSIZE || entityType === UNSCANNED;
}

function wholeValue(text: string, entityType: string): Detection[] {
  return [{ entityType, start: 0, end: text.length, score: 1.0, sensitivity: "secret", fingerprint: "" }];
}

export function classify(entityType: string): Sensitivity {
  return SECRET_TYPES.has(entityType) || isWholeValue(entityType) ? "secret" : "pii";
}

interface Hit extends RawHit {
  context: readonly string[];
  needsContext?: boolean;
}

function contextHit(norm: string, key: string, start: number, ctx: readonly string[]): boolean {
  const window = norm.slice(Math.max(0, start - CONTEXT_CHARS), start);
  const words = (window.match(CONTEXT_WORD) ?? []).slice(-CONTEXT_WORDS).map((w) => w.toLowerCase());
  if (key) {
    for (const w of key.split(KEY_SPLIT)) if (w) words.push(w.toLowerCase());
    words.push(key.toLowerCase());
  }
  if (words.length === 0) return false;
  return ctx.some((c) => words.some((w) => w.includes(c)));
}

// How far past the last place where contextHit still sees a word its part of
// the text runs on: to the end of a number, not through the middle of it.
const PIECE_TAIL = 48;
const PIECE_EXTEND = 64;

/**
 * The parts of a text where a hit that only counts next to a context word can
 * be: all of it under a context key, else a stretch after each such word. The
 * phone rule is slow (12 ms per KB), and a log or a table has thousands of
 * numbers and no phone word. The same as _context_pieces in the Python SDK.
 */
function contextPieces(norm: string, key: string, ctx: readonly string[]): Array<[number, number]> {
  const known = (w: string) => ctx.some((c) => w.toLowerCase().includes(c));
  if (key && known(key)) return [[0, norm.length]];
  const out: Array<[number, number]> = [];
  for (const m of norm.matchAll(CONTEXT_WORD)) {
    if (!known(m[0])) continue;
    let end = Math.min(norm.length, m.index + m[0].length + CONTEXT_CHARS + PIECE_TAIL);
    const stop = Math.min(norm.length, end + PIECE_EXTEND);
    while (end < stop && !/[\p{L}\n]/u.test(norm[end]!)) end++;
    const last = out[out.length - 1];
    if (last && m.index <= last[1]) last[1] = Math.max(last[1], end);
    else out.push([m.index, end]);
  }
  return out;
}

/**
 * Drop a hit that sits inside another hit of the same type with an equal or
 * higher score (what Presidio's remove_duplicates does).
 */
function dedupe(results: RawHit[]): RawHit[] {
  const byType = new Map<string, RawHit[]>();
  for (const r of results) {
    if (!byType.has(r.entityType)) byType.set(r.entityType, []);
    byType.get(r.entityType)!.push(r);
  }
  const out: RawHit[] = [];
  for (const items of byType.values()) {
    items.sort((x, y) => x.start - y.start || y.end - x.end || y.score - x.score);
    let bestEnd = -1;
    let bestScore = -1;
    let last: RawHit | null = null;
    for (const r of items) {
      if (last && r.start === last.start && r.end === last.end) continue;
      if (r.end <= bestEnd && r.score <= bestScore) continue;
      out.push(r);
      last = r;
      if (r.end > bestEnd || (r.end === bestEnd && r.score > bestScore)) {
        bestEnd = r.end;
        bestScore = r.score;
      }
    }
  }
  return out;
}

function finish(text: string, n: Normalized, key: string, hits: Hit[], threshold: number): Detection[] {
  const scored: RawHit[] = [];
  for (const h of hits) {
    let score = h.score;
    if (h.context.length > 0 && (score < threshold || h.needsContext)) {
      const near = contextHit(n.text, key, h.start, h.context);
      if (h.needsContext && !near) continue;
      if (score < threshold && near) score = Math.min(1.0, Math.max(score + CONTEXT_BOOST, CONTEXT_MIN));
    }
    if (score >= threshold && h.end > h.start) scored.push({ ...h, score });
  }
  let kept = dedupe(scored);
  // A JWT / GitHub / AWS / private-key hit is more exact than the generic
  // "api_key=..." rule firing on the same characters; keep only the exact one.
  const exact = kept.filter((r) => EXACT_SECRET_TYPES.has(r.entityType));
  if (exact.length > 0) {
    kept = kept.filter(
      (r) => r.entityType !== "GENERIC_API_KEY" || !exact.some((e) => r.start < e.end && e.start < r.end),
    );
  }
  // An id found only by an id word ("Passnummer: ...") gives way to a
  // recognizer that knows the exact format (a US SSN, a codice fiscale, a
  // card number after "PAN"), and wins over a phone number guess.
  if (kept.some((r) => r.entityType === "ID_NUMBER")) {
    const overlaps = (r: RawHit, spans: RawHit[]) => spans.some((s) => r.start < s.end && s.start < r.end);
    const exactIds = kept.filter((r) => !ID_BEATS.has(r.entityType));
    const ids = kept.filter((r) => r.entityType === "ID_NUMBER");
    kept = kept.filter(
      (r) =>
        !(r.entityType === "ID_NUMBER" && overlaps(r, exactIds)) &&
        !(r.entityType === "PHONE_NUMBER" && overlaps(r, ids)),
    );
  }
  const out: Detection[] = [];
  for (const r of kept) {
    let start: number;
    let end: number;
    if (n.starts === null || n.ends === null) {
      start = r.start;
      end = r.end;
    } else {
      start = r.start < n.starts.length ? n.starts[r.start]! : text.length;
      end = r.end - 1 < n.ends.length ? n.ends[r.end - 1]! : start;
    }
    while (start < end && SPAN_EDGE_TRIM.has(text[start]!)) start++;
    while (end > start && SPAN_EDGE_TRIM.has(text[end - 1]!)) end--;
    if (start === end) continue;
    out.push({
      entityType: r.entityType,
      start,
      end,
      score: r.score,
      sensitivity: classify(r.entityType),
      fingerprint: fingerprint(text.slice(start, end)),
    });
  }
  out.sort((a, b) => a.start - b.start || a.end - b.end);
  return out;
}

export interface DetectOptions {
  /** JSON key the value sits under. It counts as context ("ssn", "api_key"). */
  key?: string;
  threshold?: number;
}

/**
 * Detect sensitive spans in `text`. Never throws. A value over the size
 * limit is not scanned and comes back as one OVERSIZE_VALUE span over all of
 * it. When a recognizer throws, the value comes back as one UNSCANNED_VALUE
 * span: text that breaks a recognizer must not get the values next to it
 * through unredacted. Both are secrets, so the value is masked whole.
 *
 * A string that holds a JSON object or array is read key by key, each value
 * with its key as context (see jsondoc.ts), and the size limit is for each
 * value in it. The spans are still spans of `text`. Text with escapes in it
 * (JSON in a log line, a URL, Markdown) is also read decoded (see escapes.ts).
 */
export function detectText(text: string, opts: DetectOptions = {}): Detection[] {
  if (typeof text !== "string" || text.length === 0) return [];
  const key = opts.key ?? "";
  const threshold = opts.threshold ?? THRESHOLD;
  if (!cache) return detectNow(text, key, threshold);
  const id = `${threshold} ${key}\u0000${text}`;
  let have = cache.get(id);
  if (have === undefined) cache.set(id, (have = detectNow(text, key, threshold)));
  return have;
}

let cache: Map<string, Detection[]> | undefined;

/**
 * Call `fn` (without waiting for anything), and look only once at a text that
 * it reads several times.
 * @internal
 */
export function withDetectionCache<T>(fn: () => T): T {
  if (cache) return fn();
  cache = new Map();
  try {
    return fn();
  } finally {
    cache = undefined;
  }
}

function detectNow(text: string, key: string, threshold: number): Detection[] {
  if (looksLikeJson(text) && jsonText()) {
    const groups: SplitGroup[] = [];
    const doc = jsonParts(text, key, splitValues() ? groups : undefined);
    if (doc !== null) return detectParts(doc, groups, threshold);
  }
  return detectEscaped(text, key, threshold);
}

/** detectValue, and the parts of the value that have escapes in them also with those decoded. */
function detectEscaped(text: string, key: string, threshold: number): Detection[] {
  const found = detectValue(text, key, threshold);
  const limit = maxChars();
  if (!jsonText() || (limit > 0 && text.length > limit)) return found;
  let read: Reading[];
  try {
    read = readings(text);
    if (read.length === 0) return found;
    const hits = found.map((d) => hit(d, text, null));
    for (const r of read) {
      for (const d of detectValue(r.text, key, threshold)) if (r.counts(d.start, d.end)) hits.push(hit(d, text, r));
    }
    if (hits.length === 0) return [];
    return settle(text, hits, read).map(({ found: d, start, end, level, same }) => {
      if (same && level === 0) return d;
      const { fingerprint: old, level: _, ...rest } = d;
      const real = same ? undefined : level > 0 ? valueAt(read, start, end, level)?.text : undefined;
      const print = same ? old : fingerprint(real ?? text.slice(start, end));
      return { ...rest, start, end, fingerprint: print, ...(level > 0 ? { level } : {}) };
    });
  } catch {
    return wholeValue(text, UNSCANNED);
  }
}

/** The detections of a JSON document, as spans of the document. */
function detectParts(doc: readonly Part[], groups: readonly SplitGroup[], threshold: number): Detection[] {
  const memo = new Map<string, Detection[]>(); // every row of a table has the same keys
  const detect = (text: string, key: string) => {
    const id = key + "\u0000" + text;
    let have = memo.get(id);
    if (have === undefined) memo.set(id, (have = detectEscaped(text, key, threshold)));
    return have;
  };
  const found = doc.map((p) => detect(p.text, p.key));
  for (const g of groups) {
    // The parts of a value split across fields are found by their place
    // here, so all of them are marked, short ones too.
    const whole = detect(g.joined, g.key).find(
      (d) => d.entityType === g.entity && d.start === 0 && d.end === g.joined.length,
    );
    if (!whole) continue;
    for (const i of g.parts) {
      const end = doc[i]!.text.length;
      if (!found[i]!.some((d) => d.start === 0 && d.end === end)) found[i] = [...found[i]!, { ...whole, end }];
    }
  }
  return doc.flatMap((p, i) =>
    found[i]!.map((d) => {
      const [start, end] = place(p, d.start, d.end);
      return { ...d, start, end };
    }),
  );
}

function detectValue(text: string, key: string, threshold: number): Detection[] {
  if (text.length === 0) return [];
  const limit = maxChars();
  if (limit > 0 && text.length > limit) return wholeValue(text, OVERSIZE);
  try {
    const n = normalizeForDetection(text);
    const hits: Hit[] = [];
    for (const rec of PATTERN_RECOGNIZERS) {
      const { context, needsContext, score } = rec;
      const byContextOnly = score !== undefined && score < threshold;
      const pieces = byContextOnly ? contextPieces(n.text, key, context) : [[0, n.text.length] as const];
      for (const [from, to] of pieces) {
        for (const h of rec.find(n.text.slice(from, to))) {
          hits.push({ ...h, start: h.start + from, end: h.end + from, context, needsContext });
        }
      }
    }
    for (const fn of CONTEXT_RECOGNIZERS) {
      for (const h of fn(n.text, key)) hits.push({ ...h, context: [] });
    }
    if (jsonText()) for (const h of quotedPair(n.text)) hits.push({ ...h, context: [] });
    return finish(text, n, key, hits, threshold);
  } catch {
    return wholeValue(text, UNSCANNED);
  }
}

// ---------------------------------------------------------------------------
// Payload walking
// ---------------------------------------------------------------------------

/** A plain object or a class instance that should be walked by its fields. */
export function isWalkableObject(v: unknown): v is Record<string, unknown> {
  if (v === null || typeof v !== "object") return false;
  if (Array.isArray(v) || v instanceof Map || v instanceof Set) return false;
  if (v instanceof Date || v instanceof RegExp || ArrayBuffer.isView(v) || v instanceof ArrayBuffer) return false;
  return true;
}

/** Text form of a non-container leaf, or null when it is never sensitive. */
export function leafText(v: unknown): string | null {
  if (typeof v === "string") return v;
  if (typeof v === "number" || typeof v === "bigint") return String(v);
  return null;
}

/**
 * Every string-like leaf of a JSON-like payload with the key it sits under.
 * Object keys are leaves too (with the parent key as context). Array items
 * inherit the array's key. A value next to a label (`{field: "ssn", value:
 * ...}`) is read under its label.
 */
export function collectLeaves(payload: unknown, key = "", out: Array<[string, string]> = []): Array<[string, string]> {
  if (Array.isArray(payload) || payload instanceof Set) {
    for (const v of payload) collectLeaves(v, key, out);
  } else if (payload instanceof Map) {
    for (const [k, v] of payload) {
      const ks = leafText(k);
      if (ks) out.push([ks, key]);
      collectLeaves(v, valueKey((name) => payload.get(name), ks ?? ""), out);
    }
  } else if (isWalkableObject(payload)) {
    for (const [k, v] of Object.entries(payload)) {
      if (k) out.push([k, key]);
      collectLeaves(v, valueKey((name) => (Object.hasOwn(payload, name) ? payload[name] : undefined), k), out);
    }
  } else {
    const t = leafText(payload);
    if (t) out.push([t, key]);
  }
  return out;
}

/**
 * Detect in every leaf of a payload in one pass. The result maps each leaf
 * string to the union of what was found for it under any key, so a value
 * that is flagged once (a 9-digit number under "ssn") is treated as
 * sensitive everywhere in the payload.
 */
export function detectPayload(payload: unknown): Map<string, Detection[]> {
  const found = new Map<string, Detection[]>();
  const seenPairs = new Set<string>();
  for (const [text, key] of collectLeaves(payload)) {
    const pair = key + "\u0000" + text;
    if (seenPairs.has(pair)) continue;
    seenPairs.add(pair);
    const dets = detectText(text, { key });
    const prev = found.get(text);
    if (!prev) {
      found.set(text, [...dets]);
    } else if (dets.length > 0) {
      const have = new Set(prev.map((d) => `${d.entityType}:${d.start}:${d.end}`));
      for (const d of dets) if (!have.has(`${d.entityType}:${d.start}:${d.end}`)) prev.push(d);
    }
  }
  if (splitValues()) markSplit(payload, found);
  return found;
}

/**
 * Find values split across JSON fields (TAINTWARD_SPLIT_VALUES, the same
 * setting as the Python SDK; on unless set to 0, false, no or off). Read on
 * each call.
 */
export function splitValues(): boolean {
  return isOn("TAINTWARD_SPLIT_VALUES");
}

/**
 * Read a string that holds a JSON object or array key by key, and "key":
 * "value" pairs in other text (TAINTWARD_JSON_TEXT, the same setting as the
 * Python SDK; on unless set to 0, false, no or off). Read on each call.
 */
export function jsonText(): boolean {
  return isOn("TAINTWARD_JSON_TEXT");
}

function isOn(name: string): boolean {
  const raw = typeof process !== "undefined" ? process.env?.[name] : undefined;
  return !raw || !["0", "false", "no", "off"].includes(raw.trim().toLowerCase());
}

// A part this short is not marked: the payload's detections are found by
// text, so every equal value would be masked too ("45" anywhere). Masking
// the longer parts keeps the value from being put back together.
const SPLIT_MIN_PART = 3;

/** Mark the parts of values split across fields (see split.ts). */
function markSplit(payload: unknown, found: Map<string, Detection[]>): void {
  for (const c of findSplit(payload)) {
    const whole = detectText(c.joined, { key: c.key }).find(
      (d) => d.entityType === c.entity && d.start === 0 && d.end === c.joined.length,
    );
    if (!whole) continue;
    for (const p of c.parts) {
      if (p.length < SPLIT_MIN_PART) continue;
      const prev = found.get(p) ?? [];
      if (prev.some((d) => d.start === 0 && d.end === p.length)) continue;
      found.set(p, [...prev, { ...whole, start: 0, end: p.length }]);
    }
  }
}

/** All detections in a payload (flat list). */
export function detectAll(payload: unknown): Detection[] {
  const out: Detection[] = [];
  for (const dets of detectPayload(payload).values()) out.push(...dets);
  return out;
}

export const MASK_TOKEN: Record<Sensitivity, string> = { pii: "[PII]", secret: "[SECRET]" };

/**
 * Replace detected spans with [PII] / [SECRET]. Overlaps keep the longest
 * span; two that only partly overlap are masked together, so no part of
 * either stays. A masked number of a JSON document gets quotes.
 */
export function maskText(text: string, detections: readonly Detection[]): string {
  if (!text) return text;
  const sorted = [...detections].sort((a, b) => a.start - b.start || b.end - b.start - (a.end - a.start));
  const kept: Detection[] = [];
  for (const d of sorted) {
    const last = kept[kept.length - 1];
    if (last && d.start < last.end) {
      if (d.end > last.end) {
        kept[kept.length - 1] = { ...(d.sensitivity === "secret" ? d : last), start: last.start, end: d.end };
      }
      continue;
    }
    kept.push(d);
  }
  const bare = bareNumbers(text, kept);
  let out = "";
  let prev = 0;
  for (const d of kept) {
    const token = MASK_TOKEN[d.sensitivity];
    const level = bare.get(`${d.start}:${d.end}`);
    out += text.slice(prev, d.start) + (level === undefined ? token : quoted(token, level));
    prev = d.end;
  }
  return out + text.slice(prev);
}

/** Detect and mask one string. */
export function maskString(text: string): string {
  return maskText(text, detectText(text));
}

export { normalizeForDetection } from "./normalize.js";
