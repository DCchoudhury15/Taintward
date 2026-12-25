// Text with escapes in it, read the way the program reads it that it is for:
// a port of taintward/sdk/_escapes.py.
//
// A log line, a code block, one JSON object per line, a document that was cut
// off, a Python dict, Markdown, a shell command, a URL, HTML: all of them
// write some characters as a code. For a rule the code is part of the text
// around it: "Hello,\n234-12-1234" holds the word "n234-12-1234", no SSN,
// "alice\_lee@example.com" the address "_lee@example.com", and
// "bob%40example.com" nothing.
//
// readings() gives the text around such codes with the codes decoded, and
// where each character of it is in the original. Detection reads those next to
// the text itself, and settle() picks between the two answers. A string in a
// string ("\\n" with two backslashes) is decoded again, up to LEVELS times.
//
// A whole JSON document does not need this: jsondoc.ts reads it exactly. Its
// strings can hold such text, though ("log": "INFO body=\"...\"").

import { ENTITIES } from "./entities.js";
import { jsonParts, looksLikeJson, lowerBound, place, unescape, type Part } from "./jsondoc.js";

/** How often codes are decoded. */
const LEVELS = 3;
/** Characters read around a code: what the rules look at. */
const AROUND = 256;
/** A window does not end inside a word, unless the word is longer than this. */
const WORD_MAX = 4096;

// JSON, Python, JavaScript, C, Markdown and shell escapes, URLs, HTML, and
// terminal codes, whose last letter is glued to the text after it.
const CODE = new RegExp(
  [
    String.raw`\\(?:u[dD][89abAB][0-9a-fA-F]{2}\\u[dD][c-fC-F][0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|U[0-9a-fA-F]{8}`,
    String.raw`|(?:x[0-9a-fA-F]{2}|[0-3][0-7]{2})(?:\\x[0-9a-fA-F]{2}|\\[0-3][0-7]{2})*`,
    String.raw`|[bfnrt !-/:-@[-\x60{-~])`,
    String.raw`|(?:%(?:[2-9a-fA-F][0-9a-fA-F]|0[9aAdD]))+`, // not the "%04d" of printf
    String.raw`|&(?:#[0-9]{1,7}|#[xX][0-9a-fA-F]{1,6}|[A-Za-z][A-Za-z0-9]{1,31});`,
    String.raw`|\x1b\[[0-9;]{0,12}[A-Za-z]`,
  ].join(""),
  "g",
);
const LETTERS: Record<string, string> = { b: "\b", f: "\f", n: "\n", r: "\r", t: "\t" };
const BYTE = /\\x([0-9a-fA-F]{2})|\\([0-7]{3})|%([0-9a-fA-F]{2})/g;

// A value of a URL query or of a form: "?q=Bob+Stone&x=1". With a space in it,
// it is read as ", q = Bob Stone, x=1".
const FIELD = "[\\p{L}\\p{N}_.\\-\\[\\]%*]{1,64}";
const QUERY = new RegExp(
  `(?:(?<=[?&])|(?<![^\\s"'(])(?=[^\\s"'<>&]{1,200}&${FIELD}=))${FIELD}=([^\\s&"'<>#]*)`,
  "gu",
);

// "_" is a letter for a regex, so a number next to one had no word boundary:
// "scan_234-12-1234_final.csv", _234-12-1234_ in Markdown. Only next to a
// number with separators, a card number or an IBAN: it is a part of most names
// in code, and of some keys.
const UNDERSCORES =
  /_+(?=[+(]?\p{Nd}{1,5}[).\- ][\p{Nd}().\- ]{4,}\p{Nd}|\p{Nd}{13,19}(?!\p{Nd})|[A-Z]{2}\p{Nd}{2}[A-Z0-9]{11})|(?<=[\p{Nd}().\- ]{6}\p{Nd})_+/gu;

// The codes that a string in JSON, Python or JavaScript has: backslashes, and
// what the last one is for. A terminal code (a colour) is one with its ESC.
// "\b" and "\f" are left out: nobody writes them, and "CORP\bob" is common.
const IN_STRING =
  /(\\+)(?:((?:u001[bB]|x1[bB]|033)\[[0-?]*[ -/]*[@-~]|[nrt])|u[dD][89abAB][0-9a-fA-F]{2}\\+u[dD][c-fC-F][0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|x[0-9a-fA-F]{2}|["'/])?/g;
const CODE_MAX = 32;
const QUOTE = /(?<!\\)(\\*)(["'])/g;
const QUOTE_HERE = /(\\*)(["'])/y;
const PERCENT = /%[0-9a-fA-F]{2}/;

/**
 * Start, end, what is read there, and whether that is what it stands for. The
 * "_" of "0_234-12-1234" is read as a space, but in a value it stays a "_".
 */
type Code = [start: number, end: number, text: string, real: boolean];

const utf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

/** The characters of a run of byte codes: "%C3%A9" is one, "é". */
function bytes(raw: string, start: number): Code[] {
  const ends: number[] = [];
  const data: number[] = [];
  for (const m of raw.matchAll(BYTE)) {
    ends.push(m.index + m[0].length);
    data.push(m[2] ? parseInt(m[2], 8) : parseInt(m[1] ?? m[3]!, 16));
  }
  let text: string;
  let wide = true;
  try {
    text = utf8.decode(Uint8Array.from(data));
  } catch {
    text = String.fromCharCode(...data);
    wide = false;
  }
  const out: Code[] = [];
  let a = 0;
  let n = 0;
  for (const ch of text) {
    const code = ch.codePointAt(0)!;
    n += !wide || code < 0x80 ? 1 : code < 0x800 ? 2 : code < 0x10000 ? 3 : 4;
    out.push([start + a, start + ends[n - 1]!, ch, true]);
    a = ends[n - 1]!;
  }
  return out;
}

/** What an HTML entity stands for, when that is one character. */
function entity(raw: string): string | undefined {
  if (raw[1] !== "#") return ENTITIES.get(raw.slice(1, -1));
  const hex = raw[2] === "x" || raw[2] === "X";
  const code = parseInt(raw.slice(hex ? 3 : 2, -1), hex ? 16 : 10);
  const bad = code === 0 || code > 0x10ffff || (code >= 0xd800 && code <= 0xdfff);
  return bad ? "\ufffd" : String.fromCodePoint(code);
}

/** Every code in `text`, from left to right. */
function codesOf(text: string): Code[] {
  let out: Code[] = [];
  if (/[\\%&\x1b]/.test(text)) { // eslint-disable-line no-control-regex
    for (const m of text.matchAll(CODE)) {
      const raw = m[0];
      const start = m.index;
      const end = start + raw.length;
      const kind = raw[1]!;
      if (raw[0] === "\x1b") out.push([start, end, "\u200b", false]);
      else if (raw[0] === "&") {
        const ch = entity(raw);
        if (ch !== undefined) out.push([start, end, ch, true]);
      } else if (raw[0] === "%" || kind === "x" || /[0-9]/.test(kind)) out.push(...bytes(raw, start));
      else if (kind === "u" || kind === "U") {
        let code = parseInt(kind === "U" ? raw.slice(2, 10) : raw.slice(2, 6), 16);
        if (raw.length === 12) code = 0x10000 + ((code - 0xd800) << 10) + parseInt(raw.slice(8), 16) - 0xdc00;
        if (code <= 0x10ffff) out.push([start, end, String.fromCodePoint(code), true]);
      } else out.push([start, end, LETTERS[kind] ?? kind, true]);
    }
  }
  const more: Code[] = [];
  if (text.includes("=") && /[+%]/.test(text)) {
    for (const m of text.matchAll(QUERY)) {
      const value = m[1]!;
      if (!/[+%]/.test(value)) continue; // no space in it, so no name
      const b = m.index + m[0].length;
      const a = b - value.length;
      if (text[m.index - 1] === "&") more.push([m.index - 1, m.index, ", ", false]);
      more.push([a - 1, a, " = ", false]);
      for (let i = a; i < b; i++) if (text[i] === "+") more.push([i, i + 1, " ", true]);
      if (text[b] === "&") more.push([b, b + 1, ", ", false]);
    }
  }
  if (text.includes("_")) {
    for (const m of text.matchAll(UNDERSCORES)) more.push([m.index, m.index + m[0].length, " ", false]);
  }
  if (more.length > 0) {
    const both = [...out, ...more].sort((x, y) => x[0] - y[0] || x[1] - y[1]);
    out = [];
    for (const code of both) if (out.length === 0 || code[0] >= out[out.length - 1]![1]) out.push(code);
  }
  // "Bob&nbsp;Stone" and "Bob Stone" are one person.
  for (const code of out) if (code[2] === "\u00a0") code[2] = " ";
  return out;
}

const isBreak = (ch: string | undefined) => ch === " " || ch === "\n" || ch === "\t" || ch === '"' || ch === "'";

/** The parts of `text` around the codes, each with its codes. */
function windows(text: string, codes: readonly Code[]): Array<[number, number, Code[]]> {
  const spans: Array<[number, number, number, number]> = []; // start, end, first code, last code
  codes.forEach(([a, b], i) => {
    const last = spans[spans.length - 1];
    if (last && a - AROUND <= last[1]) {
      last[1] = b + AROUND;
      last[3] = i;
    } else spans.push([a - AROUND, b + AROUND, i, i]);
  });
  const done: Array<[number, number, number, number]> = [];
  for (const [from, to, first, last] of spans) {
    let a = Math.max(0, from);
    const low = Math.max(0, a - WORD_MAX);
    while (a > low && !isBreak(text[a - 1])) a--;
    let b = Math.min(text.length, to);
    const high = Math.min(text.length, b + WORD_MAX);
    while (b < high && !isBreak(text[b])) b++;
    const before = done[done.length - 1];
    if (before && a <= before[1]) {
      before[1] = Math.max(b, before[1]);
      before[3] = last;
    } else done.push([a, b, first, last]);
  }
  return done.map(([a, b, first, last]) => [a, b, codes.slice(first, last + 1)]);
}

/**
 * What a part of a text says, and where each character of that starts in the
 * text. One more entry: where the last one ends.
 */
export interface Value {
  text: string;
  at: number[];
}

/** The index of the last entry of the sorted list `a` that is not larger than `x`, or -1. */
function lastNotAfter(a: readonly number[], x: number): number {
  let lo = 0;
  let hi = a.length;
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    if (a[mid]! <= x) lo = mid + 1;
    else hi = mid;
  }
  return lo - 1;
}

/** A part of a text with its codes decoded `level` times. */
export class Reading {
  readonly text: string;
  readonly level: number;
  // Where a stretch without codes, or a code, starts here and in the text it
  // was read from.
  private readonly here: number[] = [0];
  private readonly there: number[];
  private readonly same: Array<[number, number, string]> = []; // codes that a value keeps
  private readonly cut: [boolean, boolean];

  constructor(source: string, start: number, end: number, codes: readonly Code[], private readonly outer: Reading | null) {
    this.level = outer === null ? 1 : outer.level + 1;
    this.there = [start];
    const pieces: string[] = [];
    let n = 0;
    let at = start;
    for (const [a, b, text, real] of codes) {
      pieces.push(source.slice(at, a), text);
      n += a - at;
      if (!real) this.same.push([n, n + text.length, source.slice(a, b)]);
      this.here.push(n, n + text.length);
      this.there.push(a, b);
      n += text.length;
      at = b;
    }
    pieces.push(source.slice(at, end));
    this.text = pieces.join("");
    // The window ends in the middle of a very long word.
    this.cut = [start > 0 && !isBreak(source[start - 1]), end < source.length && !isBreak(source[end])];
  }

  /** Where character `i` is in the original text. */
  place(i: number): number {
    const k = lastNotAfter(this.here, i);
    let at = this.there[k]! + i - this.here[k]!;
    if (k + 1 < this.there.length) at = Math.min(at, this.there[k + 1]!); // " = " for "=" is longer
    return this.outer === null ? at : this.outer.place(at);
  }

  /** The character that starts at `at` in the original text, or -1. */
  index(at: number): number {
    if (this.outer !== null && (at = this.outer.index(at)) < 0) return -1;
    const k = lastNotAfter(this.there, at);
    if (k < 0) return -1;
    const i = this.here[k]! + at - this.there[k]!;
    const inside = k + 1 < this.here.length && i >= this.here[k + 1]!;
    return inside || i > this.text.length ? -1 : i;
  }

  /** What characters `a` to `b` of the decoded text stand for. */
  value(a: number, b: number): Value {
    let text = "";
    const places: number[] = [];
    let from = a;
    const upTo = (end: number) => {
      text += this.text.slice(from, end);
      for (let i = from; i < end; i++) places.push(this.place(i));
    };
    for (const [start, end, kept] of this.same) {
      if (start < from || end > b) continue;
      upTo(start);
      text += kept;
      for (let i = 0; i < kept.length; i++) places.push(this.place(start) + i);
      from = end;
    }
    upTo(b);
    places.push(this.place(b));
    return { text, at: places };
  }

  /** Whether a hit in the decoded text is whole: not cut off by the window. */
  counts(a: number, b: number): boolean {
    return !((a === 0 && this.cut[0]) || (b === this.text.length && this.cut[1]));
  }
}

/** The parts of `text` that have codes, decoded once, twice, ... */
export function readings(text: string): Reading[] {
  const out: Reading[] = [];
  if (!/[\\%&_\x1b]/.test(text)) return out; // eslint-disable-line no-control-regex
  const todo: Array<[string, Reading | null]> = [[text, null]];
  for (const [source, outer] of todo) {
    const codes = codesOf(source);
    if (codes.length === 0) continue;
    for (const [a, b, some] of windows(source, codes)) {
      const reading = new Reading(source, a, b, some, outer);
      out.push(reading);
      if (reading.level < LEVELS) todo.push([reading.text, reading]);
    }
  }
  return out;
}

/** What characters `a` to `b` of a text say after its codes are decoded `level` times. */
export function valueAt(read: readonly Reading[], a: number, b: number, level: number): Value | null {
  for (const r of read) {
    if (r.level !== level) continue;
    const i = r.index(a);
    const j = r.index(b);
    if (i >= 0 && i < j) return r.value(i, j);
  }
  return null;
}

// ---------------------------------------------------------------------------
// which answer is right
// ---------------------------------------------------------------------------

/**
 * How many strings are open at each place, counted from the start of its
 * line: 1 after `INFO {"note": "`, 2 after `INFO "{\"note\": \"`. That is how
 * often a code there has to be decoded: `CORP\nancy` outside of a string is a
 * login, not a line break.
 */
function openStrings(text: string, places: Iterable<number>): Map<number, number> {
  const out = new Map<number, number>();
  const stack: Array<[string, number]> = [];
  let end = -1;
  let quote: RegExpExecArray | null = null;
  const scan = new RegExp(QUOTE);
  const next = () => {
    quote = scan.exec(text);
    if (quote !== null && quote.index + quote[0].length > end) quote = null;
  };
  for (const at of [...new Set(places)].sort((x, y) => x - y)) {
    if (at > end) {
      stack.length = 0;
      end = text.indexOf("\n", at);
      if (end < 0) end = text.length;
      scan.lastIndex = at === 0 ? 0 : text.lastIndexOf("\n", at - 1) + 1;
      next();
    }
    while (quote !== null && scan.lastIndex <= at) {
      passQuote(stack, text, quote);
      next();
    }
    out.set(at, stack.length);
  }
  return out;
}

const ALNUM = /[\p{L}\p{N}]/u;
const isAlnum = (ch: string | undefined) => ch !== undefined && ALNUM.test(ch);

function passQuote(stack: Array<[string, number]>, text: string, m: RegExpExecArray): void {
  const run = m[1]!.length;
  const kind = m[2]!;
  const a = m.index;
  let afterWord = kind === "'" && a > 0 && isAlnum(text[a - 1]);
  if (afterWord && /[bru]/i.test(text[a - 1]!) && !isAlnum(text[a - 2])) afterWord = false; // b'...' in Python
  if (afterWord && isAlnum(text[a + m[0].length])) return; // don't
  for (let i = stack.length - 1; i >= 0; i--) {
    const [opened, before] = stack[i]!;
    // The closing quote has the same backslashes as the opening one; more of
    // them are part of the string.
    if (opened === kind && run % (2 * before + 2) === before) {
      stack.length = i;
      return;
    }
  }
  if (!afterWord) stack.push([kind, run]);
}

/** One code of a string: start, end, and whether it stands for white space or a colour. */
type Escape = [start: number, end: number, space: boolean];

/** The first backslash between `a` and `b`, or -1. */
function backslash(text: string, a: number, b: number): number {
  const i = text.slice(a, b).indexOf("\\");
  return i < 0 ? -1 : a + i;
}

/** The codes that are in `a` to `b` or go across its ends, in a string that is decoded `times` times. */
function codesAt(text: string, a: number, b: number, times: number): Escape[] {
  if (times < 1) return [];
  let start = backslash(text, Math.max(0, a - CODE_MAX), a);
  if (start < 0) {
    if (backslash(text, a, b) < 0) return [];
    start = a;
  }
  while (start > 0 && text[start - 1] === "\\") start--;
  const out: Escape[] = [];
  const scan = new RegExp(IN_STRING);
  scan.lastIndex = start;
  for (let m = scan.exec(text); m !== null && m.index < b; m = scan.exec(text)) {
    // "\\\\n" is a backslash and an n, and a line break when it is decoded
    // again.
    let run = m[1]!.length;
    let level = 1;
    for (; run % 2 === 0; level++) run /= 2;
    const slashes = m.index + m[1]!.length;
    const end = level <= times ? m.index + m[0].length : slashes;
    // not a backslash alone: "CORP\bob"
    if (end > a && end > m.index + 1) out.push([m.index, end, m[2] !== undefined && end > slashes]);
  }
  return out;
}

/** Whether `a` to `b` is all that a string holds. */
function isWhole(text: string, a: number, b: number): boolean {
  let start = Math.max(0, a - 1);
  while (start > 0 && text[start - 1] === "\\") start--;
  QUOTE_HERE.lastIndex = start;
  const before = QUOTE_HERE.exec(text);
  if (before === null || start + before[0].length !== a) return false;
  QUOTE_HERE.lastIndex = b;
  return QUOTE_HERE.exec(text)?.[0] === before[0];
}

/** What settle() needs to know of a value that was found. */
export interface Found {
  entityType: string;
  start: number;
  end: number;
  sensitivity: "pii" | "secret";
}

/** A value that was found: where it is in the original text, and how often the text was decoded for it. */
export interface Hit<T extends Found> {
  found: T;
  start: number;
  end: number;
  level: number;
  /** Still the value that `found` is about. */
  same: boolean;
  /** The entity type, but one for all secrets, which have a rule for any and rules for some. */
  kind: string;
  wrong: boolean;
  text: string;
  a: number;
  b: number;
  reading: Reading | null;
}

export function hit<T extends Found>(found: T, text: string, reading: Reading | null): Hit<T> {
  const { start: a, end: b } = found;
  return {
    found, a, b, reading,
    start: reading === null ? a : reading.place(a),
    end: reading === null ? b : reading.place(b),
    level: reading === null ? 0 : reading.level,
    same: true,
    kind: found.sensitivity === "secret" ? "secret" : found.entityType,
    wrong: false,
    text: reading === null ? text : reading.text,
  };
}

/**
 * Choose between what was found in `text` and in its readings.
 *
 * A hit is wrong when its text still has a code of an open string in it or at
 * its ends: `nnancy.lee@example.com` in `"ask\nnancy.lee@example.com"`. It
 * goes when a right one of the same kind overlaps it, else its ends are moved
 * off the code. Of right ones the longest stays, and of two for the same place
 * the one that was decoded less. A secret can hold anything, a "%41" too, and
 * in a URL it has to stay encoded: outside of a string its value is the text
 * as it is.
 */
export function settle<T extends Found>(text: string, hits: Array<Hit<T>>, read: readonly Reading[]): Array<Hit<T>> {
  const strings = openStrings(text, hits.map((h) => h.start));
  const codes = new Map<Hit<T>, Escape[]>();
  for (const h of hits) {
    // alice%2Btag@example.com
    if (h.found.entityType === "EMAIL_ADDRESS" && PERCENT.test(h.text.slice(h.a, h.b))) h.wrong = true;
    const open = Math.min(strings.get(h.start)!, LEVELS);
    const some = codesAt(h.text, h.a, h.b, open - h.level);
    if (some.length === 0) continue;
    codes.set(h, some);
    if (!isWhole(h.text, h.a, h.b)) {
      h.wrong = true;
      continue;
    }
    // A rule that knows where the string ends: only its value has to be
    // decoded.
    for (let level = open; level > h.level; level--) {
      if (valueAt(read, h.start, h.end, level) !== null) {
        h.level = level;
        h.same = false;
        break;
      }
    }
  }
  const right = new Spans(hits.filter((h) => !h.wrong));
  const plain = hits.filter((h) => h.kind === "secret" && !h.wrong && h.level <= strings.get(h.start)!);
  const kept = hits.filter((h) => {
    if (h.wrong) {
      if (right.overlap(h.kind, h.start, h.end)) return false;
      moveEnds(h, codes.get(h) ?? []);
    } else if (h.kind === "secret" && h.level > strings.get(h.start)!) {
      if (
        plain.some(
          (p) => p.start < h.end && h.end <= p.end && (p.start <= h.start || ` =:"'`.includes(text[p.start - 1]!)),
        )
      ) return false;
      h.level = strings.get(h.start)!;
      h.same = false;
    }
    return h.start < h.end;
  });
  kept.sort((x, y) => x.start - y.start || y.end - x.end || x.level - y.level);
  const ends = new Map<string, number>();
  return kept.filter((h) => {
    if (h.end <= (ends.get(h.found.entityType) ?? -1)) return false;
    ends.set(h.found.entityType, h.end);
    return true;
  });
}

/** Which places of a text have a value of a kind. */
class Spans {
  private readonly byKind = new Map<string, { starts: number[]; ends: number[] }>();

  constructor(hits: ReadonlyArray<{ kind: string; start: number; end: number }>) {
    for (const h of [...hits].sort((x, y) => x.start - y.start)) {
      let s = this.byKind.get(h.kind);
      if (s === undefined) this.byKind.set(h.kind, (s = { starts: [], ends: [] }));
      s.starts.push(h.start);
      s.ends.push(Math.max(h.end, s.ends[s.ends.length - 1] ?? 0)); // the furthest end so far
    }
  }

  overlap(kind: string, a: number, b: number): boolean {
    const s = this.byKind.get(kind);
    if (s === undefined) return false;
    const i = lowerBound(s.starts, b) - 1;
    return i >= 0 && s.ends[i]! > a;
  }
}

/** Move the ends of a hit off the codes they are in: off a line break or a tab, and around another character. */
function moveEnds<T extends Found>(h: Hit<T>, codes: readonly Escape[]): void {
  let { a, b } = h;
  for (const [start, end, space] of codes) {
    if (start < a && a < end) a = space ? end : start;
    if (start < b && b < end) b = space ? start : end;
  }
  if (a === h.a && b === h.b) return;
  b = Math.max(a, b);
  h.start = h.reading === null ? a : h.reading.place(a);
  h.end = h.reading === null ? b : h.reading.place(b);
  h.a = a;
  h.b = b;
  h.same = false;
}

/** `a` to `b`, wider when one of its ends is inside a code of a string. */
export function around(text: string, a: number, b: number): [number, number] {
  if (backslash(text, Math.max(0, a - CODE_MAX), b) < 0) return [a, b];
  for (const [start, end] of codesAt(text, a, b, openStrings(text, [a]).get(a)!)) {
    a = Math.min(a, start);
    b = Math.max(b, end);
  }
  return [a, b];
}

// ---------------------------------------------------------------------------
// real values
// ---------------------------------------------------------------------------

interface Span {
  start: number;
  end: number;
  level?: number | undefined;
}

/**
 * The real value of each span ("start:end") of `text` that is written with a
 * code: "Jos\u00e9" there is "José", "12 Main St\nX" is "12 Main St" + newline
 * + "X". That is the value a placeholder stands for: a tool gets it, and
 * restore writes the codes again where it writes into JSON. In a JSON document
 * the level is counted from the string in it. Spans without a code are left
 * out.
 */
export function realValues(text: string, spans: readonly Span[]): Map<string, Value> {
  const out = new Map<string, Value>();
  const todo = spans.filter((s) => s.level || text.slice(s.start, s.end).includes("\\"));
  if (todo.length === 0) return out;
  const doc = looksLikeJson(text) ? jsonParts(text, "") : null;
  let left: Span[] = [];
  if (doc === null) {
    const read = todo.some((s) => s.level) ? readings(text) : [];
    for (const { start, end, level } of todo) {
      const real = level ? valueAt(read, start, end, level) : null;
      if (real !== null) out.set(`${start}:${end}`, real);
    }
    left = todo.filter((s) => !s.level);
  } else {
    const starts = doc.map((p) => place(p, 0, 0)[0]);
    for (const s of todo) {
      const real = inPart(doc[Math.max(0, lastNotAfter(starts, s.start))]!, s.start, s.end, s.level ?? 0);
      if (real !== null) out.set(`${s.start}:${s.end}`, real);
      else if (!s.level) left.push(s);
    }
  }
  if (left.length === 0 || !/^\s*[{[]/.test(text)) return out;
  // a key twice in one object, or a span that is not inside one value
  try {
    JSON.parse(text);
  } catch {
    return out;
  }
  for (const { start, end } of left) {
    const real = unescape(text, start, end);
    if (real !== null) out.set(`${start}:${end}`, { text: real.text, at: real.pos });
  }
  return out;
}

/** The real value of characters `a` to `b` of a JSON document, which are in this key or value of it. */
function inPart(p: Part, a: number, b: number, level: number): Value | null {
  let i = a - p.start;
  let j = b - p.start;
  if (p.pos !== null) {
    i = lowerBound(p.pos, a);
    j = lowerBound(p.pos, b);
    if (p.pos[i] !== a || p.pos[j] !== b) return null;
  }
  if (!(i >= 0 && i < j && j <= p.text.length)) return null;
  const real = level
    ? valueAt(readings(p.text), i, j, level)
    : { text: p.text.slice(i, j), at: Array.from({ length: j - i + 1 }, (_, n) => i + n) };
  return real && { text: real.text, at: real.at.map((n) => (p.pos === null ? p.start + n : p.pos[n]!)) };
}

/**
 * `token`, which has the shape of a value (letters and digits changed, the
 * rest the same), written the way the value is written in `text`.
 */
export function writeToken(text: string, real: Value, token: string): string {
  if (token.length !== real.text.length) return token; // a mask
  let out = "";
  for (let i = 0; i < token.length; i++) {
    const old = real.text[i]!;
    out += token[i] !== old || /[A-Za-z0-9]/.test(old) ? token[i] : text.slice(real.at[i], real.at[i + 1]);
  }
  return out;
}
