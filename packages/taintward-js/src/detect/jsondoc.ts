// A string that holds a JSON document, read as JSON: a port of
// taintward/sdk/_jsondoc.py.
//
// Tools often return their data as JSON text, and OpenAI tool calls carry
// their arguments that way. Read as one long string, the keys are lost as
// context ("password", "first_name"). jsonParts() lists the keys and values
// of such a string in document order, each with its exact place in it, so
// detection reads them one by one, with their keys, and still reports spans
// of the original text. A string in it that is a JSON document itself is read
// the same way: that is how an MCP result travels in a tool message
// ({"type": "text", "text": "{\"ssn\": ...}"}).
//
// Two kinds of JSON stay plain text, as in Python: a key twice in one object
// and nesting deeper than MAX_DEPTH.
//
// quotedPairs() finds "key": "value" pairs in text that is not a JSON
// document: JSON after a few words or in a code block, one object per line, a
// document that was cut off, a Python dict.

import { MAX_PARTS, dictGroups, listGroup, partText, type SplitGroup } from "./split.js";

const MAX_DEPTH = 100;

// Field/value records: {"field": "ssn", "value": "536228491"}, AWS tags.
const VALUE_KEYS = new Set(["value", "Value", "VALUE", "val", "fieldValue", "field_value", "FieldValue"]);
const LABEL_KEYS = [
  "key", "Key", "KEY", "field", "Field", "fieldName", "field_name", "name",
  "Name", "label", "Label", "attribute", "property", "type", "Type",
];
const LABEL_MAX = 64;

/**
 * The context for the value under `k`: its label when `k` is a value field
 * next to a label field, else `k`. `get` reads a field of the same object.
 */
export function valueKey(get: (key: string) => unknown, k: string): string {
  if (!VALUE_KEYS.has(k)) return k;
  for (const lk of LABEL_KEYS) {
    const label = get(lk);
    if (typeof label === "string" && label.length > 0 && label.length <= LABEL_MAX && !label.includes("\n")) return label;
  }
  return k;
}

/** A cheap first test: starts with "{" or "[" and ends with "}" or "]" (spaces around allowed). */
export function looksLikeJson(text: string): boolean {
  const c = text.charAt(0);
  if (c !== "{" && c !== "[" && !/\s/.test(c)) return false;
  const first = text.trimStart().charAt(0);
  if (first !== "{" && first !== "[") return false;
  const last = text.trimEnd().slice(-1);
  return last === "}" || last === "]";
}

interface Leaf {
  t: "str" | "num";
  /** The value, with its escapes decoded. */
  text: string;
  /** Where it starts in the document. */
  start: number;
  /** Where each of its characters starts in the document, plus the end; null when they are the same (no escapes). */
  pos: number[] | null;
}
type Node = Leaf | { t: "lit" } | { t: "arr"; items: Node[] } | { t: "obj"; items: Array<[Leaf, Node]> };

const NUMBER = /-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][-+]?[0-9]+)?/y;
const WHOLE_NUMBER = new RegExp(`^${NUMBER.source}$`);
// NaN and Infinity are what Python's json.dumps writes for such a float.
const LITERAL = /true|false|null|NaN|-?Infinity/y;
const ESCAPE = /\\(?:u([0-9a-fA-F]{4})|(["\\/bfnrt]))/y;
const SIMPLE: Record<string, string> = {
  '"': '"', "\\": "\\", "/": "/", b: "\b", f: "\f", n: "\n", r: "\r", t: "\t",
};

function matchAt(re: RegExp, s: string, i: number): RegExpExecArray | null {
  re.lastIndex = i;
  return re.exec(s);
}

/**
 * A strict JSON parser that keeps where every string and number is. Throws
 * when `s` is not a JSON object or array. `depth`: how deep `s` itself is.
 */
function read(s: string, repeatedKeys: boolean, depth: number): Node {
  let i = 0;
  const fail = (): never => {
    throw new SyntaxError("not JSON");
  };
  const space = () => {
    for (let c = s.charCodeAt(i); c === 32 || c === 10 || c === 13 || c === 9; c = s.charCodeAt(i)) i++;
  };
  const string = (): Leaf => {
    if (s[i] !== '"') fail();
    const start = i + 1;
    let end = start;
    let escaped = false;
    for (let c = s.charCodeAt(end); c !== 34; c = s.charCodeAt(end)) {
      if (c === 92) escaped = true;
      else if (!(c >= 32)) fail(); // a control character, or the end of the text
      end += c === 92 ? 2 : 1;
    }
    i = end + 1;
    if (!escaped) return { t: "str", text: s.slice(start, end), start, pos: null };
    const chars: string[] = [];
    const pos: number[] = [];
    for (let p = start; p < end; ) {
      pos.push(p);
      if (s[p] !== "\\") {
        chars.push(s[p]!);
        p++;
        continue;
      }
      const m = matchAt(ESCAPE, s, p) ?? fail();
      chars.push(m[1] !== undefined ? String.fromCharCode(parseInt(m[1], 16)) : SIMPLE[m[2]!]!);
      p += m[0].length;
    }
    pos.push(end);
    return { t: "str", text: chars.join(""), start, pos };
  };
  const value = (level: number): Node => {
    if (level > MAX_DEPTH) fail();
    space();
    const c = s[i];
    if (c === '"') return string();
    if (c === "{") {
      const items: Array<[Leaf, Node]> = [];
      const names = new Set<string>();
      i++;
      space();
      if (s[i] === "}") return i++, { t: "obj", items };
      for (;;) {
        space();
        const name = string();
        if (names.has(name.text) && !repeatedKeys) fail();
        names.add(name.text);
        space();
        if (s[i++] !== ":") fail();
        items.push([name, value(level + 1)]);
        space();
        const sep = s[i++];
        if (sep === "}") return { t: "obj", items };
        if (sep !== ",") fail();
      }
    }
    if (c === "[") {
      const items: Node[] = [];
      i++;
      space();
      if (s[i] === "]") return i++, { t: "arr", items };
      for (;;) {
        items.push(value(level + 1));
        space();
        const sep = s[i++];
        if (sep === "]") return { t: "arr", items };
        if (sep !== ",") fail();
      }
    }
    const start = i;
    const num = matchAt(NUMBER, s, i);
    if (num) return (i += num[0].length), { t: "num", text: num[0], start, pos: null };
    i += (matchAt(LITERAL, s, i) ?? fail())[0].length;
    return { t: "lit" };
  };
  const root = value(depth);
  space();
  if (i !== s.length || (root.t !== "obj" && root.t !== "arr")) fail();
  return root;
}

/** One key or value of a document, with the key it is read under. */
export interface Part {
  text: string;
  key: string;
  start: number;
  pos: number[] | null;
  /** For a bare number: how many strings deep it is, 0 in the document itself. */
  num?: number;
}

/** A part of a document that is a string value of another one, with its place in the outer document. */
function within(p: Part, outer: Leaf): Part {
  const num = p.num === undefined ? {} : { num: p.num + 1 };
  const { pos } = outer;
  if (p.pos !== null) {
    const at = p.pos.map((x) => (pos === null ? outer.start + x : pos[x]!));
    return { ...p, ...num, start: at[0]!, pos: at };
  }
  if (pos === null) return { ...p, ...num, start: outer.start + p.start };
  const start = pos[p.start]!;
  const end = p.start + p.text.length;
  const plain = pos[end]! - start === p.text.length; // no escape in it
  return { ...p, ...num, start, pos: plain ? null : pos.slice(p.start, end + 1) };
}

/** Where characters `a` to `b` of a part are in the document. */
export function place(p: Part, a: number, b: number): [number, number] {
  return p.pos === null ? [p.start + a, p.start + b] : [p.pos[a]!, p.pos[b]!];
}

function splitPart(n: Node): string | null {
  if (n.t === "str") return partText(n.text);
  return n.t === "num" && /^[0-9]{1,12}$/.test(n.text) ? n.text : null;
}

/**
 * The keys and values of the JSON document `text`. Keys get the enclosing
 * key as context, values their own key, as for a parsed payload. Null when
 * `text` is not a JSON object or array, has a key twice in one object, or is
 * nested too deep. `groups`, when given, gets the values that may be one
 * value split across fields (see split.ts), as indexes into the parts.
 * `depth`: how deep `text` itself is nested.
 */
export function jsonParts(text: string, key: string, groups?: SplitGroup[], depth = 1): Part[] | null {
  let root: Node;
  try {
    root = read(text, false, depth);
  } catch {
    return null;
  }
  const out: Part[] = [];
  const add = (n: Leaf, k: string) => {
    if (n.text) out.push({ text: n.text, key: k, start: n.start, pos: n.pos, ...(n.t === "num" ? { num: 0 } : {}) });
  };
  /** Read a string value that is a JSON document itself. */
  const nested = (n: Leaf, k: string, level: number): boolean => {
    if (n.t !== "str" || !looksLikeJson(n.text)) return false;
    const inner: SplitGroup[] = [];
    const doc = jsonParts(n.text, k, groups && inner, level);
    if (doc === null) return false;
    const first = out.length;
    for (const p of doc) out.push(within(p, n));
    for (const g of inner) groups!.push({ ...g, parts: g.parts.map((i) => first + i) });
    return true;
  };
  const walk = (n: Node, k: string, level: number): void => {
    if (n.t === "obj") {
      const field = (name: string) => {
        const v = n.items.find(([f]) => f.text === name)?.[1];
        return v?.t === "str" ? v.text : undefined;
      };
      const kids: Array<[string, string]> = [];
      const at: number[] = [];
      for (const [name, v] of n.items) {
        add(name, k);
        const p = splitPart(v);
        if (p !== null) {
          kids.push([name.text, p]);
          at.push(out.length);
        }
        walk(v, valueKey(field, name.text), level + 1);
      }
      if (groups) for (const g of dictGroups(kids, k)) groups.push({ ...g, parts: g.parts.map((i) => at[i]!) });
    } else if (n.t === "arr") {
      const first = out.length;
      for (const v of n.items) walk(v, k, level + 1);
      if (!groups || n.items.length > MAX_PARTS) return;
      const texts = n.items.map(splitPart);
      if (!texts.every((t) => t !== null)) return;
      for (const g of listGroup(texts as string[], k)) groups.push({ ...g, parts: g.parts.map((i) => first + i) });
    } else if (n.t !== "lit" && !nested(n, k, level)) {
      add(n, k);
    }
  };
  walk(root, key, depth);
  return out;
}

export function isNumber(text: string): boolean {
  return WHOLE_NUMBER.test(text);
}

interface Span {
  start: number;
  end: number;
}

/**
 * The spans, as "start:end", that are a whole number of the JSON document
 * `text` (a value such as `"ssn": 536228491`, not digits inside a string), or
 * of a document in one of its strings. Their replacement must be quoted, or
 * the document is no longer JSON: see quoted(). The value is how many strings
 * deep the number is.
 */
export function bareNumbers(text: string, spans: readonly Span[]): Map<string, number> {
  const out = new Map<string, number>();
  if (!looksLikeJson(text)) return out;
  const want = new Set(spans.filter((s) => isNumber(text.slice(s.start, s.end))).map((s) => `${s.start}:${s.end}`));
  if (want.size === 0) return out;
  const doc = jsonParts(text, "");
  if (doc !== null) {
    for (const p of doc) {
      const id = `${p.start}:${p.start + p.text.length}`;
      if (p.num !== undefined && want.has(id)) out.set(id, p.num);
    }
    return out;
  }
  try {
    const todo: Node[] = [read(text, true, 1)]; // a key twice: still JSON
    for (let n = todo.pop(); n !== undefined; n = todo.pop()) {
      if (n.t === "obj") for (const [, v] of n.items) todo.push(v);
      else if (n.t === "arr") for (const v of n.items) todo.push(v);
      else if (n.t === "num" && want.has(`${n.start}:${n.start + n.text.length}`)) out.set(`${n.start}:${n.start + n.text.length}`, 0);
    }
  } catch {
    // not JSON
  }
  return out;
}

/** `value` as a JSON string, written `level` strings deep. */
export function quoted(value: string, level: number): string {
  let out = JSON.stringify(value);
  for (let i = 0; i < level; i++) out = JSON.stringify(out).slice(1, -1);
  return out;
}

/** The index of `x` in the sorted list `a`, or of the first larger one. */
function lowerBound(a: readonly number[], x: number): number {
  let lo = 0;
  let hi = a.length;
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    if (a[mid]! < x) lo = mid + 1;
    else hi = mid;
  }
  return lo;
}

/**
 * The real value of each span ("start:end") of the JSON document `text` that
 * has an escape in it: "12 Main St\\nX" there is "12 Main St" + newline + "X".
 * The placeholder map keeps the real value; restore escapes it again where it
 * writes into JSON. Otherwise the value came back with its escapes doubled.
 * Spans without an escape, and text that is not JSON, are left out.
 */
export function realValues(text: string, spans: readonly Span[]): Map<string, string> {
  const out = new Map<string, string>();
  if (!text.includes("\\") || !looksLikeJson(text)) return out;
  const left = spans.filter((s) => text.slice(s.start, s.end).includes("\\"));
  if (left.length === 0) return out;
  const parts = (jsonParts(text, "") ?? []).filter((p) => p.pos !== null);
  const starts = parts.map((p) => p.pos![0]!);
  let json: boolean | undefined;
  for (const s of left) {
    const id = `${s.start}:${s.end}`;
    const i = lowerBound(starts, s.start + 1) - 1;
    if (i >= 0) {
      const { pos, text: value } = parts[i]!;
      const a = lowerBound(pos!, s.start);
      const b = lowerBound(pos!, s.end);
      if (pos![a] === s.start && pos![b] === s.end) {
        out.set(id, value.slice(a, b));
        continue;
      }
    }
    // a key twice in one object, or a span that is not inside one value
    try {
      if (json === undefined) {
        json = false;
        JSON.parse(text);
        json = true;
      }
      const real: unknown = json ? JSON.parse(`"${text.slice(s.start, s.end)}"`) : undefined;
      if (typeof real === "string") out.set(id, real);
    } catch {
      // not JSON, or not one whole piece of a string
    }
  }
  return out;
}

/** One "key": "value" pair: the value with its JSON escapes decoded, and where it is in the text. */
export interface Pair {
  key: string;
  value: string;
  start: number;
  end: number;
}

// "password": "x", 'first_name': 'Anna', "token"=>"x". The quotes may have
// backslashes before them: JSON inside a string of other text.
const PAIR = /(\\{0,7})(["'])([^"'\\\n]{1,64})\1\2\s{0,3}(?::|=>)\s{0,16}\1(["'])/g;
const PAIR_MAX = 200;

/** The "key": "value" pairs of a text, without spaces around the values. Values over 200 characters are left out. */
export function quotedPairs(text: string): Pair[] {
  const out: Pair[] = [];
  if (!text.includes(":") && !text.includes("=>")) return out;
  for (const m of text.matchAll(PAIR)) {
    const run = m[1]!.length;
    const quote = m[4]!;
    let start = m.index! + m[0].length;
    const stop = start + PAIR_MAX + run + 1;
    let end = text.indexOf(quote, start);
    for (; end >= 0 && end < stop; end = text.indexOf(quote, end + 1)) {
      // The closing quote has the same backslashes as the opening one; more
      // of them are part of the value.
      let n = end;
      while (n > start && text[n - 1] === "\\") n--;
      if ((end - n) % (2 * run + 2) === run) break;
    }
    if (end < 0 || end >= stop) continue;
    end -= run;
    while (start < end && /\s/.test(text[start]!)) start++;
    while (end > start && /\s/.test(text[end - 1]!)) end--;
    if (start === end) continue;
    let value = text.slice(start, end);
    if (value.includes("\\") && quote === '"') {
      try {
        for (let i = 32 - Math.clz32(run + 1); i > 0; i--) value = JSON.parse(`"${value}"`) as string;
      } catch {
        value = text.slice(start, end);
      }
    }
    if (value) out.push({ key: m[3]!, value, start, end });
  }
  return out;
}
