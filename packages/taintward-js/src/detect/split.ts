// Values split across JSON fields: a port of taintward/sdk/_split.py.
//
// An SSN, a card number or a key can be stored in parts:
// {"ssn_area": "234", "ssn_group": "12", "ssn_serial": "1234"},
// {"pan_parts": ["4111", "1111", "1111", "1111"]}, an AWS key in two halves.
// No part is sensitive on its own.
//
// A group is either sibling values whose keys share their first word
// ("ssn_area" and "ssn_group": "ssn"; "part1" and "part2": "part"), or the
// items of a short list. Every part is 1 to 12 letters or digits. The parts
// are joined in order; the caller runs the recognizers on the joined value
// and marks the parts only when it is found whole as the type below. An SSN
// or a card number also needs a word for it in the keys.

const SSN_WORDS = new Set(["ssn", "ssns", "social", "socialsecurity"]);
const CARD_WORDS = new Set([
  "card", "cards", "pan", "cc", "ccn", "credit", "creditcard", "cardnumber",
  "kreditkarte", "karte", "carte", "tarjeta", "carta", "kaart", "kort",
]);

interface SplitType {
  entity: string;
  shape: RegExp;
  words: Set<string> | null;
  key: string;
}

const TYPES: readonly SplitType[] = [
  { entity: "US_SSN", shape: /^[0-9]{9}$/, words: SSN_WORDS, key: "ssn" },
  { entity: "CREDIT_CARD", shape: /^[0-9]{13,19}$/, words: CARD_WORDS, key: "credit_card" },
  { entity: "IBAN_CODE", shape: /^[A-Z]{2}[0-9]{2}[A-Z0-9]{11,30}$/, words: null, key: "iban" },
  {
    entity: "AWS_ACCESS_KEY",
    shape: /^(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASCA)[A-Z0-9]{16}$/,
    words: null,
    key: "aws_access_key",
  },
];

const PART = /^[A-Za-z0-9]{1,12}$/;
export const MAX_PARTS = 8;
const KEY_WORD = /[A-Z]?[a-z]+|[A-Z]+(?![a-z])|[0-9]+/g;

/** A joined value to check, with the texts of its parts. */
export interface SplitCandidate {
  entity: string;
  joined: string;
  key: string;
  parts: string[];
}

export function keyWords(key: string): string[] {
  return (key.match(KEY_WORD) ?? []).map((w) => w.toLowerCase());
}

/** The text of a value that can be one part, else null. */
export function partText(v: unknown): string | null {
  if (typeof v === "string") return PART.test(v) ? v : null;
  if ((typeof v === "number" && Number.isInteger(v) && v >= 0) || (typeof v === "bigint" && v >= 0n)) {
    const s = String(v);
    return s.length <= 12 ? s : null;
  }
  return null;
}

function match(texts: readonly string[], words: Set<string>): Omit<SplitCandidate, "parts"> | null {
  const joined = texts.join("");
  for (const t of TYPES) {
    if (!t.shape.test(joined)) continue;
    if (t.words === null || [...words].some((w) => t.words!.has(w))) {
      return { entity: t.entity, joined, key: t.key };
    }
  }
  return null;
}

const plans = new Map<string, Array<[number[], Set<string>]>>();

/** Groups of keys (in order) that share their first word. */
function plan(keys: string[]): Array<[number[], Set<string>]> {
  const id = keys.join("\u0000");
  const have = plans.get(id);
  if (have) return have;
  const byStem = new Map<string, number[]>();
  const words = new Map<string, Set<string>>();
  keys.forEach((k, i) => {
    const ws = keyWords(k);
    if (ws.length < 2) return;
    const stem = ws[0]!;
    if (!byStem.has(stem)) {
      byStem.set(stem, []);
      words.set(stem, new Set());
    }
    byStem.get(stem)!.push(i);
    for (const w of ws) words.get(stem)!.add(w);
  });
  const out: Array<[number[], Set<string>]> = [];
  for (const [stem, idx] of byStem) {
    if (idx.length >= 2 && idx.length <= MAX_PARTS) out.push([idx, words.get(stem)!]);
  }
  if (plans.size > 4096) plans.clear();
  plans.set(id, out);
  return out;
}

/** A joined value to check, with the indexes of its parts. */
export interface SplitGroup {
  entity: string;
  joined: string;
  key: string;
  parts: number[];
}

/**
 * Candidates among the [key, part text] children of one object. `context` is
 * the key of the object itself.
 */
export function dictGroups(items: ReadonlyArray<readonly [string, string]>, context: string): SplitGroup[] {
  if (items.length < 2) return [];
  const outer = context ? keyWords(context) : [];
  const out: SplitGroup[] = [];
  for (const [idx, words] of plan(items.map(([k]) => k))) {
    const all = outer.length > 0 ? new Set([...words, ...outer]) : words;
    const hit = match(idx.map((i) => items[i]![1]), all);
    if (hit) out.push({ ...hit, parts: idx });
  }
  return out;
}

/** A candidate made of all the items of one list, under `context`. */
export function listGroup(texts: readonly string[], context: string): SplitGroup[] {
  if (texts.length < 2 || texts.length > MAX_PARTS || !context) return [];
  const hit = match(texts, new Set(keyWords(context)));
  return hit ? [{ ...hit, parts: texts.map((_, i) => i) }] : [];
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  if (v === null || typeof v !== "object" || Array.isArray(v)) return false;
  const proto = Object.getPrototypeOf(v);
  return proto === Object.prototype || proto === null;
}

/** Candidates in a parsed payload (plain objects and arrays). */
export function findSplit(payload: unknown): SplitCandidate[] {
  const out: SplitCandidate[] = [];
  const stack: Array<[unknown, string, number]> = [[payload, "", 0]];
  while (stack.length > 0) {
    const [node, key, depth] = stack.pop()!;
    if (depth > 100) continue;
    if (Array.isArray(node)) {
      if (node.length >= 2 && node.length <= MAX_PARTS && key) {
        const texts = node.map(partText);
        if (texts.every((t) => t !== null)) {
          for (const g of listGroup(texts as string[], key)) out.push({ ...g, parts: texts as string[] });
          continue;
        }
      }
      for (const v of node) if (Array.isArray(v) || isPlainObject(v)) stack.push([v, key, depth + 1]);
    } else if (isPlainObject(node)) {
      const parts: Array<[string, string]> = [];
      for (const [k, v] of Object.entries(node)) {
        if (Array.isArray(v) || isPlainObject(v)) {
          stack.push([v, k, depth + 1]);
        } else {
          const p = partText(v);
          if (p !== null) parts.push([k, p]);
        }
      }
      for (const g of dictGroups(parts, key)) out.push({ ...g, parts: g.parts.map((i) => parts[i]![1]) });
    }
  }
  return out;
}
