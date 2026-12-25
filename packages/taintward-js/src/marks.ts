// What goes with a part of an answer, so that any process can go on with the
// conversation.
//
// An application often gets each request of a conversation in another process,
// or on another server. It keeps the messages, with the real values in them.
// But the model wrote placeholders, and that is what the provider signed,
// encrypted or stored. So the AI SDK middleware puts a mark on the part. The
// AI SDK keeps it with the message, next to the details of the provider:
//
// * a hash of what the model wrote: was the part changed since then?
// * the places in it where a placeholder stood,
// * a hash of the placeholders in the messages before the answer. If they have
//   other ones now, older messages are gone, and a name could mean another
//   value than in what the provider has stored or encrypted,
// * the highest numbers of the placeholders so far, so that no other value gets
//   one that the model knows already,
// * for Claude, where the line about placeholders is (Told in history.ts).
//
// There is no private value in a mark, and no hash of one. It is not signed:
// whoever can change the messages of an application can change the marks, too.

import { createHash } from "node:crypto";
import { canonical } from "./history.js";
import type { Place, PlaceholderMap } from "./placeholders.js";
import { isObject } from "./structure.js";

type Json = Record<string, unknown>;

/** The key of a mark in the provider details of a part. */
export const MARK = "taintward";

/** The line about placeholders in a request. */
export interface Line {
  names: readonly string[];
  /** So many messages before the answer. null: in the system prompt. */
  back: number | null;
}

/** Placeholders with their values. */
export type Pairs = ReadonlyArray<readonly [name: string, value: string]>;

/** Where values stand in a part: the path of each text, and the places in it. */
export type Places = Record<string, readonly Place[]>;

/** What a mark says about the part that it is on. */
export interface Mark {
  /** The part as the model wrote it. */
  wrote: Json;
  /** The placeholders in it. */
  names: Pairs;
  /** seenNames of the messages before the answer. */
  after: unknown;
  /** The highest number of each kind that the model knew. */
  known: Record<string, number>;
  line: Line | undefined;
  /** The part is a summary, which stands in place of earlier messages. */
  summary: boolean;
}

const NAME = /^<[A-Z][A-Z0-9_]*_[1-9]\d{0,5}>$/;
const LABEL = /^[A-Z][A-Z0-9_]*$/;

const hash = (text: string) => createHash("sha256").update(text).digest("base64url").slice(0, 22);
/** Every field counts, also in a signed part, which canonical leaves out of a list. */
const hashOf = (to: string, part: Json) => hash(`${to}\u0000${canonical(part, true)}`);
/**
 * A hash of all placeholders so far, in order. `before`: the one of the
 * messages before, "" for none. Two messages give the same as one with the
 * text of both, which some applications make of them.
 */
export const seenNames = (before: string, names: readonly string[]) => names.reduce((seen, name) => hash(seen + name), before);

/**
 * The mark for a part of an answer of the provider `to`. `wrote`: as the model
 * wrote it, `gave`: as the application gets it. `after`: seenNames of the
 * messages before the answer. undefined: `wrote` can not be made again.
 */
export function writeMark(
  to: string, wrote: Json, gave: Json, map: PlaceholderMap | undefined, after: string, line: Line | undefined,
): Json | undefined {
  const names = placesIn(wrote, gave, map);
  const known = map?.numbers() ?? {};
  if (!names) return undefined;
  return {
    wrote: hashOf(to, wrote),
    ...(Object.keys(names).length && { names }),
    ...(after && { after }),
    ...(Object.keys(known).length && { known }),
    ...(line && { line }),
  };
}

/** Where the values stand in `gave`. undefined: it is not `wrote` with values in it. */
export function placesIn(wrote: Json, gave: Json, map: PlaceholderMap | undefined): Places | undefined {
  const places: Record<string, Place[]> = {};
  try {
    return trace(wrote, gave, map, "", places) ? places : undefined;
  } catch (e) {
    if (e instanceof RangeError) return undefined; // nested too deep
    throw e;
  }
}

/** The part as the model wrote it, and the placeholders in it. undefined: these are not its places. */
export function takeBack(gave: Json, places: Places): { wrote: Json; names: Pairs } | undefined {
  const names: Array<[string, string]> = [];
  try {
    return { wrote: undo(gave, places, "", names) as Json, names };
  } catch {
    return undefined;
  }
}

/** Adds the places of placeholders in `gave` to `out`. false: it is not `wrote` with values in it. */
function trace(wrote: unknown, gave: unknown, map: PlaceholderMap | undefined, path: string, out: Record<string, Place[]>): boolean {
  if (typeof wrote === "string" && typeof gave === "string" && map) {
    const places = map.places(wrote, gave);
    if (places?.length) out[path] = places;
    return places !== undefined;
  }
  if (wrote === null || gave === null || typeof wrote !== "object" || typeof gave !== "object") return wrote === gave;
  const fields = Object.entries(wrote);
  const keys = Object.keys(gave);
  return (
    fields.length === keys.length &&
    fields.every(([k, v], i) => {
      const key = keys[i]!;
      return (key === k || trace(k, key, map, keyPath(path, i), out)) && trace(v, (gave as Json)[key], map, `${path}/${k}`, out);
    })
  );
}

/** The path of a key itself. It is not the key: that can be a private value. */
const keyPath = (path: string, i: number): string => `${path}/${i}:`;

/** What the mark says about a part of the provider `to`. undefined: nothing, because the part was changed. */
export function readMark(to: string, part: Json, mark: unknown, summary = false): Mark | undefined {
  if (!isObject(mark) || typeof mark.wrote !== "string") return undefined;
  const back = takeBack(part, isObject(mark.names) ? (mark.names as Places) : {});
  try {
    if (!back || hashOf(to, back.wrote) !== mark.wrote) return undefined;
  } catch {
    return undefined; // nested too deep
  }
  return { ...back, after: mark.after ?? "", known: numbersIn(mark.known), line: lineIn(mark.line), summary };
}

/** The part with the placeholders back in their places. Adds them to `names`, with their values. */
function undo(gave: unknown, places: Places, path: string, names: Array<[string, string]>): unknown {
  if (Array.isArray(gave)) return gave.map((v, i) => undo(v, places, `${path}/${i}`, names));
  if (isObject(gave)) {
    return Object.fromEntries(
      Object.entries(gave).map(([k, v], i) => {
        const key = undo(k, places, keyPath(path, i), names) as string;
        return [key, undo(v, places, `${path}/${key}`, names)];
      }),
    );
  }
  if (typeof gave !== "string" || !Object.hasOwn(places, path)) return gave;
  let out = "";
  let at = 0;
  for (const [start, end, wrote] of places[path]!) {
    if (!(start >= at && end > start && end <= gave.length)) throw new Error("no such place");
    const value = gave.slice(start, end);
    out += gave.slice(at, start) + wrote;
    at = end;
    // With a backslash, it can be a value that was escaped for JSON.
    if (NAME.test(wrote) && !value.includes("\\")) names.push([wrote, value]);
  }
  return out + gave.slice(at);
}

const numbersIn = (known: unknown): Record<string, number> =>
  Object.fromEntries(
    Object.entries(isObject(known) ? known : {}).filter(
      (entry): entry is [string, number] => LABEL.test(entry[0]) && Number.isInteger(entry[1]) && Number(entry[1]) > 0 && Number(entry[1]) < 1_000_000,
    ),
  );

function lineIn(line: unknown): Line | undefined {
  if (!isObject(line) || !Array.isArray(line.names)) return undefined;
  const names = line.names.filter((name) => typeof name === "string" && NAME.test(name)) as string[];
  const { back } = line;
  return names.length && (back === null || Number.isInteger(back)) ? { names, back: back as number | null } : undefined;
}
