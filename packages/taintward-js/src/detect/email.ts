// Email addresses, alone or inside something else: a port of
// taintward/sdk/_email.py.
//
// The standard allows every character in an address, "/", "=", "?" and "|"
// too, but in "/users/alice@example.com" or "user=alice@example.com" the path
// or the key is not a part of it. So this looks at each "@": the domain behind
// it has to end in a real top level domain, and the address starts after the
// last character that separates it from what is before it.

import { emailDomainOk } from "./checks.js";
import type { RawHit } from "./patterns.js";

const W = "[\\p{L}\\p{M}\\p{N}\\p{Pc}]";
const DOMAIN = new RegExp(`${W}+(?:-+${W}+)*(?:\\.${W}+(?:-+${W}+)*)+`, "yu");
const ALNUM = /[\p{L}\p{N}]/u;
const LOCAL = new Set(".!#$%&'*+-/=?^_`{|}~");
// No address has one of these before the "@", but for the standard. In a URL,
// a path or a table they are what the address is next to.
const BEFORE = "/?&|#{}!*^`$";
// The longest part before the "@" that is looked at. 64 is the limit for a
// mailbox; a mailing list writes a longer one (see startOf).
const LOCAL_MAX = 256;
// A domain longer than this does not exist.
const DOMAIN_MAX = 253;
// "email%3Dalice@example.com": the end of an encoded "=". Codes for characters
// that an address can have are not one ("alice%2Btag").
const ENCODED = /%(?!2[bBdDeE]|5[fF])[0-9a-fA-F]{2}(?=[\p{L}\p{M}\p{N}\p{Pc}'])/gu;
const FORWARDED = /^srs[01][=+-]/i;

/**
 * Where the domain that starts at `start` ends: at `end`, or earlier when it
 * is part of a name ("example.com.pdf", "example.com_old"). 0 when it has no
 * real top level domain.
 */
function endOf(text: string, start: number, end: number): number {
  if (emailDomainOk(text.slice(start, end))) return end;
  for (let n = 0; n < 8; n++) {
    const host = text.slice(start, end);
    end = start + Math.max(host.lastIndexOf("."), host.lastIndexOf("_"), host.lastIndexOf("-"));
    if (!text.slice(start, Math.max(start, end)).includes(".")) return 0;
    if (ALNUM.test(text[end - 1]!) && emailDomainOk(text.slice(start, end))) return end;
  }
  return 0;
}

/** Where the address with its "@" at `at` starts; `at` when there is nothing in front of it. */
function startOf(text: string, at: number): number {
  let a = at;
  const low = Math.max(0, at - LOCAL_MAX);
  while (a > low && (ALNUM.test(text[a - 1]!) || LOCAL.has(text[a - 1]!)) && !BEFORE.includes(text[a - 1]!)) a--;
  let local = text.slice(a, at);
  if (!FORWARDED.test(local)) {
    // "user=alice@", but not "bounce+alice=example.com@": a mailing list
    // writes the address of the reader into its own.
    const eq = local.lastIndexOf("=");
    if (eq >= 0 && eq < local.length - 1) {
      const last = local.slice(eq + 1);
      if (!(last.includes(".") && emailDomainOk(last))) a += eq + 1;
    }
    local = text.slice(a, at);
    let end = 0;
    for (const m of local.matchAll(ENCODED)) end = m.index + m[0].length;
    a += end;
  }
  while (a < at && "'.-+~%=".includes(text[a]!)) a++;
  return a;
}

/** The addresses in `text`. */
export function findEmails(text: string): RawHit[] {
  const out: RawHit[] = [];
  for (let at = text.indexOf("@"); at >= 0; at = text.indexOf("@", at + 1)) {
    DOMAIN.lastIndex = 0;
    const m = DOMAIN.exec(text.slice(at + 1, at + 1 + DOMAIN_MAX));
    if (!m) continue;
    let start = startOf(text, at);
    const end = start < at ? endOf(text, at + 1, at + 1 + m[0].length) : 0;
    if (!end) continue;
    let n = 0; // _alice@example.com_ in Markdown
    while (start + n < at - 1 && text[start + n] === "_" && text[end + n] === "_") n++;
    start += n;
    out.push({ entityType: "EMAIL_ADDRESS", start, end, score: 1.0 });
  }
  return out;
}
