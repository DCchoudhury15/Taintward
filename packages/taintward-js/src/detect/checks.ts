// Checksums and validity rules used by the recognizers.

import { createHash } from "node:crypto";
import { isValidPhoneNumber } from "libphonenumber-js/max";
import { parse as parseDomain } from "tldts";
import { IBAN_COUNTRY_FORMATS } from "./iban-formats.js";

/** Luhn checksum over a string of ASCII digits. */
export function luhnOk(digits: string): boolean {
  let total = 0;
  for (let i = 0; i < digits.length; i++) {
    let n = digits.charCodeAt(digits.length - 1 - i) - 48;
    if (n < 0 || n > 9) return false;
    if (i % 2 === 1) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    total += n;
  }
  return total % 10 === 0;
}

/** SSA rules for area / group / serial (used by the context recognizers). */
export function validSsnParts(area: string, group: string, serial: string): boolean {
  return !(area === "000" || area === "666" || area[0] === "9" || group === "00" || serial === "0000");
}

/**
 * The checks the Python detector applies to a dashed SSN match
 * ("234-12-1234"). Returns true when the match must be dropped.
 */
export function ssnInvalid(match: string): boolean {
  const delims = new Set<string>();
  for (const c of match) if (c === "." || c === "-" || c === " ") delims.add(c);
  if (delims.size > 1) return true; // mixed delimiters
  const d = match.replace(/[^0-9]/g, "");
  if (d.length === 0) return true;
  if ([...d].every((c) => c === d[0])) return true; // all the same digit
  if (d.slice(3, 5) === "00" || d.slice(5) === "0000") return true;
  if (d.slice(0, 3) === "000" || d.slice(0, 3) === "666") return true;
  if (d === "123456789" || d === "987654320" || d === "078051120") return true; // published samples
  return false;
}

/** Card number check: Luhn over the digits (spaces and dashes removed). */
export function cardOk(match: string): boolean {
  return luhnOk(match.replace(/[- ]/g, ""));
}

function mod97(numeric: string): number {
  let r = 0;
  for (let i = 0; i < numeric.length; i += 7) {
    r = Number(String(r) + numeric.slice(i, i + 7)) % 97;
  }
  return r;
}

const COUNTRY_RE: Record<string, RegExp> = Object.fromEntries(
  Object.entries(IBAN_COUNTRY_FORMATS).map(([k, v]) => [k, new RegExp("^" + v)]),
);

/**
 * IBAN check: mod-97 check digits and the country's format. Returns true
 * (valid), false (invalid) or null (valid only once uppercased).
 */
export function ibanCheck(match: string): boolean | null {
  const v = match.replace(/[- ]/g, "");
  if (v.length < 5) return false;
  const t = (v.slice(0, 2) + "00" + v.slice(4)).toUpperCase();
  const rearranged = t.slice(4) + t.slice(0, 4);
  let numeric = "";
  for (const c of rearranged) {
    const code = c.charCodeAt(0);
    if (code >= 48 && code <= 57) numeric += c;
    else if (code >= 65 && code <= 90) numeric += String(code - 55);
    else return false;
  }
  const check = String(98 - mod97(numeric)).padStart(2, "0");
  if (check !== v.slice(2, 4)) return false;
  if (ibanFormatOk(v)) return true;
  if (ibanFormatOk(v.toUpperCase())) return null;
  return false;
}

function ibanFormatOk(v: string): boolean {
  const re = COUNTRY_RE[v.slice(0, 2)];
  return re !== undefined && re.test(v);
}

/**
 * Email domain check: the part after the last "@" must end in a known
 * public suffix (ICANN section of the Public Suffix List) and have a
 * registrable domain in front of it.
 */
export function emailDomainOk(match: string): boolean {
  const host = match.slice(match.lastIndexOf("@") + 1);
  const r = parseDomain(host);
  return Boolean(r.domain) && r.isIcann === true && !r.isIp;
}

/** A US-style phone check used for digits written one by one. */
export function phoneOk(candidate: string): boolean {
  try {
    return isValidPhoneNumber(candidate, "US");
  } catch {
    return false;
  }
}

/** Four numbers from 0 to 255, written without leading zeros. */
function ipv4Ok(addr: string): boolean {
  const parts = addr.split(".");
  return parts.length === 4 && parts.every((p) => /^(?:0|[1-9][0-9]{0,2})$/.test(p) && Number(p) <= 255);
}

/** Eight groups, or fewer with one "::". An IPv4 address may stand for the last two. */
function ipv6Ok(addr: string): boolean {
  const halves = addr.split("::");
  if (halves.length > 2) return false;
  let groups = 0;
  for (const [i, half] of halves.entries()) {
    const parts = half === "" ? [] : half.split(":");
    for (const [j, p] of parts.entries()) {
      if (/^[0-9a-f]{1,4}$/i.test(p)) groups += 1;
      else if (i === halves.length - 1 && j === parts.length - 1 && ipv4Ok(p)) groups += 2;
      else return false;
    }
  }
  return halves.length === 2 ? groups <= 7 : groups === 8;
}

/**
 * An IPv4 or IPv6 address, with an optional zone ("%eth0") and prefix
 * ("/24"). Accepts what Python's `ipaddress.ip_interface` accepts.
 */
export function ipOk(match: string): boolean {
  const [addr = "", prefix = "0"] = match.split("/");
  if (!addr.includes(":")) return ipv4Ok(addr) && Number(prefix) <= 32;
  return ipv6Ok(addr.replace(/%.*$/, "")) && Number(prefix) <= 128;
}

/** A MAC address, but not the two reserved ones (all zeros, broadcast). */
export function macOk(match: string): boolean {
  const hex = match.replace(/[:.-]/g, "");
  return !/^(?:0{12}|f{12})$/i.test(hex);
}

/** The check digit of a UK NHS number (mod 11 over ten digits). */
export function nhsOk(match: string): boolean {
  const d = match.replace(/[^0-9]/g, "");
  let sum = 0;
  for (let i = 0; i < d.length; i++) sum += Number(d[i]) * (10 - i);
  return sum % 11 === 0;
}

const BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const BECH32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const BECH32_GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];

/** Base58 text whose last 4 bytes are the double sha256 of the rest. */
function base58Ok(addr: string): boolean {
  let n = 0n;
  for (const c of addr) {
    const digit = BASE58.indexOf(c);
    if (digit < 0) return false;
    n = n * 58n + BigInt(digit);
  }
  const zeros = addr.length - addr.replace(/^1+/, "").length; // each leading "1" is a zero byte
  const hex = n === 0n ? "" : n.toString(16);
  const bytes = Buffer.concat([Buffer.alloc(zeros), Buffer.from(hex.length % 2 ? `0${hex}` : hex, "hex")]);
  const sha256 = (b: Uint8Array) => createHash("sha256").update(b).digest();
  return bytes.subarray(-4).equals(sha256(sha256(bytes.subarray(0, -4))).subarray(0, 4));
}

/** The checksum of a bech32 or bech32m address ("bc1..."). */
function bech32Ok(addr: string): boolean {
  const low = addr.toLowerCase();
  if (low !== addr && addr.toUpperCase() !== addr) return false;
  const pos = low.lastIndexOf("1");
  if (pos < 1 || pos + 7 > low.length || low.length > 90) return false;
  const hrp = [...low.slice(0, pos)].map((c) => c.charCodeAt(0));
  const data = [...low.slice(pos + 1)].map((c) => BECH32.indexOf(c));
  if (data.includes(-1)) return false;
  let chk = 1;
  for (const v of [...hrp.map((c) => c >> 5), 0, ...hrp.map((c) => c & 31), ...data]) {
    const top = chk >>> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ v;
    for (let i = 0; i < 5; i++) if ((top >> i) & 1) chk ^= BECH32_GEN[i]!;
  }
  return chk === 1 || chk === 0x2bc830a3;
}

/** A Bitcoin address with a valid checksum. */
export function bitcoinOk(match: string): boolean {
  if (match.startsWith("1") || match.startsWith("3")) return base58Ok(match);
  return match.startsWith("bc1") && bech32Ok(match);
}
