// Pattern recognizers, ported from the Python SDK detector
// (taintward/sdk/detect.py, taintward/sdk/recognizers_extra.py and the
// Presidio recognizers it uses).
//
// The Python side compiles these with the `regex` module, where \w, \b and
// IGNORECASE are Unicode aware. The same is done here with the `u` flag and
// an explicit Unicode word class.

import { Metadata } from "libphonenumber-js/core";
import { findPhoneNumbersInText, type CountryCode, type PhoneNumber } from "libphonenumber-js/max";
import {
  bitcoinOk, cardOk, ibanCheck, ipOk, macOk, nhsOk, ssnInvalid,
} from "./checks.js";
import { findEmails } from "./email.js";

/** Characters Python's `regex` module counts as \w. */
export const W_IN = String.raw`\p{Alphabetic}\p{M}\p{Nd}\p{Pc}‌‍`;
export const W = `[${W_IN}]`;
/** Unicode-aware \b. */
export const B = `(?:(?<=${W})(?!${W})|(?<!${W})(?=${W}))`;

export interface RawHit {
  entityType: string;
  start: number;
  end: number;
  score: number;
}

export interface PatternRecognizer {
  entity: string;
  /** Context words that can raise a low score (substring of a nearby word). */
  context: readonly string[];
  /** Only counts with a context word nearby, whatever the score. */
  needsContext?: boolean;
  /** The score of all its hits, when it is always the same. */
  score?: number;
  find(text: string): RawHit[];
}

interface PatternSpec {
  /**
   * A group named "value" at its end is what is found, without the word that
   * says what it is: a tool that is given the placeholder needs the key, not
   * "api_key=" and the key.
   */
  re: RegExp;
  score: number;
}

function regexRecognizer(
  entity: string,
  patterns: PatternSpec[],
  opts: {
    context?: readonly string[];
    /** true: score 1.0, false: drop. */
    validate?: (m: string) => boolean;
    /** true: drop. */
    invalidate?: (m: string) => boolean;
  } = {},
): PatternRecognizer {
  return {
    entity,
    context: opts.context ?? [],
    find(text) {
      const out: RawHit[] = [];
      for (const p of patterns) {
        p.re.lastIndex = 0;
        for (const m of text.matchAll(p.re)) {
          const start = m.index;
          const cur = m[0];
          if (cur.length === 0) continue;
          let score = p.score;
          if (opts.validate) score = opts.validate(cur) ? 1.0 : 0.0;
          if (opts.invalidate && opts.invalidate(cur)) score = 0.0;
          const end = start + cur.length;
          if (score > 0) out.push({ entityType: entity, start: end - (m.groups?.value ?? cur).length, end, score });
        }
      }
      return out;
    },
  };
}

// Presidio PatternRecognizer default flags: IGNORECASE (plus DOTALL and
// MULTILINE, which these patterns do not depend on).
const I = "giu";

// --- US SSN -----------------------------------------------------------------
// Presidio's "SSN5 (medium)" pattern. Its other SSN patterns score 0.05 and
// can never reach the 0.5 threshold, even with a context word.
const SSN = regexRecognizer(
  "US_SSN",
  [{ re: new RegExp(`${B}([0-9]{3})[- .]([0-9]{2})[- .]([0-9]{4})${B}`, I), score: 0.5 }],
  { context: ["social", "security", "ssn", "ssns", "ssid"], invalidate: ssnInvalid },
);

// --- Email --------------------------------------------------------------------
const EMAIL: PatternRecognizer = { entity: "EMAIL_ADDRESS", context: [], find: findEmails };

// --- Credit card --------------------------------------------------------------
// Issuer prefixes 4 (Visa), 51-55 (Mastercard), 6 (Discover etc.), 3 (Amex,
// Diners, JCB), 1 (UATP). Luhn decides.
// The first rule can start in the number in front of a card ("234-12-1235
// 4111 1111 1111 1111") and does not look again. The second one takes only the
// usual groups, and not with four more digits behind it: that is a table.
const CARD = regexRecognizer(
  "CREDIT_CARD",
  [
    {
      re: new RegExp(
        `${B}(?!1[0-9]{12}(?![0-9]))((4[0-9]{3})|(5[0-5][0-9]{2})|(6[0-9]{3})|(1[0-9]{3})|(3[0-9]{3}))[- ]?([0-9]{3,4})[- ]?([0-9]{3,4})[- ]?([0-9]{3,5})${B}`,
        I,
      ),
      score: 0.3,
    },
    {
      re: new RegExp(
        `(?<![${W_IN}-])(?:(?:4[0-9]{3}|5[1-5][0-9]{2}|6(?:011|5[0-9]{2}|4[4-9][0-9]))([ -])[0-9]{4}\\1[0-9]{4}\\1[0-9]{4}` +
          `(?! [0-9]{4}(?![0-9]))|3[47][0-9]{2}([ -])[0-9]{6}\\2[0-9]{5})(?![${W_IN}-])`,
        I,
      ),
      score: 0.3,
    },
  ],
  {
    context: ["credit", "card", "visa", "mastercard", "cc", "amex", "discover", "jcb", "diners", "maestro", "instapayment"],
    validate: cardOk,
  },
);

// --- IBAN -----------------------------------------------------------------------
// Like Presidio, the longest candidate that passes the check wins: the
// whole match, then without the optional tail groups. A lowercase IBAN with
// valid check digits keeps the base score 0.5.
const IBAN_RE =
  /(?<![A-Z0-9])([A-Z]{2}[0-9]{2}(?:[ -]?[A-Z0-9]{4}){2,6})((?:[ -]?[A-Z0-9]{4})?)((?:[ -]?[A-Z0-9]{1,3})?)(?![A-Z0-9])/dgiu;

const IBAN: PatternRecognizer = {
  entity: "IBAN_CODE",
  context: ["iban", "bank", "transaction"],
  find(text) {
    const out: RawHit[] = [];
    for (const m of text.matchAll(IBAN_RE)) {
      const start = m.index;
      const idx = m.indices!;
      for (let g = 3; g >= 1; g--) {
        const span = idx[g];
        const end = span && span[1] > 0 ? span[1] : start + m[0].length;
        const cur = text.slice(start, end);
        if (!cur) continue;
        const ok = ibanCheck(cur);
        if (ok !== false) {
          out.push({ entityType: "IBAN_CODE", start, end, score: ok ? 1.0 : 0.5 });
          break;
        }
      }
    }
    return out;
  },
};

// --- IP address --------------------------------------------------------------------
// Presidio's patterns: IPv4, IPv6, and IPv4 written inside IPv6. Presidio
// also has one for a lone "::", which scores 0.1 and never counts.
const OCTET = "(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)";
const DOTTED = `(?:${OCTET}\\.){3}${OCTET}`;
const HEX = "[0-9A-F]{1,4}";
const PREFIX6 = "(?:/(?:12[0-8]|1[01][0-9]|[1-9]?[0-9]))?";
const NOT_AFTER = `(?<![${W_IN}:])`;
const IPV6_FORMS = [
  `(?:${HEX}:){7}${HEX}`,
  `(?:${HEX}:){1,7}:`,
  `:(?::${HEX}){1,7}`,
  `(?:${HEX}:){1,6}:${HEX}`,
  `(?:${HEX}:){1,5}(?::${HEX}){1,2}`,
  `(?:${HEX}:){1,4}(?::${HEX}){1,3}`,
  `(?:${HEX}:){1,3}(?::${HEX}){1,4}`,
  `(?:${HEX}:){1,2}(?::${HEX}){1,5}`,
  `${HEX}:(?::${HEX}){1,6}`,
  `:(?::${HEX}){1,6}`,
].join("|");

const IPV4 = regexRecognizer(
  "IP_ADDRESS",
  [{ re: new RegExp(`${B}${DOTTED}(?:/(?:[0-2]?[0-9]|3[0-2]))?${B}`, I), score: 0.6 }],
  { invalidate: (m) => !ipOk(m) },
);
const IPV6 = regexRecognizer(
  "IP_ADDRESS",
  [
    { re: new RegExp(`${NOT_AFTER}::(?:ffff(?::0{1,4})?:)?${DOTTED}${PREFIX6}${B}`, I), score: 0.6 },
    {
      re: new RegExp(
        `${NOT_AFTER}(?:(?:${HEX}:){1,5}:(?:${HEX}:){0,4}|(?:${HEX}:){6})${DOTTED}${PREFIX6}${B}`,
        I,
      ),
      score: 0.6,
    },
    {
      re: new RegExp(`${NOT_AFTER}(?:${IPV6_FORMS})(?:%[0-9A-Z]+)?${PREFIX6}(?![${W_IN}:]|\\.[0-9])`, I),
      score: 0.6,
    },
  ],
  { invalidate: (m) => !ipOk(m) },
);

const IP: PatternRecognizer = {
  entity: "IP_ADDRESS",
  context: ["ip", "ipv4", "ipv6"],
  find(text) {
    return [
      ...(/[0-9]\.[0-9]/.test(text) ? IPV4.find(text) : []),
      ...(/:[0-9A-F]*:/i.test(text) ? IPV6.find(text) : []),
    ];
  },
};

// --- MAC address, UK NHS number, US ITIN, US driver's license, Bitcoin address -----
const MAC = regexRecognizer(
  "MAC_ADDRESS",
  [
    { re: new RegExp(`${B}[0-9A-F]{2}([:-])(?:[0-9A-F]{2}\\1){4}[0-9A-F]{2}${B}`, I), score: 0.6 },
    { re: new RegExp(`${B}[0-9A-F]{4}\\.[0-9A-F]{4}\\.[0-9A-F]{4}${B}`, I), score: 0.6 },
  ],
  { invalidate: (m) => !macOk(m) },
);

// One random ten-digit number in eleven passes the check digit, so an NHS
// number needs one of its context words.
const NHS: PatternRecognizer = {
  ...regexRecognizer(
    "UK_NHS",
    [{ re: new RegExp(`${B}[0-9]{3}[- ]?[0-9]{3}[- ]?[0-9]{4}${B}`, I), score: 0.5 }],
    { context: ["national health service", "nhs", "health services authority", "health authority"], validate: nhsOk },
  ),
  needsContext: true,
};

const ITIN_GROUP = "(?:5[0-9]|6[0-5]|7[0-9]|8[0-8]|9[0-24-9])";
const ITIN = regexRecognizer(
  "US_ITIN",
  [
    { re: new RegExp(`${B}9[0-9]{2}${ITIN_GROUP}[0-9]{4}${B}`, I), score: 0.3 },
    { re: new RegExp(`${B}9[0-9]{2}[- ]${ITIN_GROUP}[- ][0-9]{4}${B}`, I), score: 0.5 },
  ],
  { context: ["individual", "taxpayer", "itin", "tax", "payer", "taxid", "tin"] },
);

// The formats of all states together. They only count with a context word and
// at least five digits, or "v2" in "the public v2 API" would be a license.
const LICENSE_FORMS =
  "[A-Z][0-9]{5,14}|[A-Z][0-9]{18}|[A-Z]{2}[0-9]{5,7}|[A-Z][0-9]{6}R|[A-Z]{2}[0-9]{6}[A-Z]" +
  "|[0-9]{2}[A-Z]{3}[0-9]{5,6}|[0-9]{3}[A-Z]{2}[0-9]{4}|[0-9]{8}[A-Z]{2}|[0-9]{7,9}[A-Z]";
const LICENSE = regexRecognizer(
  "US_DRIVER_LICENSE",
  [{ re: new RegExp(`${B}(?:${LICENSE_FORMS})${B}`, I), score: 0.3 }],
  { context: ["driver", "license", "permit", "lic", "identification", "dls", "cdls", "lic#", "driving"] },
);

const BITCOIN = regexRecognizer(
  "CRYPTO",
  [{ re: /(?:bc1|[13])[a-zA-HJ-NP-Z0-9]{25,59}/giu, score: 0.5 }],
  { context: ["wallet", "btc", "bitcoin", "crypto"], validate: bitcoinOk },
);

// --- Phone ------------------------------------------------------------------------
// libphonenumber (the same metadata as Python's `phonenumbers`), VALID
// leniency, the regions Presidio uses. Score 0.4: a phone number only counts
// with a context word nearby or in the JSON key.
const PHONE_REGIONS: CountryCode[] = ["US", "GB", "DE", "FR", "IL", "IN", "CA", "BR"];
const PHONE_HINT = /(?:[0-9]\D{0,3}){7}/u;

/**
 * The part of libphonenumber's VALID leniency that libphonenumber-js leaves
 * out (Python's `phonenumbers` has it): a number written in national format
 * must carry the national prefix when its country normally writes one. So
 * "536 22 8491" is not a German number, "0536 22 8491" is.
 */
function nationalPrefixPresentIfRequired(num: PhoneNumber, candidate: string): boolean {
  const firstDigit = candidate.search(/[0-9]/);
  if (candidate.slice(0, Math.max(0, firstDigit)).includes("+")) return true; // +49 ...
  const digits = candidate.replace(/[^0-9]/g, "");
  const nsn = num.nationalNumber as string;
  const cc = num.countryCallingCode as string;
  if (digits.endsWith(cc + nsn)) return true; // 49 30 ... or 0049 30 ...
  try {
    const meta = new Metadata((num as unknown as { getMetadata(): never }).getMetadata());
    meta.selectNumberingPlan(cc as never);
    const plan = (meta as unknown as { numberingPlan: NumberingPlan }).numberingPlan;
    const format = plan.formats().find((f) => {
      const lead = f.leadingDigitsPatterns();
      if (lead.length > 0 && nsn.search(new RegExp(lead[lead.length - 1]!)) !== 0) return false;
      return new RegExp(`^(?:${f.pattern()})$`).test(nsn);
    });
    if (!format || !format.nationalPrefixFormattingRule()) return true;
    if (format.nationalPrefixIsOptionalWhenFormattingInNationalFormat()) return true;
    if (!format.usesNationalPrefix()) return true;
    const prefix = plan.nationalPrefixForParsing() || plan.nationalPrefix();
    if (!prefix) return true;
    return new RegExp(`^(?:${prefix})`).test(digits) && digits.length > nsn.length;
  } catch {
    return true;
  }
}

interface PhoneFormat {
  pattern(): string;
  leadingDigitsPatterns(): string[];
  nationalPrefixFormattingRule(): string | undefined;
  nationalPrefixIsOptionalWhenFormattingInNationalFormat(): boolean;
  usesNationalPrefix(): boolean;
}
interface NumberingPlan {
  formats(): PhoneFormat[];
  nationalPrefix(): string | undefined;
  nationalPrefixForParsing(): string | undefined;
}

// ", 321" after a number is an extension for libphonenumber-js, but not for
// Python's phonenumbers: it can be the start of the next value.
const COMMA_EXTENSION = /[ \u00a0\t]*[,;][ \u00a0\t,;:.-]*[0-9]{1,15}#?$/;
const PHONE_SCORE = 0.4;
const PHONE: PatternRecognizer = {
  entity: "PHONE_NUMBER",
  score: PHONE_SCORE,
  context: [
    "phone", "number", "telephone", "cell", "cellphone", "mobile", "call",
    "tel", "contact", "whatsapp", "fax", "sms", "reach", "dial", "landline", "hotline",
  ],
  find(text) {
    if (!PHONE_HINT.test(text)) return [];
    const out: RawHit[] = [];
    for (const region of PHONE_REGIONS) {
      let found;
      try {
        found = findPhoneNumbersInText(text, { defaultCountry: region });
      } catch {
        continue;
      }
      for (const f of found) {
        const written = text.slice(f.startsAt, f.endsAt);
        if (!nationalPrefixPresentIfRequired(f.number, written)) continue;
        const end = f.startsAt + (f.number.ext ? written.replace(COMMA_EXTENSION, "") : written).length;
        out.push({ entityType: "PHONE_NUMBER", start: f.startsAt, end, score: PHONE_SCORE });
      }
    }
    return out;
  },
};

// --- Secrets ------------------------------------------------------------------------
// "scan_AKIA...": "_" is a letter for \b, but no key starts behind a letter.
const NOT_IN_WORD = "(?<![A-Za-z0-9])";
const SECRET_SPECS: Array<[string, string, number]> = [
  // AKIA = long-lived key, ASIA = temporary (STS) key.
  ["AWS_ACCESS_KEY", `${NOT_IN_WORD}(?:AKIA|ASIA)[0-9A-Z]{16}`, 0.95],
  ["GITHUB_TOKEN", `gh[pousr]_[A-Za-z0-9]{36}`, 0.95],
  // Fine-grained personal access token: github_pat_<22>_<59>.
  ["GITHUB_TOKEN", `github_pat_[A-Za-z0-9]{20,}_[A-Za-z0-9]{40,}`, 0.95],
  ["GENERIC_API_KEY", `(api[_\\-]?key|secret|token)["' :=]{1,4}(?<value>[A-Za-z0-9_\\-]{20,})`, 0.5],
  // Stripe-style and Slack-style prefixed keys.
  ["GENERIC_API_KEY", `${NOT_IN_WORD}(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{16,}`, 0.9],
  ["GENERIC_API_KEY", `${NOT_IN_WORD}xox[abprs]-[A-Za-z0-9\\-]{10,}`, 0.9],
  ["GENERIC_API_KEY", `${B}Bearer\\s+(?<value>[A-Za-z0-9._~+/=\\-]{20,})`, 0.6],
  // header.payload.signature, base64url; header and payload are JSON objects.
  ["JWT", `${NOT_IN_WORD}eyJ[A-Za-z0-9_\\-]{8,}\\.eyJ[A-Za-z0-9_\\-]{8,}\\.[A-Za-z0-9_\\-]*`, 0.9],
  // BEGIN line, plus body and END line when present (a truncated key still counts).
  [
    "PRIVATE_KEY",
    `-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----(?:[\\s\\S]*?-----END (?:[A-Z0-9]+ )*PRIVATE KEY-----)?`,
    0.95,
  ],
];

function secretRecognizers(): PatternRecognizer[] {
  const byType = new Map<string, PatternSpec[]>();
  for (const [etype, src, score] of SECRET_SPECS) {
    if (!byType.has(etype)) byType.set(etype, []);
    byType.get(etype)!.push({ re: new RegExp(src, I), score });
  }
  return [...byType].map(([etype, pats]) => regexRecognizer(etype, pats));
}

// A North American number written in a phone format: "(212) 736-5000",
// "212-736-5000", "212.736.5000" (the same separator twice), area code and
// exchange starting with 2-9. The format alone says "phone", so no context
// word is needed. The same patterns as the Python SDK (recognizers_extra.py).
const NANP_PARENS = /(?<![\p{L}\p{N}_+(])\(\s?[2-9][0-9]{2}\s?\)\s?[2-9][0-9]{2}[-. ][0-9]{4}(?![\p{L}\p{N}_-]|[.,][0-9])/gu;
const NANP_SEP = /(?<![\p{L}\p{N}_+./-])(?:\+?1[-. ])?[2-9][0-9]{2}([-.])[2-9][0-9]{2}\1[0-9]{4}(?![\p{L}\p{N}_-]|[.,/][0-9])/gu;

const NANP_PHONE: PatternRecognizer = {
  entity: "PHONE_NUMBER",
  context: [],
  find(text) {
    const out: RawHit[] = [];
    for (const re of [NANP_PARENS, NANP_SEP]) {
      for (const m of text.matchAll(re)) {
        out.push({ entityType: "PHONE_NUMBER", start: m.index!, end: m.index! + m[0].length, score: 0.6 });
      }
    }
    return out;
  },
};

export const PATTERN_RECOGNIZERS: readonly PatternRecognizer[] = [
  CARD, SSN, EMAIL, IBAN, IP, MAC, NHS, ITIN, LICENSE, BITCOIN, PHONE, NANP_PHONE, ...secretRecognizers(),
];

export const SECRET_TYPES: ReadonlySet<string> = new Set([
  "AWS_ACCESS_KEY", "GITHUB_TOKEN", "GENERIC_API_KEY", "JWT", "PRIVATE_KEY",
]);

/** Secret types that are more exact than the generic "api_key=..." rule. */
export const EXACT_SECRET_TYPES: ReadonlySet<string> = new Set([
  "AWS_ACCESS_KEY", "GITHUB_TOKEN", "JWT", "PRIVATE_KEY",
]);
