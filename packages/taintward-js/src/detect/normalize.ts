// The text as a reader sees it, for the detection rules: a port of
// _normalize_for_detection in taintward/sdk/detect.py.
//
// NFKC folds fullwidth digits and the like into plain ASCII. Digits of other
// scripts become ASCII ones, a word processor's dash next to a digit a
// hyphen. Invisible characters and terminal codes are left out, and there is a
// space between a value and the letters of a script that has none. So none of
// these lets a value slip past the rules. Offsets found in the normalized text
// are mapped back to the original text.

// Characters that no program shows (Unicode's default ignorable ones): zero
// width spaces, soft hyphens, the direction marks around a copied phone number.
const INVISIBLE =
  /[\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200b-\u200f\u202a-\u202e\u2060-\u206f\u3164\ufe00-\ufe0f\ufeff\uffa0\ufff0-\ufff8\u{1bca0}-\u{1bca3}\u{1d173}-\u{1d17a}\u{e0000}-\u{e0fff}]/u;

// The dashes of a word processor. Next to a digit they stand for a hyphen.
const DASHES = new Set("\u02d7\u2010\u2011\u2012\u2013\u2014\u2015\u2043\u2212\ufe58\ufe63");

// Letters of scripts that are written without spaces between words: Thai and
// its neighbours, Chinese, Japanese, and Korean, which puts word endings
// directly behind a value. For a regex they are word characters, so a number
// next to one had no word boundary.
const UNSPACED =
  /^[\u0e00-\u109f\u1100-\u11ff\u1780-\u17ff\u2e80-\u9fff\ua960-\ua97f\uac00-\ud7ff\uf900-\ufaff\u{20000}-\u{3ffff}]/u;

// A terminal code: a colour, a cursor move, a character set. Its last letter
// is right before the text it is for ("\x1b[32m234-12-1234").
// eslint-disable-next-line no-control-regex
const TERMINAL = /\x1b(?:\[([0-?]*)[ -/]*[@-~]|[ -/]+[0-~])/y;

// eslint-disable-next-line no-control-regex
const PLAIN = /^[\x00-\x1a\x1c-\x7f]*$/;
const DIGIT = /^\p{Nd}$/u;

export interface Normalized {
  /** The text the recognizers run on. */
  text: string;
  /**
   * For each UTF-16 unit of `text`: the start and end (exclusive) of the
   * original character it came from. Null when the text was plain ASCII
   * (offsets are the same).
   */
  starts: number[] | null;
  ends: number[] | null;
}

const digits = new Map<string, string>();

/** The value of a digit of any script: ten in a row, from 0 to 9. */
function digitOf(ch: string): string {
  let d = digits.get(ch);
  if (d === undefined) {
    const code = ch.codePointAt(0)!;
    let zero = code;
    while (DIGIT.test(String.fromCodePoint(zero - 1))) zero--;
    digits.set(ch, (d = String((code - zero) % 10)));
  }
  return d;
}

export function normalizeForDetection(text: string): Normalized {
  if (PLAIN.test(text)) return { text, starts: null, ends: null };
  const out: string[] = [];
  const starts: number[] = [];
  const ends: number[] = [];
  let last = ""; // the last character of `out`
  const add = (s: string, start: number, end: number) => {
    if (!s) return;
    out.push(s);
    last = s[s.length - 1]!;
    for (let k = 0; k < s.length; k++) {
      starts.push(start);
      ends.push(end);
    }
  };
  let letter = false; // the last character is a letter of a script without spaces
  for (let i = 0; i < text.length; ) {
    const code = text.codePointAt(i)!;
    if (code < 128) {
      const ch = text[i]!;
      if (letter) {
        letter = false;
        if (/[A-Za-z0-9+(_]/.test(ch)) add(" ", i - 1, i);
      }
      if (code !== 27) {
        add(ch, i, ++i);
        continue;
      }
      TERMINAL.lastIndex = i;
      const m = TERMINAL.exec(text);
      const end = i + (m?.[0].length ?? 1);
      const number = m?.[1] ?? "";
      if (!m || /[0-9]{4}/.test(number)) {
        // Not a code, or a number that no code has: it is read.
        add(" ", i, i + 1);
        for (let k = 0; k < number.length; k++) add(number[k]!, i + 2 + k, i + 3 + k);
        add(" ", end - 1, end);
      }
      i = end;
      continue;
    }
    let ch = String.fromCodePoint(code);
    const at = i;
    i += ch.length;
    if (INVISIBLE.test(ch)) {
      // Tag characters are an invisible copy of ASCII: read as what they copy.
      if (code < 0xe0020 || code > 0xe007e) continue;
      ch = String.fromCharCode(code - 0xe0000);
    } else if (code >= 0xd800 && code <= 0xdfff) {
      ch = "\ufffd"; // half an emoji
    } else if (DASHES.has(ch)) {
      const next = text.codePointAt(i);
      if (/[0-9]/.test(last) || (next !== undefined && DIGIT.test(String.fromCodePoint(next)))) ch = "-";
    } else if (DIGIT.test(ch)) {
      ch = digitOf(ch);
    }
    // Each character is folded on its own, so a character that NFKC expands
    // (the ligature U+FB01 "fi") still maps back to itself.
    const folded = ch.normalize("NFKC");
    const was: boolean = letter;
    letter = UNSPACED.test(folded);
    if (was !== letter && last && folded) {
      // "(" and "+" start a phone number, ")" can end a value
      if (letter ? /[A-Za-z0-9)]/.test(last) : /^[A-Za-z0-9+(_]/.test(folded)) add(" ", at - 1, at);
    }
    add(folded, at, i);
  }
  return { text: out.join(""), starts, ends };
}
