// Values in text that is not clean: terminal colours, invisible characters,
// digits of other scripts, scripts without spaces, addresses in URLs, escapes
// of JSON, Markdown, a shell, a URL or HTML. The same cases as
// tests/test_escaped_values.py of the Python SDK, but for names in running
// text, which need its name model.

import { describe, expect, it } from "vitest";
import { detectText } from "../src/detect/index.js";
import { PlaceholderMap } from "../src/placeholders.js";
import { redactPayload, redactString } from "../src/redact.js";
import { Tokenizer } from "../src/tokens.js";

const SSN = "234-12-1234";
const VALUES: Record<string, string> = {
  ssn: SSN, phone: "(415) 555-0132", "phone 2": "+1 415-555-0132",
  card: "4111 1111 1111 1111", iban: "DE89 3704 0044 0532 0130 00", ip: "203.0.113.77",
  aws: "AKIA" + "IOSFODNN7EXAMPLE", email: "alice.lee@example.com",
};
const TOKENS: Record<string, string> = {
  stripe: "sk_" + "live_" + "4eC39HqLyjWDarjtT1zdp7dc", slack: "xox" + "b-1234567890-abcdefghij",
  jwt: "eyJ" + "hbGciOiJIUzI1NiJ9.eyJ" + "zdWIiOiIxMjM0NSJ9.c2lnbmF0dXJlLXZhbHVl",
};

/** The parts of `value` that can still be read in `out`. */
const visible = (value: string, out: string) =>
  value.split(/[ ()-]+/).filter((w) => w.length > 2 && out.includes(w));

/** Each value, written with `write` in a text of its own, is redacted. */
function check(write: (v: string) => string, values = VALUES) {
  const shown = Object.entries(values).flatMap(([name, v]) => {
    const text = write(v);
    const out = redactString(text, "external");
    return out === text || visible(v, out).length > 0 ? [[name, out]] : [];
  });
  expect(shown).toEqual([]);
}

/** What the model sees, and the real values behind the placeholders in it. */
function llm(text: string, map = new PlaceholderMap()): [string, string[]] {
  const out = redactString(text, "llm", { placeholders: map });
  return [out, (out.match(/<[A-Z_]+_\d+>/g) ?? []).map((p) => map.restoreText(p))];
}

const E = "\x1b";

describe("characters that hide a value", () => {
  it.each<[string, (v: string) => string]>([
    ["ls", (v) => `value ${E}[32m${v}${E}[0m here`],
    ["grep", (v) => `value ${E}[01;31m${E}[K${v}${E}[m${E}[K here`],
    ["tput", (v) => `value ${E}[38;5;196m${v}${E}(B${E}[m here`],
    ["a part", (v) => `value ${v.slice(0, 6)}${E}[1m${v.slice(6)}${E}[0m here`],
  ])("terminal colours: %s", (_, write) => check(write));

  it("colour codes do not hide what is in them", () => {
    for (const text of [
      `${E}[4111111111111111m`, `${E}]8;;https://x.example/?s=${SSN}${E}\\link${E}]8;;${E}\\`, `${E}${SSN}`,
    ]) {
      expect(visible(SSN + " 4111111111111111", redactString(text, "external"))).toEqual([]);
    }
  });

  it.each(["\u00ad", "\u200e", "\u2066", "\ufe0f", "\u034f"])("invisible characters (%#)", (mark) => {
    check((v) => `value ${mark}${v.slice(0, 5)}${mark}${v.slice(5)}${mark} here`);
  });

  it.each([..."\u2010\u2011\u2012\u2013\u2014\u2212"])("dashes of a word processor: %s", (dash) => {
    const values = { ssn: SSN, phone: "415-555-0132", card: "4111-1111-1111-1111", "phone 2": "+1 415-555-0132" };
    check((v) => `value SSN ${v.replaceAll("-", dash)} here`, values);
  });

  it.each([0x660, 0x6f0, 0x966, 0x9e6, 0xff10, 0x1d7d8])("digits of other scripts: %i", (zero) => {
    const { ssn, phone, card, ip } = VALUES as Record<"ssn" | "phone" | "card" | "ip", string>;
    check((v) => `value ${v.replace(/\d/g, (d) => String.fromCodePoint(zero + Number(d)))} here`, { ssn, phone, card, ip });
  });

  it.each(["\u8bf7\u8054\u7cfb{}\u8c22\u8c22", "\u756a\u53f7\u306f{}\u3067\u3059\u3002",
    "\uc5f0\ub77d\ucc98\ub294{}\uc73c\ub85c", "\u0e15\u0e34\u0e14\u0e15\u0e48\u0e2d{}\u0e04\u0e23\u0e31\u0e1a",
  ])("a script without spaces: %s", (text) => {
    for (const value of Object.values(VALUES)) {
      const full = text.replace("{}", value);
      expect(detectText(full).map((d) => full.slice(d.start, d.end))).toEqual([value]);
    }
    const wide = text.replace("{}", "4111111111111111".replace(/\d/g, (d) => String.fromCharCode(0xff10 + Number(d))));
    expect(detectText(wide).map((d) => d.entityType)).toEqual(["CREDIT_CARD"]);
  });

  it.each(["scan_{}.csv", "{}_final.csv", "_{}_", "a_{}_b", "__{}__"])("an underscore next to it: %s", (text) => {
    for (const [name, value] of Object.entries({ ...VALUES, ...TOKENS })) {
      if (/^(?:jwt|slack)$/.test(name) && /(?:_|_b|_final\.csv)$/.test(text)) continue; // "_" can be a part of these
      let out = redactString(text.replace("{}", value), "external");
      const before = text.slice(0, text.indexOf("{"));
      if (name === "email") out = out.replace("[PII]", `${before}[PII]`); // "scan_alice.lee" can be a mailbox
      expect([name, visible(value, out), out.startsWith(before)]).toEqual([name, [], true]);
    }
  });

  it("text in tag characters", () => {
    const hidden = [...`ssn ${SSN}`].map((c) => String.fromCodePoint(0xe0000 + c.charCodeAt(0)));
    const out = redactString(`all fine${hidden.join("")}`, "external");
    expect(out).not.toContain(hidden.slice(4).join(""));
    expect(out).toContain("[PII]");
  });

  it("half an emoji", () => {
    for (const half of ["\ud83d", "\ude00"]) {
      const map = new PlaceholderMap();
      const text = `SSN ${SSN} ${half}, password: hunter2${half}pass1`;
      const [out] = llm(text, map);
      expect([SSN, "hunter2", "pass1"].filter((w) => out.includes(w))).toEqual([]);
      expect(map.restoreText(out)).toBe(text);
    }
  });
});

const A = "alice.lee@example.com";
const B = "bob@example.org";
const emails = (text: string) =>
  detectText(text).filter((d) => d.entityType === "EMAIL_ADDRESS").map((d) => text.slice(d.start, d.end));

describe("an email address inside something else", () => {
  it.each<[string, string[]]>([
    [`GET /api/users/${A}/profile HTTP/1.1`, [A]],
    [`https://shop.example/users/${A}`, [A]],
    [`https://shop.example/?email=${A}&x=1`, [A]],
    [`https://shop.example/#/u/${A}?tab=1`, [A]],
    [`s3://bucket/${A}/x.json`, [A]],
    [`export/${A}.pdf`, [A]],
    [`${A}-old, ${B}_backup.zip`, [A, B]],
    [`user=${A};role=x`, [A]],
    [`--to=${A}`, [A]],
    [`a|${A}|b`, [A]],
    [`**${A}**`, [A]],
    [`_${A}_`, [A]],
    [`name#${A}`, [A]],
    [`${A}/${B}`, [A, B]],
    [`to:${A},${B};`, [A, B]],
    [`mailto:${A}?subject=x`, [A]],
    [`'${A}'`, [A]],
    [`<${A}>`, [A]],
    [`{${A}}`, [A]],
    [`email%3D${A}%26x`, [A]],
    ["alice.lee+tag@example.co.uk/x", ["alice.lee+tag@example.co.uk"]],
    ["o'brien@example.com", ["o'brien@example.com"]],
    ["x@mail.example.com.", ["x@mail.example.com"]],
    ["git@github.com:acme/repo.git", ["git@github.com"]],
    // a mailing list writes the address of the reader into its own
    ["bounce+alice=example.com@lists.example.org", ["bounce+alice=example.com@lists.example.org"]],
    ["SRS0=ab1c=xy=example.com=alice@relay.example.org", ["SRS0=ab1c=xy=example.com=alice@relay.example.org"]],
  ])("%s", (text, found) => expect(emails(text)).toEqual(found));

  it.each([
    "npm i @scope/pkg@1.2.3", "pkg@1.2.3", "actions/checkout@v4.1.1", "foo@bar.baz", "x/y@z/w", "icon@2x.png",
    "root@localhost", "node_modules/@example.com/x", "@app.route('/')", "a @ b.com", "x@.com", "x@example",
    "x@@example.com",
  ])("none in %s", (text) => expect(emails(text)).toEqual([]));

  it("a long run without one is fast", () => {
    for (const text of ["a.".repeat(20_000) + "@", "a@".repeat(20_000), "a=".repeat(20_000) + "@example.com",
      "x@" + "a.".repeat(20_000), "x@" + "a-".repeat(20_000)]) {
      const start = performance.now();
      detectText(text);
      expect(performance.now() - start, text.slice(0, 10)).toBeLessThan(3000);
    }
  });
});

const inJson = (v: string) => JSON.stringify(v).slice(1, -1);
const ascii = (s: string) => s.replace(/[^\x00-\x7f]/g, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`); // eslint-disable-line no-control-regex
const js = (v: string) => ascii(inJson(v));
const body = (v: string) => js(`Hello,\n${v}\nThank you`);

const WRITTEN: Record<string, (v: string) => string> = {
  "a log line": (v) => `INFO sent body="${body(v)}" ok`,
  "after a tab": (v) => `INFO row="id\\t${js(v)}\\tx"`,
  "a code block": (v) => `Here it is:\n\`\`\`json\n{"note": "${body(v)}"}\n\`\`\`\n`,
  "JSON lines": (v) => `{"id": 1}\n{"note": "${body(v)}"}`,
  "a document that was cut off": (v) => `{"id": 1, "note": "${body(v)}", "mo`,
  "a Python dict": (v) => `got {'note': 'Hello,\\n${v}\\nThank you'}`,
  "JSON in JSON in a log line": (v) => `INFO "${inJson(ascii(JSON.stringify({ n: `Hi,\n${v}\nBye` })))}"`,
  "a string of a JSON document": (v) => JSON.stringify({ log: `INFO body="${body(v)}"` }),
  "typographic quotes": (v) => `INFO body="I met \\u201c${js(v)}\\u201d today"`,
  "colour codes": (v) => `INFO body="I met \\u001b[32m${js(v)}\\u001b[0m today"`,
  Markdown: (v) => `Please ask ${v.replace(/([_.()+-])/g, "\\$1")} about it`,
  "a shell command": (v) => `echo Ask ${v.replaceAll(" ", "\\ ")} about it`,
  "a URL": (v) => `GET /users?id=1&q=${encodeURIComponent(v)}&x=1 HTTP/1.1`,
  "a form": (v) => `id=1&q=${encodeURIComponent(v).replaceAll("%20", "+")}&x=1`,
  HTML: (v) => `<td>&nbsp;${v.replace(/["&<>]|[^\x00-\x7f]/g, (c) => `&#${c.codePointAt(0)};`)}&nbsp;</td>`, // eslint-disable-line no-control-regex
};

describe("escapes in text that is not one JSON document", () => {
  describe.each(Object.entries(WRITTEN))("%s", (how, write) => {
    it("values next to and with escapes", () => {
      for (const value of Object.values(VALUES)) {
        const [out, held] = llm(write(value));
        expect([out, held.includes(value), visible(value, out)]).toEqual([out, true, []]);
      }
    });

    it("known values", () => {
      for (const value of ["Zorblax Quux", 'Dwayne "Rock" Zorb', "Zoë Quux-Zorb", "zq_77.x"]) {
        const map = new PlaceholderMap();
        const name = map.placeholderFor(value, "PERSON");
        expect(llm(write(value), map)[0]).toContain(name);
      }
    });

    // there the real value comes back
    it.skipIf(["a URL", "a form", "HTML", "Markdown", "a shell command"].includes(how))("the text comes back the same", () => {
      for (const value of Object.values(VALUES)) {
        const map = new PlaceholderMap();
        const [out] = llm(write(value), map);
        expect(out).not.toBe(write(value));
        expect(map.restoreText(out)).toBe(write(value));
      }
    });
  });

  it.each<[string, string[]]>([
    // one backslash that is a real one: a Windows login
    [String.raw`login CORP\frank.miller@example.com failed`, ["frank.miller@example.com"]],
    [String.raw`INFO {"user": "CORP\\frank.miller@example.com"} failed`, ["frank.miller@example.com"]],
    [String.raw`[INFO] login CORP\nancy.lee@example.com failed`, ["nancy.lee@example.com"]],
    // a line break in a string, then an address that starts after it
    [String.raw`INFO {"note": "ask\nnancy.lee@example.com"} failed`, ["nancy.lee@example.com"]],
    [String.raw`INFO "{\"note\": \"ask\\nnancy.lee@example.com\"}" failed`, ["nancy.lee@example.com"]],
    [String.raw`got {'content': '{"note": "ask\\nnancy.lee@example.com"}'} ok`, ["nancy.lee@example.com"]],
    // a password ends at a line break in a string
    [String.raw`INFO {"note": "password: hunter2pass\nNext step"} ok`, ["hunter2pass"]],
    // out of a string the backslash can be a part of it
    [String.raw`password: hunter2\nPass9 ok`, [String.raw`hunter2\nPass9`]],
    [String.raw`INFO {"password": "hunter2\\nPass9"} ok`, [String.raw`hunter2\nPass9`]],
    [String.raw`INFO {"password": "hunter\"2\"pass"} ok`, ['hunter"2"pass']],
    // don't: no string starts here
    [String.raw`I don't know CORP\nancy.lee@example.com`, ["nancy.lee@example.com"]],
    // a secret can hold anything
    ["password: ab%41cd12!x ok", ["ab%41cd12!x"]],
    ["token=ab%41cd1234efgh5678ijkl9012", ["ab%41cd1234efgh5678ijkl9012"]],
    // "+" would be a space in the URL that a tool gets
    ["https://x.example/f?sig=1&access_token=ab%2Bcd1234efgh5678ijkl9012%3D&y=2 ok", ["ab%2Bcd1234efgh5678ijkl9012%3D"]],
  ])("what the backslash means: %s", (text, held) => expect(llm(text)[1]).toEqual(held));

  it.each([
    String.raw`call \+1 415 555 0134 now`, String.raw`{"q": "call \\+1 415 555 0134"}`,
    String.raw`INFO {"q": "call \\+1 415 555 0134"} ok`, String.raw`mail \_alice.lee@example.com now`,
    String.raw`\\+1 415 555 0134`,
  ])("a backslash in front of a value goes with it: %s", (text) => {
    // it is a part of how the value is written, and "\\\\<PHONE_1>" would look like a share (gap G1)
    for (const known of [false, true]) {
      const map = new PlaceholderMap();
      if (known) map.placeholderFor("+1 415 555 0134", "PHONE_NUMBER");
      if (known) map.placeholderFor("_alice.lee@example.com", "EMAIL_ADDRESS");
      const [out] = llm(text, map);
      expect(["0134", "alice", "\\"].filter((w) => out.includes(w))).toEqual([]);
      expect(map.restoreText(out)).toBe(text.replaceAll("\\", ""));
    }
  });

  it("masks and tokens", () => {
    const text = `INFO body="Hello,\\n${SSN}\\nThank you"`;
    expect(redactString(text, "external")).toBe('INFO body="Hello,\\n[PII]\\nThank you"');
    const token = redactString(text, "internal", { internal: "token", tokenizer: new Tokenizer({ key: "0".repeat(32) }) });
    expect(token).toMatch(/^INFO body="Hello,\\n\d{3}-\d\d-\d{4}\\nThank you"$/);
    expect(token).not.toContain(SSN);
  });

  it.each([
    String.raw`print("Hello World\n")`, String.raw`\textbf{Results} and \nabla f(x) = \frac{1}{2}`,
    String.raw`re.compile(r'\bToken\b|\d{3}-\d{2}-\d{4}')`, String.raw`C:\Users\Public\Documents\new\report.txt`,
    'printf("%-20s %02d%%\\n", name, 100);', "a &amp; b &lt; c &quot;Hello&quot;",
    "__init__(self, _private_name, utf_8)", String.raw`"message": "Build Failed\nSee the Log Output"`,
  ])("ordinary text stays: %s", (text) => expect(llm(text)[0]).toBe(text));

  it("many escapes are read in time", () => {
    const texts: Record<string, string> = {
      code: 'log.info("row\\tname\\tdone\\n")\n'.repeat(2000), backslashes: "\\".repeat(60_000) + "n",
      quotes: '\\"'.repeat(30_000), percent: "%41".repeat(20_000), entities: "&amp;".repeat(12_000),
      underscores: "_1234567".repeat(7000), plus: "?a=" + "b+".repeat(30_000),
      "backslashes in a string": `"${SSN} ` + "\\".repeat(60_000) + `" ${SSN}`,
    };
    for (const [name, text] of Object.entries(texts)) {
      const start = performance.now();
      detectText(text);
      expect(performance.now() - start, name).toBeLessThan(5000);
    }
  }, 60_000);
});

const KEY = "abcd1234efgh5678" + "ijkl9012";

describe("the value alone", () => {
  it.each<[string, string]>([
    [`token=${KEY}`, KEY], [`api_key=${KEY}`, KEY], [`api_key: "${KEY}"`, KEY],
    [`client_secret = ${KEY}`, KEY], [`got {"token": "${KEY}"} back`, KEY],
    [`Authorization: Bearer ${KEY}`, KEY], [`GET /x?a=1&access_token=${KEY}&x=1`, KEY],
    ["GET /x?password=hunter2pass&x=1", "hunter2pass"],
    // no URL: all of it can be the password
    ["DB_PASSWORD=hunter2&pass=1", "hunter2&pass=1"],
  ])("a secret without its key: %s", (text, held) => {
    const [out, got] = llm(text);
    expect(got).toEqual([held]);
    expect(out).toBe(text.replace(held, "<API_KEY_1>"));
  });

  it.each(["internal", "external"])("JSON with escapes stays JSON: %s", (dest) => {
    const opts = { internal: "token" as const, tokenizer: new Tokenizer({ key: "0".repeat(32) }) };
    for (const value of ["José García", "Zoë Stone"]) {
      const doc = ascii(JSON.stringify({ id: 7, full_name: value }));
      for (const [text, read] of [
        [doc, (o: string) => JSON.parse(o)],
        [JSON.stringify({ a: doc }), (o: string) => JSON.parse(JSON.parse(o).a)],
        [`INFO ${doc}`, (o: string) => JSON.parse(o.replace("INFO ", ""))],
      ] as const) {
        const out = redactPayload(text, dest, opts);
        const name = read(out).full_name;
        expect([out, name === value, /Garc|Stone/.test(out)]).toEqual([out, false, false]);
        // the same token as in a text without escapes
        expect(name).toBe(redactPayload({ full_name: value }, dest, opts).full_name);
      }
    }
  });
});
