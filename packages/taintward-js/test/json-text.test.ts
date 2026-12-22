// JSON strings read as JSON (src/detect/jsondoc.ts), the same cases as
// tests/test_json_text.py in the Python SDK.
import fc from "fast-check";
import { afterEach, describe, expect, it } from "vitest";
import { detectPayload, detectText, maskText, type Detection } from "../src/detect/index.js";
import { bareNumbers, jsonParts, place, quotedPairs } from "../src/detect/jsondoc.js";
import { PlaceholderMap } from "../src/placeholders.js";
import { redactPayload, redactString } from "../src/redact.js";

const RECORD = { first_name: "Anna", last_name: "Roth", city: "Basel", passport: "X1234567", password: "hunter2-Zebra", note: "ok" };
const hits = (text: string) => detectText(text).map((d) => [d.entityType, text.slice(d.start, d.end)]);
const mask = (text: string) => maskText(text, detectText(text));

afterEach(() => {
  delete process.env.TAINTWARD_JSON_TEXT;
  delete process.env.TAINTWARD_SPLIT_VALUES;
  delete process.env.TAINTWARD_DETECT_MAX_CHARS;
});

describe("the parts of a document", () => {
  it("gives each key and value with its context", () => {
    const doc = '{"a": {"ssn": "x"}, "list": ["y", 5], "n": -1.5e3, "t": true, "z": null, "": "e", "f": NaN}';
    expect(jsonParts(doc, "outer")!.map((p) => [p.text, p.key])).toEqual([
      ["a", "outer"], ["ssn", "a"], ["x", "ssn"], ["list", "outer"], ["y", "list"], ["5", "list"], ["n", "outer"],
      ["-1.5e3", "n"], ["t", "outer"], ["z", "outer"], ["e", ""], ["f", "outer"],
    ]);
  });

  it.each([
    '{"note": "SSN 536-22-8491", "note": "ok"}', // parsed, only "ok" would be read
    "[".repeat(101) + "1" + "]".repeat(101),
    '{"a": 1} and more',
    '{"a": 1,}', '{"a" 1}', '{"a": "x\ny"}', '{"a": "\\x"}', '{"a": 01}', '["a"', "[1 2]",
    '"just a string"', "42", "{not json}", "",
  ])("reads %j as plain text", (doc) => {
    expect(jsonParts(doc, "")).toBeNull();
  });

  it("maps every part back to its place, and takes what JSON.parse takes", () => {
    fc.assert(
      fc.property(fc.jsonValue({ maxDepth: 4 }), fc.boolean(), fc.constantFrom(undefined, 2), (value, ascii, indent) => {
        let text = JSON.stringify([value], null, indent);
        // ASCII escapes, as Python's json.dumps writes them
        if (ascii) text = text.replace(/[\u0080-\uffff]/g, (c) => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0"));
        const parts = jsonParts(text, "")!;
        expect(parts).not.toBeNull();
        for (const p of parts) {
          const [a, b] = place(p, 0, p.text.length);
          const raw = text.slice(a, b);
          expect(p.pos === null ? raw : JSON.parse(`"${raw}"`)).toBe(p.text);
        }
      }),
      { numRuns: 300 },
    );
    fc.assert(
      fc.property(fc.array(fc.constantFrom("{", "}", "[", "]", ",", ":", '"a"', '"b"', "1", "-", "null", " ", '"\\n"'), { maxLength: 9 }), (t) => {
        const text = t.join("");
        let want: unknown = null;
        try {
          want = JSON.parse(text);
        } catch {
          // not JSON
        }
        const container = want !== null && typeof want === "object";
        if (!container) expect(jsonParts(text, ""), text).toBeNull();
        else if (jsonParts(text, "") === null) expect(text).toMatch(/"([ab]|\\n)".*"\1"/); // a key twice
      }),
      { numRuns: 3000 },
    );
  });
});

describe("a document inside a string", () => {
  const mcp = (record: unknown) => JSON.stringify({ content: [{ type: "text", text: JSON.stringify(record) }] });
  const inner = (text: string) =>
    JSON.parse((JSON.parse(text) as { content: Array<{ text: string }> }).content[0]!.text) as Record<string, unknown>;
  const DEEP = { ...RECORD, ssn: 536228491, address: "12 Main St\nBoston", password: 'a"b\\c1-Zebra' };

  it("is read with its keys", () => {
    const doc = JSON.stringify([{ type: "text", text: '{"ssn": 7, "note": "a\\nb"}' }, "[not json]", "{}"]);
    const parts = jsonParts(doc, "")!;
    expect(parts.map((p) => [p.text, p.key])).toEqual([
      ["type", ""], ["text", "type"], ["text", ""], ["ssn", "text"], ["7", "ssn"], ["note", "text"], ["a\nb", "note"], ["[not json]", ""],
    ]);
    const seven = parts.find((p) => p.num !== undefined)!;
    expect([doc.slice(...place(seven, 0, 1)), seven.num]).toEqual(["7", 1]);
  });

  it.each([
    '{"note": "SSN 536-22-8491", "note": "ok"}', // a key twice
    "[".repeat(98) + "1" + "]".repeat(98), // with the outer levels, over 100 deep
    "{'a': 1}", "[1, 2", "{} {}",
  ])("stays text when it is not a plain document: %s", (text) => {
    expect(jsonParts(JSON.stringify([[{ k: text }]]), "")!.map((p) => p.text)).toEqual(["k", text]);
  });

  it("maps every part back to its place", () => {
    fc.assert(
      fc.property(fc.dictionary(fc.string({ maxLength: 6 }), fc.jsonValue({ maxDepth: 3 }), { maxKeys: 4 }), fc.integer({ min: 1, max: 3 }), (value, levels) => {
        let text = JSON.stringify(value);
        const flat = jsonParts(text, "")!;
        for (let i = 0; i < levels; i++) text = JSON.stringify({ text });
        const parts = jsonParts(text, "")!.slice(levels); // without the "text" keys
        expect(parts.map((p) => p.text)).toEqual(flat.map((p) => p.text));
        for (const p of parts) {
          let raw = text.slice(...place(p, 0, p.text.length));
          for (let i = 0; i <= levels; i++) raw = JSON.parse(`"${raw}"`) as string;
          expect(raw).toBe(p.text);
        }
      }),
      { numRuns: 200 },
    );
  });

  it.each(["external", "llm", "log"])("is redacted, and stays JSON at both levels (%s)", (dest) => {
    const map = new PlaceholderMap();
    const got = inner(redactString(mcp(DEEP), dest, dest === "llm" ? { placeholders: map } : {}));
    expect([got.city, got.note]).toEqual(["Basel", "ok"]);
    for (const k of ["first_name", "last_name", "passport", "ssn", "password"] as const) {
      expect(typeof got[k], k).toBe("string");
      expect(got[k], k).not.toContain(String(DEEP[k]));
    }
    expect(got.address).toMatch(/^[^1]*\nBoston$|^\S+\nBoston$/);
    expect(got.address).not.toContain("12 Main St");
    if (dest !== "llm") return;
    expect(map.lookup(got.password as string)).toBe(DEEP.password); // the real value, no escapes
    expect(inner(map.restoreText(mcp(got)))).toEqual({ ...DEEP, ssn: "536228491" });
  });

  it("marks values split across fields", () => {
    expect(inner(redactString(mcp({ ssn_area: "234", ssn_group: 12, ssn_serial: "1234" }), "external"))).toEqual({
      ssn_area: "[PII]", ssn_group: "[PII]", ssn_serial: "[PII]",
    });
  });
});

describe('"key": "value" pairs in other text', () => {
  const PAIRS = '{"first_name": "Anna", "password": "hunter2-Zebra"}';

  it.each([
    ["prose", `Summarize this customer: ${PAIRS}`],
    ["a code block", "```json\n" + JSON.stringify(JSON.parse(PAIRS), null, 2) + "\n```"],
    ["JSON Lines", `${PAIRS}\n${PAIRS}`],
    ["a document that was cut off", PAIRS.slice(0, -1) + ', "items": [1, 2'],
    ["a Python dict", PAIRS.replaceAll('"', "'")],
    ["a Ruby hash", PAIRS.replaceAll(": ", "=>")],
    ["a log line", `level=info msg=${JSON.stringify(PAIRS)}`],
    ["a log line in a string", `x ${JSON.stringify(JSON.stringify(PAIRS))}`],
  ])("get the key rules: %s", (_, text) => {
    expect(hits(text)).toContainEqual(["GENERIC_API_KEY", "hunter2-Zebra"]);
    expect(hits(text)).toContainEqual(["PERSON", "Anna"]);
    process.env.TAINTWARD_JSON_TEXT = "0";
    expect(hits(text)).toEqual([]);
  });

  it.each([
    'the schema is {"password": "string", "token": "required"}',
    'saw "password": "" and "password": "   "',
    '{"file_name": "Anna"} and {"first_name": "unknown"}',
    'weather for {"name": "Paris"} and {"name": "Taintward", "version": "0.1.0"}', // one word: a city, a package
    '"password": "hunter2-Zebra', // never closed
    '"password": "' + "x1-".repeat(70) + '" is over 200 characters',
    'password" : hunter2, "a", "b"',
  ])("are left alone: %s", (text) => {
    expect(hits(text)).toEqual([]);
  });

  it("finds a full name under a plain name key", () => {
    expect(hits('Customer: {"name": "Anna Roth", "plan": "pro"}')).toEqual([["PERSON", "Anna Roth"]]);
  });

  it("covers the whole value when it has escapes", () => {
    const text = String.raw`got {"full_name": "Jos\u00e9 Garc\u00eda", "password": "a\"b\\c1 "} back`;
    expect(quotedPairs(text).map((p) => [p.key, p.value, text.slice(p.start, p.end)])).toEqual([
      ["full_name", "José García", String.raw`Jos\u00e9 Garc\u00eda`],
      ["password", "a\"b\\c1", String.raw`a\"b\\c1`],
    ]);
  });

  it("never throw, stay in the text, and take a time that grows with the text", () => {
    fc.assert(
      fc.property(fc.array(fc.constantFrom("a", "b", '"', "'", "\\", ":", "=>", " ", "\n", "{", "}"), { maxLength: 60 }), (t) => {
        const text = t.join("");
        let end = 0;
        for (const p of quotedPairs(text)) {
          expect(end <= p.start && p.start < p.end && p.end <= text.length && p.value.length > 0, text).toBe(true);
          end = p.end;
        }
      }),
      { numRuns: 1000 },
    );
    const t0 = performance.now();
    for (const unit of ['"', "\\", '\\"', '"a":"', '"' + "a".repeat(63), '"k": "' + "y".repeat(190), "'k': \"x"]) {
      quotedPairs(unit.repeat(200_000 / unit.length) + ":");
    }
    expect(performance.now() - t0).toBeLessThan(2000); // about 50 ms
  });
});

describe("known values", () => {
  it.each(["Zoë Quill", "Søren Ødegård", "李小龙"])("%s is found when it is written with escapes", (name) => {
    const map = new PlaceholderMap();
    map.placeholderFor(name, "PERSON", "pii");
    // as Python's json.dumps writes it
    const text = `{"ref": "case-${name}-7"}`.replace(/[\u0080-\uffff]/g, (c) => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0"));
    expect(text).not.toContain(name);
    expect(redactString(text, "llm", { placeholders: map })).toBe('{"ref": "case-<PERSON_1>-7"}');
  });
});

describe("detection on JSON strings", () => {
  it("reads a record with its keys", () => {
    const text = JSON.stringify(RECORD);
    expect(hits(text)).toEqual([["PERSON", "Anna"], ["PERSON", "Roth"], ["ID_NUMBER", "X1234567"], ["GENERIC_API_KEY", "hunter2-Zebra"]]);
    expect(JSON.parse(mask(text))).toEqual({ first_name: "[PII]", last_name: "[PII]", city: "Basel", passport: "[PII]", password: "[SECRET]", note: "ok" });
    process.env.TAINTWARD_JSON_TEXT = "0"; // read as one string, the name and the password are missed
    expect(hits(text)).toEqual([["ID_NUMBER", "X1234567"]]);
  });

  it("finds the same as in the parsed object, for every destination", () => {
    for (const dest of ["llm", "external", "log", "rag"]) {
      const opts = dest === "llm" ? { placeholders: new PlaceholderMap() } : {};
      const same = dest === "llm" ? { placeholders: new PlaceholderMap() } : {};
      const got = JSON.parse(redactString(JSON.stringify(RECORD), dest, opts)) as typeof RECORD;
      const want = redactPayload(RECORD, dest, same);
      for (const k of Object.keys(RECORD) as Array<keyof typeof RECORD>) expect(got[k] === RECORD[k], `${dest} ${k}`).toBe(want[k] === RECORD[k]);
    }
  });

  it("covers escapes, and restores the real value", () => {
    const text = '{"full_name": "Jos\\u00e9 Garc\\u00eda", "password": "a\\"b\\\\c1"}';
    expect(hits(text)).toEqual([["PERSON", "Jos\\u00e9 Garc\\u00eda"], ["GENERIC_API_KEY", 'a\\"b\\\\c1']]);
    expect(JSON.parse(mask(text))).toEqual({ full_name: "[PII]", password: "[SECRET]" });
    const map = new PlaceholderMap();
    const out = redactString(text, "llm", { placeholders: map });
    expect(map.restore("Hi <PERSON_1>")).toBe("Hi José García");
    expect(JSON.parse(map.restoreText(out))).toEqual(JSON.parse(text));
  });

  it("applies the size limit to each value, not to the document", () => {
    process.env.TAINTWARD_DETECT_MAX_CHARS = "2000";
    const text = JSON.stringify(Array.from({ length: 60 }, (_, id) => ({ id, plan: "pro", ssn: "234-12-1234" })));
    const rows = JSON.parse(mask(text)) as Array<{ plan: string; ssn: string }>;
    expect(rows).toHaveLength(60);
    expect(rows.every((r) => r.plan === "pro" && r.ssn === "[PII]")).toBe(true);
  });

  it("masks both copies of a repeated key", () => {
    expect(mask('{"ssn": "536228491", "ssn": "536228491"}')).not.toContain("536228491");
  });

  it("reads a value under its label, parsed or not", () => {
    for (const row of [{ field: "ssn", value: "536228491" }, { Value: "536228491", Key: "social_security_number" }]) {
      expect(hits(JSON.stringify({ rows: [row] })).map(([t]) => t)).toContain("US_SSN");
      expect(detectPayload(row).get("536228491")!.map((d) => d.entityType)).toContain("US_SSN");
      expect(detectPayload(new Map(Object.entries(row))).get("536228491")!.map((d) => d.entityType)).toContain("US_SSN");
    }
    expect(detectPayload({ field: "ssn", amount: "536228491" }).get("536228491")).toEqual([]);
  });

  it("marks every part of a value split across fields", () => {
    const text = '{"customer": {"ssn_area": "234", "ssn_group": 12, "ssn_serial": "1234"}, "pan_parts": ["4111", "1111", "1111", "1111"]}';
    expect(JSON.parse(mask(text))).toEqual({
      customer: { ssn_area: "[PII]", ssn_group: "[PII]", ssn_serial: "[PII]" }, pan_parts: ["[PII]", "[PII]", "[PII]", "[PII]"],
    });
    process.env.TAINTWARD_SPLIT_VALUES = "0";
    expect(mask(text)).toBe(text);
  });
});

describe("redaction keeps JSON valid", () => {
  it.each(["external", "llm", "log"])("quotes a redacted number (%s)", (dest) => {
    const text = '{"ssn": 536228491, "note": "ssn: 536228491, ok", "id": 7}';
    const out = JSON.parse(redactString(text, dest, dest === "llm" ? { placeholders: new PlaceholderMap() } : {})) as Record<string, unknown>;
    expect(typeof out.ssn).toBe("string");
    expect(JSON.stringify(out)).not.toContain("536228491");
    expect(out.id).toBe(7);
    expect((JSON.parse(mask(text)) as Record<string, unknown>).ssn).toBe("[PII]");
  });

  it("does not quote numbers inside strings or outside JSON", () => {
    expect(bareNumbers('{"note": "a: 10, b"}', [{ start: 13, end: 15 }]).size).toBe(0);
    expect([...bareNumbers('{"n": 10}', [{ start: 6, end: 8 }])]).toEqual([["6:8", 0]]);
    expect(bareNumbers("not json 10", [{ start: 9, end: 11 }]).size).toBe(0);
  });

  it("masks two partly overlapping spans together", () => {
    const span = (start: number, end: number, sensitivity: "pii" | "secret"): Detection => ({ entityType: "X", start, end, score: 1, sensitivity, fingerprint: "" });
    expect(maskText("ab cdef gh", [span(3, 6, "pii"), span(5, 10, "secret")])).toBe("ab [SECRET]");
  });
});
