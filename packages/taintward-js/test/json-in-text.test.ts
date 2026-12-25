// A real value that is put back into JSON gets JSON's escapes there, also when
// the JSON is only a part of the answer (a code block, JSON lines, after some
// words) or comes in as a stream that nobody announced as JSON. The same cases
// as tests/test_json_in_text.py of the Python SDK.

import { describe, expect, it } from "vitest";
import { PlaceholderMap, StreamRestorer } from "../src/placeholders.js";
import { redactString } from "../src/redact.js";

const NAME = 'Dwayne "Rock" Stone';
const ADDRESS = "12 Main St\nSpringfield";
const LOGIN = "CORP\\bob";

function newMap(): PlaceholderMap {
  const map = new PlaceholderMap();
  for (const [value, kind] of [[NAME, "PERSON"], [ADDRESS, "LOCATION"], [LOGIN, "ID_NUMBER"], ["Zoë", "PERSON"]] as const) {
    map.placeholderFor(value, kind);
  }
  return map;
}

const [P, A, L, Z] = ["<PERSON_1>", "<LOCATION_1>", "<ID_NUMBER_1>", "<PERSON_2>"];
const DOC = { name: P, to: [`${Z} and ${P}`, { home: A, [L]: 1 }], n: [1, -2500, true, null, {}, []], e: 'a "b" \\ c\n' };
const REAL = { name: NAME, to: [`Zoë and ${NAME}`, { home: ADDRESS, [LOGIN]: 1 }], n: DOC.n, e: DOC.e };

/** How JSON can stand in an answer, and how a program takes it out. */
const ANSWERS: Record<string, [put: (doc: string) => string, take: (text: string) => string]> = {
  "the whole answer": [(d) => d, (t) => t],
  "a code block": [(d) => `Here you go, ${P}:\n\`\`\`json\n${d}\n\`\`\`\nBye ${P}`, (t) => t.split("```json\n")[1]!.split("\n```")[0]!],
  "an indented code block": [(d) => "1. This:\n   ```\n   " + d.replaceAll("\n", "\n   ") + "\n   ```", (t) => t.split("```")[1]!],
  "after some words": [(d) => `The result is ${d}`, (t) => t.replace("The result is ", "")],
  "JSON lines": [(d) => `{"id": 1}\n${JSON.stringify(JSON.parse(d))}\n{"id": 2}`, (t) => t.split("\n")[1]!],
  "after a broken one": [(d) => `{"a": oops, "b": "x\n${d}`, (t) => t.slice(t.indexOf("\n") + 1)],
  "after a Markdown list": [(d) => `- [x] done\n- [1] "${Z}"\n- [Agent]: hi {name}\n${d}`, (t) => t.split("{name}\n")[1]!],
  "an assignment": [(d) => `const x = ${d}`, (t) => t.replace("const x = ", "")],
};

function stream(map: PlaceholderMap, text: string, size: number, mode: "text" | "json" = "text"): string {
  const restorer = new StreamRestorer(map, mode);
  let out = "";
  for (let i = 0; i < text.length; i += size) out += restorer.push(text.slice(i, i + size));
  return out + restorer.flush();
}

describe("JSON in an answer stays JSON", () => {
  describe.each(Object.entries(ANSWERS))("%s", (_, [put, take]) => {
    it.each<[string, string, unknown]>([
      ["compact", JSON.stringify(DOC), REAL],
      ["indented", JSON.stringify(DOC, null, 2), REAL],
      ["a list", JSON.stringify([DOC.name, DOC]), [NAME, REAL]],
    ])("%s", (_name, doc, want) => {
      const map = newMap();
      const text = put(doc);
      expect(JSON.parse(take(map.restoreText(text)))).toEqual(want);
      for (const size of [1, 2, 3, 5, 7, 1000]) expect(JSON.parse(take(stream(map, text, size)))).toEqual(want);
    });
  });

  it.each(["a code block", "after some words", "JSON lines"])("in a string of JSON: %s", (how) => {
    const [put, take] = ANSWERS[how]!;
    const args = JSON.stringify({ content: put(JSON.stringify({ name: P, home: A })), to: P });
    const map = newMap();
    const got = [map.restoreText(args), map.restoreJson(args)];
    got.push(map.restoreJsonFragment(args.slice(0, 30)) + map.restoreJsonFragment(args.slice(30), args.slice(0, 30)));
    for (const size of [1, 2, 3, 5]) for (const mode of ["json", "text"] as const) got.push(stream(map, args, size, mode));
    for (const text of got) {
      const doc = JSON.parse(text);
      expect(doc.to).toBe(NAME);
      expect(JSON.parse(take(doc.content))).toEqual({ name: NAME, home: ADDRESS });
    }
  });
});

it.each([
  `He said "${P}" and left.`, `{'name': '${P}'}`, `{${P}}`, `[${P}]`, `["x"] ${P}`, `{"a": 1} "${P}"`,
  `{"a": "b"}\n${P}\n`, `"name": "${P}"`, `{"a" "${P}"`, `{"a": "b\n${P}`, `["Attention" by ${P}`, `x = "${P}"`,
  `{"a": tru ${P}`, `{"a": ${P}}`, `[1, ${P}]`,
])("text that is no JSON gets the value as it is: %s", (text) => {
  const want = text.replace(P, NAME);
  expect(newMap().restoreText(text)).toBe(want);
  for (const size of [1, 2, 3, 1000]) expect(stream(newMap(), text, size)).toBe(want);
});

it("a text with JSON comes back the same", () => {
  for (const text of [
    `INFO ${JSON.stringify({ id: 1, full_name: NAME })} ok`, "```\n" + JSON.stringify({ a: NAME }, null, 1) + "\n```",
    `{"id": 1}\n${JSON.stringify({ home: ADDRESS, login: LOGIN })}`,
  ]) {
    const map = newMap();
    const out = redactString(text, "llm", { placeholders: map });
    expect(["Rock", "Main", "bob"].filter((w) => out.includes(w))).toEqual([]);
    expect(map.restoreText(out)).toBe(text);
    expect(stream(map, out, 3)).toBe(text);
  }
});

it("a long answer is restored in time", () => {
  const rows = Array.from({ length: 2000 }, (_, id) => JSON.stringify({ id, name: P, home: A }));
  const texts: Record<string, string> = {
    rows: rows.join("\n"), "one string": JSON.stringify({ note: `${P}, `.repeat(2000) }),
    "a string in a string": "x " + JSON.stringify({ note: JSON.stringify({ a: `${P}, `.repeat(2000) }) }),
    "open brackets": "[".repeat(60_000) + `"${P}"`, "broken documents": '{"a" '.repeat(20_000) + P,
    "no documents": `[ ${P} `.repeat(2000), spaces: "[" + " ".repeat(60_000) + P, "a long word": "[" + "a.".repeat(30_000) + P,
    backslashes: '["' + "\\\\".repeat(1_000_000) + P,
  };
  for (const [name, text] of Object.entries(texts)) {
    const start = performance.now();
    newMap().restoreText(text);
    const whole = performance.now();
    stream(newMap(), text, text.length > 1e6 ? 100_000 : 200);
    expect(whole - start, name).toBeLessThan(4000);
    expect(performance.now() - whole, `${name}, stream`).toBeLessThan(8000);
  }
}, 100_000);
