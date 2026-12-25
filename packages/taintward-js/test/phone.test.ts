// Phone numbers that needed a context word to be found. "reach me at
// 212-736-5000" and "(212) 736-5000" were missed. The same cases as the
// Python SDK (tests/test_detect_phone.py).

import { beforeEach, describe, expect, it, vi } from "vitest";
import { detectText } from "../src/detect/index.js";

// How many characters the slow phone rule reads.
const read = vi.hoisted(() => ({ chars: 0 }));
vi.mock("libphonenumber-js/max", async (load) => {
  const lib = await load<typeof import("libphonenumber-js/max")>();
  const find = lib.findPhoneNumbersInText as (...a: unknown[]) => unknown;
  return {
    ...lib,
    findPhoneNumbersInText: (text: string, ...rest: unknown[]) => {
      read.chars += text.length;
      return find(text, ...rest);
    },
  };
});

const phones = (text: string) =>
  detectText(text)
    .filter((d) => d.entityType === "PHONE_NUMBER")
    .map((d) => text.slice(d.start, d.end));

describe("phone numbers", () => {
  it.each([
    ["reach me at 212-736-5000", "212-736-5000"],
    ["(212) 736-5000 anytime", "(212) 736-5000"],
    ["212.736.5000", "212.736.5000"],
    ["1-212-736-5000", "1-212-736-5000"],
    ["order 212-736-5000 shipped", "212-736-5000"],
    ["dial 0151 23456789", "0151 23456789"],
    ["reach me on 030 1234567", "030 1234567"],
    ["call 020 7946 0958 ext. 321", "020 7946 0958 ext. 321"],
    ["call 020 7946 0958, 321 apples", "020 7946 0958"], // the next value, not an extension
  ])("finds %s", (text, want) => {
    expect(phones(text)).toEqual([want]);
  });

  it.each([
    ["212-736.5000"],
    ["112-736-5000"],
    ["ver 212.736.5000.1"],
    ["x/212-736-5000"],
    ["id 2024-01-1234"],
    ["between 2019-2020 and 3-5 items"],
    ["ssn 234-12-1234"],
  ])("leaves %s alone", (text) => {
    expect(phones(text)).toEqual([]);
  });
});

// The phone rule takes about 12 ms per KB, and its hits only count next to a
// phone word. So it reads the text after such a word, not a whole log.
describe("the phone rule reads only what it needs", () => {
  const log = '203.0.113.7 - - [24/Dec/2026:10:30:45] "GET /orders/8812734551 HTTP/1.1" 200 5120\n'.repeat(500);
  beforeEach(() => {
    read.chars = 0;
  });

  it("nothing of a log without a phone word", () => {
    expect(phones(log)).toEqual([]);
    expect(read.chars).toBe(0);
  });

  it("only the text after a phone word", () => {
    expect(phones(`${log}call 030 1234567\n${log}`)).toEqual(["030 1234567"]);
    expect(read.chars).toBeGreaterThan(0);
    expect(read.chars).toBeLessThan(5_000);
  });

  it("all of a value under a phone key", () => {
    const list = "030 1234567, ".repeat(20);
    expect(detectText(list, { key: "phone" }).filter((d) => d.entityType === "PHONE_NUMBER").length).toBe(20);
  });

  it("as far as a phone word counts, 64 characters", () => {
    for (let gap = 1; gap <= 90; gap++) {
      const text = `call${" ".repeat(gap)}030 1234567, thanks`;
      expect([gap, phones(text)]).toEqual([gap, gap + "call".length <= 64 ? ["030 1234567"] : []]);
    }
  });
});
