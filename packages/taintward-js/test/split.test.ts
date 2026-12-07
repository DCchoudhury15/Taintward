// Values split across JSON fields (src/detect/split.ts), the same cases as
// tests/test_split_values.py in the Python SDK.
import { afterEach, describe, expect, it } from "vitest";
import { detectPayload } from "../src/detect/index.js";
import { keyWords, partText } from "../src/detect/split.js";
import { redactPayload } from "../src/redact.js";

const SSN = { customer: { ssn_area: "234", ssn_group: "12", ssn_serial: "1234" } };
const CARD = { payment: { pan_parts: ["4111", "1111", "1111", "1111"], exp: "04/29" } };
// The example AWS key from AWS's documentation, in two halves.
const AWS = { cfg: { key_prefix: "AKIA" + "IOSFOD", key_suffix: "NN7EXAMPLE" } };
const IBAN = { bank: { iban_1: "DE89", iban_2: "3704", iban_3: "0044", iban_4: "0532", iban_5: "0130", iban_6: "00" } };

function marked(payload: unknown): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [text, dets] of detectPayload(payload)) if (dets.length > 0) out[text] = dets[0]!.entityType;
  return out;
}

afterEach(() => {
  delete process.env.TAINTWARD_SPLIT_VALUES;
});

describe("values split across fields", () => {
  it.each([
    [SSN, "US_SSN", ["234", "1234"]],
    [CARD, "CREDIT_CARD", ["4111", "1111"]],
    [AWS, "AWS_ACCESS_KEY", ["AKIAIOSFOD", "NN7EXAMPLE"]],
    [IBAN, "IBAN_CODE", ["DE89", "3704", "0044", "0532", "0130"]],
    [{ card: { number_part1: 4111, number_part2: 1111, number_part3: 1111, number_part4: 1111 } }, "CREDIT_CARD", ["4111", "1111"]],
    [{ ssn: ["234", "12", "1234"] }, "US_SSN", ["234", "1234"]],
  ])("finds %j", (payload, etype, parts) => {
    expect(marked(payload)).toEqual(Object.fromEntries(parts.map((p) => [p, etype])));
  });

  it.each([
    [{ years: [4111, 1111, 1111, 1111] }],
    [{ zip_code: "234", zip_group: "12", zip_serial: "1234" }],
    [{ card_bin: "411111", card_last4: "1111" }],
    [{ pan_parts: ["4111", "1111", "1111", "1112"] }],
    [{ ssn_area: "000", ssn_group: "12", ssn_serial: "1234" }],
    [{ ssn_a: "234", other: "12", ssn_b: "1234" }],
    [{ pan_parts: ["4111", "1111", "1111", "1111-x"] }],
    [{ pan_parts: ["4111", "1111", "1111", "1111", "1", "1", "1", "1", "1"] }],
    [{ key_prefix: "AKIA", key_suffix: "short" }],
    [Object.fromEntries(["4", "1", "1", "1", "1", "1", "1", "1", "11111111"].map((p, i) => [`card_${i}`, p]))],
    [{ card_a: "4111111111111", card_b: "111" }],
  ])("leaves %j alone", (payload) => {
    expect(marked(payload)).toEqual({});
  });

  it("masks the parts when redacting", () => {
    const out = redactPayload(SSN, "external") as typeof SSN;
    expect(out.customer).toEqual({ ssn_area: "[PII]", ssn_group: "12", ssn_serial: "[PII]" });
    const card = redactPayload(CARD, "external") as typeof CARD;
    expect(card.payment.pan_parts).toEqual(["[PII]", "[PII]", "[PII]", "[PII]"]);
  });

  it("is turned off by TAINTWARD_SPLIT_VALUES=0", () => {
    process.env.TAINTWARD_SPLIT_VALUES = "0";
    expect(marked(SSN)).toEqual({});
    expect(marked(CARD)).toEqual({});
  });

  it("splits keys into words and takes only short letters and digits", () => {
    expect(keyWords("ssn_area")).toEqual(["ssn", "area"]);
    expect(keyWords("keyPrefix")).toEqual(["key", "prefix"]);
    expect(keyWords("part1")).toEqual(["part", "1"]);
    expect(partText(true)).toBeNull();
    expect(partText(-1)).toBeNull();
    expect(partText("12 34")).toBeNull();
    expect(partText("x".repeat(13))).toBeNull();
  });
});
