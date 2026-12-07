"""Values split across JSON fields (taintward/sdk/_split.py).

An SSN, a card number or a key stored in parts used to pass: no part is
sensitive on its own (docs/benchmark.md, "Still weak": 0 of 12).

* Sibling values whose keys share their first word, or the items of a short
  list, are joined in order. When a recognizer finds the joined value whole
  as an SSN, a card number, an IBAN or an AWS key (with its checks), the
  parts are marked.
* An SSN or a card number also needs a word for it in the keys.
* In a parsed payload, parts shorter than 3 characters are not marked
  (redaction finds detections by text, so every equal value would be masked).
  In a JSON string every part is marked, by position.

If the rule stops finding split values, or starts joining values it should
leave alone, a test here fails.
"""

from __future__ import annotations

import json

import pytest

from taintward.sdk import _split, detect
from taintward.sdk.redact import redact_payload

SSN = {"customer": {"ssn_area": "234", "ssn_group": "12", "ssn_serial": "1234"}}
CARD = {"payment": {"pan_parts": ["4111", "1111", "1111", "1111"], "exp": "04/29"}}
# The example AWS key from AWS's documentation, in two halves.
AWS = {"cfg": {"key_prefix": "AKIA" + "IOSFOD", "key_suffix": "NN7EXAMPLE"}}
IBAN = {"bank": {"iban_1": "DE89", "iban_2": "3704", "iban_3": "0044", "iban_4": "0532",
                 "iban_5": "0130", "iban_6": "00"}}


@pytest.fixture(autouse=True)
def _fresh():
    detect.clear_cache()
    yield
    detect.set_split_values(True)


def _marked(payload) -> dict[str, str]:
    return {t: ds[0].entity_type for t, ds in detect.detect_leaves(payload) if ds}


@pytest.mark.parametrize("payload,etype,parts", [
    (SSN, "US_SSN", ["234", "1234"]),          # "12" is too short to mark
    (CARD, "CREDIT_CARD", ["4111", "1111"]),
    (AWS, "AWS_ACCESS_KEY", ["AKIAIOSFOD", "NN7EXAMPLE"]),
    (IBAN, "IBAN_CODE", ["DE89", "3704", "0044", "0532", "0130"]),
    ({"card": {"number_part1": 4111, "number_part2": 1111, "number_part3": 1111,
               "number_part4": 1111}}, "CREDIT_CARD", ["4111", "1111"]),  # numbers too
    ({"ssn": ["234", "12", "1234"]}, "US_SSN", ["234", "1234"]),
])
def test_a_split_value_is_found_in_a_payload(payload, etype, parts):
    marked = _marked(payload)
    assert marked == {p: etype for p in parts}


@pytest.mark.parametrize("payload", [SSN, CARD, AWS, IBAN])
def test_a_split_value_is_found_in_a_json_string(payload):
    text = json.dumps(payload)
    found = detect.detect_text(text)
    joined = "".join(json.loads(text[d.start - 1:d.end + 1]) for d in found)
    assert found and len({d.entity_type for d in found}) == 1
    assert len(joined) >= 9  # every part, the short ones too


@pytest.mark.parametrize("payload", [
    {"years": [4111, 1111, 1111, 1111]},                       # no card word
    {"zip_code": "234", "zip_group": "12", "zip_serial": "1234"},  # no SSN word
    {"card_bin": "411111", "card_last4": "1111"},              # too short for a card
    {"pan_parts": ["4111", "1111", "1111", "1112"]},           # fails the card check
    {"ssn_area": "000", "ssn_group": "12", "ssn_serial": "1234"},  # not a valid SSN
    {"ssn_a": "234", "other": "12", "ssn_b": "1234"},          # not one group
    {"pan_parts": ["4111", "1111", "1111", "1111-x"]},         # not letters and digits
    {"pan_parts": ["4111", "1111", "1111", "1111", "1", "1", "1", "1", "1"]},  # too many parts
    {"key_prefix": "AKIA", "key_suffix": "short"},
    # nine sibling parts: more than a value is split into
    {f"card_{i}": p for i, p in enumerate(["4", "1", "1", "1", "1", "1", "1", "1", "11111111"])},
    {"card_a": "4111111111111", "card_b": "111"},             # a part over 12 characters
])
def test_what_is_not_a_split_value(payload):
    assert _marked(payload) == {}
    assert detect.detect_text(json.dumps(payload)) == []


def test_redaction_masks_the_parts():
    out = redact_payload(SSN, "external")
    assert out["customer"] == {"ssn_area": "[PII]", "ssn_group": "12", "ssn_serial": "[PII]"}
    out = redact_payload(CARD, "external")
    assert out["payment"]["pan_parts"] == ["[PII]"] * 4
    out = redact_payload(json.dumps(AWS), "external")
    assert "AKIA" not in out and "NN7EXAMPLE" not in out
    assert json.loads(out)  # still JSON


def test_the_switch_turns_it_off():
    detect.set_split_values(False)
    assert _marked(SSN) == {} and _marked(CARD) == {}
    assert detect.detect_text(json.dumps(AWS)) == []
    detect.set_split_values(True)
    assert _marked(CARD)


def test_parts_alone_are_not_cached_as_sensitive():
    # The mark belongs to this payload; the same text alone stays clean.
    _marked(CARD)
    assert detect.detect_text("4111") == []
    assert _marked({"count": "4111"}) == {}


def test_key_words_and_groups():
    assert _split._words("ssn_area") == ["ssn", "area"]
    assert _split._words("keyPrefix") == ["key", "prefix"]
    assert _split._words("part1") == ["part", "1"]
    assert _split.part_text(True) is None and _split.part_text(-1) is None
    assert _split.part_text("12 34") is None and _split.part_text("x" * 13) is None
