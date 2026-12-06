"""JSON strings read as JSON (taintward/sdk/_jsondoc.py), field/value labels,
JSON kept valid by redaction, and masking in one pass.

* A string that holds a JSON object or array is read key by key, each value
  with its key as context, and its hits are spans of the original string.
* A key twice in one object, deep nesting or anything that does not line
  up with the parsed document is read as plain text, as before.
* ``{"field": "ssn", "value": ...}`` reads the value under its label.
* A bare JSON number that is masked or redacted gets quotes, so the
  document stays JSON.
* Masking and redaction build their result in one pass.

If one of these goes back to how it was, a test here fails.
"""

from __future__ import annotations

import json
import time

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from taintward.sdk import _jsondoc, detect
from taintward.sdk.redact import get_redactor, redact_payload


@pytest.fixture(autouse=True)
def _defaults():
    detect.set_json_text(True)
    yield
    detect.set_json_text(True)


def _hits(text: str) -> list[tuple[str, str]]:
    detect.clear_cache()
    return [(d.entity_type, text[d.start:d.end]) for d in detect.detect_text(text)]


# --- the parts of a document --------------------------------------------------------

def test_parts_give_each_key_and_value_with_its_context():
    doc = '{"a": {"ssn": "x"}, "list": ["y", 5], "n": -1.5e3, "t": true, "z": null, "": "e"}'
    got = [(text, key) for text, key, _, _ in _jsondoc.parts(doc, "outer", False)]
    assert got == [("a", "outer"), ("ssn", "a"), ("x", "ssn"), ("list", "outer"), ("y", "list"),
                   ("5", "list"), ("n", "outer"), ("-1.5e3", "n"), ("t", "outer"),
                   ("z", "outer"), ("e", "")]


@pytest.mark.parametrize("doc", [
    '{"note": "SSN 536-22-8491", "note": "ok"}',  # parsed, only "ok" would be read
    "[" * 101 + "1" + "]" * 101,                     # deeper than MAX_DEPTH
    '{"a": 1} and more',
    '"just a string"',
    "42",
    "{not json}",
    "",
])
def test_documents_read_as_plain_text(doc):
    assert _jsondoc.parts(doc, "", True) is None


json_values = st.recursive(
    st.none() | st.booleans() | st.integers(-10**12, 10**12)
    | st.floats(allow_nan=False, allow_infinity=False) | st.text(max_size=12),
    lambda inner: st.lists(inner, max_size=4) | st.dictionaries(st.text(max_size=6), inner,
                                                                 max_size=4),
    max_leaves=12)


@settings(max_examples=300, deadline=None)
@given(doc=st.dictionaries(st.text(max_size=6), json_values, max_size=5) | st.lists(json_values,
                                                                                     max_size=5),
       ascii_only=st.booleans(), indent=st.sampled_from([None, 2]))
def test_every_part_maps_back_to_its_place_in_the_string(doc, ascii_only, indent):
    text = json.dumps(doc, ensure_ascii=ascii_only, indent=indent)
    parts = _jsondoc.parts(text, "", True)
    assert parts is not None
    for part in parts:
        value = part[0]
        for a in range(len(value) + 1):
            for b in range(a, min(len(value), a + 4) + 1):
                s, e = _jsondoc.span(part, a, b)
                raw = text[s:e]
                if part[3] is None:
                    assert raw == value[a:b]
                else:
                    assert json.loads(f'"{raw}"') == value[a:b]


def test_escaped_surrogate_pairs_are_one_character():
    text = json.dumps({"k": "\U0001F600 Lena"})  # "😀 Lena"
    (_, (value, _, _, pos)) = _jsondoc.parts(text, "", False)
    assert value == "\U0001F600 Lena"
    s, e = _jsondoc.span((value, "", 0, pos), 2, 6)
    assert text[s:e] == "Lena"


# --- detection on JSON strings -------------------------------------------------------

def test_a_json_string_is_read_with_its_keys():
    doc = json.dumps({"full_name": "helmar biyikli", "plan": "pro"})
    assert ("PERSON", "helmar biyikli") in _hits(doc)
    detect.set_json_text(False)  # read as one string, a lower-case name is never found
    assert ("PERSON", "helmar biyikli") not in _hits(doc)


def test_spans_cover_escapes_in_the_string():
    doc = json.dumps({"full_name": "josé garcía"})  # "josé garcía"
    (hit,) = [h for h in _hits(doc) if h[0] == "PERSON"]
    assert hit[1] == "jos\\u00e9 garc\\u00eda"
    masked = detect.mask_text(doc, detect.detect_text(doc))
    assert json.loads(masked) == {"full_name": "[PII]"}


def test_a_big_json_string_is_read_not_masked_whole(monkeypatch):
    monkeypatch.setenv("TAINTWARD_DETECT_MAX_CHARS", "2000")
    doc = json.dumps([{"id": i, "plan": "pro", "ssn": "234-12-1234"} for i in range(60)])
    assert len(doc) > 2000
    detect.clear_cache()
    masked = detect.mask_text(doc, detect.detect_text(doc))
    rows = json.loads(masked)  # one value over the limit was masked whole
    assert len(rows) == 60 and all(r["plan"] == "pro" and r["ssn"] == "[PII]" for r in rows)


def test_a_repeated_key_is_read_as_text():
    doc = '{"note": "SSN 536-22-8491", "note": "ok"}'
    assert ("US_SSN", "536-22-8491") in _hits(doc)


def test_a_repeated_key_with_the_same_value_is_masked_twice():
    # Parsed, the object has one "ssn"; only the first copy would get a span
    # and the second would stay in the clear.
    doc = '{"ssn": "536228491", "ssn": "536228491"}'
    detect.clear_cache()
    assert "536228491" not in detect.mask_text(doc, detect.detect_text(doc))


def test_values_of_a_json_string_go_to_detection_one_by_one(monkeypatch):
    seen: list[str] = []
    real = detect._analyze_values

    def spy(items, threshold):
        seen.extend(t for t, _ in items)
        return real(items, threshold)

    monkeypatch.setattr(detect, "_analyze_values", spy)
    doc = json.dumps([{"name": f"row {i}", "plan": "pro"} for i in range(50)])
    detect.clear_cache()
    detect.detect_text(doc)
    assert doc not in seen and seen.count("pro") == 50


# --- field / value records -------------------------------------------------------------

@pytest.mark.parametrize("payload", [
    {"field": "ssn", "value": "536228491"},
    {"Key": "social_security_number", "Value": "536228491"},  # AWS tags
    {"name": "ssn", "val": "536228491"},
])
def test_a_value_is_read_under_its_label(payload):
    detect.clear_cache()
    found = {d.entity_type for _, ds in detect.detect_leaves(payload) for d in ds}
    assert "US_SSN" in found
    as_text = json.dumps({"fields": [payload]})
    assert any(t == "US_SSN" for t, _ in _hits(as_text))


def test_a_long_label_or_another_key_is_not_used():
    detect.clear_cache()
    for payload in ({"field": "ssn " * 20, "value": "536228491"},
                    {"field": "ssn", "amount": "536228491"}):
        found = {d.entity_type for _, ds in detect.detect_leaves(payload) for d in ds}
        assert "US_SSN" not in found


# --- redaction keeps JSON valid --------------------------------------------------------

@pytest.mark.parametrize("dest", ["external", "llm", "log"])
def test_a_masked_bare_number_gets_quotes(dest):
    doc = '{"ssn": 536228491, "note": "ssn: 536228491, ok", "id": 7}'
    out = redact_payload(doc, dest)
    data = json.loads(out)  # "ssn": [PII] would not parse
    assert data["ssn"] != 536228491 and isinstance(data["ssn"], str)
    assert "536228491" not in out
    assert data["note"].startswith("ssn: ") and data["id"] == 7
    masked = detect.mask_text(doc, detect.detect_text(doc))
    assert json.loads(masked)["ssn"] == "[PII]"


def test_an_internal_token_for_a_number_stays_a_number():
    out = json.loads(redact_payload('{"ssn": 536228491}', "internal"))
    assert isinstance(out["ssn"], int) and out["ssn"] != 536228491


def test_numbers_inside_strings_are_not_quoted():
    assert _jsondoc.bare_numbers('{"note": "a: 10, b"}', [(13, 15)]) == set()
    assert _jsondoc.bare_numbers('{"n": 10}', [(6, 8)]) == {(6, 8)}
    assert _jsondoc.bare_numbers('not json 10', [(9, 11)]) == set()


# --- one pass ----------------------------------------------------------------------------

def test_masking_many_hits_in_a_long_text_takes_one_pass():
    # Replacing span by span copied the whole text for each hit: about 2 s
    # here. Built from pieces it takes a few milliseconds.
    unit = "x" * 40 + " "
    text = unit * 25_000  # 1 MB
    dets = [detect.Detection("US_SSN", i * len(unit), i * len(unit) + 9, 1.0,
                             detect.Sensitivity.PII, "") for i in range(25_000)]
    t0 = time.perf_counter()
    out = detect.mask_text(text, dets)
    assert time.perf_counter() - t0 < 0.5
    assert out.count("[PII]") == 25_000
    t0 = time.perf_counter()
    out = get_redactor().redact_text(text, dets, "external")
    assert time.perf_counter() - t0 < 1.0
    assert out.count("[PII]") == 25_000


# --- the switch ------------------------------------------------------------------------

def test_switch_off_reads_json_strings_as_text(monkeypatch):
    calls = []
    monkeypatch.setattr(_jsondoc, "parts", lambda *a: calls.append(a) or None)
    detect.set_json_text(False)
    assert not detect.json_text()
    detect.detect_text('{"a": "b"}')
    assert calls == []
    detect.set_json_text(True)
    detect.detect_text('{"a": "b"}')
    assert len(calls) == 1
