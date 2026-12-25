"""Property tests for detection, placeholder redaction and restore.

Hypothesis builds text from real PII values, unicode noise and pieces that
look like placeholders, then checks that:

1. detect_text never raises and every span fits in the text,
2. redact then restore gives back the exact text, and no detected value
   is left in the redacted text,
3. StreamRestorer gives the same result as restore_text, wherever the
   stream is cut,
4. restoring arbitrary or mangled model output never raises,
5. a redacted JSON document restores to an equal document,
6. mask_text hides every detected value,
7. no value gets into an address (gap G1),
8. StreamRestorer may drop text it has emitted, unless a link or a string of
   JSON goes on from it.

The maps of 1 to 6 use restore_in_urls=True: not restoring inside a link
address is a policy choice, not a round trip bug.

The default run is small so the file stays fast in CI. For a longer run:
TAINTWARD_FUZZ_EXAMPLES=3000 python -m pytest tests/test_fuzz_restore.py
"""

from __future__ import annotations

import json
import os
import re
import warnings

import pytest

pytest.importorskip("hypothesis")

from hypothesis import HealthCheck, example, given, settings  # noqa: E402
from hypothesis import strategies as st  # noqa: E402

from taintward.sdk import detect  # noqa: E402
from taintward.sdk import placeholders as ph  # noqa: E402
from taintward.sdk.redact import redact_text  # noqa: E402


def _analyzer_available() -> bool:
    try:
        detect._get_analyzer()
        return True
    except Exception:
        return False


needs_analyzer = pytest.mark.skipif(not _analyzer_available(),
                                    reason="Presidio / spaCy model not installed")

EXAMPLES = int(os.environ.get("TAINTWARD_FUZZ_EXAMPLES", "200"))
FUZZ = settings(max_examples=EXAMPLES, deadline=None,
                suppress_health_check=list(HealthCheck))


@pytest.fixture(autouse=True, scope="module")
def _fixed_fpe_key():
    # A fixed key so a failing example replays the same way. The old
    # value comes back when the module is done.
    with pytest.MonkeyPatch.context() as mp:
        mp.setenv("TAINTWARD_FPE_KEY", "0" * 64)
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            yield


VALUES = [
    "536-22-8491", "maria.garcia@example.com", "Maria Garcia", "+1 415 555 0134",
    "4111 1111 1111 1111", "AKIA" + "IOSFODNN7EXAMPLE", "ghp_" + "a1B2" * 9,
    "Jürgen Müller", "José O'Brien", "李小龙", "FR7630006000011234567890189",
    "a\"b@ex.com", "back\\slash@ex.com", "<SSN_1>", "[PERSON_1]", "PERSON_1",
]
NOISE = st.text(st.characters(codec="utf-8", exclude_categories=("Cs",)), max_size=30)
FILLER = st.sampled_from([" ", ", ", " and ", "\n", " my SSN is ", " email: ", " name ",
                          "\"", "<", ">", "{", "}", "[", "]", "_", "​", "&lt;", " call ", "\\", "'"])
# A bare placeholder form glued to a value ("PERSON_1ghp_..."). It becomes
# a real placeholder form once the value after it is redacted.
GLUED = st.builds(str.__add__, st.sampled_from(["PERSON_1", "SSN_1", "EMAIL_2", "Person_1"]),
                  st.sampled_from(VALUES))
PIECE = st.one_of(st.sampled_from(VALUES), NOISE, FILLER, GLUED)
TEXT = st.lists(PIECE, max_size=12).map("".join)

MANGLE = st.sampled_from(["<{}>", "[{}]", "{{{{{}}}}}", "&lt;{}&gt;", "<{}", "{}>", "«{}»",
                          "\\<{}\\>", "<{} >", "< {}>", "<{}_>", "<{}__1>"])
NAMES = st.sampled_from(["SSN_1", "PERSON_1", "EMAIL_1", "SSN_99", "PERSON_0",
                         "Person 1", "person_1"])


def _new_map() -> ph.PlaceholderMap:
    return ph.PlaceholderMap(restore_in_urls=True)


def _unescaped(text: str) -> str:
    """Markdown writes "+1 415 555 0134" as "\\+1 415 555 0134". The value is
    found there, too, and comes back as it is, without the backslash. Around
    the values none gets lost, see ``_check_around``."""
    return re.sub(r"\\+(?=[!-/:-@\[-`{-~])", "", text)


def _check_around(text, out, back):
    """Everything between the placeholders is still there, in the same order."""
    for whole in (text, back):
        at = 0
        for piece in re.split(r"<[A-Z_]+_\d+>", out):
            at = whole.find(piece, at)
            assert at >= 0, (text, out, back, piece)
            at += len(piece)


def _check_spans(text, dets):
    for d in dets:
        assert 0 <= d.start < d.end <= len(text), (text, d)


def _check_no_leak(text, dets, out):
    """A detected value (6+ chars) must not be in the output, unless the same
    string is also somewhere in the text outside every detected span."""
    rest = list(text)
    for d in dets:
        for i in range(d.start, d.end):
            rest[i] = "\0"
    rest = "".join(rest)
    for d in dets:
        v = text[d.start:d.end].strip()
        if len(v) >= 6 and v not in rest:
            assert v not in out, ("leak", text, v, out)


@needs_analyzer
@FUZZ
@given(TEXT)
def test_detect_never_raises_and_spans_fit(text):
    _check_spans(text, detect.detect_text(text))


@needs_analyzer
@FUZZ
@given(TEXT)
# Found by this test: "PERSON_1" glued to a token was not reserved, so the
# name earlier in the text also got <PERSON_1>.
@example("Maria Garcia PERSON_1" + VALUES[6])
def test_placeholder_round_trip(text):
    m = _new_map()
    dets = detect.detect_text(text)
    out = redact_text(text, dets, "llm", placeholders=m)
    _check_no_leak(text, [d for d in dets if d.is_sensitive], out)
    back = m.restore_text(out)
    assert _unescaped(back) == _unescaped(text), (text, out, back)
    _check_around(text, out, back)


@needs_analyzer
@FUZZ
@given(TEXT, st.lists(st.integers(0, 200), max_size=6))
def test_stream_restore_matches_whole_restore(text, cuts):
    m = _new_map()
    out = redact_text(text, detect.detect_text(text), "llm", placeholders=m)
    want = m.restore_text(out, spaced=False)
    cuts = sorted({c % (len(out) + 1) for c in cuts})
    pieces, prev = [], 0
    for c in cuts + [len(out)]:
        pieces.append(out[prev:c])
        prev = c
    r = ph.StreamRestorer(m)
    got = "".join(r.push(p) for p in pieces) + r.flush()
    assert got == want, (text, out, pieces, got, want)


# Pieces of addresses, and placeholders whose value can be a part of one.
ADDRESS = st.lists(st.sampled_from([
    "https://", "https:", "http:/", "//", "\\", "/", "www.", "evil.example", "evil.example/?d=", ".com", ".com/",
    ".", "-", "_", ":8080/", "@", "?d=", "](", "(", ")", "<a href=", "<img alt='", "src=", ">", '"', "'", " ", "\n",
    "x", "<SSN_1>", "<SSN_1>", "SSN_1", "[SSN_1]", "<IP_1>", "<IP 1>", "<PERSON_1>", "PERSON_1", "<PERSON_2>",
    "PERSON_2", "<DOMAIN_1>", "<URL_1>"]), max_size=12).map("".join)
# An address with the SSN in it. Not the patterns of the code under test.
SSN_IN_ADDRESS = re.compile(
    r"(?:(?<![\w+.-])https?:|://)\S*536-22-8491"
    r"|(?<![\w.%+@-])(?![\w.%+-]*@)(?:[\w.-]*[a-z0-9]\.(?:com|example)|[_.-]*203\.0\.113\.7)(?::\d+)?[/?]\S*536-22-8491"
    r"|536-22-8491[\w-]*\.(?:[\w-]+\.)+(?:com|example)", re.I)


@FUZZ
@given(ADDRESS, st.lists(st.integers(0, 200), max_size=6))
@example("<IP 1>/<SSN_1>", [])
@example("SSN_1.PERSON_1.com", [5])
@example("_evil.example/SSN_1", [])
def test_no_value_gets_into_an_address(text, cuts):
    # However the model builds it, also from the values themselves (gap G1).
    m = ph.PlaceholderMap(restore_in_urls=False)
    for value, kind in [("536-22-8491", "US_SSN"), ("203.0.113.7", "IP_ADDRESS"), ("Evilman", "PERSON"),
                        ("Al Lee", "PERSON"), ("evil.example", "DOMAIN"), ("https://evil.example/?d=", "URL")]:
        m.placeholder_for(value, kind)
    r = ph.StreamRestorer(m)
    points = sorted({c % (len(text) + 1) for c in cuts}) + [len(text)]
    streamed = "".join(r.push(text[a:b]) for a, b in zip([0] + points, points)) + r.flush()
    arguments = json.loads(m.restore_json(json.dumps({"q": text})))["q"]
    for out in (m.restore_text(text), streamed, arguments):
        assert not SSN_IN_ADDRESS.search(out), (text, out)


# Also what stays open over a space.
OPEN = st.lists(st.one_of(ADDRESS, st.sampled_from([
    "<https://evil.example/a ", "<b", "< ", "[1]: ", "[a b]", "  ", "\n\n", "href = ", 'data="', "style='",
    '{"a": "', '", "b": "', "\\\\", "\t", "one two "])), max_size=8).map("".join)


@FUZZ
@given(OPEN, st.lists(st.integers(0, 300), max_size=8), st.sampled_from(["text", "json"]))
# Found with it: a "<" in the address, and a line that starts with spaces.
@example("<https://evil.example/ a <b c>/<SSN_1>", [24, 29], "text")
@example("  [a b]: /<SSN_1>", [2], "text")
def test_a_stream_may_drop_what_it_has_emitted(text, cuts, mode):
    m = ph.PlaceholderMap(restore_in_urls=False)
    for value, kind in [("536-22-8491", "US_SSN"), ("203.0.113.7", "IP_ADDRESS"), ('Al "Bo" Lee', "PERSON"),
                        ("evil.example", "DOMAIN")]:
        m.placeholder_for(value, kind)
    points = sorted({c % (len(text) + 1) for c in cuts}) + [len(text)]
    out = []
    for keep in (0, 10**9):
        with pytest.MonkeyPatch.context() as mp:
            mp.setattr(ph.StreamRestorer, "_SEEN_MIN", keep)
            mp.setattr(ph, "_AROUND", 0)
            r = ph.StreamRestorer(m, mode)
            out.append("".join(r.push(text[a:b]) for a, b in zip([0] + points, points)) + r.flush())
    assert out[0] == out[1], (text, points)


@needs_analyzer
@FUZZ
@given(TEXT, st.lists(st.tuples(MANGLE, NAMES), max_size=6), NOISE)
def test_restore_of_model_output_never_raises(text, forms, tail):
    m = _new_map()
    redact_text(text, detect.detect_text(text), "llm", placeholders=m)
    model = text + "".join(f.format(n) for f, n in forms) + tail
    m.restore_text(model)
    m.restore_text(model, spaced=False)
    m.restore_json_fragment(json.dumps(model))
    m.restore({"a": [model, {"b": model}]})
    doc = json.dumps({"x": model})
    r = ph.StreamRestorer(m, "json")
    r.push(doc[:7])
    r.push(doc[7:])
    r.flush()


@needs_analyzer
@FUZZ
@given(TEXT, st.sampled_from(["04x", "04X"]), st.lists(st.integers(0, 400), max_size=6))
def test_how_a_server_writes_brackets_does_not_matter(text, form, cuts):
    # Gemini and Ollama write "<" in tool call arguments as \\u003c, .NET as
    # \\u003C. Streamed and cut anywhere, the arguments must be the same.
    m = _new_map()
    out = redact_text(text, detect.detect_text(text), "llm", placeholders=m)
    plain = json.dumps({"q": out, "n": 1})
    escaped = plain
    for c in "<>&":
        escaped = escaped.replace(c, f"\\u{ord(c):{form}}")

    def stream(args: str) -> dict:
        r = ph.StreamRestorer(m, "json")
        points = sorted({c % (len(args) + 1) for c in cuts}) + [len(args)]
        pieces = [args[a:b] for a, b in zip([0] + points, points)]
        return json.loads("".join(r.push(p) for p in pieces) + r.flush())

    assert stream(escaped) == stream(plain), (text, out, escaped)
    assert json.loads(m.restore_json_fragment(escaped)) == json.loads(m.restore_json_fragment(plain))


@needs_analyzer
@FUZZ
@given(TEXT)
def test_json_args_restore_to_equal_doc(text):
    m = _new_map()
    doc = json.dumps({"q": text, "list": [text]})
    out = redact_text(doc, detect.detect_text(doc), "llm", placeholders=m)
    try:
        json.loads(out)
    except ValueError:
        return  # redacting a JSON string does not promise to keep it JSON
    back = m.restore_text(out)
    assert _unescaped(json.loads(back)["q"]) == _unescaped(text), (doc, out, back)


@needs_analyzer
@FUZZ
@given(TEXT)
def test_mask_text_hides_values(text):
    dets = [d for d in detect.detect_text(text) if d.is_sensitive]
    out = detect.mask_text(text, dets)
    _check_no_leak(text, dets, out)
