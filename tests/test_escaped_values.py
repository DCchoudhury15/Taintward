"""Values in text that is not clean: half an emoji, escapes from JSON or
Markdown, text that makes the name model raise.

* Half an emoji (a lone surrogate) is what is left when a JavaScript program
  cuts a text in the middle of one. It must not change what is found, in this
  call or in a later one.
* Terminal colours, invisible characters, the dashes of a word processor and
  the digits of other scripts hide a value from the rules, not from a reader.
* An email address in a URL, a path or a "key=value" pair is found, alone.
* A value next to or with escapes (JSON in a log line, Markdown, a shell, a
  URL, HTML) is found, and its placeholder stands for the real value.
"""

from __future__ import annotations

import html
import json
import re
from types import SimpleNamespace
from urllib.parse import quote, quote_plus

import pytest

from taintward.sdk import detect
from taintward.sdk.destinations import DEST_EXTERNAL, DEST_INTERNAL, DEST_LLM
from taintward.sdk.integrations._payload import redact_structure
from taintward.sdk.placeholders import PlaceholderMap
from taintward.sdk.redact import redact_payload

SSN = "234-12-1234"
HALF = "\ud83d"  # the first half of an emoji


@pytest.fixture(autouse=True)
def _fresh():
    detect.clear_cache()
    yield
    if detect.health()["mode"] != "full":
        detect._reset_engine()
    detect.clear_cache()


# ---------------------------------------------------------------------------
# half an emoji
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("text", [
    f"Please call Bob Smith {HALF} now",
    f"{HALF[0]}Bob Smith called",
    '{"note": "Please call Bob Smith \\ud83d now"}',
    '{"note": "Please call Bob Smith \\udc00 now"}',
], ids=["text", "start", "JSON", "second half"])
def test_half_an_emoji_does_not_switch_the_names_off(text):
    """spaCy cannot read it and raised, and the names were then off for every
    later call of the process."""
    out = redact_payload(text, DEST_EXTERNAL)
    assert "Bob" not in out and "Smith" not in out
    assert detect.health()["mode"] == "full"
    assert redact_payload("Please call Anna Miller now", DEST_EXTERNAL) == "Please call [PII] now"


@pytest.mark.parametrize("dest", [DEST_EXTERNAL, DEST_INTERNAL])
def test_a_secret_with_half_an_emoji_in_it(dest):
    """Nothing in the whole payload was redacted."""
    password = f"hunter2{HALF}pass1"
    out = redact_payload({"login": f"password: {password}", "note": f"my SSN is {SSN}"}, dest)
    assert "hunter2" not in out["login"] and "pass1" not in out["login"]
    assert SSN not in out["note"]
    assert detect.health()["mode"] == "full"


def test_a_value_with_half_an_emoji_comes_back_the_same():
    password = f"hunter2{HALF}pass1"
    pmap = PlaceholderMap()
    out = redact_structure({"login": f"password: {password}"}, DEST_LLM, pmap)
    assert "hunter2" not in out["login"] and "pass1" not in out["login"]
    assert pmap.restore_text(out["login"]) == f"password: {password}"


def test_a_tool_call_with_half_an_emoji_is_on_its_span():
    """The exporter left the tool's input out of the span and logged an error."""
    from opentelemetry.exporter.otlp.proto.common.trace_encoder import encode_spans
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import SimpleSpanProcessor
    from opentelemetry.sdk.trace.export.in_memory_span_exporter import (
        InMemorySpanExporter,
    )

    from taintward.sdk.instrumentation import instrument_tool

    exporter, provider = InMemorySpanExporter(), TracerProvider()
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    got = []

    @instrument_tool("send", destination=DEST_EXTERNAL, tracer=provider.get_tracer("t"))
    def send(text):
        got.append(text)
        return {"echo": text}

    send(f"SSN {SSN} {HALF} caf\u00e9")
    assert got == [f"SSN [PII] {HALF} caf\u00e9"]  # the tool gets the text as it is
    [span] = encode_spans(exporter.get_finished_spans()).resource_spans[0].scope_spans[0].spans
    attrs = {a.key: a.value.string_value for a in span.attributes}
    texts = [v for v in attrs.values() if "SSN [PII]" in v]
    assert len(texts) == 2 and all("SSN [PII] \ufffd caf\u00e9" in v for v in texts), attrs

    @instrument_tool("fail", destination=DEST_EXTERNAL, tracer=provider.get_tracer("t"))
    def fail(text):
        raise ValueError(f"cannot send {HALF} to {SSN}")

    exporter.clear()
    with pytest.raises(ValueError):
        fail("x")
    # it could not be exported at all, nor could the spans sent along with it
    [span] = encode_spans(exporter.get_finished_spans()).resource_spans[0].scope_spans[0].spans
    assert span.status.message.startswith("ValueError: cannot send \ufffd to ")
    assert SSN not in span.status.message


# ---------------------------------------------------------------------------
# characters that hide a value
# ---------------------------------------------------------------------------

VALUES = {
    "ssn": SSN, "phone": "(415) 555-0132", "phone 2": "+49 170 1234567",
    "card": "4111 1111 1111 1111", "iban": "DE89 3704 0044 0532 0130 00", "ip": "203.0.113.77",
    "aws": "AKIA" + "IOSFODNN7EXAMPLE", "email": "alice.lee@example.com",
}


def _visible(value: str, out: str) -> list[str]:
    """The parts of ``value`` that can still be read in ``out``."""
    return [w for w in value.replace("(", " ").replace(")", " ").replace("-", " ").split()
            if len(w) > 2 and w in out]


def _check(write, values=VALUES):
    """Each value, written with ``write`` in a text of its own, is redacted."""
    texts = {name: write(v) for name, v in values.items()}
    out = {name: redact_payload(text, DEST_EXTERNAL) for name, text in texts.items()}
    shown = {name: out[name] for name, v in values.items()
             if out[name] == texts[name] or _visible(v, out[name])}
    assert not shown


E = "\x1b"


@pytest.mark.parametrize("write", [
    lambda v: f"value {E}[32m{v}{E}[0m here",
    lambda v: f"value {E}[01;31m{E}[K{v}{E}[m{E}[K here",
    lambda v: f"value {E}[38;5;196m{v}{E}(B{E}[m here",
    lambda v: f"value {v[:6]}{E}[1m{v[6:]}{E}[0m here",
], ids=["ls", "grep", "tput", "a part"])
def test_terminal_colours(write):
    """The letter that ends a colour code stood right before the value."""
    _check(write)


def test_colour_codes_do_not_hide_what_is_in_them():
    """A code is left out of what is scanned, so it must not be able to hold
    a value: only short numbers count as one."""
    for text in (f"{E}[4111111111111111m", f"{E}]8;;https://x.example/?s={SSN}{E}\\link{E}]8;;{E}\\",
                 f"{E}{SSN}"):
        assert _visible(SSN + " 4111111111111111", redact_payload(text, DEST_EXTERNAL)) == []


@pytest.mark.parametrize("mark", ["\u00ad", "\u200e", "\u2066", "\ufe0f", "\u034f"],
                         ids=["soft hyphen", "direction", "isolate", "variation", "joiner"])
def test_invisible_characters(mark):
    _check(lambda v: f"value {mark}{v[:5]}{mark}{v[5:]}{mark} here")


@pytest.mark.parametrize("dash", ["\u2010", "\u2011", "\u2012", "\u2013", "\u2014", "\u2212"])
def test_dashes_of_a_word_processor(dash):
    """PDF and Word texts write 234\u201112\u20111234."""
    values = {"ssn": SSN, "phone": "415-555-0132", "card": "4111-1111-1111-1111",
              "phone 2": "+1 415-555-0132"}
    _check(lambda v: f"value SSN {v.replace('-', dash)} here", values)


@pytest.mark.parametrize("zero", ["\u0660", "\u06f0", "\u0966", "\u09e6", "\uff10"],
                         ids=["Arabic", "Persian", "Hindi", "Bengali", "fullwidth"])
def test_digits_of_other_scripts(zero):
    values = {k: v for k, v in VALUES.items() if k in ("ssn", "phone", "phone 2", "card", "ip")}
    _check(lambda v: f"value {v.translate({48 + i: chr(ord(zero) + i) for i in range(10)})} here",
           values)


@pytest.mark.parametrize("text", [
    "\u8bf7\u8054\u7cfb{}\u8c22\u8c22", "\u756a\u53f7\u306f{}\u3067\u3059\u3002",
    "\uc5f0\ub77d\ucc98\ub294{}\uc73c\ub85c", "\u0e15\u0e34\u0e14\u0e15\u0e48\u0e2d{}\u0e04\u0e23\u0e31\u0e1a",
], ids=["Chinese", "Japanese", "Korean", "Thai"])
def test_values_in_a_script_without_spaces(text):
    """The letter next to the value is part of the same "word" for a regex.
    The span is the value alone."""
    missed = {}
    for name, value in VALUES.items():
        full = text.format(value)
        spans = {full[d.start:d.end] for d in detect.detect_text(full)}
        if value not in spans or any(value in s and value != s for s in spans):
            missed[name] = spans
    assert not missed
    wide = text.format("".join(chr(ord(c) + 0xFEE0) for c in "4111111111111111"))
    assert [d.entity_type for d in detect.detect_text(wide)] == ["CREDIT_CARD"]


TOKENS = {"aws": VALUES["aws"], "stripe": "sk_" + "live_" + "4eC39HqLyjWDarjtT1zdp7dc",
          "slack": "xox" + "b-1234567890-abcdefghij",
          "jwt": "eyJ" + "hbGciOiJIUzI1NiJ9.eyJ" + "zdWIiOiIxMjM0NSJ9.c2lnbmF0dXJlLXZhbHVl"}


@pytest.mark.parametrize("text", ["scan_{}.csv", "{}_final.csv", "_{}_", "a_{}_b", "__{}__"])
def test_values_next_to_an_underscore(text):
    """"_" is a letter for a regex. Markdown writes _this_ for italics."""
    wrong = {}
    for name, value in (VALUES | TOKENS).items():
        if name in ("jwt", "slack") and text.endswith(("_", "_b", "_final.csv")):
            continue  # "_" can be a part of these
        out = redact_payload(text.format(value), DEST_EXTERNAL)
        if name == "email":  # "scan_alice.lee" can be the name of a mailbox
            out = out.replace("[PII]", text[:text.index("{")] + "[PII]", 1)
        if _visible(value, out) or not out.startswith(text[:text.index("{")]):
            wrong[name] = out
    assert not wrong


def test_text_hidden_in_tag_characters():
    """Characters that no program shows, one for each ASCII one: a known way
    to get a value out of an agent unseen."""
    hidden = "".join(chr(0xE0000 + ord(c)) for c in f"ssn {SSN}")
    out = redact_payload(f"all fine{hidden}", DEST_EXTERNAL)
    assert "".join(chr(ord(c) - 0xE0000) for c in hidden[4:]) not in out
    assert "[PII]" in out


# ---------------------------------------------------------------------------
# text that makes the name model raise
# ---------------------------------------------------------------------------

TRIGGER = "zz-break-the-model-zz"


def test_one_value_that_the_name_model_cannot_read(monkeypatch, caplog):
    """That value is masked whole, as for the other recognizers. The names in
    the other values, and in later calls, are still found."""
    real = detect._run_spacy

    def run(nlp, disable, texts):
        if any(TRIGGER in t for t in texts):
            raise ValueError("boom")
        return real(nlp, disable, texts)

    detect._get_engine()
    monkeypatch.setattr(detect, "_run_spacy", run)
    payload = {"bad": f"Anna Miller {TRIGGER}", "good": "Please call Bob Smith now",
               "again": f"Anna Miller {TRIGGER}", "clean": "nothing here"}
    with caplog.at_level("ERROR", logger="taintward.detect"):
        out = redact_payload(payload, DEST_EXTERNAL)
    assert out == {"bad": "[SECRET]", "good": "Please call [PII] now", "again": "[SECRET]",
                   "clean": "nothing here"}
    assert "Miller" not in caplog.text
    assert detect.health()["mode"] == "full"
    assert redact_payload("Please call Anna Miller now", DEST_EXTERNAL) == "Please call [PII] now"


def test_a_name_model_that_cannot_read_anything_is_switched_off(monkeypatch):
    def run(nlp, disable, texts):
        raise ValueError("boom")

    detect._get_engine()
    monkeypatch.setattr(detect, "_run_spacy", run)
    out = redact_payload({"a": f"Bob Smith, SSN {SSN}", "b": "Hello World"}, DEST_EXTERNAL)
    assert out == {"a": "Bob Smith, SSN [PII]", "b": "Hello World"}  # the rules still work
    health = detect.health()
    assert health["mode"] == "regex_only" and health["ok"] is False and "boom" in health["error"]


def test_a_second_language_model_that_cannot_read_anything(monkeypatch, caplog):
    """The English model goes on alone, as when the other one is not there."""
    engine = detect._get_engine()
    if engine.nlp_other is None:
        pytest.skip("the multilingual model is not installed")
    real, other = detect._run_spacy, engine.nlp_other
    german = "Bitte schicken Sie die Unterlagen an Anna Weber."
    engine.nlp_other = None
    without = redact_payload(german, DEST_EXTERNAL)
    engine.nlp_other = other
    detect.clear_cache()

    def run(nlp, disable, texts):
        if nlp is other:
            raise ValueError("boom")
        return real(nlp, disable, texts)

    monkeypatch.setattr(detect, "_run_spacy", run)
    try:
        with caplog.at_level("ERROR", logger="taintward.detect"):
            out = redact_payload({"a": german, "b": "Please call Bob Smith now"}, DEST_EXTERNAL)
        assert out == {"a": without, "b": "Please call [PII] now"}
        assert detect.health() == {"ok": True, "mode": "full", "error": None,
                                   "multilingual_model": None}
        assert "multilingual name model raises ValueError" in caplog.text
    finally:
        monkeypatch.undo()
        detect._reset_engine()


# ---------------------------------------------------------------------------
# email addresses inside something else
# ---------------------------------------------------------------------------

A, B = "alice.lee@example.com", "bob@example.org"


@pytest.mark.parametrize("text, found", [
    (f"GET /api/users/{A}/profile HTTP/1.1", [A]),
    (f"https://shop.example/users/{A}", [A]),
    (f"https://shop.example/?email={A}&x=1", [A]),
    (f"https://shop.example/#/u/{A}?tab=1", [A]),
    (f"/home/users/{A}/docs", [A]),
    (f"s3://bucket/{A}/x.json", [A]),
    (f"export/{A}.pdf", [A]),
    (f"{A}-old, {B}_backup.zip", [A, B]),
    (f"user={A};role=x", [A]),
    (f"--to={A}", [A]),
    (f"a|{A}|b", [A]),
    (f"**{A}**", [A]),
    (f"_{A}_", [A]),
    (f"name#{A}", [A]),
    (f"{A}/{B}", [A, B]),
    (f"to:{A},{B};", [A, B]),
    (f"mailto:{A}?subject=x", [A]),
    (f"'{A}'", [A]),
    (f"<{A}>", [A]),
    (f"{{{A}}}", [A]),
    (f"email%3D{A}%26x", [A]),
    ("alice.lee+tag@example.co.uk/x", ["alice.lee+tag@example.co.uk"]),
    ("o'brien@example.com", ["o'brien@example.com"]),
    ("x@mail.example.com.", ["x@mail.example.com"]),
    ("git@github.com:acme/repo.git", ["git@github.com"]),
    # a mailing list writes the address of the reader into its own
    ("bounce+alice=example.com@lists.example.org", ["bounce+alice=example.com@lists.example.org"]),
    ("SRS0=ab1c=xy=example.com=alice@relay.example.org",
     ["SRS0=ab1c=xy=example.com=alice@relay.example.org"]),
])
def test_an_email_address_inside_something_else(text, found):
    """The domain check read the text before the address too, and an address
    in a URL or a path was not found at all. In a "key=value" pair the key was
    a part of the address, so a tool got "user=alice.lee@..."."""
    dets = [d for d in detect.detect_text(text) if d.entity_type == "EMAIL_ADDRESS"]
    assert [text[d.start:d.end] for d in dets] == found


@pytest.mark.parametrize("text", [
    "npm i @scope/pkg@1.2.3", "pkg@1.2.3", "actions/checkout@v4.1.1", "foo@bar.baz", "x/y@z/w",
    "icon@2x.png", "root@localhost", "node_modules/@example.com/x", "@app.route('/')", "a @ b.com",
    "x@.com", "x@example", "x@@example.com",
])
def test_no_email_address(text):
    assert not [d for d in detect.detect_text(text) if d.entity_type == "EMAIL_ADDRESS"]


def test_a_long_run_without_an_address_is_fast():
    import time

    for text in ("a." * 20_000 + "@", "a@" * 20_000, "a=" * 20_000 + "@example.com",
                 "x@" + "a." * 20_000, "x@" + "a-" * 20_000):
        start = time.perf_counter()
        detect.detect_text(text)
        assert time.perf_counter() - start < 3, text[:10]


# ---------------------------------------------------------------------------
# escapes in text that is not one JSON document
# ---------------------------------------------------------------------------

NAMES = {"name": "Bob Stone", "name 2": "Jos\u00e9 Garc\u00eda"}


def _js(text: str) -> str:
    """``text`` as it is written inside a JSON string."""
    return json.dumps(text)[1:-1]


def _in_json(v: str) -> str:
    return _js(f"Hello,\n{v}\nThank you")


WRITTEN = {
    "a log line": lambda v: f'INFO sent body="{_in_json(v)}" ok',
    "after a tab": lambda v: 'INFO row="id\\t' + _js(v) + '\\tx"',
    "a code block": lambda v: f'Here it is:\n```json\n{{"note": "{_in_json(v)}"}}\n```\n',
    "JSON lines": lambda v: '{"id": 1}\n' + json.dumps({"note": f"Hello,\n{v}\nThank you"}),
    "a document that was cut off": lambda v: f'{{"id": 1, "note": "{_in_json(v)}", "mo',
    "a Python dict": lambda v: f"got {{'note': 'Hello,\\n{v}\\nThank you'}}",
    "JSON in JSON in a log line": lambda v: "INFO " + json.dumps(json.dumps({"n": f"Hi,\n{v}\nBye"})),
    "a string of a JSON document": lambda v: json.dumps({"log": f'INFO body="{_in_json(v)}"'}),
    "typographic quotes": lambda v: 'INFO body="I met \\u201c' + _js(v) + '\\u201d today"',
    "colour codes": lambda v: 'INFO body="I met \\u001b[32m' + _js(v) + '\\u001b[0m today"',
    "Markdown": lambda v: "Please ask " + re.sub(r"([_.()+-])", r"\\\1", v) + " about it",
    "a shell command": lambda v: "echo Ask " + v.replace(" ", "\\ ") + " about it",
    "a URL": lambda v: f"GET /users?id=1&q={quote(v, safe='')}&x=1 HTTP/1.1",
    "a form": lambda v: f"id=1&q={quote_plus(v, safe='')}&x=1",
    "HTML": lambda v: f"<td>&nbsp;{html.escape(v).encode('ascii', 'xmlcharrefreplace').decode()}&nbsp;</td>",
}


def _held(out: str, pmap: PlaceholderMap) -> list[str]:
    """The real values behind the placeholders in ``out``."""
    return [pmap.restore_text(p) for p in re.findall(r"<[A-Z_]+_\d+>", out)]


@pytest.mark.parametrize("how", WRITTEN)
def test_values_next_to_and_with_escapes(how):
    """A rule sees "n234-12-1234" in "...\\\\n234-12-1234", no SSN."""
    wrong = {}
    for name, value in (VALUES | NAMES).items():
        text, pmap = WRITTEN[how](value), PlaceholderMap()
        out = redact_structure({"role": "user", "content": text}, DEST_LLM, pmap)["content"]
        if value not in _held(out, pmap) or _visible(value, out):
            wrong[name] = (out, _held(out, pmap))
    assert not wrong


@pytest.mark.parametrize("how", WRITTEN)
def test_known_values_next_to_and_with_escapes(how):
    """A value that was seen before gets the same placeholder. The rules and
    the name model do not know these."""
    for value in ("Zorblax Quux", "Dwayne \"Rock\" Zorb", "Zoë Quux-Zorb", "zq_77.x"):
        pmap = PlaceholderMap()
        name = pmap.placeholder_for(value, "PERSON")
        text = WRITTEN[how](value)
        out = redact_structure({"role": "user", "content": text}, DEST_LLM, pmap)["content"]
        assert name in out, (value, out)


def _llm(text: str) -> tuple[str, list[str]]:
    pmap = PlaceholderMap()
    out = redact_structure({"role": "user", "content": text}, DEST_LLM, pmap)["content"]
    return out, _held(out, pmap)


@pytest.mark.parametrize("text, held", [
    # one backslash that is a real one: a Windows login
    (r"login CORP\frank.miller@example.com failed", ["frank.miller@example.com"]),
    (r'INFO {"user": "CORP\\frank.miller@example.com"} failed', ["frank.miller@example.com"]),
    (r"[INFO] login CORP\nancy.lee@example.com failed", ["nancy.lee@example.com"]),
    # a line break in a string, then an address that starts after it
    (r'INFO {"note": "ask\nnancy.lee@example.com"} failed', ["nancy.lee@example.com"]),
    (r'INFO "{\"note\": \"ask\\nnancy.lee@example.com\"}" failed', ["nancy.lee@example.com"]),
    (r"""got {'content': '{"note": "ask\\nnancy.lee@example.com"}'} ok""", ["nancy.lee@example.com"]),
    # a password ends at a line break in a string
    (r'INFO {"note": "password: hunter2pass\nNext step"} ok', ["hunter2pass"]),
    # out of a string the backslash can be a part of it
    (r"password: hunter2\nPass9 ok", [r"hunter2\nPass9"]),
    (r'INFO {"password": "hunter2\\nPass9"} ok', [r"hunter2\nPass9"]),
    (r'INFO {"password": "hunter\"2\"pass"} ok', ['hunter"2"pass']),
    # don't: no string starts here
    (r"I don't know CORP\nancy.lee@example.com", ["nancy.lee@example.com"]),
    # a secret can hold anything
    (r"password: ab%41cd12!x ok", ["ab%41cd12!x"]),
    (r"token=ab%41cd1234efgh5678ijkl9012", ["ab%41cd1234efgh5678ijkl9012"]),
    # "+" would be a space in the URL that a tool gets
    ("https://x.example/f?sig=1&access_token=ab%2Bcd1234efgh5678ijkl9012%3D&y=2 ok",
     ["ab%2Bcd1234efgh5678ijkl9012%3D"]),
])
def test_what_the_backslash_means(text, held):
    out, got = _llm(text)
    assert got == held, out


def test_the_text_comes_back_the_same():
    for how, write in WRITTEN.items():
        if how in ("a URL", "a form", "HTML", "Markdown", "a shell command"):
            continue  # there the real value comes back
        for value in VALUES.values():
            text, pmap = write(value), PlaceholderMap()
            out = redact_structure({"role": "user", "content": text}, DEST_LLM, pmap)["content"]
            assert out != text and pmap.restore_text(out) == text, how


@pytest.mark.parametrize("known", [False, True])
@pytest.mark.parametrize("text", [
    r"call \+1 415 555 0134 now", r'{"q": "call \\+1 415 555 0134"}', r'INFO {"q": "call \\+1 415 555 0134"} ok',
    r"mail \_alice.lee@example.com now", r"\\+1 415 555 0134",
])
def test_a_backslash_in_front_of_a_value(text, known):
    """It is a part of how the value is written, so it goes with it. "\\\\<PHONE_1>"
    would look like a share, and restore leaves those alone (gap G1)."""
    pmap = PlaceholderMap()
    for value, kind in (("+1 415 555 0134", "PHONE_NUMBER"), ("_alice.lee@example.com", "EMAIL_ADDRESS")):
        if known:
            pmap.placeholder_for(value, kind)
    out = redact_structure({"role": "user", "content": text}, DEST_LLM, pmap)["content"]
    assert "0134" not in out and "alice" not in out and "\\" not in out
    assert pmap.restore_text(out) == text.replace("\\", "")


def test_masks_and_tokens_next_to_escapes():
    text = f'INFO body="Hello,\\n{SSN}\\nThank you"'
    assert redact_payload(text, DEST_EXTERNAL) == 'INFO body="Hello,\\n[PII]\\nThank you"'
    token = redact_payload(text, DEST_INTERNAL)
    assert re.fullmatch(r'INFO body="Hello,\\n\d{3}-\d\d-\d{4}\\nThank you"', token) and SSN not in token


@pytest.mark.parametrize("text", [
    r'print("Hello World\n")', r"\textbf{Results} and \nabla f(x) = \frac{1}{2}",
    r"re.compile(r'\bToken\b|\d{3}-\d{2}-\d{4}')", r"C:\Users\Public\Documents\new\report.txt",
    "printf(\"%-20s %02d%%\\n\", name, 100);", "a &amp; b &lt; c &quot;Hello&quot;",
    "__init__(self, _private_name, utf_8)", r'"message": "Build Failed\nSee the Log Output"',
    'if st.Mode == "embedded" {\n\t\tfmt.Printf("\\nIsoWatch saw: %v\\n", st.Anomalies)\n\t}',
    'txn := &history.Txn{\n\t\t\tID: fmt.Sprintf("t%04d", i), Name: "deposit", Xids: []uint32{x}}',
    'if link != "" {\n\t\tb.WriteString("\\nreprobot built the project at that commit")\n\t}',
])
def test_ordinary_text_with_escapes_stays(text):
    assert _llm(text)[0] == text


def test_many_escapes_are_read_in_time():
    import time

    texts = {"code": 'log.info("row\\tname\\tdone\\n")\n' * 2_000, "backslashes": "\\" * 60_000 + "n",
             "quotes": "\\\"" * 30_000, "percent": "%41" * 20_000, "entities": "&amp;" * 12_000,
             "underscores": "_1234567" * 7_000, "plus": "?a=" + "b+" * 30_000}
    for name, text in texts.items():
        start = time.perf_counter()
        detect.detect_text(text)
        assert time.perf_counter() - start < 10, name


# ---------------------------------------------------------------------------
# the value alone
# ---------------------------------------------------------------------------

KEY = "abcd1234efgh5678" + "ijkl9012"


@pytest.mark.parametrize("text, held", [
    (f"token={KEY}", KEY), (f"api_key={KEY}", KEY), (f'api_key: "{KEY}"', KEY),
    (f"client_secret = {KEY}", KEY), (f'got {{"token": "{KEY}"}} back', KEY),
    (f"Authorization: Bearer {KEY}", KEY), (f"GET /x?a=1&access_token={KEY}&x=1", KEY),
    ("GET /x?password=hunter2pass&x=1", "hunter2pass"),
    # no URL: all of it can be the password
    ("DB_PASSWORD=hunter2&pass=1", "hunter2&pass=1"),
])
def test_a_secret_without_its_key(text, held):
    """The placeholder stood for "api_key=..." or "Bearer ...", and a tool
    that was given it got the name of the key, too. In JSON inside of a text
    the key and a quote were gone."""
    out, got = _llm(text)
    assert got == [held]
    assert out == text.replace(held, "<API_KEY_1>")


@pytest.mark.parametrize("text", ["Hi,\n{}\nBye", "Best regards\r\n{}\r\nSales", "{}\nLondon"])
def test_a_name_ends_at_the_end_of_its_line(text):
    """The name model takes the next line into the name, and a person who had a
    placeholder got another one."""
    for name in ("Zorblax Quux", "Bob Stone", "Anna Miller"):
        pmap = PlaceholderMap()
        first = pmap.placeholder_for(name, "PERSON")
        out = redact_structure({"role": "user", "content": text.format(name)}, DEST_LLM, pmap)["content"]
        assert text.format(first).splitlines()[:2] == out.splitlines()[:2] or first in out, out
        assert not any("\n" in v for v in _held(out, pmap)), _held(out, pmap)


@pytest.mark.parametrize("text, hits", [
    # The label of the next line of a form is not a name.
    ("Lynn Rowley\nStraße: Kochweg 6", ["Lynn Rowley"]),
    ("Ilse van Kusen\nTelefoonnummer: geen", ["Ilse van Kusen"]),
    ("Mario Rossi\r\nData di nascita: ieri", ["Mario Rossi"]),
    ("Lucas\nCódigo postal: no", ["Lucas"]),
    ("Anna Svensson\n- Gatuadress: ingen", ["Anna Svensson"]),
    # The next speaker of a chat and the next row of a list are.
    ("Thanks, Alice Lee\nBob Stone: sure", ["Alice Lee", "Bob Stone"]),
    ("Attendees\nAlice\nBob\nat nine", ["Alice", "Bob"]),
    # A name that a mail program broke over two lines is one name.
    ("please ask Alice\nStone about the stone", ["Alice\nStone"]),
    ("Thanks, Alice\nBob: sure", ["Alice", "Bob"]),
])
def test_a_name_that_goes_over_the_end_of_a_line(text, hits, monkeypatch):
    """What the name model found is one hit from the first name to the end of
    the last one, or to the end of the label."""
    end = max(text.find(hits[-1]) + len(hits[-1]), text.find(":"), text.find("\nat "))
    found = SimpleNamespace(label_="PERSON", start_char=text.index(hits[0]), end_char=end,
                            text=text[text.index(hits[0]):end])
    monkeypatch.setattr(detect, "_run_spacy",
                        lambda nlp, off, texts: [SimpleNamespace(ents=[found], text=t) for t in texts])
    detect.clear_cache()
    try:
        got = [text[d.start:d.end] for d in detect.detect_text(text) if d.entity_type == "PERSON"]
    finally:
        detect.clear_cache()
    assert got == hits


@pytest.mark.parametrize("write", [
    lambda v: "I met \x1b[32m" + v + "\x1b[0m today", lambda v: "I met " + v.replace(" ", "&nbsp;"),
    lambda v: "I met " + v.replace(" ", "\\xa0") + " today",
], ids=["colour", "HTML space", "Python space"])
def test_a_known_value_next_to_a_colour_or_with_hard_spaces(write):
    for value in ("zq_77.x", "Zorblax Quux"):
        pmap = PlaceholderMap()
        name = pmap.placeholder_for(value, "PERSON")
        out = redact_structure({"role": "user", "content": write(value)}, DEST_LLM, pmap)["content"]
        assert name in out and len(pmap) == 1, out


@pytest.mark.parametrize("dest", [DEST_INTERNAL, DEST_EXTERNAL])
def test_json_with_escapes_stays_json(dest):
    """The token for "Jos\\u00e9" also changed the letters of the escape, and an
    internal tool got a text that was no JSON any more."""
    for value in ("Jos\u00e9 Garc\u00eda", 'Dwayne "Rock" Stone', "Zo\u00eb Stone"):
        for wrap in (lambda d: json.dumps(d), lambda d: json.dumps({"a": json.dumps(d)}),
                     lambda d: "INFO " + json.dumps(d)):
            text = wrap({"id": 7, "full_name": value})
            out = redact_payload(text, dest)
            doc = json.loads(out.removeprefix("INFO "))
            doc = json.loads(doc["a"]) if "a" in doc else doc
            assert doc["full_name"] != value and "Garc" not in out and "Stone" not in out, out
            if dest == DEST_INTERNAL:
                # the same token as in a text without escapes
                assert doc["full_name"] == redact_payload({"full_name": value}, dest)["full_name"]
