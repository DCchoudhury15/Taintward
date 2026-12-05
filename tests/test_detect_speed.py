"""Tests for the detection speed-ups: each one must keep the result the same.

* A pattern recognizer whose every match must contain a digit (or an "@",
  or a ":") only scans the values that have one (taintward.sdk._regex_need).
* Context recognizers that can only fire on a value with a digit are not
  called for values without one (CONTEXT_DIGIT_ONLY).
* A value repeated in one payload goes through the regex rules once (spaCy
  still reads every copy, as its answer depends on the neighbouring values).
* spaCy's shared ``tok2vec`` step is not run when ``ner`` does not use it.

If one of these shortcuts starts to drop a hit, a test here fails.
"""

from __future__ import annotations

import json
import string
import sys
from pathlib import Path

import pytest

from taintward.sdk import _regex_need, detect
from taintward.sdk.recognizers_extra import CONTEXT_DIGIT_ONLY, CONTEXT_RECOGNIZERS

ROOT = Path(__file__).resolve().parent.parent
DATASET = ROOT / "bench" / "data" / "detection.jsonl"


def _analyzer_available() -> bool:
    try:
        detect._get_analyzer()
        return True
    except Exception:
        return False


needs_presidio = pytest.mark.skipif(not _analyzer_available(),
                                    reason="Presidio / spaCy model not installed")


def _no_digits(s: str) -> str:
    return "".join(ch for ch in s if not ch.isdecimal())


def _dataset_texts() -> list[str]:
    """The benchmark texts: bench/data/detection.jsonl when it was made
    (it is not in git), else the same 420 texts built in memory."""
    if DATASET.exists():
        return [json.loads(line)["text"] for line in DATASET.read_text().splitlines()
                if line.strip()]
    sys.path.insert(0, str(ROOT / "bench"))
    try:
        import make_dataset
    finally:
        sys.path.remove(str(ROOT / "bench"))
    return [ex["text"] for ex in make_dataset.build(1337)]


def _texts() -> list[str]:
    texts = _dataset_texts()
    texts += [
        "SSN 536-22-8491, phone +49 30 1234567, Musterstraße 12, 10115 Berlin",
        "Aadhaar: 2345 6789 0124, PAN ABCDE1234F, codice fiscale RSSMRA85T10A562S",
        "Passnummer: C01X00T47, Personnummer: 850730-5178, tel. (797) 230 2377",
        "password: hunter2, api_key=" + "AKIA" + "EXAMPLEEXAMPLEE5" + ", card 4111 1111 1111 1111",
        "١٢٣-٤٥-٦٧٨٩ written with Arabic-Indic digits, ５３６-２２-８４９１ fullwidth",
        "IBAN DE89 3704 0044 0532 0130 00, GB82WEST12345698765432, host 192.168.10.12",
        "fe80::1ff:fe23:4567:890a and ::ffff:10.0.0.1 and 2001:db8::8a2e:370:7334",
    ]
    return texts


# --- what a regex needs ------------------------------------------------------

@pytest.mark.parametrize("pattern,need", [
    (r"\d{3}-\d{2}-\d{4}", {"digit"}),
    (r"\b[0-9]{9}\b", {"digit"}),
    (r"[A-Z][0-9]{3,6}", {"digit"}),
    (r"(4\d{3}|5[0-5]\d{2})[- ]?\d{4}", {"digit"}),
    (r"(bc1|[13])[a-zA-HJ-NP-Z0-9]{25,59}", {"digit"}),
    (r"[\w.]+[@]\w+\.\w+", {"at"}),
    (r"\w+@\d+", {"at", "digit"}),
    (r"(?:[0-9a-f]{1,4}:){7}[0-9a-f]{1,4}", {"colon"}),
    # no guaranteed digit
    (r"[0-9A-Fa-f]{8}", set()),             # hex can be letters only
    (r"(?=\d)\w+", set()),                   # a lookahead consumes nothing
    (r"[A-Z]+|\d+", set()),                  # one branch has no digit
    (r"\d*", set()),                         # may match nothing
    (r"[^a-z]{3}", set()),                   # a negated class
    (r"[^0-9]+", set()),                     # "not a digit" is no digit
    (r"\D+", set()),
    (r"(a)\1", set()),
    (r"[[0-9]--[5]]", set()),                # regex-module set operation: not analysed
    (r"(", set()),                           # does not parse
])
def test_pattern_needs(pattern, need):
    assert _regex_need.pattern_needs(pattern) == frozenset(need)


def test_recognizer_need_is_shared_by_all_patterns():
    assert _regex_need.recognizer_need([(r"\d{9}", 0), (r"\d{3}-\d{6}", 0)]) == "digit"
    assert _regex_need.recognizer_need([(r"\d{9}", 0), (r"[A-F]{9}", 0)]) is None
    assert _regex_need.recognizer_need([(r"\w+@\d+", 0)]) == "at"
    assert _regex_need.recognizer_need([]) is None
    # IPv4 needs a digit, IPv6 a colon: a value needs one or the other
    ip = [(r"\d{1,3}(?:\.\d{1,3}){3}", 0), (r"(?:[0-9a-f]{1,4}:){7}[0-9a-f]{1,4}", 0)]
    assert _regex_need.recognizer_need(ip) == "colon|digit"
    test = _regex_need.tester("colon|digit")
    assert test("10.0.0.1") and test("fe80::1") and test("::") and not test("no numbers here")


def _strip(text: str, need: str) -> str:
    """``text`` without any character that could meet ``need``."""
    for name in need.split("|"):
        text = _no_digits(text) if name == "digit" else text.replace(
            {"at": "@", "colon": ":"}[name], "")
    return text


@needs_presidio
def test_marked_recognizers_find_nothing_without_their_character():
    """Every recognizer marked as needing a digit (or "@", or ":") finds
    nothing in the benchmark texts once those characters are removed. This
    runs the recognizer itself, so a custom analyze() (IBAN) is covered."""
    engine = detect._get_engine()
    marked = set()
    for rec, _ents, _ctx, _best in engine.pattern_recs:
        need = engine.needs.get(id(rec))
        if not need:
            continue
        marked.add(getattr(rec, "name", type(rec).__name__))
        for text in _texts():
            assert engine._match(rec, _strip(text, need)) == [], (rec.name, need, text)
    assert {"UsSsnRecognizer", "CreditCardRecognizer", "EmailRecognizer",
            "IbanRecognizer", "IpRecognizer", "NANP_PHONE"} <= marked


@needs_presidio
def test_marked_recognizers_still_find_their_examples():
    """The texts used above do hold hits for these recognizers, so the test
    above is not passing on text where they would find nothing anyway."""
    engine = detect._get_engine()
    by_name = {getattr(r, "name", type(r).__name__): r for r, *_ in engine.pattern_recs}
    for name, text in [("IbanRecognizer", "IBAN DE89 3704 0044 0532 0130 00"),
                       ("IpRecognizer", "from 192.168.10.12"),
                       ("IpRecognizer", "from fe80::1ff:fe23:4567:890a"),
                       ("UsSsnRecognizer", "ssn 536-22-8491")]:
        assert engine._match(by_name[name], text), (name, text)


@needs_presidio
def test_email_and_ssn_recognizers_are_marked():
    engine = detect._get_engine()
    names = {getattr(r, "name", type(r).__name__): engine.needs.get(id(r))
             for r, _e, _c, _b in engine.pattern_recs}
    assert names.get("EmailRecognizer") == "at"
    assert names.get("UsSsnRecognizer") == "digit"
    assert names.get("AWS_ACCESS_KEY") is None  # AKIA + 16 letters is possible
    assert names.get("UrlRecognizer") is None


@needs_presidio
def test_values_without_the_needed_character_are_not_scanned(monkeypatch):
    engine = detect._get_engine()
    scanned: dict[str, list[str]] = {}
    orig = engine._match

    def spy(rec, text):
        scanned.setdefault(getattr(rec, "name", type(rec).__name__), []).append(text)
        return orig(rec, text)

    monkeypatch.setattr(type(engine), "_match", staticmethod(spy))
    detect.clear_cache()
    dets = detect.detect_mapping({"note": "customer asked about the refund",
                                  "email": "maria.garcia@example.com",
                                  "ssn": "536-22-8491"})
    detect.clear_cache()
    found = {d.entity_type for d in dets}
    assert {"EMAIL_ADDRESS", "US_SSN"} <= found
    assert all("refund" not in t for t in scanned["UsSsnRecognizer"])
    assert all("maria" not in t for t in scanned["UsSsnRecognizer"])
    assert all("536-22-8491" not in t and "refund" not in t
               for t in scanned["EmailRecognizer"])
    assert any("refund" in t for t in scanned["AWS_ACCESS_KEY"])  # no requirement


# --- context recognizers -----------------------------------------------------

_KEYS = ["", "ssn", "social_security", "phone", "tel", "mobile", "id", "passport",
         "personnummer", "aadhaar", "address", "street", "api_key", "password", "note"]


def test_digit_only_context_recognizers_need_a_digit():
    assert CONTEXT_DIGIT_ONLY <= set(CONTEXT_RECOGNIZERS)
    for fn in CONTEXT_DIGIT_ONLY:
        for text in _texts():
            stripped = _no_digits(text)
            for key in _KEYS:
                assert fn(stripped, key) == [], (fn.__name__, key, stripped)


def test_digit_only_context_recognizers_fuzz():
    hypothesis = pytest.importorskip("hypothesis")
    st = pytest.importorskip("hypothesis.strategies")
    alphabet = st.characters(blacklist_categories=("Nd",))
    words = st.sampled_from(["SSN", "tel", "Passnummer:", "Aadhaar", "+", "-", "(", ")",
                             "Street", "Musterstraße", "rue", "Via", "ID", "PAN", " ", "\n"])
    text = st.lists(st.one_of(st.text(alphabet, max_size=12), words), max_size=12).map("".join)

    @hypothesis.settings(max_examples=300, deadline=None)
    @hypothesis.given(text=text, key=st.sampled_from(_KEYS))
    def run(text, key):
        for fn in CONTEXT_DIGIT_ONLY:
            assert fn(text, key) == [], (fn.__name__, key, text)

    run()


def test_the_other_context_recognizers_can_fire_without_a_digit():
    """keyed_secret and inline_secret must stay in the no-digit list."""
    names = {fn.__name__ for fn in CONTEXT_RECOGNIZERS if fn not in CONTEXT_DIGIT_ONLY}
    assert {"keyed_secret", "inline_secret"} <= names
    found = detect.detect_mapping({"password": "correcthorsebatterystaple"})
    assert any(d.entity_type == "GENERIC_API_KEY" for d in found)


# --- repeated values ---------------------------------------------------------

@needs_presidio
def test_regex_rules_run_once_per_repeated_value(monkeypatch):
    engine = detect._get_engine()
    seen: list[int] = []
    orig = type(engine).run_context

    def spy(segs):
        seen.append(len(segs))
        return orig(segs)

    monkeypatch.setattr(type(engine), "run_context", staticmethod(spy))
    rows = [{"name": "Maria Garcia", "ssn": "536-22-8491", "plan": "pro"} for _ in range(50)]
    detect.clear_cache()
    leaves = detect.detect_leaves(rows)
    detect.clear_cache()
    # 3 keys and 3 values, not 300 strings
    assert seen == [6]
    for text in ("536-22-8491", "pro", "ssn"):
        answers = {tuple((d.entity_type, d.start, d.end) for d in dets)
                   for t, dets in leaves if t == text}
        assert len(answers) == 1, text  # every copy gets the same result
    assert [d.entity_type for t, dets in leaves if t == "536-22-8491" for d in dets] == ["US_SSN"] * 50


@needs_presidio
def test_every_copy_of_a_name_still_goes_to_spacy(monkeypatch):
    """spaCy's answer for a value depends on its neighbours in the packed
    document, so copies are not merged for it: the result stays exactly what
    it was before repeats were merged."""
    engine = detect._get_engine()
    got: list[str] = []
    orig = type(engine).run_ner

    def spy(self, segs):
        got.extend(s.norm for s in segs)
        return orig(self, segs)

    monkeypatch.setattr(type(engine), "run_ner", spy)
    note = "Call Maria Garcia, SSN 536-22-8491"
    rows = [{"note": note, "plan": "pro"} for _ in range(5)]
    detect.clear_cache()
    leaves = detect.detect_leaves(rows)
    detect.clear_cache()
    assert got.count(note) == 5
    for t, dets in leaves:
        if t == note:  # each copy keeps the regex hit found on the first
            assert "US_SSN" in {d.entity_type for d in dets}


def test_repeats_under_a_context_key_are_kept_apart():
    """The same digits are an SSN under "ssn" and nothing under "order"."""
    detect.clear_cache()
    leaves = detect.detect_leaves([{"ssn": "536228491"}, {"order": "536228491"},
                                   {"ssn": "536228491"}])
    detect.clear_cache()
    hits = [[d.entity_type for d in dets] for text, dets in leaves if text == "536228491"]
    assert hits[0] and hits[2] and not hits[1]


def test_scope_results_are_reused_by_value(monkeypatch):
    with detect.detection_scope():
        detect.detect_mapping({"email": "maria.garcia@example.com"})

        def no_second_pass(*a, **k):
            raise AssertionError("detected again inside the scope")

        monkeypatch.setattr(detect, "_analyze", no_second_pass)
        assert any(d.entity_type == "EMAIL_ADDRESS"
                   for d in detect.detect_text("maria.garcia@example.com"))


# --- spaCy steps ---------------------------------------------------------------

class _Pipe:
    def __init__(self, listeners=None):
        if listeners is not None:
            self.listening_components = listeners


class _Nlp:
    def __init__(self, pipes):
        self._pipes = pipes
        self.pipe_names = list(pipes)

    def get_pipe(self, name):
        return self._pipes[name]


def test_shared_encoder_is_skipped_when_ner_does_not_use_it():
    nlp = _Nlp({"tok2vec": _Pipe(["tagger", "parser"]), "tagger": _Pipe(), "parser": _Pipe(),
                "ner": _Pipe()})
    assert detect._ner_disable(nlp) == ["tok2vec", "tagger", "parser"]


def test_shared_encoder_is_kept_when_ner_uses_it():
    nlp = _Nlp({"tok2vec": _Pipe(["tagger", "ner"]), "tagger": _Pipe(), "ner": _Pipe()})
    assert detect._ner_disable(nlp) == ["tagger"]
    nlp = _Nlp({"transformer": _Pipe(), "ner": _Pipe()})  # cannot tell: keep it
    assert detect._ner_disable(nlp) == []


@needs_presidio
def test_small_english_model_runs_only_ner():
    engine = detect._get_engine()
    assert "tok2vec" in engine.ner_disable
    assert "ner" not in engine.ner_disable
    detect.clear_cache()
    found = detect.detect_text("Please call Maria Garcia tomorrow.")
    detect.clear_cache()
    assert any(d.entity_type == "PERSON" for d in found)


def test_no_digit_text_has_no_decimal_characters():
    assert not any(ch.isdecimal() for ch in _no_digits(string.printable + "٣５"))
