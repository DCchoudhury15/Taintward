"""Tests for the detection speed-ups: each one must keep the result the same.

* A pattern recognizer whose every match must contain a digit (or an "@",
  or a ":") only scans the values that have one (taintward.sdk._regex_need).
* Context recognizers that can only fire on a value with a digit are not
  called for values without one (CONTEXT_DIGIT_ONLY).
* A value repeated in one payload goes through the regex rules once (spaCy
  still reads every copy, as its answer depends on the neighbouring values).
* spaCy's shared ``tok2vec`` step is not run when ``ner`` does not use it.
* The international recognizers search ASCII text for their key words in
  lower case without IGNORECASE, and skip street matching in a value with
  no capital letter.
* Redaction and masking inside a detection scope use the scope's results
  without detecting a value again.

If one of these shortcuts starts to drop a hit, a test here fails.
"""

from __future__ import annotations

import json
import re
import string
import sys
from pathlib import Path

import pytest

from taintward.sdk import _regex_need, detect
from taintward.sdk import recognizers_intl as intl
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
    document, so each copy is still read next to its own neighbours."""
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


@needs_presidio
def test_what_spacy_finds_in_one_copy_counts_for_every_copy(monkeypatch):
    """spaCy found "Sofia Khan" in 1 of 11 rows of a table and the other 10
    went out in the clear. A hit in any copy now counts for all of them, and
    the copies share one result, worked out once."""
    engine = detect._get_engine()
    if engine.nlp is None:
        monkeypatch.setattr(engine, "nlp", object())
    read: list[int] = []

    def fake_spacy(self, segs):
        copies = [s for s in segs if s.norm == "Wei Chen"]
        read.append(len(copies))
        copies[6].results.append(("PERSON", 0, 8, detect._NER_SCORE, ()))  # one copy of ten

    finished: list[str] = []
    real_finish = detect._finish

    def count_finish(seg, threshold):
        finished.append(seg.text)
        return real_finish(seg, threshold)

    monkeypatch.setattr(type(engine), "run_ner", fake_spacy)
    monkeypatch.setattr(detect, "_finish", count_finish)
    rows = [{"label": "Wei Chen", "plan": "pro"} for _ in range(10)]
    detect.clear_cache()
    leaves = detect.detect_leaves(rows)
    detect.clear_cache()
    assert read == [10]  # every copy is read
    hits = [[(d.entity_type, d.start, d.end) for d in dets] for t, dets in leaves if t == "Wei Chen"]
    assert hits == [[("PERSON", 0, 8)]] * 10
    assert finished.count("Wei Chen") == 1  # not once per copy


def test_copies_are_an_organization_only_when_every_copy_says_so():
    seg = detect._Segment("Wei Chen", "customer")
    seg.ner_other = True
    plain, found = seg.copy(), seg.copy()
    plain.ner_other = False
    found.results.append(("PERSON", 4, 8, detect._NER_SCORE, ()))
    detect._merge_copies(seg, [plain, found, found.copy()])
    assert seg.ner_other is False
    assert seg.results == [("PERSON", 4, 8, detect._NER_SCORE, ())]  # once
    other = detect._Segment("Wei Chen", "customer")
    other.ner_other = True
    detect._merge_copies(other, [other.copy()])
    assert other.ner_other is True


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


# --- cheaper checks in the international recognizers -------------------------

_TWINS = [(intl._ID_WORD, intl._ID_WORD_LOW), (intl._PHONE_WORD, intl._PHONE_WORD_LOW),
          (intl._AADHAAR_WORD, intl._AADHAAR_WORD_LOW)]
_CASE_WORDS = ["PASSPORT No", "Tel.", "TELEFON", "UID", "Aadhaar", "Driver's Licence", "MOBILE:",
               "phonetic", "ID Card", "Social Security", "Handy", "Personnummer", "telephone"]


def _same_answer(rx, twin, text):
    low = text.lower()
    assert (rx.search(text) is None) == (twin.search(low) is None), (rx.pattern[:30], text)
    for a in range(0, len(text), 5):
        b = min(len(text), a + 40)
        assert (rx.search(text, a, b) is None) == (twin.search(low, a, b) is None), (text, a, b)


def test_lower_case_twins_match_where_the_originals_do():
    texts = [t for t in _texts() if t.isascii()] + _CASE_WORDS
    assert len(texts) > 100
    for rx, twin in _TWINS:
        for text in texts:
            _same_answer(rx, twin, text)


def test_lower_case_twins_fuzz():
    hypothesis = pytest.importorskip("hypothesis")
    st = pytest.importorskip("hypothesis.strategies")
    alphabet = st.characters(min_codepoint=32, max_codepoint=126)
    words = st.sampled_from(_CASE_WORDS + ["uid", "tel", "id", "no", "-", "_", " ", "0151"])
    text = st.lists(st.one_of(st.text(alphabet, max_size=8), words), max_size=10).map("".join)

    @hypothesis.settings(max_examples=400, deadline=None)
    @hypothesis.given(text=text)
    def run(text):
        for rx, twin in _TWINS:
            _same_answer(rx, twin, text)

    run()


def test_lower_twin_refuses_patterns_it_cannot_copy():
    with pytest.raises(ValueError):
        intl._lower_twin(re.compile(r"(?i)Phone"))  # an upper-case letter
    with pytest.raises(ValueError):
        intl._lower_twin(re.compile(r"phone"))  # not IGNORECASE


def test_every_street_match_has_a_capital_letter():
    found = 0
    streets = ["Musterstraße 12", "12 rue de la Paix", "Via Roma 10", "7 Hauensteinstrasse",
               "Kerkstraat 12a", "Calle Mayor 5", "Towner Avenue 15", "Storgatan 5, 114 55 Stockholm"]
    for text in _texts() + streets:
        for m in intl._STREET_RX.finditer(text):
            found += 1
            assert intl._STREET_CAP.search(m.group(0)), text
    assert found > 5


def test_international_recognizers_give_the_same_result_without_the_shortcuts(monkeypatch):
    fns = [intl.national_id, intl.keyed_id, intl.intl_phone, intl.intl_street_address]
    texts = _texts() + ["Tel. 030 1234567", "UID 234567890124", "Passnummer: C01X00T47",
                        "Aadhaar 234567890124", "TEL: 0151 2345678", "uid: 2345 6789 0124",
                        "Ölweg 5", "Ängsgatan 3", "ölweg 5 und Ängsgatan 3"]
    fast = {(fn.__name__, t, k): fn(t, k) for fn in fns for t in texts for k in _KEYS}
    assert sum(1 for v in fast.values() if v) > 20  # the texts do have hits
    monkeypatch.setattr(intl, "_ascii_lower", lambda text: None)  # always the IGNORECASE pattern
    monkeypatch.setattr(intl, "_STREET_CAP", re.compile(""))  # never skips a value
    for memo in (intl._key_id_memo, intl._phone_key_memo, intl._aadhaar_key_memo):
        memo.clear()
    slow = {(fn.__name__, t, k): fn(t, k) for fn in fns for t in texts for k in _KEYS}
    assert fast == slow


def test_key_memos_give_fresh_lists():
    words = intl._key_id_words("passport_number")
    assert words
    words.append("changed")
    assert "changed" not in intl._key_id_words("passport_number")


# --- redaction and masking reuse the scope's results ---------------------------

def test_redaction_uses_the_scope_without_detecting_again(monkeypatch):
    from taintward.sdk import redact

    payload = {"email": "maria.garcia@example.com", "note": "hello", "n": [1, "x"]}
    expected = redact.redact_payload(payload, "external")
    with detect.detection_scope():
        detect.detect_leaves(payload)

        def no_second_pass(*a, **k):
            raise AssertionError("detected again inside the scope")

        monkeypatch.setattr(detect, "detect_text", no_second_pass)
        monkeypatch.setattr(detect, "_analyze", no_second_pass)
        assert redact.redact_payload(payload, "external") == expected
    assert expected["email"] != payload["email"] and expected["note"] == "hello"


def test_masking_uses_the_scope_without_detecting_again(monkeypatch):
    payload = {"email": "maria.garcia@example.com", "note": "hello"}
    expected = detect.mask_value(payload)
    with detect.detection_scope():
        detect.detect_leaves(payload)

        def no_second_pass(*a, **k):
            raise AssertionError("detected again inside the scope")

        monkeypatch.setattr(detect, "_analyze", no_second_pass)
        assert detect.mask_value(payload) == expected
    assert expected == {"email": "[PII]", "note": "hello"}


def test_finish_and_dedupe_shortcuts():
    seg = detect._Segment("hello", "")
    assert detect._finish(seg, 0.5) == []
    one = [("US_SSN", 0, 9, 0.85, ())]
    assert detect._dedupe(one) == one
    # two hits of one type: the one inside the other with a lower score goes
    two = [("PERSON", 0, 4, 0.5, ()), ("PERSON", 0, 10, 0.85, ())]
    assert detect._dedupe(two) == [("PERSON", 0, 10, 0.85, ())]


# --- windows in long values -------------------------------------------------------
#
# In a long value, a recognizer whose every match holds a digit (or "@", ":")
# and is short, or holds no whitespace, only scans the windows around those
# characters, widened to whitespace. The hits must be exactly those of a scan
# of the whole value.

@pytest.mark.parametrize("pattern,width", [
    (r"\b\d{3}-\d{2}-\d{4}\b", 11),          # short: a width
    (r"\d{3}\s\d{4}", 8),                     # a space inside is fine for a width
    (r"\w+@\w+\.\w+", 0),                     # no limit, no whitespace: the run around "@"
    (r"(?<![\w:])\d+(?![\w-])", 0),           # lookarounds that cannot match whitespace
    (r"([-.])\d\1\d", 4),                     # a back reference looks inside the match
    (r"^\d+", None), (r"\d+$", None), (r"\A\d", None),   # anchors depend on the cut
    (r"(?<!\s)\d+", None), (r"(?<=a b)\d", None),        # lookarounds that see whitespace
    (r"\d+ \d+", None),                       # no limit and may hold whitespace
])
def test_window_of_a_pattern(pattern, width):
    assert _regex_need.window([(pattern, 0)]) == width


def test_windows_are_cut_at_whitespace_and_merged():
    text = "a" * 30 + " xx 123 yy " + "b" * 30 + " 45 " + "c " * 1500
    finder = re.compile(r"\d+")
    wins = detect._windows(text, finder, 2)
    assert [text[a:b] for a, b in wins] == ["xx 123 yy", "b" * 30 + " 45 c"]
    for a, b in wins:  # cut at whitespace or at the ends of the text
        assert a == 0 or text[a - 1] in _regex_need.SPACES
        assert b == len(text) or text[b] in _regex_need.SPACES
    for m in finder.finditer(text):  # every digit with 2 characters on each side
        assert any(a <= max(0, m.start() - 2) and min(len(text), m.end() + 2) <= b
                   for a, b in wins)
    # digits close together give one window, not two that overlap
    close = " 12 x 34 " + "z " * 2000
    assert len(detect._windows(close, finder, 8)) == 1


def test_bucket_never_narrows_a_window():
    assert _regex_need.bucket(None) is None and _regex_need.bucket(0) == 0
    for width in range(1, 256):
        assert _regex_need.bucket(width) >= width


@pytest.mark.parametrize("pattern,samples", [
    # digits 22 characters apart, spaces between
    (r"\b\d{2}(?: [a-z]{3}){5} \d{2}\b", ["12 abc def ghi jkl mno 34", "12 abc def 34",
                                         "x12 abc def ghi jkl mno 34"]),
    # one long run with digits at both ends
    (r"(?<![\w-])\d{3}[a-z]{30}\d(?![\w-])", ["123" + "b" * 30 + "4", "-123" + "b" * 30 + "4",
                                              "123" + "b" * 29 + "4"]),
    # no limit, no whitespace
    (r"[a-z]+@[a-z]+\.[a-z]{2,}", ["maria@example.com", "x@y.z", "(ana@site.org)"]),
    (r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,6}\b", ["DE89 3704 0044 0532 0130 00",
                                                 "GB82WEST12345698765432", "DE89 37"]),
])
def test_windows_find_what_the_whole_text_finds(pattern, samples):
    """The rule behind windows, without Presidio: every match of the pattern
    over the whole text is found in the windows, at the same place."""
    import random

    rx = re.compile(pattern)
    width = _regex_need.bucket(_regex_need.window([(pattern, 0)]))
    assert width is not None
    finder = _regex_need.finder(_regex_need.recognizer_need([(pattern, 0)]))
    rng = random.Random(3)
    filler = ["abc", "def", "ghi", "jkl", "mno", "the", "a" * 30, "zz-top", "Q", "\n", "x"]
    found = 0
    for _ in range(100):
        words = [rng.choice(filler) for _ in range(rng.randint(500, 900))]
        for _ in range(rng.randint(1, 6)):
            words.insert(rng.randrange(len(words)), rng.choice(samples))
        text = rng.choice([" ", "  ", "\t"]).join(words)
        whole = [m.span() for m in rx.finditer(text)]
        wins = detect._windows(text, finder, width)
        assert wins is not None
        windowed = [(a + m.start(), a + m.end()) for a, b in wins for m in rx.finditer(text[a:b])]
        assert windowed == whole
        found += len(whole)
    assert found > 100


def test_windows_reach_the_ends_of_the_text():
    text = "x" * 100 + "7" + " filler" * 600 + " 8" + "y" * 100
    wins = detect._windows(text, re.compile(r"\d+"), 20)
    assert wins is not None and len(wins) == 2
    assert wins[0][0] == 0 and wins[-1][1] == len(text)  # the x's and the y's are in
    assert sum(b - a for a, b in wins) < 300


def test_windows_give_up_where_they_would_not_help():
    digit_in_blob = "q " * 1500 + "x" * 2000 + "7" + "y" * 2000
    assert detect._windows(digit_in_blob, re.compile(r"\d+"), 20) is None   # no space nearby
    dense = " ".join(str(i) for i in range(3000))
    assert detect._windows(dense, re.compile(r"\d+"), 20) is None           # most of the text


def _random_long_texts(n: int, seed: int) -> list[str]:
    import random

    rng = random.Random(seed)
    alphabet = (list("0123456789") * 6 + list("@:.-/+()_ #,;'\"") + list(string.ascii_letters)
                + [" "] * 8 + ["\n", "\t", "\x0b", "\x0c", "\r", "\xa0", " ", "\x1c", "é", "١"])
    pieces = [lambda: f"{rng.randint(100, 899)}-{rng.randint(10, 99)}-{rng.randint(1000, 9999)}",
              lambda: f"user{rng.randint(1, 99)}@ex{rng.choice(['', '-a', '.b'])}.com",
              lambda: ".".join(str(rng.randint(0, 255)) for _ in range(4)),
              lambda: rng.choice(["DE89 3704 0044 0532 0130 00", "4111 1111 1111 1111",
                                  "(212) 736-5000", "212.736.5000", "fe80::1ff:fe23:4567:890a",
                                  "2001:db8::", "0x1f2e3d4c5b6a7980"]),
              lambda: "x" * rng.randint(100, 700) + str(rng.randint(0, 9)),
              lambda: "".join(rng.choice(alphabet) for _ in range(rng.randint(1, 40)))]
    out = []
    for _ in range(n):
        parts: list[str] = []
        size = rng.choice([2100, 3000, 6000])
        while sum(map(len, parts)) < size:
            parts.append(rng.choice(pieces[:-1])() if rng.random() < 0.5 else pieces[-1]())
        out.append("".join(parts))
    return out


@needs_presidio
def test_windows_give_the_same_hits_as_the_whole_value(monkeypatch):
    engine = detect._get_engine()
    assert engine.windows, "no recognizer uses windows"
    texts = _random_long_texts(60, 7) + [
        "Maria Garcia (maria.garcia@example.com) said: SSN on file 536-22-8491. " * 60,
        ("Kontakt: +49 30 1234567, IBAN DE89 3704 0044 0532 0130 00, IP 10.0.0.1 "
         + "lorem ipsum dolor " * 200) * 3,
    ]

    def hits(text: str, windows: dict) -> list:
        monkeypatch.setattr(engine, "windows", windows)
        seg = detect._Segment(text, "")
        engine.run_patterns([seg], 0.5)
        return sorted(seg.results)

    on = dict(engine.windows)
    found = 0
    for text in texts:
        whole = hits(text, {})
        assert hits(text, on) == whole
        found += len(whole)
    assert found > 500


@needs_presidio
def test_a_long_value_is_scanned_only_around_its_digits(monkeypatch):
    engine = detect._get_engine()
    scanned: list[int] = []
    real = type(engine)._match

    def spy(rec, text):
        if getattr(rec, "name", "") == "UsSsnRecognizer":
            scanned.append(len(text))
        return real(rec, text)

    monkeypatch.setattr(type(engine), "_match", staticmethod(spy))
    text = "no numbers in this sentence at all. " * 3000 + "SSN 536-22-8491 on file."
    detect.clear_cache()
    found = detect.detect_text(text)
    detect.clear_cache()
    assert any(d.entity_type == "US_SSN" for d in found)
    assert scanned and max(scanned) < 200  # not the 108,000 characters of the value
