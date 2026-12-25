"""Sensitive-data detection for the Taintward SDK.

Two detection families:

* **PII** via `presidio-analyzer` recognizers (regex + checksums) and spaCy
  NER: SSN, email, phone, credit card, person names, places, etc.
* **Secrets** via custom recognizers: AWS access keys, GitHub tokens, JWTs,
  private keys and a generic API-key heuristic, so the demo breach-simulator
  can inject a credential, not just an SSN.

Output is a :class:`Detection` list carrying only sensitivity *classes* and a
short non-reversible **fingerprint** of the matched value, never the value
itself. The fingerprint lets the lineage map correlate the same secret across
spans without re-storing it.

How it stays fast (numbers in docs/benchmark.md):

* Presidio's ``AnalyzerEngine.analyze`` is not called per value. The pattern
  recognizers run directly, once over all the values of a payload joined
  together, and spaCy runs with only its NER step, only on values that have
  a capitalized word in them (IDs, numbers and lower-case notes skip it).
* Context words ("ssn", "phone", ...) are looked up with a cheap regex in a
  short window before each match and in the JSON key of the value, instead of
  Presidio's lemma-based context step, which is slow on long text.
* Results are cached per value (keyed by a hash, so the cache never holds the
  raw text), and inside one tool call (``detection_scope``) every later
  lookup of the same value reuses the first result.

Entity types that fire on almost everything (``DATE_TIME``, ``ORGANIZATION``,
``URL``, ``NRP``, ``MEDICAL_LICENSE``) are not treated as sensitive by
default. ``TAINTWARD_PII_EXTRA_TYPES=DATE_TIME,URL`` (or
:func:`set_pii_types`) turns any of them back on.

Values longer than ``TAINTWARD_DETECT_MAX_CHARS`` (default 500000
characters; 0 turns the limit off) are not scanned: the whole value is
treated as one secret (entity type ``OVERSIZE_VALUE``), so it is masked
instead of holding the call for seconds (gap G10).
"""

from __future__ import annotations

import bisect
import contextlib
import contextvars
import enum
import hashlib
import logging
import os
import re
import threading
import unicodedata
from collections import OrderedDict
from collections.abc import Mapping  # not typing.Mapping: isinstance on that is slow
from typing import Callable, Iterable, Iterator

from taintward.core.doe import Sensitivity
from taintward.sdk import (
    _email,
    _escapes,
    _jsondoc,
    _lang,
    _names,
    _regex_need,
    _split,
    _walk,
)
from taintward.sdk._regex_need import recognizer_need as _recognizer_need
from taintward.sdk._regex_need import tester as _need_tester
from taintward.sdk.envflags import env_flag
from taintward.sdk.recognizers_extra import (
    CONTEXT_DIGIT_ONLY,
    CONTEXT_RECOGNIZERS,
    EXTRA_CONTEXT,
    EXTRA_PATTERNS,
    EXTRA_SECRET_TYPES,
    KEY_PATTERNS,
    build_extra_recognizers,
    keyed_secret,
)
from taintward.sdk.recognizers_intl import INTL_TYPES, secret_like
from taintward.sdk.taint import TaintLabel

log = logging.getLogger("taintward.detect")

# ---------------------------------------------------------------------------
# Secret recognizers (Presidio PatternRecognizer instances).
# ---------------------------------------------------------------------------

# Presidio imports spaCy when it is imported, so a broken spaCy install can
# raise almost anything here, not only ImportError. Any failure means
# "Presidio is not usable" and detection falls back to plain regexes.
_PRESIDIO_IMPORT_ERROR: str | None = None
try:
    from presidio_analyzer import Pattern, PatternRecognizer
except Exception as _exc:  # noqa: BLE001
    Pattern = None  # type: ignore[assignment, misc]
    PatternRecognizer = None  # type: ignore[assignment, misc]
    _PRESIDIO_IMPORT_ERROR = f"{type(_exc).__name__}: {_exc}"

# Sensitivity mapping for Presidio built-in entity types.
_PII_TYPES = {
    "USA_SSN", "US_SSN", "EMAIL_ADDRESS", "PHONE_NUMBER", "US_BANK_NUMBER",
    "CREDIT_CARD", "IBAN_CODE", "IP_ADDRESS", "US_DRIVER_LICENSE",
    "LOCATION", "PERSON", "STREET_ADDRESS",
} | INTL_TYPES

_SECRET_TYPES = frozenset({"AWS_ACCESS_KEY", "GITHUB_TOKEN", "GENERIC_API_KEY"}) | EXTRA_SECRET_TYPES

_EXACT_SECRET_TYPES = frozenset({"AWS_ACCESS_KEY", "GITHUB_TOKEN", "JWT", "PRIVATE_KEY"})

# Types an id found by an id word does not give way to: itself, names and
# places (NER may cover the id word), and phone number guesses.
_ID_BEATS = frozenset({"ID_NUMBER", "PERSON", "LOCATION", "PHONE_NUMBER"})

# Kept only with one of their context words nearby. A UK NHS number is ten
# digits with a mod-11 check, which one random ten-digit number in eleven
# passes: on outside data it fired mostly on phone numbers.
_NEEDS_CONTEXT = frozenset({"UK_NHS"})

# Presidio takes one letter and one digit for a US driver's license when one
# of its context words is near, and those also count inside other words
# ("lic" is in "public" and "click"). So "Public S3 bucket" and "use the public
# v2 API" held a license. Real ones have at least this many digits.
_LICENSE_MIN_DIGITS = 5

# Types that are NOT counted as sensitive unless turned back on. On the
# benchmark they made up most false alarms: DATE_TIME fired on plain integer
# IDs, zip codes and timestamps, ORGANIZATION on UUIDs and words like "SSN",
# URL on the domain inside every email address, MEDICAL_LICENSE on git SHAs.
# UUID: Presidio 2.2.366 added a UUID recognizer; a UUID is a record or trace
# id, not personal data, and counting it dropped benchmark precision to 0.96.
NOISE_TYPES_DEFAULT = frozenset({"DATE_TIME", "ORGANIZATION", "URL", "NRP", "MEDICAL_LICENSE",
                                 "UUID"})


def _env_types(name: str) -> frozenset:
    raw = os.environ.get(name, "")
    return frozenset(t.strip().upper() for t in raw.split(",") if t.strip())


_noise_types = NOISE_TYPES_DEFAULT - _env_types("TAINTWARD_PII_EXTRA_TYPES")


def set_pii_types(*, enable: Iterable[str] = (), disable: Iterable[str] = ()) -> frozenset:
    """Choose which noisy entity types count as PII.

    ``enable`` turns types such as ``DATE_TIME`` or ``URL`` back on (they then
    taint like any other PII); ``disable`` stops a type from counting. Returns
    the resulting set of ignored types. Clears the detection cache.
    """
    global _noise_types
    _noise_types = (_noise_types - {t.upper() for t in enable}) | {t.upper() for t in disable}
    clear_cache()
    return _noise_types


def ignored_types() -> frozenset:
    """Entity types currently not treated as sensitive."""
    return _noise_types


# A place name on its own (a city, a country) does not identify anyone. On
# outside data most lone LOCATION hits were plain city and company names
# that the datasets do not count as personal data (checked 2026-11-05). So a
# LOCATION counts only when the same value also holds other sensitive data
# ("Alice Lee from Berlin"); street addresses are their own type and always
# count. TAINTWARD_LOCATION_ALONE=1 or set_location_alone(True) makes a lone
# place name count again; set_pii_types(disable=["LOCATION"]) never counts it.
_location_alone = env_flag("TAINTWARD_LOCATION_ALONE", False)


def set_location_alone(on: bool) -> None:
    """Make a place name with no other sensitive data in the same value count
    as PII (``True``, the behaviour before 0.4) or not (``False``, the
    default). Clears the detection cache."""
    global _location_alone
    _location_alone = bool(on)
    clear_cache()


def location_alone() -> bool:
    """Does a lone place name count as PII?"""
    return _location_alone


# A person's name found by its JSON key: {"first_name": "Helmar"},
# {"customer": "Helmar Biyikli"} (see taintward/sdk/_names.py). On by
# default. Under a key such as "customer" it also takes a company named after
# people ("Hewlett Packard") for a person; TAINTWARD_KEY_NAMES=0 or
# set_key_names(False) leaves names to spaCy alone, as in 0.3.
_key_names = env_flag("TAINTWARD_KEY_NAMES", True)


def set_key_names(on: bool) -> None:
    """Find a person's name by its JSON key (``True``, the default) or leave
    names to spaCy alone (``False``). Clears the detection cache."""
    global _key_names
    _key_names = bool(on)
    _key_memo.clear()  # which keys matter depends on it
    clear_cache()


def key_names() -> bool:
    """Are names found by their JSON key?"""
    return _key_names


# A string that holds a JSON object or array (``json.dumps(rows)`` from a
# tool) is read as JSON: key by key, each value with its key as context,
# spans still given in the string (see _jsondoc). Off: read as one string.
_json_text = env_flag("TAINTWARD_JSON_TEXT", True)


def set_json_text(on: bool) -> None:
    """Read JSON strings as JSON (``True``, the default) or as plain text
    (``False``). Clears the detection cache."""
    global _json_text
    _json_text = bool(on)
    clear_cache()


def json_text() -> bool:
    """Are JSON strings read as JSON?"""
    return _json_text


# A value split across JSON fields ({"ssn_area": "234", "ssn_group": "12",
# "ssn_serial": "1234"}, a card number as a list of four groups, an AWS key
# in two halves) is joined and checked, and its parts are marked (see
# _split). Off: each part is read on its own, as in 0.3.
_split_values = env_flag("TAINTWARD_SPLIT_VALUES", True)


def set_split_values(on: bool) -> None:
    """Find values split across JSON fields (``True``, the default) or not."""
    global _split_values
    _split_values = bool(on)
    clear_cache()


def split_values() -> bool:
    """Are values split across JSON fields found?"""
    return _split_values


def fingerprint(value: str) -> str:
    """Short, non-reversible sha256 fingerprint of a matched value."""
    return hashlib.sha256(value.encode("utf-8", "surrogatepass")).hexdigest()[:8]


# (entity type, pattern name, regex, score). Used for the Presidio
# recognizers and, unchanged, for the regex-only fallback. A group named
# "value" is what is found, without the word that says what it is: a tool that
# is given the placeholder needs the key, not "api_key=" and the key.
SECRET_PATTERNS: tuple[tuple[str, str, str, float], ...] = (
    # AKIA = long-lived key, ASIA = temporary (STS) key.
    ("AWS_ACCESS_KEY", "aws_akia", r"(?<![A-Za-z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}", 0.95),
    ("GITHUB_TOKEN", "ghp", r"gh[pousr]_[A-Za-z0-9]{36}", 0.95),
    # Fine-grained personal access token: github_pat_<22>_<59>.
    ("GITHUB_TOKEN", "github_pat", r"github_pat_[A-Za-z0-9]{20,}_[A-Za-z0-9]{40,}", 0.95),
    ("GENERIC_API_KEY", "generic",
     r"(?i)(api[_-]?key|secret|token)[\"' :=]{1,4}(?P<value>[A-Za-z0-9_\-]{20,})", 0.5),
    # Stripe-style and Slack-style prefixed keys.
    ("GENERIC_API_KEY", "prefixed", r"(?<![A-Za-z0-9])(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{16,}", 0.9),
    ("GENERIC_API_KEY", "slack", r"(?<![A-Za-z0-9])xox[abprs]-[A-Za-z0-9-]{10,}", 0.9),
    ("GENERIC_API_KEY", "bearer", r"\bBearer\s+(?P<value>[A-Za-z0-9._~+/=-]{20,})", 0.6),
)


def _build_secret_recognizers():
    if PatternRecognizer is None:
        return []
    by_type: dict[str, list] = {}
    for etype, pname, rx, score in SECRET_PATTERNS:
        by_type.setdefault(etype, []).append(Pattern(pname, rx, score))
    return [PatternRecognizer(name=etype, patterns=pats, supported_entity=etype)
            for etype, pats in by_type.items()]


_analyzer = None  # lazily built; expensive (loads spaCy model)
_analyzer_lock = threading.Lock()


_NER_MODEL = "en_core_web_sm"


def _ner_model() -> str:
    """The spaCy model for names in English text. TAINTWARD_NER_MODEL picks a
    larger one, which finds more names and takes more memory."""
    return os.environ.get("TAINTWARD_NER_MODEL", "").strip() or _NER_MODEL


def _get_analyzer():
    """Build (once) and return the Presidio AnalyzerEngine with secrets added.

    The NLP engine always gets a model name, so Presidio does not download the
    400MB ``en_core_web_lg`` model on first use.

    The engine is still the source of the recognizers and of the spaCy model,
    but ``detect_text`` does not call ``analyze`` on it (see the module doc).
    """
    global _analyzer
    if _analyzer is not None:
        return _analyzer
    with _analyzer_lock:
        if _analyzer is not None:
            return _analyzer
        # Presidio downloads a missing model with pip in the middle of the
        # first call, and spaCy ends the process (SystemExit) when that fails:
        # no network, no pip in the environment. So a missing model is an
        # ordinary error here, and detection goes on in regex-only mode.
        import spacy.util
        from presidio_analyzer import AnalyzerEngine  # local import: heavy
        from presidio_analyzer.nlp_engine import NlpEngineProvider

        model = _ner_model()
        if not spacy.util.is_package(model):
            raise RuntimeError(
                f"the spaCy model {model} is not installed "
                f"(install it with: python -m spacy download {model})")
        config = {
            "nlp_engine_name": "spacy",
            "models": [{"lang_code": "en", "model_name": model}],
        }
        try:
            engine = NlpEngineProvider(nlp_configuration=config).create_engine()
        except SystemExit as exc:  # a library must never end the caller's process
            raise RuntimeError(f"loading the spaCy model {model} ended with "
                               f"SystemExit({exc.code})") from exc
        analyzer = AnalyzerEngine(nlp_engine=engine)
        for rec in _build_secret_recognizers() + build_extra_recognizers():
            analyzer.registry.add_recognizer(rec)
        _analyzer = analyzer
    return _analyzer


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


class Detection:
    """A single detected sensitive span.

    ``level``: how often the escapes in the text have to be decoded to get the
    real value (see _escapes): 1 for "Jos\\u00e9" in a log line. In a JSON
    document it is counted from the string that the value is in."""

    __slots__ = ("entity_type", "start", "end", "score", "sensitivity", "fingerprint", "level")

    def __init__(self, entity_type: str, start: int, end: int, score: float,
                 sensitivity: Sensitivity, fingerprint: str, level: int = 0):
        self.entity_type = entity_type
        self.start = start
        self.end = end
        self.score = score
        self.sensitivity = sensitivity
        self.fingerprint = fingerprint
        self.level = level

    @property
    def is_sensitive(self) -> bool:
        return self.sensitivity.is_sensitive

    def __repr__(self) -> str:  # pragma: no cover
        return (f"Detection({self.entity_type}, {self.sensitivity.value}, "
                f"fp={self.fingerprint}, score={self.score:.2f})")


def _classify(entity_type: str) -> Sensitivity:
    """Map a detector entity type to a Sensitivity class."""
    if entity_type in _SECRET_TYPES:
        return Sensitivity.SECRET
    if entity_type in _noise_types:
        return Sensitivity.CLEAN
    if entity_type in _PII_TYPES:
        return Sensitivity.PII
    # Unknown PII-ish entity from presidio defaults to PII.
    return Sensitivity.PII


# Characters that no program shows (Unicode's default ignorable ones): zero
# width spaces, soft hyphens, the direction marks around a copied phone number.
# One of them between the digits of an SSN hides it from a plain regex.
_INVISIBLE = frozenset(map(chr, (
    0xAD, 0x34F, 0x61C, 0x115F, 0x1160, 0x17B4, 0x17B5, *range(0x180B, 0x1810),
    *range(0x200B, 0x2010), *range(0x202A, 0x202F), *range(0x2060, 0x2070), 0x3164,
    *range(0xFE00, 0xFE10), 0xFEFF, 0xFFA0, *range(0xFFF0, 0xFFF9), *range(0x1BCA0, 0x1BCA4),
    *range(0x1D173, 0x1D17B), *range(0xE0000, 0xE1000))))

# The dashes of a word processor. Next to a digit they stand for a hyphen.
_DASHES = frozenset("\u02d7\u2010\u2011\u2012\u2013\u2014\u2015\u2043\u2212\ufe58\ufe63")

# Letters of scripts that are written without spaces between words: Thai and
# its neighbours, Chinese, Japanese, and Korean, which puts word endings
# directly behind a value. For a regex they are word characters, so a number
# next to one had no word boundary.
_UNSPACED = re.compile("[\u0e00-\u109f\u1100-\u11ff\u1780-\u17ff\u2e80-\u9fff\ua960-\ua97f"
                       "\uac00-\ud7ff\uf900-\ufaff\U00020000-\U0003ffff]")

# A terminal code: a colour, a cursor move, a character set. Its last letter
# is right before the text it is for ("\\x1b[32m234-12-1234").
_TERMINAL = re.compile(r"\x1b(?:\[([0-?]*)[ -/]*[@-~]|[ -/]+[0-~])")
_LONG_NUMBER = re.compile(r"\d{4}")

# Characters that are never part of a sensitive value but can end up on the
# edge of a detected span.
_SPAN_EDGE_TRIM = "'\"` \t\r\n"


def _normalize_for_detection(text: str) -> tuple[str, list[int] | None]:
    """The text as a reader sees it, for the rules and the name model: NFKC
    folded (fullwidth digits and the like become plain ASCII), digits of other
    scripts as ASCII ones, a word processor's dash next to a digit as a
    hyphen, without invisible characters and terminal codes, and with a space
    between a value and the letters of a script that has none. So none of
    these lets a value slip past them.

    Returns the normalized text plus a map from each of its character
    positions back to the matching position in the original text, so
    detection offsets can still be spliced against the original string by
    ``mask_text``/``redact_text``. The map is ``None`` when the text is
    plain ASCII (nothing to fold, offsets are the same).

    Each character is folded on its own, so a character that NFKC expands
    (a ligature such as U+FB01 "fi") still maps back to its own position.

    Half an emoji (a lone surrogate, left when a program cut the text in the
    middle of one) becomes U+FFFD: spaCy raises on it. Tag characters, an
    invisible copy of ASCII, are read as what they copy.
    """
    if text.isascii() and "\x1b" not in text:
        return text, None
    kept: list[str] = []
    pos: list[int] = []
    skip = 0
    letter = False  # the last character is a letter of a script without spaces
    for i, ch in enumerate(text):
        if i < skip:
            continue
        if ch < "\x80":
            if letter:
                letter = False
                if ch.isalnum() or ch in "+(_":
                    kept.append(" ")
                    pos.append(i - 1)
            if ch == "\x1b":
                m = _TERMINAL.match(text, i)
                skip = i + 1 if m is None else m.end()
                if m is None or m[1] and _LONG_NUMBER.search(m[1]):
                    # Not a code, or a number that no code has: it is read.
                    number = "" if m is None else m[1]
                    kept.append(" ")
                    kept.extend(number)
                    kept.append(" ")
                    pos.append(i)
                    pos.extend(range(i + 2, i + 2 + len(number)))
                    pos.append(skip - 1)
                continue
            kept.append(ch)
            pos.append(i)
            continue
        if ch in _INVISIBLE:
            if not "\U000e0020" <= ch <= "\U000e007e":
                continue
            ch = chr(ord(ch) - 0xE0000)
        elif "\ud800" <= ch <= "\udfff":
            ch = "\ufffd"
        elif ch in _DASHES:
            if kept and kept[-1].isdigit() or text[i + 1:i + 2].isdecimal():
                ch = "-"
        elif ch.isdecimal():
            ch = str(unicodedata.decimal(ch))
        folded = unicodedata.normalize("NFKC", ch)
        was, letter = letter, _UNSPACED.match(folded) is not None
        if was != letter and kept and folded:
            # "(" and "+" start a phone number, ")" can end a value
            edge, more = (kept[-1], ")") if letter else (folded[0], "+(_")
            if edge.isascii() and edge.isalnum() or edge in more:
                kept.append(" ")
                pos.append(i - 1)
        for c in folded:
            kept.append(c)
            pos.append(i)
    return "".join(kept), pos


# ---------------------------------------------------------------------------
# The fast engine
# ---------------------------------------------------------------------------

# Values are joined with this separator so each recognizer runs once per
# payload. A NUL is not a word character or whitespace, so regexes do not run
# across it; any match that still crosses a boundary is dropped and the
# recognizer is re-run on the values involved.
_SEP = "\n\x00\n"

# spaCy only runs on text that has at least one capitalized word.
_CAPITALIZED = re.compile(r"[A-Z\u00C0-\u00DE][a-z\u00DF-\u00FF]")

_SPACY_TO_PRESIDIO = {
    "PER": "PERSON", "PERSON": "PERSON", "LOC": "LOCATION", "GPE": "LOCATION",
    "ORG": "ORGANIZATION", "DATE": "DATE_TIME", "TIME": "DATE_TIME", "NORP": "NRP",
}
_NER_SCORE = 0.85

# spaCy labels that say a value is not a person (the English model's, then
# the multilingual one's MISC). See _keyed_name.
_NOT_PERSON_LABELS = frozenset({"ORG", "GPE", "LOC", "FAC", "PRODUCT", "EVENT", "WORK_OF_ART",
                                "LAW", "NORP", "LANGUAGE", "MISC"})

# Long text is fed to spaCy in windows of this many characters, overlapping
# so an entity on a window edge is still seen whole by one of them.
_NER_WINDOW = 4000
_NER_OVERLAP = 200
_NER_SEP = "\n\n"

# Presidio's context step, done cheaply: the last few words before a match.
_CONTEXT_WORD = re.compile(r"[A-Za-z][A-Za-z0-9#]*")
_CONTEXT_CHARS = 64
_CONTEXT_WORDS = 5
_CONTEXT_BOOST = 0.35
_CONTEXT_MIN = 0.4

_PHONE_HINT = re.compile(r"(?:\d\D{0,3}){7}")
_HAS_DIGIT = re.compile(r"\d").search

# Recognizers with their own analyze() that only report text matched by
# their own patterns, so the _regex_need shortcut is safe for them too.
_NEED_SAFE_CUSTOM = frozenset({"IbanRecognizer"})

try:
    import regex as _presidio_re  # the regex module Presidio compiles patterns with
    from presidio_analyzer import PatternRecognizer as _PatternRecognizer
    from presidio_analyzer.pattern_recognizer import (
        REGEX_TIMEOUT_SECONDS as _REGEX_TIMEOUT,
    )
except Exception:  # noqa: BLE001 - presidio missing or broken
    _PatternRecognizer = None  # type: ignore[assignment, misc]
    _REGEX_TIMEOUT = None  # type: ignore[assignment]

# False when Presidio cannot be imported: detection then uses the
# standard-library recognizers in taintward.sdk.regex_fallback.
_PRESIDIO_OK = _PatternRecognizer is not None and PatternRecognizer is not None

_PERSON_BAD = re.compile(r"[\d_=@/\\:<>{}\[\]]")
_LINE = re.compile(r"[^\r\n]+")
_GOES_ON = re.compile(r"[^\S\r\n]*[^\s:]")


# Values with no function word at all (a lone name, a short label) stay with
# the English model: sending them to the multilingual one brought false
# alarms on English tool data.
_EN_GUESS = (None, "en")


# A big batch (a large payload) is split over a few threads. spaCy's heavy
# maths runs without the GIL, so 2 threads take about 0.6 of the time. spaCy
# gives each doc the same answer whatever other docs share its batch, so
# the result does not change (tests/test_detect_speed.py checks it).
_PARALLEL_MIN_CHARS = 16_000


def ner_threads() -> int:
    """Threads spaCy may use for one big batch: TAINTWARD_NER_THREADS, by
    default 2 (1 on a single CPU). 1 turns the split off."""
    raw = os.environ.get("TAINTWARD_NER_THREADS", "")
    if raw:
        try:
            return max(1, int(raw))
        except ValueError:
            pass
    try:
        cpus = len(os.sched_getaffinity(0))
    except (AttributeError, OSError):
        cpus = os.cpu_count() or 1
    return min(2, cpus)


def _run_spacy(nlp, disable: list[str], texts: list[str]):
    """``nlp.pipe`` over ``texts``, in order; big batches over a few threads."""
    n = ner_threads()
    if n <= 1 or len(texts) < 2 or sum(map(len, texts)) < _PARALLEL_MIN_CHARS:
        return nlp.pipe(texts, disable=disable, batch_size=32)
    n = min(n, len(texts))
    size = -(-len(texts) // n)
    groups = [texts[i:i + size] for i in range(0, len(texts), size)]
    done: list[list | None] = [None] * len(groups)
    errors: list[BaseException] = []

    def work(k: int) -> None:
        try:
            done[k] = list(nlp.pipe(groups[k], disable=disable, batch_size=32))
        except BaseException as exc:  # noqa: BLE001 - raised again below
            errors.append(exc)

    helpers = [threading.Thread(target=work, args=(k,), name="taintward-ner", daemon=True)
               for k in range(1, len(groups))]
    for t in helpers:
        t.start()
    work(0)
    for t in helpers:
        t.join()
    if errors:
        raise errors[0]
    return [doc for part in done for doc in part or ()]


def _ner_disable(nlp) -> list[str]:
    """Every pipe the ``ner`` step does not need.

    In ``en_core_web_sm`` the ``ner`` step has its own word encoder, and the
    shared ``tok2vec`` only feeds the tagger and parser. Running it anyway
    was about half of the spaCy time per call, for nothing. A model whose
    ``ner`` listens to a shared encoder keeps that encoder, and so does an
    encoder that cannot say who listens to it.
    """
    keep = {"ner"}
    for name in nlp.pipe_names:
        if name == "ner":
            continue
        listeners = getattr(nlp.get_pipe(name), "listening_components", None)
        if listeners is None:
            if name in ("tok2vec", "transformer"):
                keep.add(name)
        elif "ner" in listeners:
            keep.add(name)
    return [p for p in nlp.pipe_names if p not in keep]


# The model for names in text that is not English. ``xx_ent_wiki_sm`` is
# spaCy's small multilingual model (``python -m spacy download
# xx_ent_wiki_sm``). When it is not installed all text goes to the English
# model, as before. TAINTWARD_NER_MULTILINGUAL_MODEL picks another model;
# "off" turns it off.
_MULTILINGUAL_DEFAULT = "xx_ent_wiki_sm"


def _load_multilingual():
    name = os.environ.get("TAINTWARD_NER_MULTILINGUAL_MODEL", _MULTILINGUAL_DEFAULT).strip()
    if not name or name.lower() in ("off", "0", "none", "false"):
        return None
    try:
        import spacy

        nlp = spacy.load(name)
    except Exception as exc:  # noqa: BLE001 - not installed, or a version clash
        log.info("taintward: multilingual name model %r not loaded (%s: %s); names in "
                 "other languages use the English model", name, type(exc).__name__, exc)
        return None
    if "ner" not in nlp.pipe_names:
        log.warning("taintward: model %r has no 'ner' step; not used", name)
        return None
    return nlp


# A name hit made of words that open a sentence, greet or label a field
# ("Please", "Bitte", "Numéro") is not a name.
_NAME_WORD = re.compile(r"[^\W\d_][^\W\d_'’.-]*(?:['’.-][^\W\d_]+)*")
# A word on its own: not part of an email, a user name, a path or a domain.
_PLAIN_WORD = re.compile(r"(?<![\w@./-])[^\W\d_]+(?![\w@-]|\.\w)")
_LOWER_SCAN = 20000


def _lower_words(seg: "_Segment") -> frozenset:
    if seg.lower_words is None:
        seg.lower_words = frozenset(
            w for w in _PLAIN_WORD.findall(seg.norm[:_LOWER_SCAN]) if w.islower())
    return seg.lower_words


def _name_lines(text: str, a: int, b: int) -> list[tuple[int, int]]:
    """The names in a PERSON hit that goes over the end of a line. The model
    takes "Bob Stone\\nSales" for one name, and the next label of a form
    ("Bob Stone\\nStreet: ...") too. Only a first name at the end of a line of
    prose and what comes after it are one ("please ask Bob\\nStone about it")."""
    lines = [m.span() for m in _LINE.finditer(text, a, b)]
    if len(lines) == 2 and _GOES_ON.match(text, b):
        i, j = lines[0]
        before = text[max(text.rfind("\n", 0, a), text.rfind("\r", 0, a)) + 1:a]
        if len(text[i:j].split()) == 1 and any(c.isalnum() for c in before):
            return [(a, b)]
    return [(i, j) for i, j in lines if not _lang.is_label(text[i:j])]


def _name_filter(seg: "_Segment", a: int, b: int) -> tuple[int, int] | None:
    """Trim greeting / label words off a PERSON or LOCATION hit and drop hits
    that are clearly not a name. Returns the new span or None."""
    text = seg.norm
    words = list(_NAME_WORD.finditer(text, a, b))
    while words and words[0].group(0).lower() in _lang.NOT_NAMES:
        words.pop(0)
    while words and words[-1].group(0).lower() in _lang.NOT_NAMES:
        words.pop()
    if not words or words[0].group(0).lower() in _lang.NOT_NAME_START:
        return None
    a2, b2 = words[0].start(), words[-1].end()
    # A template slot such as "[City]", "<name>" or "{customer}" (not a name
    # in parentheses, which is common: "Halle (Saale)", "your name (Anna Roth)").
    before = text[max(0, a2 - 1):a2]
    after = text[b2:b2 + 1]
    if before + after in ("[]", "<>", "{}"):
        return None
    if len(words) == 1 and words[0].group(0).lower() in _lang.stop_words():
        return None  # "Unsere", "Estoy", "Alguien"
    # Words that are also written in lower case in the same text are common
    # words in a heading or at the start of a line ("Policy" ... "policy",
    # "Balance Sheet" ... "the balance sheet"), not a name.
    lower = _lower_words(seg)
    if all(not w.group(0).islower() and w.group(0).lower() in lower for w in words):
        return None
    return a2, b2


class _Segment:
    """One string value being analyzed, with its JSON key (may be "")."""

    __slots__ = ("text", "key", "norm", "pmap", "results", "lower_words", "failed", "ner_other")

    def __init__(self, text: str, key: str):
        self.text = text
        self.key = key
        self.norm, self.pmap = _normalize_for_detection(text)
        self.results: list[tuple] = []  # (entity_type, start, end, score, context_words)
        self.lower_words: frozenset | None = None  # see _lower_words
        # A recognizer raised on this value, so its result is not complete:
        # the value is masked whole (see _unscanned).
        self.failed = False
        # spaCy called (part of) this value an organization, a place or a
        # thing. Only kept for values with a key (see _keyed_name).
        self.ner_other = False

    # The same small interface as _Piece, so run_patterns can take either.
    off = 0

    @property
    def owner(self) -> "_Segment":
        return self

    def add(self, etype: str, a: int, b: int, score: float, ctx: tuple) -> None:
        self.results.append((etype, a, b, score, ctx))

    def copy(self) -> "_Segment":
        """A second copy of this value, with the hits found so far."""
        c = _Segment.__new__(_Segment)
        c.text, c.key, c.norm, c.pmap = self.text, self.key, self.norm, self.pmap
        c.results = list(self.results)
        c.lower_words = self.lower_words
        c.failed = self.failed
        c.ner_other = self.ner_other
        return c


class _Piece:
    """A part of a value that one recognizer is run on. Hits go to the value
    it was cut from, with their offsets moved back."""

    __slots__ = ("norm", "owner", "off")

    def __init__(self, owner: _Segment, start: int, end: int):
        self.owner = owner
        self.off = start
        self.norm = owner.norm[start:end]

    def add(self, etype: str, a: int, b: int, score: float, ctx: tuple) -> None:
        self.owner.results.append((etype, a + self.off, b + self.off, score, ctx))


# A value shorter than this is scanned whole: cutting it gains little.
_WINDOW_MIN = 2048
# Give up on windows when one would grow this far to reach whitespace (a
# long run of characters with no space, such as base64).
_WINDOW_SNAP = 512
_WS = _regex_need.SPACES


def _windows(text: str, finder: re.Pattern, width: int) -> list[tuple[int, int]] | None:
    """The parts of a long ``text`` a recognizer has to scan: around each run
    of the characters it needs, ``width`` characters on each side (0: the
    run of non-space characters around it), widened to whitespace or to the
    ends of ``text``, overlapping ones merged. None when that would be most
    of the text anyway, or when a window would have to grow far to reach
    whitespace."""
    n = len(text)
    out: list[tuple[int, int]] = []
    covered = 0
    last_end = -1
    for m in finder.finditer(text):
        a, b = m.span()
        if b + width <= last_end:
            continue  # the last window already holds this one
        a = max(0, a - width)
        b = min(n, b + width)
        lo = a - _WINDOW_SNAP  # the start of the text is as good as whitespace
        while a > 0 and text[a - 1] not in _WS:
            a -= 1
            if a <= lo:
                return None
        hi = b + _WINDOW_SNAP
        while b < n and text[b] not in _WS:
            b += 1
            if b >= hi:
                return None
        if out and a <= out[-1][1]:
            pa, pb = out.pop()
            covered -= pb - pa
            a, b = pa, max(b, pb)
        out.append((a, b))
        covered += b - a
        last_end = b
        if covered > n // 2:
            return None
    return out


def _windowed(segs: list, finder: re.Pattern, width: int) -> list:
    """``segs`` with each long value replaced by its windows (see _windows)."""
    out: list = []
    for s in segs:
        norm = s.norm
        if len(norm) < _WINDOW_MIN:
            out.append(s)
            continue
        wins = _windows(norm, finder, width)
        if wins is None:
            out.append(s)
            continue
        owner, off = s.owner, s.off
        for a, b in wins:
            out.append(_Piece(owner, off + a, off + b))
    return out


def _best_score(rec, has_context: bool) -> float:
    """Highest score a recognizer can ever give a match. A plain pattern
    recognizer with only weak patterns (US bank numbers at 0.05, passports
    at 0.1) never reaches 0.5 even after the context boost, so it can be
    skipped. Anything with its own validation (checksums) can reach 1.0."""
    if (_PatternRecognizer is None or type(rec).analyze is not _PatternRecognizer.analyze
            or type(rec).validate_result is not _PatternRecognizer.validate_result
            or not getattr(rec, "patterns", None)):
        return 1.0
    best = max(p.score for p in rec.patterns)
    if has_context:
        best = min(1.0, max(best + _CONTEXT_BOOST, _CONTEXT_MIN))
    return best


class _Engine:
    """Runs Presidio's recognizers without ``AnalyzerEngine.analyze``."""

    def __init__(self, analyzer=None, recognizers: list | None = None) -> None:
        """``analyzer``: a Presidio AnalyzerEngine (full mode, with spaCy NER).
        ``recognizers``: a plain recognizer list for the regex-only mode
        (``analyzer`` None, no NER)."""
        self.nlp_other = None  # the multilingual name model, when installed
        self.other_disable: list[str] = []
        if analyzer is not None:
            self.nlp = analyzer.nlp_engine.nlp["en"]
            self.ner_disable = _ner_disable(self.nlp)
            recs = analyzer.registry.get_recognizers(language="en", all_fields=True)
            self.nlp_other = _load_multilingual()
            if self.nlp_other is not None:
                self.other_disable = _ner_disable(self.nlp_other)
            _lang.stop_words()  # load now, not on the first call
        else:
            self.nlp = None
            self.ner_disable = []
            recs = list(recognizers or ())
        self.pattern_recs = []
        for r in recs:
            if type(r).__name__ == "SpacyRecognizer":
                continue  # NER is run by run_ner, not as a recognizer
            if not r.is_loaded:
                r.load()
                r.is_loaded = True
            if r.supported_entities == ["EMAIL_ADDRESS"]:
                r.taintward_find = _email.find
            ctx = [w.lower() for w in (r.context or [])]
            for ent in r.supported_entities:
                ctx += EXTRA_CONTEXT.get(ent, [])
            self.pattern_recs.append((r, list(r.supported_entities), tuple(dict.fromkeys(ctx)),
                                      _best_score(r, bool(ctx))))
        self.all_context = frozenset(c for _, _, ctx, _ in self.pattern_recs for c in ctx)
        # A recognizer whose every match must contain a digit (or an "@", or
        # a ":") only scans the values that have one: see _regex_need. That
        # holds for plain PatternRecognizers, and for Presidio's IBAN one,
        # whose own analyze() only reports spans that start inside a match
        # of its patterns (tests/test_detect_speed.py checks both).
        self.needs: dict[int, str] = {}
        self.need_tests: dict[str, Callable[[str], bool]] = {}
        # In a long value a recognizer with a need only scans the windows
        # around the characters it needs (see _windowed): id -> window width
        # (0: the run of non-space characters around them).
        self.windows: dict[int, int] = {}
        self.finders: dict[str, re.Pattern] = {}
        for r, _, _, _ in self.pattern_recs:
            if not getattr(r, "patterns", None) or _PatternRecognizer is None:
                continue
            if (type(r).analyze is _PatternRecognizer.analyze
                    or type(r).__name__ in _NEED_SAFE_CUSTOM):
                pats = [(pat.regex, r.global_regex_flags) for pat in r.patterns]
                need = _recognizer_need(pats)
                if need:
                    self.needs[id(r)] = need
                    self.need_tests[need] = _need_tester(need)
                    width = _regex_need.bucket(_regex_need.window(pats))
                    if width is not None:
                        self.windows[id(r)] = width
                        self.finders.setdefault(need, _regex_need.finder(need))

    # -- pattern recognizers -------------------------------------------------
    @staticmethod
    def _join(segs: list[_Segment]) -> tuple[str, list[int]]:
        starts: list[int] = []
        pos = 0
        for s in segs:
            starts.append(pos)
            pos += len(s.norm) + len(_SEP)
        return _SEP.join(s.norm for s in segs), starts

    @staticmethod
    def _match(rec, text: str) -> list[tuple[str, int, int, float]]:
        """Run one recognizer. Plain PatternRecognizers are run here, with the
        same regexes and validation as Presidio but without its per-call
        remove_duplicates (quadratic in the number of hits on long text).
        For email addresses the SDK has its own rule."""
        find = getattr(rec, "taintward_find", None)
        if find is not None:
            return find(text)
        if _PatternRecognizer is not None and type(rec).analyze is _PatternRecognizer.analyze:
            flags = rec.global_regex_flags
            ent = rec.supported_entities[0]
            out = []
            for pat in rec.patterns:
                if not pat.compiled_regex or pat.compiled_with_flags != flags:
                    pat.compiled_with_flags = flags
                    pat.compiled_regex = _presidio_re.compile(pat.regex, flags=flags)
                group = "value" if "value" in pat.compiled_regex.groupindex else 0
                try:
                    for m in pat.compiled_regex.finditer(text, timeout=_REGEX_TIMEOUT):
                        start, end = m.span(group)
                        if start == end:
                            continue
                        cur = text[start:end]
                        score = pat.score
                        valid = rec.validate_result(cur)
                        if valid is not None:
                            score = 1.0 if valid else 0.0
                        if rec.invalidate_result(cur):
                            score = 0.0
                        if score > 0:
                            out.append((ent, start, end, score))
                except TimeoutError:
                    continue
            return out
        found = rec.analyze(text=text, entities=list(rec.supported_entities), nlp_artifacts=None)
        return [(r.entity_type, r.start, r.end, r.score) for r in found or ()]

    def run_patterns(self, segs: list[_Segment], threshold: float = 0.5) -> None:
        if not segs:
            return
        noise = _noise_types
        joined_all = None
        joined_digits = None
        joined_need: dict[object, tuple] = {}
        for rec, ents, ctx, best in self.pattern_recs:
            if all(e in noise for e in ents):
                continue  # this recognizer only finds ignored types
            if best < threshold:
                continue  # can never reach the threshold, even with context
            if "PHONE_NUMBER" in ents:
                # The phone matcher is the slowest recognizer; only give it
                # values that have 7+ digits close together.
                if joined_digits is None:
                    dsegs = [s for s in segs if _PHONE_HINT.search(s.norm)]
                    joined_digits = (dsegs, *self._join(dsegs))
                group, text, starts = joined_digits
                width = self.windows.get(id(rec))
                if width is not None and not (ctx and getattr(rec, "SCORE", 1.0) < threshold):
                    key = ("phone", width)
                    if key not in joined_need:
                        wsegs = _windowed(group, self.finders[self.needs[id(rec)]], width)
                        joined_need[key] = (wsegs, *self._join(wsegs))
                    group, text, starts = joined_need[key]
                if ctx and getattr(rec, "SCORE", 1.0) < threshold:
                    # Its hits only count next to a context word (or under a
                    # context key), so only those parts of each value are
                    # scanned. A table of numbers with no phone word in it
                    # cost seconds per 100 KB here for nothing.
                    group = [p for s in group for p in _context_pieces(s, ctx)]
                    text, starts = self._join(group)
            elif id(rec) in self.needs:
                need = self.needs[id(rec)]
                if need not in joined_need:
                    has = self.need_tests[need]
                    nsegs = [s for s in segs if has(s.norm)]
                    joined_need[need] = (nsegs, *self._join(nsegs))
                group, text, starts = joined_need[need]
                width = self.windows.get(id(rec))
                if width is not None:
                    key = (need, width)
                    if key not in joined_need:
                        wsegs = _windowed(group, self.finders[need], width)
                        joined_need[key] = (wsegs, *self._join(wsegs))
                    group, text, starts = joined_need[key]
            else:
                if joined_all is None:
                    joined_all = (segs, *self._join(segs))
                group, text, starts = joined_all
            if not group:
                continue
            redo: set[int] = set()
            try:
                found = self._match(rec, text)
            except Exception:  # noqa: BLE001
                # It raised on the joined text. Run it on each value alone, so
                # one bad value cannot switch this recognizer off for the rest.
                found = []
                redo.update(range(len(group)))
            for etype, a, b, score in found:
                i = bisect.bisect_right(starts, a) - 1
                seg = group[i]
                s0 = starts[i]
                if b - s0 > len(seg.norm):
                    # Crossed into the next value: run this recognizer again
                    # on each value involved, on its own.
                    redo.add(i)
                    redo.update(range(i + 1, min(len(group), bisect.bisect_right(starts, b))))
                    continue
                seg.add(etype, a - s0, b - s0, score, ctx)
            for i in sorted(redo):
                seg = group[i]
                try:
                    again = self._match(rec, seg.norm)
                except Exception as exc:  # noqa: BLE001
                    _recognizer_failed(seg.owner, getattr(rec, "name", type(rec).__name__), exc)
                    continue
                have = {(x[0], x[1], x[2]) for x in seg.owner.results}
                for etype, a, b, score in again:
                    if (etype, a + seg.off, b + seg.off) not in have:
                        seg.add(etype, a, b, score, ctx)

    # -- spaCy NER -----------------------------------------------------------
    def run_ner(self, segs: list[_Segment]) -> None:
        if self.nlp is None:
            return  # regex-only mode
        wanted = {lbl for lbl, ent in _SPACY_TO_PRESIDIO.items() if ent not in _noise_types}
        if not wanted:
            return
        segs = [s for s in segs if _CAPITALIZED.search(s.norm)]
        if self.nlp_other is not None:
            # Text in another language goes to the multilingual model: the
            # English one calls capitalized German or Dutch words names and
            # misses most names in French, Spanish or Italian sentences.
            other = [s for s in segs if _lang.guess(s.norm) not in _EN_GUESS]
            if other:
                picked = set(map(id, other))
                segs = [s for s in segs if id(s) not in picked]
                self._ner_pass(self.nlp_other, self.other_disable, other, wanted)
        self._ner_pass(self.nlp, self.ner_disable, segs, wanted)

    def _ner_pass(self, nlp, disable: list[str], segs: list[_Segment], wanted: set) -> None:
        """Run one spaCy model over ``segs`` and add its name and place hits."""
        jobs: list[tuple[_Segment, int, str]] = []
        for s in segs:
            n = len(s.norm)
            if n <= _NER_WINDOW:
                jobs.append((s, 0, s.norm))
                continue
            off = 0
            while off < n:
                end = min(n, off + _NER_WINDOW)
                if end < n:  # cut at whitespace so a word is not split
                    cut = s.norm.rfind(" ", off + _NER_WINDOW // 2, end)
                    end = cut if cut > 0 else end
                jobs.append((s, off, s.norm[off:end]))
                if end >= n:
                    break
                off = max(off + 1, end - _NER_OVERLAP)
        if not jobs:
            return
        # Pack short pieces into shared docs: spaCy has a fixed cost per doc,
        # so 8 names in one doc are much cheaper than 8 docs of one name.
        packs: list[tuple[list[int], list[tuple[_Segment, int]], str]] = []
        cur_starts: list[int] = []
        cur_refs: list[tuple[_Segment, int]] = []
        cur_parts: list[str] = []
        cur_len = 0
        for seg, off, piece in jobs:
            if cur_parts and cur_len + len(_NER_SEP) + len(piece) > _NER_WINDOW:
                packs.append((cur_starts, cur_refs, _NER_SEP.join(cur_parts)))
                cur_starts, cur_refs, cur_parts, cur_len = [], [], [], 0
            if cur_parts:
                cur_len += len(_NER_SEP)
            cur_starts.append(cur_len)
            cur_refs.append((seg, off))
            cur_parts.append(piece)
            cur_len += len(piece)
        if cur_parts:
            packs.append((cur_starts, cur_refs, _NER_SEP.join(cur_parts)))
        docs = _run_spacy(nlp, disable, [p[2] for p in packs])
        for (starts, refs, packed), doc in zip(packs, docs):
            keyed = any(seg.key for seg, _ in refs)
            for ent in doc.ents:
                if keyed and ent.label_ in _NOT_PERSON_LABELS:
                    # An organization or place that is the whole value ("Acme
                    # Corp", "San Sebastián"); a place that is one word of it
                    # ("Sofia" in "Sofia Khan") says nothing about the rest.
                    j = bisect.bisect_right(starts, ent.start_char) - 1
                    seg, off = refs[j]
                    if seg.key:
                        base = off - starts[j]
                        a0, b0 = _names.span(seg.norm)
                        if base + ent.start_char <= a0 and base + ent.end_char >= b0:
                            seg.ner_other = True
                if ent.label_ not in wanted:
                    continue
                i = bisect.bisect_right(starts, ent.start_char) - 1
                piece_end = starts[i + 1] - len(_NER_SEP) if i + 1 < len(starts) else len(packed)
                if ent.end_char > piece_end:
                    continue  # crosses into the next value
                etype = _SPACY_TO_PRESIDIO[ent.label_]
                seg, off = refs[i]
                base = off - starts[i]
                if etype not in ("PERSON", "LOCATION"):
                    seg.results.append((etype, base + ent.start_char, base + ent.end_char,
                                        _NER_SCORE, ()))
                    continue
                spans = [(ent.start_char, ent.end_char)]
                if etype == "PERSON" and ("\n" in ent.text or "\r" in ent.text):
                    spans = _name_lines(packed, *spans[0])
                for a, b in spans:
                    text = packed[a:b]
                    if etype == "PERSON" and _PERSON_BAD.search(text):
                        # 'full_name="Lena Chen' in a log line: keep the name part.
                        cut = max(text.rfind(c) for c in "=\"':") + 1
                        a += cut
                        text = text[cut:]
                        if not text or _PERSON_BAD.search(text):
                            continue  # IDs, zip codes
                    if not _CAPITALIZED.search(text):
                        continue  # "info svc" in a log line
                    span = _name_filter(seg, base + a, base + a + len(text))
                    if span is not None:
                        seg.results.append((etype, span[0], span[1], _NER_SCORE, ()))


    # -- context recognizers (key / window based) -----------------------------
    @staticmethod
    def run_context(segs: list[_Segment]) -> None:
        # Most values in tool data have no digit (names, emails, keys, plan
        # names), and most context recognizers can only fire on one.
        every = (*CONTEXT_RECOGNIZERS, _quoted_pair)
        no_digit = tuple(fn for fn in every if fn not in CONTEXT_DIGIT_ONLY)
        for s in segs:
            for fn in (every if _HAS_DIGIT(s.norm) else no_digit):
                try:
                    found = fn(s.norm, s.key)
                except Exception as exc:  # noqa: BLE001
                    _recognizer_failed(s, fn.__name__, exc)
                    continue
                for etype, a, b, score in found:
                    if etype not in _noise_types:
                        s.results.append((etype, a, b, score, ()))


def _quoted_pair(text: str, key_words: str) -> list[tuple]:
    """Secrets and names under their key in JSON that is part of other text:
    ``Customer: {"first_name": "Anna", "password": "x"}``, one object per
    line, a Python dict (see _jsondoc.quoted_pairs). Text also holds examples
    and schemas (``{"password": "string"}``), so here a password needs a
    digit or a symbol, as in ``password: x``."""
    if not _json_text:
        return []
    out = []
    for key, value, a, b in _jsondoc.quoted_pairs(text):
        if keyed_secret(value, key):
            if secret_like(value):
                out.append(("GENERIC_API_KEY", a, b, 0.6))
        elif _key_names and _names.key_kind(key) == _names.NAME and _names.name_value(value):
            out.append(("PERSON", a, b, _NER_SCORE))
    return out


# A hit can start this far after the end of its context word (_context_hit
# looks _CONTEXT_CHARS back from the hit), and the piece then runs on to
# the end of the number.
_PIECE_TAIL = 48
_PIECE_EXTEND = 64


def _context_pieces(seg: _Segment, ctx: tuple) -> list:
    """The parts of a value where a hit of a context-only recognizer can
    count: all of it under a context key, else from each context word to a
    little past where _context_hit would still see that word. Never fewer
    hits than scanning the whole value and filtering with _context_hit."""
    norm = seg.norm
    if seg.key:
        kwords = [w.lower() for w in re.split(r"[^A-Za-z0-9#]+", seg.key) if w]
        kwords.append(seg.key.lower())
        if any(c in w for c in ctx for w in kwords):
            return [seg]
    spans: list[list[int]] = []
    n = len(norm)
    for m in _CONTEXT_WORD.finditer(norm):
        word = m.group(0).lower()
        if not any(c in word for c in ctx):
            continue
        end = min(n, m.end() + _CONTEXT_CHARS + _PIECE_TAIL)
        # do not cut a number in two: go on to the next letter or line end
        stop = min(n, end + _PIECE_EXTEND)
        while end < stop and not norm[end].isalpha() and norm[end] != "\n":
            end += 1
        if spans and m.start() <= spans[-1][1]:
            spans[-1][1] = max(spans[-1][1], end)
        else:
            spans.append([m.start(), end])
    if len(spans) == 1 and spans[0] == [0, n]:
        return [seg]
    return [_Piece(seg, a, b) for a, b in spans]


def _recognizer_failed(seg: _Segment, name: str, exc: BaseException) -> None:
    """A recognizer raised on this value. Text that makes a recognizer raise
    could otherwise be used to get the values next to it through unscanned,
    so the value is marked and later masked whole. The text is not logged."""
    seg.failed = True
    log.error("taintward: recognizer %s raised %s on a value of %d characters; the value "
              "is masked whole instead of scanned", name, type(exc).__name__, len(seg.text))


_PROBE = "Anna Miller lives in Paris."


def _ner_failed(engine: _Engine, segs: list[_Segment], exc: BaseException) -> None:
    """spaCy raised on ``segs``. A model that cannot read a plain sentence
    either is broken and is not used any more. Otherwise one of the values
    made it raise: they are read again in smaller and smaller groups, and only
    the bad one is masked whole. One message could else switch the names off
    for every later call."""
    def broken(nlp, disable: list[str]) -> bool:
        try:
            list(_run_spacy(nlp, disable, [_PROBE]))
        except Exception:  # noqa: BLE001
            return True
        return False

    def read(group: list[_Segment]) -> None:
        try:
            engine.run_ner(group)
        except Exception as again:  # noqa: BLE001
            if len(group) == 1:
                _recognizer_failed(group[0], "spaCy", again)
                return
            half = len(group) // 2
            read(group[:half])
            read(group[half:])

    if engine.nlp is None:
        return  # switched off by another thread
    if broken(engine.nlp, engine.ner_disable):
        engine.nlp = None
        _degrade(exc)
        return
    if engine.nlp_other is not None and broken(engine.nlp_other, engine.other_disable):
        engine.nlp_other = None  # as when it is not installed
        _health["multilingual_model"] = None
        log.error("taintward: the multilingual name model raises %s on every text and is not "
                  "used any more; names in other languages use the English model",
                  type(exc).__name__)
    read(segs)


def _context_hit(seg: _Segment, start: int, ctx: tuple) -> bool:
    window = seg.norm[max(0, start - _CONTEXT_CHARS):start]
    words = [w.lower() for w in _CONTEXT_WORD.findall(window)[-_CONTEXT_WORDS:]]
    if seg.key:
        words += [w.lower() for w in re.split(r"[^A-Za-z0-9#]+", seg.key) if w]
        words.append(seg.key.lower())
    if not words:
        return False
    return any(c in w for c in ctx for w in words)


def _dedupe(results: list[tuple]) -> list[tuple]:
    """Drop a hit that sits inside another hit of the same type with an equal
    or higher score (what Presidio's remove_duplicates does), in n log n."""
    if len(results) < 2:
        return results
    by_type: dict[str, list[tuple]] = {}
    for r in results:
        by_type.setdefault(r[0], []).append(r)
    out: list[tuple] = []
    for items in by_type.values():
        if len(items) > 1:
            items.sort(key=lambda r: (r[1], -r[2], -r[3]))
        best_end, best_score = -1, -1.0
        last = None
        for r in items:
            if last is not None and r[1] == last[1] and r[2] == last[2]:
                continue  # exact duplicate span
            if r[2] <= best_end and r[3] <= best_score:
                continue
            out.append(r)
            last = r
            if r[2] > best_end or (r[2] == best_end and r[3] > best_score):
                best_end, best_score = r[2], r[3]
    return out


def _finish(seg: _Segment, threshold: float) -> list[Detection]:
    """Context boost, threshold, dedupe and map back to original offsets."""
    if not seg.results:
        return []  # what the steps below give for a value with no hits
    scored = []
    for etype, a, b, score, ctx in seg.results:
        if etype in _NEEDS_CONTEXT and not (ctx and _context_hit(seg, a, ctx)):
            continue
        if (etype == "US_DRIVER_LICENSE"
                and sum(c.isdigit() for c in seg.norm[a:b]) < _LICENSE_MIN_DIGITS):
            continue
        if score < threshold and ctx and _context_hit(seg, a, ctx):
            score = min(1.0, max(score + _CONTEXT_BOOST, _CONTEXT_MIN))
        if score >= threshold and b > a:
            scored.append((etype, a, b, score))
    kept = _dedupe(scored)
    # A JWT / GitHub / AWS / private-key hit is more exact than the generic
    # "api_key=..." rule firing on the same characters; keep only the exact one.
    exact = [(a, b) for etype, a, b, _ in kept if etype in _EXACT_SECRET_TYPES]
    if exact:
        kept = [r for r in kept if r[0] != "GENERIC_API_KEY"
                or not any(r[1] < b and a < r[2] for a, b in exact)]
    # An id found only by an id word ("Passnummer: ...") gives way to a
    # recognizer that knows the exact format (a US SSN, a codice fiscale, a
    # card number after "PAN"), and wins over a phone number guess:
    # "Personnummer: 850730-5178" is an id even though it is also shaped like
    # a phone number.
    if any(r[0] == "ID_NUMBER" for r in kept):
        exact_ids = [(a, b) for etype, a, b, _ in kept if etype not in _ID_BEATS]
        ids = [(a, b) for etype, a, b, _ in kept if etype == "ID_NUMBER"]
        kept = [r for r in kept
                if not (r[0] == "ID_NUMBER" and any(r[1] < b and a < r[2] for a, b in exact_ids))
                and not (r[0] == "PHONE_NUMBER" and any(r[1] < b and a < r[2] for a, b in ids))]
    text = seg.text
    out: list[Detection] = []
    for etype, a, b, score in kept:
        sens = _classify(etype)
        if not sens.is_sensitive:
            continue
        if seg.pmap is None:
            start, end = a, b
        else:
            start = seg.pmap[a] if a < len(seg.pmap) else len(text)
            end = seg.pmap[b - 1] + 1 if b - 1 < len(seg.pmap) else start
        # spaCy NER can pull a neighbouring quote or space into the span
        # ("Alice Lee'" inside a repr), and masking it would eat the quote
        # and break the surrounding JSON. Trim those from both edges.
        while start < end and text[start] in _SPAN_EDGE_TRIM:
            start += 1
        while end > start and text[end - 1] in _SPAN_EDGE_TRIM:
            end -= 1
        if start == end:
            continue
        out.append(Detection(entity_type=etype, start=start, end=end, score=score,
                             sensitivity=sens, fingerprint=fingerprint(text[start:end])))
    if not _location_alone and all(d.entity_type == "LOCATION" for d in out):
        return []  # only place names: see _location_alone
    out.sort(key=lambda d: (d.start, d.end))
    return out


_engine: _Engine | None = None
_engine_lock = threading.Lock()


class DetectionDegradedError(RuntimeError):
    """Raised (with ``TAINTWARD_FAIL_CLOSED=1``) when a call to a non-internal
    destination is attempted while detection runs in a degraded mode."""


# Detection health. "full": Presidio + spaCy NER. "regex_only": the model or
# Presidio failed to load, only pattern and context recognizers run.
_health: dict = {"ok": True, "mode": "not_loaded", "error": None, "multilingual_model": None}
_health_logged = False


def _degrade(error: object, mode: str = "regex_only") -> None:
    """Record that detection is degraded and log an ERROR once."""
    global _health_logged
    msg = error if isinstance(error, str) else f"{type(error).__name__}: {error}"
    _health.update(ok=False, mode=mode, error=msg)
    if not _health_logged:
        _health_logged = True
        log.error("taintward: sensitive-data detection is DEGRADED (%s): %s. Falling "
                  "back to regex-only detection (no named-entity recognition, so "
                  "names and places are not found). Fix the spaCy / Presidio install, "
                  "or set TAINTWARD_FAIL_CLOSED=1 to refuse non-internal calls.",
                  mode, msg)


def _regex_engine() -> _Engine:
    """Pattern and context recognizers without spaCy. Uses Presidio's own
    pattern recognizers when Presidio imports, else plain stdlib regexes."""
    if _PRESIDIO_OK:
        try:
            from presidio_analyzer import RecognizerRegistry

            registry = RecognizerRegistry()
            registry.load_predefined_recognizers(languages=["en"])
            recs = [r for r in registry.get_recognizers(language="en", all_fields=True)
                    if type(r).__name__ != "SpacyRecognizer"]
            return _Engine(recognizers=recs + _build_secret_recognizers()
                           + build_extra_recognizers())
        except Exception as exc:  # noqa: BLE001
            log.error("taintward: Presidio pattern recognizers failed to load too (%s: %s); "
                      "using the built-in regex recognizers", type(exc).__name__, exc)
    from taintward.sdk.regex_fallback import build_fallback_recognizers

    return _Engine(recognizers=build_fallback_recognizers(SECRET_PATTERNS + EXTRA_PATTERNS))


def _build_engine() -> _Engine:
    if _PRESIDIO_OK:
        try:
            engine = _Engine(_get_analyzer())
            other = engine.nlp_other
            _health.update(ok=True, mode="full", error=None,
                           multilingual_model=(f"{other.meta.get('lang', '')}_{other.meta.get('name', '')}"
                                               if other is not None else None))
            return engine
        except Exception as exc:  # noqa: BLE001 - spaCy model missing, version clash, ...
            _degrade(exc)
    else:
        _degrade(f"presidio_analyzer could not be imported ({_PRESIDIO_IMPORT_ERROR})")
    return _regex_engine()


def _get_engine() -> _Engine:
    global _engine
    if _engine is None:
        with _engine_lock:
            if _engine is None:
                _engine = _build_engine()
    return _engine


def _reset_engine() -> None:
    """Forget the engine and the health state (tests, or after fixing an
    install at runtime). The next detection builds the engine again."""
    global _engine, _health_logged
    with _engine_lock:
        _engine = None
        _health.update(ok=True, mode="not_loaded", error=None, multilingual_model=None)
        _health_logged = False
        _key_memo.clear()
    clear_cache()


def health(*, load: bool = True) -> dict:
    """State of the detector: ``{"ok": bool, "mode": str, "error": str|None,
    "multilingual_model": str|None}``.

    ``mode`` is ``"full"`` (Presidio + spaCy NER), ``"regex_only"`` (the NER
    model or Presidio failed to load; patterns, checksums and key context
    still work), ``"broken"`` (detection itself raised) or ``"not_loaded"``
    (``load=False`` before the first detection). ``multilingual_model`` names
    the model used for names in text that is not English (``xx_ent_wiki_sm``
    when it is installed), or is None. With ``load=True`` (default) the
    detector is loaded first, so the answer is real.
    """
    if load and _engine is None:
        try:
            _get_engine()
        except Exception as exc:  # noqa: BLE001
            _degrade(exc, mode="broken")
    return dict(_health)


def is_degraded() -> bool:
    """True when detection is not running in full mode."""
    return not health()["ok"]


# ---------------------------------------------------------------------------
# Cache and per-call scope
# ---------------------------------------------------------------------------

_CACHE_SIZE = int(os.environ.get("TAINTWARD_DETECT_CACHE_SIZE", "4096") or 0)

# Size limit per value (gap G10). Above it the value is not scanned and is
# treated as one secret: fail closed instead of a multi-second scan.
OVERSIZE = "OVERSIZE_VALUE"
_MAX_CHARS_DEFAULT = 500_000


def max_chars() -> int:
    """The per-value size limit (TAINTWARD_DETECT_MAX_CHARS, 0 = none)."""
    try:
        return int(os.environ.get("TAINTWARD_DETECT_MAX_CHARS", "") or _MAX_CHARS_DEFAULT)
    except ValueError:
        return _MAX_CHARS_DEFAULT


# A value on which a recognizer raised. Masked whole, like an oversize value.
UNSCANNED = "UNSCANNED_VALUE"


def _unscanned(text: str) -> list[Detection]:
    return [Detection(UNSCANNED, 0, len(text), 1.0, Sensitivity.SECRET, "")]


def _oversize(text: str) -> list[Detection]:
    log.warning("taintward: a value of %d characters is over TAINTWARD_DETECT_MAX_CHARS "
                "(%d); it is masked whole instead of scanned", len(text), max_chars())
    return [Detection(OVERSIZE, 0, len(text), 1.0, Sensitivity.SECRET, "")]
_cache: "OrderedDict[tuple, tuple]" = OrderedDict()
_cache_lock = threading.Lock()

# Inside a detection_scope: value -> detections already found for that value
# in this tool call (with key context), shared by every later lookup. The
# scope lives for one call only, so the values themselves are the keys (no
# hashing; the payload holds them anyway).
_SCOPE: contextvars.ContextVar[dict | None] = contextvars.ContextVar(
    "taintward_detect_scope", default=None)

# One wrapped tool call: what each (value, key context) was found to hold,
# kept across its input and its output. The LRU cache forgets values once a
# payload has more than it holds (4,096 by default), and the output of a
# tool that returns its input then had to be detected all over again.
_MEMO: contextvars.ContextVar[dict | None] = contextvars.ContextVar(
    "taintward_detect_memo", default=None)


def _vhash(text: str) -> bytes:
    return hashlib.blake2b(text.encode("utf-8", "surrogatepass"), digest_size=16).digest()


def clear_cache() -> None:
    """Forget every cached detection result."""
    with _cache_lock:
        _cache.clear()


def cache_info() -> dict:
    with _cache_lock:
        return {"size": len(_cache), "max_size": _CACHE_SIZE}


def _cache_get(key: tuple):
    if _CACHE_SIZE <= 0:
        return None
    with _cache_lock:
        hit = _cache.get(key)
        if hit is not None:
            _cache.move_to_end(key)
        return hit


def _cache_put(key: tuple, value: tuple) -> None:
    if _CACHE_SIZE <= 0:
        return
    with _cache_lock:
        _cache[key] = value
        _cache.move_to_end(key)
        while len(_cache) > _CACHE_SIZE:
            _cache.popitem(last=False)


@contextlib.contextmanager
def detection_scope(memo: dict | None = None, seen: dict | None = None) -> Iterator[dict]:
    """Detect each value once for the duration of the block.

    ``detect_mapping`` inside the block records what it found for every
    string value (including hits that only fired because of the JSON key,
    such as a 9-digit ``ssn``). A later ``detect_text`` on the same string,
    for example from redaction or masking, gets that same answer instead of
    detecting again. ``instrument_tool`` opens one around its input and its
    output handling.

    ``memo`` is a dict the caller keeps across several blocks (one tool
    call's input and output): a value detected in one block is not detected
    again in the next, however big the payload.

    ``seen`` is the dict an earlier block of the same call yielded: the block
    goes on from what that one found, so a value found there because of its
    key (``{"ssn": "536228491"}``) keeps that answer here. The gateway uses
    it to detect a payload, wait for the session store, and redact it after.
    """
    scope: dict = seen if seen is not None else {}
    token = _SCOPE.set(scope)
    mtoken = _MEMO.set(memo) if memo is not None else None
    try:
        yield scope
    finally:
        if mtoken is not None:
            _MEMO.reset(mtoken)
        _SCOPE.reset(token)


def _key_context(key: str) -> str:
    """Only keep a key when it can change the result, so most values share one
    cache entry whatever key they sit under."""
    if not key:
        return ""
    hit = _key_memo.get(key)
    if hit is None:
        words = [w.lower() for w in re.split(r"[^A-Za-z0-9#]+", key) if w] + [key.lower()]
        hit = any(c in w for c in _get_engine().all_context for w in words) or any(
            rx.search(key) for rx in KEY_PATTERNS) or (_key_names and bool(_names.key_kind(key)))
        if len(_key_memo) > 4096:
            _key_memo.clear()
        _key_memo[key] = hit
    return key if hit else ""


_key_memo: dict[str, bool] = {}


def _keyed_name(seg: _Segment) -> None:
    """A person's name found by its JSON key (see taintward/sdk/_names.py).
    Runs after spaCy, so it can use what spaCy said about the value."""
    kind = _names.key_kind(seg.key)
    if not kind:
        return
    text = seg.norm
    if kind == _names.NAME:
        if not _names.name_value(text):
            return
    else:
        words = _names.role_shape(text)
        if words is None:
            return
        # spaCy found a name in it ("John" in "John Smith"): take the whole value.
        if not any(r[0] == "PERSON" for r in seg.results):
            if seg.ner_other:
                return
            # A name whose words make up the email address next to it needs
            # no word outside the dictionary ("Sofia Khan", sofia.khan@).
            if not seg.key.endswith(_names.EMAIL_MARK):
                common = _common_words()
                if not common or not _names.uncommon(words, common):
                    return
    a, b = _names.span(text)
    seg.results.append(("PERSON", a, b, _NER_SCORE, ()))


# (spaCy model, its English dictionary words), see _common_words.
_common: tuple[object, frozenset] | None = None


def _common_words() -> frozenset:
    """The English dictionary words of the loaded spaCy model (the WordNet
    word lists its lemmatizer ships with), built on first use. Empty when
    the model has none or is not loaded: names under a ROLE key are then
    left to spaCy alone."""
    global _common
    nlp = _engine.nlp if _engine is not None else None
    if _common is not None and _common[0] is nlp:
        return _common[1]
    words: set[str] = set()
    try:
        if nlp is not None and "lemmatizer" in nlp.pipe_names:
            table = nlp.get_pipe("lemmatizer").lookups.get_table("lemma_index")
            for group in table.values():
                words.update(w.lower() for w in group)
    except Exception:  # noqa: BLE001 - another model or spaCy version
        words = set()
    _common = (nlp, frozenset(words))
    return _common[1]


def _analyze(items: list[tuple[str, str]], threshold: float) -> list[list[Detection]]:
    """Detect in many (text, key) values at once. Uses the cache.

    A value that holds a JSON document is read as its keys and values, each
    with its key as context (see _jsondoc); its detections are then given
    as spans of the document string."""
    docs: dict[int, list[_jsondoc.Part]] | None = None
    split: dict[int, list] = {}
    if _json_text:
        for i, (text, key) in enumerate(items):
            c = text[:1]
            if (c == "{" or c == "[" or c.isspace()) and _jsondoc.looks_like(text):
                groups: list | None = [] if _split_values else None
                doc_parts = _jsondoc.parts(text, key, _key_names, groups)
                if doc_parts is not None:
                    if docs is None:
                        docs = {}
                    docs[i] = doc_parts
                    if groups:
                        split[i] = groups
    if not docs:
        return _analyze_escaped(items, threshold)
    flat: list[tuple[str, str]] = []
    where: list[tuple[int, int]] = []  # per item: first index in flat, count (-1: as is)
    for i, item in enumerate(items):
        doc = docs.get(i)
        if doc is None:
            where.append((len(flat), -1))
            flat.append(item)
        else:
            where.append((len(flat), len(doc)))
            flat.extend((p[0], p[1]) for p in doc)
    res = _analyze_escaped(flat, threshold)
    out: list[list[Detection]] = []
    for i, (first, count) in enumerate(where):
        if count < 0:
            out.append(res[first])
            continue
        dets: list[Detection] = []
        for part, found in zip(docs[i], res[first:first + count]):
            for d in found:
                a, b = _jsondoc.span(part, d.start, d.end)
                dets.append(Detection(d.entity_type, a, b, d.score, d.sensitivity, d.fingerprint,
                                      d.level))
        if i in split:
            doc = docs[i]
            for (etype, joined, ckey, idx), whole in zip(split[i], _split_ok(split[i])):
                if whole is None:
                    continue
                for j in idx:
                    # Only a hit of the part itself can cover the part.
                    size = len(doc[j][0])
                    if not any(d.start == 0 and d.end == size for d in res[first + j]):
                        a, b = _jsondoc.span(doc[j], 0, size)
                        dets.append(Detection(whole.entity_type, a, b, whole.score,
                                              whole.sensitivity, whole.fingerprint))
        out.append(dets)
    return out


# A part this short is not marked in a parsed payload: redaction finds a
# value's detections by its text, so every equal value in the same call
# would be masked too ("45" anywhere). Masking the longer parts is enough to
# keep the value from being put back together. In a JSON string the parts
# are marked by position, so all of them are.
_SPLIT_MIN_PART = 3


def _split_ok(cands: list) -> list[Detection | None]:
    """Per candidate (entity type, joined value, key, ...): the detection of
    its type that covers the whole joined value, or None."""
    todo = list(dict.fromkeys((c[1], c[2]) for c in cands))
    found = dict(zip(todo, _analyze_values(todo, 0.5)))
    out: list[Detection | None] = []
    for c in cands:
        joined = c[1]
        out.append(next((d for d in found[(joined, c[2])] if d.entity_type == c[0]
                         and d.start == 0 and d.end == len(joined)), None))
    return out


def _mark_split(payload: object, items: list[tuple[str, str]],
                results: list[list[Detection]]) -> None:
    """Mark the parts of values split across fields in a parsed payload."""
    cands = _split.find(payload)
    if not cands:
        return
    by_text: dict[str, Detection] = {}
    for (_, _, _, texts), whole in zip(cands, _split_ok(cands)):
        if whole is None:
            continue
        for t in texts:
            if len(t) >= _SPLIT_MIN_PART and t not in by_text:
                by_text[t] = Detection(whole.entity_type, 0, len(t), whole.score,
                                       whole.sensitivity, whole.fingerprint)
    if not by_text:
        return
    for i, (text, _) in enumerate(items):
        d = by_text.get(text)
        if d is not None and not any(x.start == 0 and x.end == len(text) for x in results[i]):
            results[i] = [*results[i], d]


def _merge_copies(seg: _Segment, others: list[_Segment]) -> None:
    """Give ``seg`` what spaCy found in any of its copies ``others``. All of
    them start with the same regex hits, so only spaCy's hits differ. The
    value is an organization or a place (see _keyed_name) only if every copy
    says so."""
    have = set(seg.results)
    for c in others:
        for r in c.results:
            if r not in have:
                have.add(r)
                seg.results.append(r)
        if not c.ner_other:
            seg.ner_other = False
        seg.failed = seg.failed or c.failed


def _analyze_escaped(items: list[tuple[str, str]], threshold: float) -> list[list[Detection]]:
    """_analyze_values, and the parts of a value that have escapes in them
    also with those decoded (see _escapes)."""
    if not _json_text:
        return _analyze_values(items, threshold)
    limit = max_chars()
    found: dict[str, list[_escapes.Reading]] = {}
    first: dict[tuple[str, str], int] = {}  # -> index of its first reading
    extra: list[tuple[str, str]] = []
    for item in items:
        text, key = item
        if item in first or limit > 0 and len(text) > limit:
            continue
        read = found.get(text)
        if read is None:
            read = found[text] = _escapes.readings(text)
        if read:
            # After all values: the name model reads each next to the same
            # neighbours as before.
            first[item] = len(items) + len(extra)
            extra.extend((r.text, key) for r in read)
    if not extra:
        return _analyze_values(items, threshold)
    res = _analyze_values(items + extra, threshold)
    out = res[:len(items)]
    for i, item in enumerate(items):
        at = first.get(item)
        if at is not None:
            read = found[item[0]]
            out[i] = _settle(item[0], res[i], read, res[at:at + len(read)])
    return out


def _settle(text: str, dets: list[Detection], read: list["_escapes.Reading"],
            more: list[list[Detection]]) -> list[Detection]:
    """What was found in a value and in its readings, as one list."""
    def hit(d: Detection, source: str, reading: "_escapes.Reading | None" = None) -> _escapes.Hit:
        return _escapes.Hit(d, d.start, d.end, source, reading,
                            secret=d.sensitivity == Sensitivity.SECRET)

    hits = [hit(d, text) for d in dets]
    hits += (hit(d, r.text, r) for r, ds in zip(read, more) for d in ds
             if r.counts(d.entity_type, d.start, d.end))
    if not hits:
        return []
    out = []
    for h in _escapes.settle(text, hits, read):
        d = h.found
        if h.same and not h.level:
            out.append(d)
            continue
        fp = d.fingerprint
        if not h.same:
            real = _escapes.value(read, h.start, h.end, h.level) if h.level else None
            fp = fingerprint(real[0] if real else text[h.start:h.end])
        out.append(Detection(d.entity_type, h.start, h.end, d.score, d.sensitivity, fp, h.level))
    return out


def _analyze_values(items: list[tuple[str, str]], threshold: float) -> list[list[Detection]]:
    """_analyze for values read as they are."""
    out: list[list[Detection] | None] = [None] * len(items)
    todo: list[tuple[int, _Segment, tuple]] = []
    noise_tag = (tuple(sorted(_noise_types)), _location_alone, _key_names, _json_text)
    limit = max_chars()
    # A payload repeats itself: every row has the same keys, and many rows
    # the same values ("active", a plan name). The regex rules give the same
    # answer for every copy of a (value, key context), so they run once per
    # distinct one. spaCy does not: its answer for a name depends on the
    # values next to it in the packed document, so it still gets every copy
    # of a value it reads (see below).
    first: dict[tuple[str, str], int] = {}  # -> index in todo
    repeats: list[tuple[int, int]] = []  # (index in items, index in todo)
    kctxs: dict[str, str] = {}  # key -> key context, for this call
    # (value, key context) -> detections already known in this call: cache
    # hits, and inside a wrapped call (see _MEMO) everything found so far.
    memo = _MEMO.get()
    known: dict[tuple[str, str], tuple] = (
        {} if memo is None else memo.setdefault((threshold, noise_tag), {}))
    for i, (text, key) in enumerate(items):
        if not text:
            out[i] = []
            continue
        if limit > 0 and len(text) > limit:
            out[i] = _oversize(text)
            continue
        kctx = kctxs.get(key)
        if kctx is None:
            kctx = kctxs[key] = _key_context(key)
        tk = (text, kctx)
        hit = known.get(tk)
        if hit is not None:
            out[i] = list(hit)
            continue
        j = first.get(tk)
        if j is not None:
            repeats.append((i, j))
            continue
        ck = (_vhash(text), kctx, threshold, noise_tag)
        hit = _cache_get(ck)
        if hit is None:
            first[tk] = len(todo)
            todo.append((i, _Segment(text, kctx), ck))
            continue
        known[tk] = hit
        out[i] = list(hit)
    if todo:
        engine = _get_engine()
        segs = [t[1] for t in todo]
        engine.run_patterns(segs, threshold)
        engine.run_context(segs)
        # Every copy spaCy would read goes to it in payload order, each with
        # the regex hits of the first copy, so each is read next to its own
        # neighbours. The other repeats reuse the first's result.
        jobs = list(todo)
        copies: dict[int, list[_Segment]] = {}  # index in todo -> its other copies
        read: list[tuple[int, int]] = []  # those copies, as (index in items, index in todo)
        if repeats and engine.nlp is not None:
            ner_copy = {j for j in {j for _, j in repeats} if _CAPITALIZED.search(todo[j][1].norm)}
            if ner_copy:
                extra = []
                for i, j in repeats:
                    if j in ner_copy:
                        c = todo[j][1].copy()
                        copies.setdefault(j, []).append(c)
                        extra.append((i, c, todo[j][2]))
                        read.append((i, j))
                repeats = [(i, j) for i, j in repeats if j not in ner_copy]
                jobs = sorted(jobs + extra, key=lambda job: job[0])
        try:
            engine.run_ner([job[1] for job in jobs])
        except Exception as exc:  # noqa: BLE001
            _ner_failed(engine, [job[1] for job in jobs], exc)
        if copies:
            # spaCy's answer for a value depends on its neighbours: it found
            # "Sofia Khan" in 1 of 11 rows of a table, and the other 10 went
            # out in the clear. What it found in any copy counts for all of
            # them, and the copies then share one result.
            for j, others in copies.items():
                _merge_copies(todo[j][1], others)
            repeats.extend(read)
            jobs = list(todo)
        for i, seg, ck in jobs:
            if seg.failed:
                out[i] = _unscanned(seg.text)  # not cached: tried again next time
                continue
            if seg.key and _key_names:
                _keyed_name(seg)
            dets = _finish(seg, threshold)
            _cache_put(ck, tuple(dets))
            if memo is not None:
                known[(seg.text, seg.key)] = tuple(dets)
            out[i] = dets
    for i, j in repeats:
        out[i] = list(out[todo[j][0]])  # type: ignore[arg-type]
    return out  # type: ignore[return-value]


def detect_text(text: str, *, threshold: float = 0.5) -> list[Detection]:
    """Detect sensitive spans in ``text``. Returns [] if none / on error.

    Presidio is loaded lazily. If the spaCy model or Presidio cannot be
    loaded, detection falls back to regex-only mode (see :func:`health`)
    instead of returning nothing. An ERROR is logged once.
    """
    if not text:
        return []
    scope = _SCOPE.get()
    if scope is not None and threshold == 0.5:
        hit = scope.get(text)
        if hit is not None:
            return list(hit)
    try:
        return _analyze([(text, "")], threshold)[0]
    except Exception as exc:  # noqa: BLE001 - never crash the caller
        _degrade(exc, mode="broken")
        return []


def detect_value(value: object) -> list[Detection]:
    """Detect in a single value (coerced to str)."""
    if value is None or isinstance(value, bool):
        return []
    return detect_text(str(value))


def safe_str(value: object) -> str | None:
    """``str(value)``, or None when the object's ``__str__`` raises."""
    try:
        return str(value)
    except Exception:  # noqa: BLE001
        return None


def _is_scannable_key(k: object) -> bool:
    return isinstance(k, (str, int, float)) and not isinstance(k, bool)


def _leaves(payload: object, key: str, out: list[tuple[str, str]]) -> None:
    # Exact built-in types first: the checks below against abstract types
    # (Mapping, Sequence) are slow, and almost every value is one of these.
    t = type(payload)
    if t is str:
        out.append((payload, key))  # type: ignore[arg-type]
        return
    if t is list or t is tuple:
        for v in payload:  # type: ignore[attr-defined]
            _leaves(v, key, out)
        return
    if t is int or t is float:
        out.append((str(payload), key))
        return
    if payload is None:
        return
    if t is dict:
        for k, v in payload.items():  # type: ignore[attr-defined]
            if type(k) is str:
                if k:
                    out.append((k, key))
                if k in _names.PLAIN_NAME_KEYS and _key_names:  # see _names.mark
                    _leaves(v, _names.mark(k, payload, key), out)
                    continue
                # {"field": "ssn", "value": ...}: the value is read under its label.
                _leaves(v, _jsondoc.value_key(payload, k) if k in _jsondoc.VALUE_KEYS else k,
                        out)
                continue
            if _is_scannable_key(k):
                ks = k if isinstance(k, str) else str(k)
                if ks:
                    out.append((ks, key))
            _leaves(v, str(k), out)
        return
    if isinstance(payload, Mapping):
        for k, v in payload.items():
            # The key itself is data too ({"234-12-1234": ...}); the parent
            # key is its context.
            if _is_scannable_key(k):
                ks = k if isinstance(k, str) else str(k)
                if ks:
                    out.append((ks, key))
            if k in _names.PLAIN_NAME_KEYS and _key_names:
                _leaves(v, _names.mark(k, payload, key), out)
                continue
            if k in _jsondoc.VALUE_KEYS:
                _leaves(v, _jsondoc.value_key(payload, k), out)
                continue
            _leaves(v, str(k), out)
    elif _walk.is_collection(payload):
        for v in payload:
            _leaves(v, key, out)  # items inherit the container's key
    elif _walk.is_scalar_leaf(payload):
        return
    elif isinstance(payload, str):
        out.append((payload, key))
    elif isinstance(payload, enum.Enum):
        _leaves(payload.value, key, out)  # str(member) hides the value
    else:
        text = safe_str(payload)
        if text:
            out.append((text, key))


def detect_leaves(payload: object) -> list[tuple[str, list[Detection]]]:
    """Detect in every leaf value of a JSON-like payload in one pass.

    Returns ``(leaf_text, detections)`` per leaf, offsets relative to the
    leaf. The JSON key of each value is used as context, so ``{"ssn":
    "536228491"}`` is caught even without dashes. Inside a
    :func:`detection_scope` the results are remembered for later
    ``detect_text`` calls on the same strings.
    """
    items: list[tuple[str, str]] = []
    _leaves(payload, "", items)
    if not items:
        return []
    try:
        results = _analyze(items, 0.5)
        if _split_values:
            _mark_split(payload, items, results)
    except Exception as exc:  # noqa: BLE001 - never crash the caller
        _degrade(exc, mode="broken")
        return []
    scope = _SCOPE.get()
    if scope is not None:
        for (text, _), dets in zip(items, results):
            prev = scope.get(text)
            if prev is None:
                scope[text] = tuple(dets)
            elif dets and prev != tuple(dets):
                seen = {(d.entity_type, d.start, d.end) for d in prev}
                scope[text] = tuple(prev) + tuple(
                    d for d in dets if (d.entity_type, d.start, d.end) not in seen)
    return [(text, dets) for (text, _), dets in zip(items, results)]


def in_detection_scope() -> bool:
    """True inside a :func:`detection_scope` block."""
    return _SCOPE.get() is not None


def detect_mapping(payload: Mapping[str, object] | Iterable) -> list[Detection]:
    """Detect across a JSON-like payload (dict / list / scalar)."""
    found: list[Detection] = []
    for _, dets in detect_leaves(payload):
        found.extend(dets)
    return found


def taint_for(detections: Iterable[Detection], *, source_span_id: str | None = None) -> TaintLabel:
    """Build a TaintLabel from a set of detections. Empty if nothing sensitive."""
    detections = list(detections)
    classes = {d.sensitivity for d in detections if d.is_sensitive}
    # Use the first secret/PII fingerprint for correlation; never the value.
    fp = next((d.fingerprint for d in detections if d.is_sensitive), None)
    return TaintLabel.of(classes, source_span_id=source_span_id, value_fingerprint=fp)


_MASK_TOKEN = {
    Sensitivity.PII: "[PII]",
    Sensitivity.SECRET: "[SECRET]",
}


def mask_text(text: str, detections: Iterable[Detection]) -> str:
    """Replace detected sensitive spans with ``[PII]`` / ``[SECRET]`` tokens.

    Non-reversible masking used when serializing tool I/O onto span attributes,
    so SigNoz never stores raw PII. Phase 4's ``taintward/sdk/redact.py`` replaces this
    with destination-aware reversible (FF1) redaction for internal sinks.
    """
    if not text:
        return text
    # Recognizers can overlap (e.g. AWS_ACCESS_KEY and GENERIC_API_KEY both
    # firing on the same key). Splicing every raw span independently corrupts
    # the output, since a later splice's offsets go stale once an earlier one
    # has already changed the string's length. Dedup first: keep the longest
    # detection per region, same as taintward/sdk/redact.py's redact_text.
    sens_dets = sorted(
        (d for d in detections if d.is_sensitive),
        key=lambda d: (d.start, -(d.end - d.start)),
    )
    # [start, end, sensitivity]. A span that reaches past the end of the
    # one it starts in is masked together with it, so no part of it stays.
    kept: list[list] = []
    for d in sens_dets:
        if kept and d.start < kept[-1][1]:
            if d.end > kept[-1][1]:
                kept[-1][1] = d.end
                if d.sensitivity == Sensitivity.SECRET:
                    kept[-1][2] = d.sensitivity
            continue
        kept.append([d.start, d.end, d.sensitivity])
    bare = _jsondoc.bare_numbers(text, [(a, b) for a, b, _ in kept])
    # Built from pieces in one pass: replacing span by span copied the whole
    # text for every hit (1 MB with 17,000 hits: 1.5 s).
    pieces: list[str] = []
    prev = 0
    for start, end, sens in kept:
        token = _MASK_TOKEN.get(sens, "[REDACTED]")
        if bare and (start, end) in bare:
            token = _jsondoc.quoted(token, bare[start, end])  # {"ssn": "[PII]"}, still JSON
        pieces.append(text[prev:start])
        pieces.append(token)
        prev = end
    pieces.append(text[prev:])
    return "".join(pieces)


def _mask_str(text: str) -> str:
    scope = _SCOPE.get()
    if scope is not None:
        hit = scope.get(text)
        if hit is not None and not any(d.is_sensitive for d in hit):
            return text  # what mask_text gives back when nothing is sensitive
    return mask_text(text, detect_text(text))


def mask_leaf(value: object) -> object:
    """Mask one non-container value. Strings are masked in place. Other
    values (int, float, Decimal, any object) are checked in their ``str``
    form and, when that is sensitive, replaced by the masked string. An
    object whose ``__str__`` raises cannot be checked and is replaced by
    ``[REDACTED]``."""
    if _walk.is_scalar_leaf(value):
        return value
    if isinstance(value, str):
        return _mask_str(value)
    if isinstance(value, enum.Enum):
        masked = mask_leaf(value.value)  # str(member) hides the value
        return value if masked == value.value else masked
    text = safe_str(value)
    if text is None:
        return "[REDACTED]"
    masked = _mask_str(text)
    return value if masked == text else masked


def _mask_key(k: object) -> object:
    if type(k) is str:
        return _mask_str(k)  # type: ignore[arg-type]
    return mask_leaf(k) if _is_scannable_key(k) else k


def _mask_walk(value: object) -> object:
    t = type(value)
    if t is str:  # the common cases first: the checks below are slower
        return _mask_str(value)  # type: ignore[arg-type]
    if t is list:
        return [_mask_walk(v) for v in value]  # type: ignore[attr-defined]
    if isinstance(value, Mapping):
        return _walk.rebuild_mapping(value, _walk.unique_keys(
            (k, _mask_key(k), _mask_walk(v)) for k, v in value.items()))
    if _walk.is_collection(value):
        return _walk.rebuild_collection(value, [_mask_walk(v) for v in value])
    return mask_leaf(value)


def mask_value(value: object) -> object:
    """Mask a payload; keeps its structure (dict / list / tuple / namedtuple /
    set), masking sensitive strings, dict keys and other leaf values.

    Outside a :func:`detection_scope` the whole payload is detected first in
    one pass, so JSON keys count as context (``{"ssn": 234121234}``)."""
    if (isinstance(value, Mapping) or _walk.is_collection(value)) and _SCOPE.get() is None:
        with detection_scope():
            detect_leaves(value)
            return _mask_walk(value)
    return _mask_walk(value)
