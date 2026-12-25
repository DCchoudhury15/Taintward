"""Text with escapes in it, read the way the program reads it that it is for.

A log line, a code block, one JSON object per line, a document that was cut
off, a Python dict, Markdown, a shell command, a URL, HTML: all of them write
some characters as a code. For a rule the code is part of the text around it:

* ``"Hello,\\n234-12-1234"`` holds the word ``n234-12-1234``, no SSN,
* ``alice\\_lee@example.com`` holds the address ``_lee@example.com``,
* ``bob%40example.com`` and ``Jos&eacute; Garc&iacute;a`` hold nothing.

:func:`readings` gives the text around such codes with the codes decoded, and
where each character of it is in the original. Detection reads those next to
the text itself, and :func:`settle` picks between the two answers. A string in
a string (``\\\\n``) is decoded again, up to LEVELS times.

A whole JSON document does not need this: ``_jsondoc`` reads it exactly. Its
strings can hold such text, though ("log": "INFO body=\\"...\\"").
"""

from __future__ import annotations

import html
import json
import re
from bisect import bisect_left, bisect_right
from typing import Any, Iterable, Iterator

from taintward.sdk import _jsondoc

# How often codes are decoded.
LEVELS = 3
# Characters read around a code: what the rules and the name model look at.
_AROUND = 256
# A window does not end inside a word, unless the word is longer than this.
_WORD_MAX = 4096
# A name found in a decoded text counts when it is in or next to a word with a
# code. Words are looked at up to this length.
_CHUNK = 64

# JSON, Python, JavaScript, C, Markdown and shell escapes, URLs, HTML, and
# terminal codes, whose last letter is glued to the text after it.
_CODE = re.compile(
    r"\\(?:u[dD][89abAB][0-9a-fA-F]{2}\\u[dD][c-fC-F][0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|U[0-9a-fA-F]{8}"
    r"|(?:x[0-9a-fA-F]{2}|[0-3][0-7]{2})(?:\\x[0-9a-fA-F]{2}|\\[0-3][0-7]{2})*"
    r"|[bfnrt !-/:-@\[-`{-~])"
    r"|(?:%(?:[2-9a-fA-F][0-9a-fA-F]|0[9aAdD]))+"  # not the "%04d" of printf
    r"|&(?:#[0-9]{1,7}|#[xX][0-9a-fA-F]{1,6}|[A-Za-z][A-Za-z0-9]{1,31});"
    r"|\x1b\[[0-9;]{0,12}[A-Za-z]")
_LETTERS = {"b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t"}
_BYTE = re.compile(r"\\x([0-9a-fA-F]{2})|\\([0-7]{3})|%([0-9a-fA-F]{2})")

# A value of a URL query or of a form: "?q=Bob+Stone&x=1". With a space in it,
# it is read as ", q = Bob Stone, x=1": the name model found 117 of 120 names
# that way, 71 with a line break between the values.
_NAME = r"[\w.\-\[\]%*]{1,64}"
_QUERY = re.compile(
    rf"(?:(?<=[?&])|(?<![^\s\"'(])(?=[^\s\"'<>&]{{1,200}}&{_NAME}=)){_NAME}=([^\s&\"'<>#]*)")

# "_" is a letter for a regex, so a number next to one had no word boundary:
# "scan_234-12-1234_final.csv", _234-12-1234_ in Markdown. Only next to a
# number with separators, a card number or an IBAN: it is a part of most names
# in code, and of some keys.
_UNDERSCORES = re.compile(
    r"_+(?=[+(]?\d{1,5}[).\- ][\d().\- ]{4,}\d|\d{13,19}(?!\d)|[A-Z]{2}\d{2}[A-Z0-9]{11})"
    r"|(?<=[\d().\- ]{6}\d)_+")

# The codes that a string in JSON, Python or JavaScript has: backslashes, and
# what the last one is for. A terminal code (a colour) is one with its ESC.
# "\\b" and "\\f" are left out: nobody writes them, and "CORP\\bob" is common.
_IN_STRING = re.compile(
    r"(\\+)(?:((?:u001[bB]|x1[bB]|033)\[[0-?]*[ -/]*[@-~]|[nrt])"
    r"|u[dD][89abAB][0-9a-fA-F]{2}\\+u[dD][c-fC-F][0-9a-fA-F]{2}"
    r"""|u[0-9a-fA-F]{4}|x[0-9a-fA-F]{2}|["'/])?""")
_CODE_MAX = 32
_QUOTE = re.compile(r"""(\\*)(["'])""")
_PERCENT = re.compile(r"%[0-9a-fA-F]{2}")

# Found by the name model, whose answer depends on all of the text around it.
_BY_MODEL = frozenset({"PERSON", "LOCATION", "NRP", "ORGANIZATION", "DATE_TIME"})
_METHOD = re.compile(r"(?<![\w.])[a-z_]\w*\.[\w.]*$")  # fmt.Printf("\n")

# Start, end, what is read there, and whether that is what it stands for. The
# "_" of "0_234-12-1234" is read as a space, but in a value it stays a "_".
_Code = tuple[int, int, str, bool]


def _bytes(raw: str, start: int) -> Iterator[_Code]:
    """The characters of a run of byte codes: "%C3%A9" is one, "é"."""
    ends, data = [], bytearray()
    for m in _BYTE.finditer(raw):
        ends.append(m.end())
        data.append(int(m[2], 8) if m[2] else int(m[1] or m[3], 16))
    try:
        text, wide = data.decode("utf-8"), True
    except UnicodeDecodeError:
        text, wide = data.decode("latin-1"), False
    a = n = 0
    for char in text:
        n += len(char.encode("utf-8")) if wide else 1
        yield start + a, start + ends[n - 1], char, True
        a = ends[n - 1]


def _codes(text: str) -> list[_Code]:
    """Every code in ``text``, from left to right."""
    out: list[_Code] = []
    if "\\" in text or "%" in text or "&" in text or "\x1b" in text:
        for m in _CODE.finditer(text):
            raw, start = m.group(), m.start()
            kind = raw[1]
            if raw[0] == "\x1b":
                out.append((start, m.end(), "\u200b", False))
            elif raw[0] == "&":
                char = html.unescape(raw)
                if len(char) == 1:
                    out.append((start, m.end(), char, True))
            elif raw[0] == "%" or kind == "x" or kind.isdigit():
                out.extend(_bytes(raw, start))
            elif kind in "uU":
                point = int(raw[2:10] if kind == "U" else raw[2:6], 16)
                if len(raw) == 12:  # two halves of one character
                    point = 0x10000 + ((point - 0xD800) << 10) + int(raw[8:], 16) - 0xDC00
                if point <= 0x10FFFF:
                    out.append((start, m.end(), chr(point), True))
            else:
                out.append((start, m.end(), _LETTERS.get(kind, kind), True))
    more: list[_Code] = []
    if "=" in text and ("+" in text or "%" in text):
        for m in _QUERY.finditer(text):
            a, b = m.span(1)
            if text.find("+", a, b) < 0 and text.find("%", a, b) < 0:
                continue  # no space in it, so no name
            if text[m.start() - 1:m.start()] == "&":
                more.append((m.start() - 1, m.start(), ", ", False))
            more.append((a - 1, a, " = ", False))
            more.extend((i, i + 1, " ", True) for i in range(a, b) if text[i] == "+")
            if text[b:b + 1] == "&":
                more.append((b, b + 1, ", ", False))
    if "_" in text:
        more.extend((m.start(), m.end(), " ", False) for m in _UNDERSCORES.finditer(text))
    if more:
        both, out = sorted(out + more), []
        for code in both:
            if not out or code[0] >= out[-1][1]:
                out.append(code)
    # "Bob&nbsp;Stone" and "Bob Stone" are one person.
    return [(a, b, " ", real) if new == "\xa0" else (a, b, new, real) for a, b, new, real in out]


def _word_start(text: str, at: int) -> int:
    low = max(0, at - _WORD_MAX)
    return max(low, *(text.rfind(c, low, at) + 1 for c in " \n\t\"'"))


def _word_end(text: str, at: int) -> int:
    high = min(len(text), at + _WORD_MAX)
    return min(high, *(i for i in (text.find(c, at, high) for c in " \n\t\"'") if i >= 0), len(text))


def _windows(text: str, codes: list[_Code]) -> Iterator[tuple[int, int, list[_Code]]]:
    """The parts of ``text`` around the codes, each with its codes."""
    spans: list[list[int]] = []  # start, end, first code, last code
    for i, (a, b, _, _) in enumerate(codes):
        if spans and a - _AROUND <= spans[-1][1]:
            spans[-1][1:] = [b + _AROUND, spans[-1][2], i]
        else:
            spans.append([a - _AROUND, b + _AROUND, i, i])
    done: list[list[int]] = []
    for a, b, first, last in spans:
        a = _word_start(text, a) if a > 0 else 0
        b = _word_end(text, b) if b < len(text) else len(text)
        if done and a <= done[-1][1]:
            done[-1][1], done[-1][3] = max(b, done[-1][1]), last
        else:
            done.append([a, b, first, last])
    for a, b, first, last in done:
        yield a, b, codes[first:last + 1]


# What a part of a text says, and where each character of that starts in the
# text. One more entry: where the last one ends.
Value = tuple[str, list[int]]


class Reading:
    """A part of a text with its codes decoded ``level`` times."""

    __slots__ = ("text", "level", "_at", "_raw", "_marks", "_same", "_outer", "_cut")

    def __init__(self, text: str, start: int, end: int, codes: list[_Code],
                 outer: "Reading | None" = None) -> None:
        pieces: list[str] = []
        # Where a stretch without codes, or a code, starts here and in the
        # text it was read from.
        self._at, self._raw = [0], [start]
        self._marks: list[int] = []
        self._same: list[tuple[int, int, str]] = []  # codes that a value keeps: start, end, the text
        self._outer = outer
        self.level: int = 1 if outer is None else outer.level + 1
        n, at = 0, start
        for a, b, new, real in codes:
            pieces += (text[at:a], new)
            n += a - at
            self._marks += (n, n + len(new) - 1)
            if not real:
                self._same.append((n, n + len(new), text[a:b]))
            self._at += (n, n + len(new))
            self._raw += (a, b)
            n, at = n + len(new), b
        pieces.append(text[at:end])
        self.text = "".join(pieces)
        # The window ends in the middle of a very long word.
        self._cut = (start > 0 and text[start - 1] not in " \n\t\"'",
                     end < len(text) and text[end] not in " \n\t\"'")

    def place(self, i: int) -> int:
        """Where character ``i`` is in the original text."""
        k = bisect_right(self._at, i) - 1
        at = self._raw[k] + i - self._at[k]
        if k + 1 < len(self._raw):
            at = min(at, self._raw[k + 1])  # " = " for "=" is longer
        return at if self._outer is None else self._outer.place(at)

    def index(self, at: int) -> int:
        """The character that starts at ``at`` in the original text, or -1."""
        if self._outer is not None and (at := self._outer.index(at)) < 0:
            return -1
        k = bisect_right(self._raw, at) - 1
        if k < 0:
            return -1
        i = self._at[k] + at - self._raw[k]
        inside = k + 1 < len(self._at) and i >= self._at[k + 1]
        return -1 if inside or i > len(self.text) else i

    def value(self, a: int, b: int) -> Value:
        """What characters ``a:b`` of the decoded text stand for."""
        chars: list[str] = []
        places: list[int] = []
        at = a
        for start, end, same in self._same:
            if start >= at and end <= b:
                chars += (*self.text[at:start], *same)
                places += (self.place(i) for i in range(at, start))
                places += (self.place(start) + i for i in range(len(same)))
                at = end
        chars += self.text[at:b]
        places += (self.place(i) for i in range(at, b + 1))
        return "".join(chars), places

    def counts(self, entity_type: str, a: int, b: int) -> bool:
        """Whether a hit in the decoded text is about a code. The rest was read
        in the text itself, where the name model had all of the text."""
        text = self.text
        if a == 0 and self._cut[0] or b == len(text) and self._cut[1]:
            return False
        if entity_type not in _BY_MODEL:
            return True
        low, high = max(0, a - _CHUNK), min(len(text), b + _CHUNK)
        if text[b:b + 1] == "(" and _METHOD.search(text, low, b):
            return False
        while a > low and not text[a - 1].isspace():
            a -= 1
        while b < high and not text[b].isspace():
            b += 1
        k = bisect_left(self._marks, a - 1)
        return k < len(self._marks) and self._marks[k] <= b


def readings(text: str) -> list[Reading]:
    """The parts of ``text`` that have codes, decoded once, twice, ..."""
    if not ("\\" in text or "%" in text or "&" in text or "_" in text or "\x1b" in text):
        return []
    out: list[Reading] = []
    todo: list[tuple[str, Reading | None]] = [(text, None)]
    for source, outer in todo:
        codes = _codes(source)
        if not codes:
            continue
        for a, b, some in _windows(source, codes):
            reading = Reading(source, a, b, some, outer)
            out.append(reading)
            if reading.level < LEVELS:
                todo.append((reading.text, reading))
    return out


def value(found: Iterable[Reading], a: int, b: int, level: int) -> Value | None:
    """What characters ``a:b`` of a text say after its codes are decoded
    ``level`` times. ``found``: the readings of the text."""
    for r in found:
        if r.level == level:
            i, j = r.index(a), r.index(b)
            if 0 <= i < j:
                return r.value(i, j)
    return None


# ---------------------------------------------------------------------------
# which answer is right
# ---------------------------------------------------------------------------

def open_strings(text: str, places: Iterable[int]) -> dict[int, int]:
    """How many strings are open at each place, counted from the start of its
    line: 1 after ``INFO {"note": "``, 2 after ``INFO "{\\"note\\": \\"``. That
    is how often a code there has to be decoded: ``CORP\\nancy`` outside of a
    string is a login, not a line break."""
    out: dict[int, int] = {}
    stack: list[tuple[str, int]] = []
    end = -1
    quotes: Iterator[re.Match] = iter(())
    quote: re.Match | None = None
    for at in sorted(set(places)):
        if at > end:
            stack = []
            end = text.find("\n", at)
            end = len(text) if end < 0 else end
            quotes = _QUOTE.finditer(text, text.rfind("\n", 0, at) + 1, end)
            quote = next(quotes, None)
        while quote is not None and quote.end() <= at:
            _pass_quote(stack, text, quote)
            quote = next(quotes, None)
        out[at] = len(stack)
    return out


def _pass_quote(stack: list[tuple[str, int]], text: str, m: re.Match) -> None:
    run, kind, a, b = len(m[1]), m[2], m.start(), m.end()
    after_word = kind == "'" and a > 0 and text[a - 1].isalnum()
    if after_word and text[a - 1] in "bBrRuUfF" and not text[a - 2:a - 1].isalnum():
        after_word = False  # b'...' in Python
    if after_word and text[b:b + 1].isalnum():
        return  # don't
    for i in range(len(stack) - 1, -1, -1):
        opened, before = stack[i]
        # The closing quote has the same backslashes as the opening one; more
        # of them are part of the string.
        if opened == kind and run % (2 * before + 2) == before:
            del stack[i:]
            return
    if not after_word:
        stack.append((kind, run))


def _codes_at(text: str, a: int, b: int, times: int) -> list[tuple[int, int, bool]]:
    """The codes that are in ``a:b`` or go across its ends, in a string that
    is decoded ``times`` times: start, end, and whether it stands for white
    space or a colour."""
    start = text.find("\\", max(0, a - _CODE_MAX), a)
    if start < 0 and text.find("\\", a, b) < 0 or times < 1:
        return []
    if start < 0:
        start = a
    while start > 0 and text[start - 1] == "\\":
        start -= 1
    out = []
    for m in _IN_STRING.finditer(text, start):
        if m.start() >= b:
            break
        # "\\\\n" is a backslash and an n, and a line break when it is decoded
        # again.
        run, level = len(m[1]), 1
        while run % 2 == 0:
            run, level = run // 2, level + 1
        end = m.end() if level <= times else m.end(1)
        if end > a and (end > m.start() + 1):  # not a backslash alone: "CORP\\bob"
            out.append((m.start(), end, m[2] is not None and end > m.end(1)))
    return out


def _is_whole(text: str, a: int, b: int) -> bool:
    """Whether ``a:b`` is all that a string holds."""
    before, after = _QUOTE.match(text, _quote_start(text, a)), _QUOTE.match(text, b)
    return before is not None and before.end() == a and after is not None and before.group() == after.group()


def _quote_start(text: str, a: int) -> int:
    a -= 1
    while a > 0 and text[a - 1] == "\\":
        a -= 1
    return max(a, 0)


class Hit:
    """A value that was found: where it is in the original text, and how often
    the text was decoded for it. ``type``: its entity type; ``kind``: the same,
    but one for all secrets, which have a rule for any and rules for some."""

    __slots__ = ("start", "end", "level", "type", "kind", "found", "text", "a", "b", "wrong", "same")

    def __init__(self, found: Any, a: int, b: int, text: str, reading: Reading | None = None, *,
                 secret: bool = False) -> None:
        self.found, self.type, self.text, self.a, self.b = found, found.entity_type, text, a, b
        self.kind = "secret" if secret else self.type
        self.level = 0 if reading is None else reading.level
        self.start, self.end = (a, b) if reading is None else (reading.place(a), reading.place(b))
        self.wrong = False
        self.same = True  # still the value that ``found`` is about


def settle(text: str, hits: list[Hit], by_level: list[Reading]) -> list[Hit]:
    """Choose between what was found in ``text`` and in its readings.

    A hit is wrong when its text still has a code of an open string in it or at
    its ends: ``nnancy.lee@example.com`` in ``"ask\\nnancy.lee@example.com"``.
    It goes when a right one of the same kind overlaps it, else its ends are
    moved off the code. Of right ones the longest stays, and of two for the
    same place the one that was decoded less. A secret can hold anything, a
    "%41" too, and in a URL it has to stay encoded: outside of a string its
    value is the text as it is."""
    strings_at = open_strings(text, (h.start for h in hits))
    codes_of: dict[int, list[tuple[int, int, bool]]] = {}
    for i, h in enumerate(hits):
        if h.type == "EMAIL_ADDRESS" and "%" in h.text and _PERCENT.search(h.text, h.a, h.b):
            h.wrong = True  # alice%2Btag@example.com
        strings = min(strings_at[h.start], LEVELS)
        if codes := _codes_at(h.text, h.a, h.b, strings - h.level):
            codes_of[i] = codes
            if _is_whole(h.text, h.a, h.b):
                # A rule that knows where the string ends: only its value has
                # to be decoded.
                for level in range(strings, h.level, -1):
                    if value(by_level, h.start, h.end, level) is not None:
                        h.level, h.same = level, False
                        break
            else:
                h.wrong = True
    right = _Spans(h for h in hits if not h.wrong)
    plain = [h for h in hits if h.kind == "secret" and not h.wrong and h.level <= strings_at[h.start]]
    kept = []
    for i, h in enumerate(hits):
        if h.wrong:
            if right.overlap(h.kind, h.start, h.end):
                continue
            _move_ends(h, codes_of.get(i, ()), by_level)
        elif h.kind == "secret" and h.level > strings_at[h.start]:
            if any(p.start < h.end <= p.end and (p.start <= h.start or text[p.start - 1] in " =:\"'")
                   for p in plain):
                continue
            h.level, h.same = strings_at[h.start], False
        if h.start < h.end:
            kept.append(h)
    kept.sort(key=lambda h: (h.start, -h.end, h.level))
    out: list[Hit] = []
    ends: dict[str, int] = {}
    for h in kept:
        if h.end > ends.get(h.type, -1):
            ends[h.type] = h.end
            out.append(h)
    return out


class _Spans:
    """Which places of a text have a value of a kind."""

    def __init__(self, hits: Iterable[Hit]) -> None:
        self._by_kind: dict[str, tuple[list[int], list[int]]] = {}
        for h in sorted(hits, key=lambda h: h.start):
            starts, ends = self._by_kind.setdefault(h.kind, ([], []))
            starts.append(h.start)
            ends.append(max(h.end, ends[-1] if ends else 0))  # the furthest end so far

    def overlap(self, kind: str, a: int, b: int) -> bool:
        starts, ends = self._by_kind.get(kind, ((), ()))
        i = bisect_left(starts, b) - 1
        return i >= 0 and ends[i] > a


def _move_ends(h: Hit, codes: Iterable[tuple[int, int, bool]], by_level: list[Reading]) -> None:
    """Move the ends of a hit off the codes they are in: off a line break or a
    tab, and around another character."""
    a, b = h.a, h.b
    for start, end, space in codes:
        if start < a < end:
            a = end if space else start
        if start < b < end:
            b = start if space else end
    if (a, b) == (h.a, h.b):
        return
    if h.level:
        reading = next((r for r in by_level if r.text is h.text), None)
        if reading is None:
            return
        h.start, h.end = reading.place(a), reading.place(max(a, b))
    else:
        h.start, h.end = a, max(a, b)
    h.a, h.b, h.same = a, b, False


def around(text: str, a: int, b: int) -> tuple[int, int]:
    """``a:b``, wider when one of its ends is inside a code of a string."""
    if text.find("\\", max(0, a - _CODE_MAX), b) < 0:
        return a, b
    codes = _codes_at(text, a, b, open_strings(text, (a,))[a])
    return min([a, *(c[0] for c in codes)]), max([b, *(c[1] for c in codes)])


# ---------------------------------------------------------------------------
# real values
# ---------------------------------------------------------------------------

def real_values(text: str, spans: Iterable[tuple[int, int, int]]) -> dict[tuple[int, int], Value]:
    """The real value of each span (start, end, level) of ``text`` that is
    written with a code: "Jos\\u00e9" there is "Jos\u00e9", "12 Main St\\nX" is
    "12 Main St" + newline + "X". That is the value a placeholder stands for:
    a tool gets it, and restore writes the codes again where it writes into
    JSON. In a JSON document the level is counted from the string in it.
    Spans without a code are left out."""
    todo = [(a, b, level) for a, b, level in spans if level or text.find("\\", a, b) >= 0]
    if not todo:
        return {}
    out: dict[tuple[int, int], Value] = {}
    doc = _jsondoc.parts(text, "", False) if _jsondoc.looks_like(text) else None
    if doc is None:
        found = readings(text) if any(level for _, _, level in todo) else []
        for a, b, level in todo:
            real = value(found, a, b, level) if level else None
            if real is not None:
                out[a, b] = real
        left = [(a, b) for a, b, level in todo if not level]
    else:
        starts = [_jsondoc.span(part, 0, 0)[0] for part in doc]
        left = []
        for a, b, level in todo:
            part = doc[max(0, bisect_right(starts, a) - 1)]
            real = _in_part(part, a, b, level)
            if real is not None:
                out[a, b] = real
            elif not level:
                left.append((a, b))
    if left and text.lstrip()[:1] in ("{", "["):
        # a key twice in one object, or a span that is not inside one value
        try:
            json.loads(text)
        except (ValueError, RecursionError):
            return out
        for a, b in left:
            try:
                if isinstance(json.loads(f'"{text[a:b]}"'), str):
                    out[a, b] = _jsondoc.unescape(text[a:b], a)
            except ValueError:
                continue
    return out


def _in_part(part: _jsondoc.Part, a: int, b: int, level: int) -> Value | None:
    """The real value of characters ``a:b`` of a JSON document, which are in
    this key or value of it."""
    text, _, start, places = part
    if places is None:
        i, j = a - start, b - start
    else:
        i, j = bisect_left(places, a), bisect_left(places, b)
        if j >= len(places) or places[i] != a or places[j] != b:
            return None
    if not 0 <= i < j <= len(text):
        return None
    if level:
        real = value(readings(text), i, j, level)
        if real is None:
            return None
        inner, at = real
    else:
        inner, at = text[i:j], list(range(i, j + 1))
    return inner, [start + n for n in at] if places is None else [places[n] for n in at]


def write(text: str, real: Value, token: str) -> str:
    """``token``, which has the shape of a value (letters and digits changed,
    the rest the same), written the way the value is written in ``text``."""
    chars, at = real
    if len(token) != len(chars):
        return token  # a mask
    return "".join(new if new != old or old.isalnum() and old.isascii() else text[at[i]:at[i + 1]]
                   for i, (old, new) in enumerate(zip(chars, token)))
