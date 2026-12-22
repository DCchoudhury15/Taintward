"""A string that holds a JSON document, read as JSON.

Tools often return their data as JSON text (``return json.dumps(rows)``),
and model messages carry tool results that way. Read as one long string,
the JSON keys are lost as context (``"ssn"``, ``"full_name"``), and a big
document is slow to scan or over the size limit. :func:`parts` lists the
keys and values of such a string in document order, each with its exact
place in the string, so detection can read them one by one, with their
keys, and still report spans in the original text. Redaction and masking
then work on the original string as before.

A string in the document that is a JSON document itself is read the same
way. That is how an MCP result travels in a model message:
``{"type": "text", "text": "{\\"ssn\\": ...}"}``.

Two kinds of JSON stay plain text: a key twice in one object (parsed, only
the last value would be seen) and nesting deeper than MAX_DEPTH. So does
anything this module cannot line up exactly with the parsed document.

:func:`quoted_pairs` finds ``"key": "value"`` pairs in text that is not a
JSON document: JSON after a few words or in a code block, one object per
line, a document that was cut off, a Python dict. They get the same key
rules for secrets and names.

:func:`value_key` is the context rule for field/value records
(``{"field": "ssn", "value": "536228491"}``, AWS tags ``{"Key": ...,
"Value": ...}``): the value is read under the label, not under "value".
"""

from __future__ import annotations

import json
import re
from bisect import bisect_left, bisect_right
from typing import Any, Iterator

from taintward.sdk import _names, _split

MAX_DEPTH = 100

# Every token that holds a value, in document order. Run over a string that
# json.loads accepted, the matches are exactly its strings (keys included),
# numbers and literals: what lies between them is only brackets, commas,
# colons and spaces. NaN and Infinity are what json.loads also accepts.
_TOKEN = re.compile(
    r'"(?:[^"\\]|\\.)*"'
    r"|-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][-+]?[0-9]+)?"
    r"|true|false|null|NaN|-?Infinity")
_ESCAPE = re.compile(r"\\(?:u[0-9a-fA-F]{4}|.)")
_SIMPLE = {'"': '"', "\\": "\\", "/": "/", "b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t"}

# Field/value records. Exact spellings, so the common case costs one set lookup.
VALUE_KEYS = frozenset({"value", "Value", "VALUE", "val", "fieldValue", "field_value",
                        "FieldValue"})
_LABEL_KEYS = ("key", "Key", "KEY", "field", "Field", "fieldName", "field_name", "name",
               "Name", "label", "Label", "attribute", "property", "type", "Type")
_LABEL_MAX = 64


class _Mismatch(Exception):
    pass


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict:
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise _Mismatch("duplicate key")
    return obj


def looks_like(text: str) -> bool:
    """A cheap first test: starts with ``{`` or ``[`` and ends with ``}`` or
    ``]`` (spaces around allowed)."""
    first = text[:1]
    if first not in ("{", "["):
        if not first.isspace():
            return False
        first = text.lstrip()[:1]
        if first not in ("{", "["):
            return False
    last = text[-1:]
    if last in ("}", "]"):
        return True
    return last.isspace() and text.rstrip()[-1:] in ("}", "]")


def value_key(obj: Any, k: str) -> str:
    """The context for ``obj[k]``: its label when ``k`` is a value field next
    to a label field, else ``k``."""
    if k in VALUE_KEYS:
        for lk in _LABEL_KEYS:
            label = obj.get(lk)
            if type(label) is str and 0 < len(label) <= _LABEL_MAX and "\n" not in label:
                return label
    return k


def _unescape(raw: str, base: int) -> tuple[str, list[int]]:
    """The decoded text of a JSON string's content ``raw`` (which starts at
    ``base`` in the document) and, for each decoded character, where it
    starts in the document, plus one entry for the end."""
    chars: list[str] = []
    pos: list[int] = []
    prev = 0
    for m in _ESCAPE.finditer(raw):
        a, b = m.span()
        if a > prev:
            chars.append(raw[prev:a])
            pos.extend(range(base + prev, base + a))
        esc = m.group()
        if esc[1] == "u":
            cp = int(esc[2:], 16)
            chars.append(chr(cp))
        else:
            chars.append(_SIMPLE[esc[1]])
        pos.append(base + a)
        prev = b
    if prev < len(raw):
        chars.append(raw[prev:])
        pos.extend(range(base + prev, base + len(raw)))
    pos.append(base + len(raw))
    text = "".join(chars)
    if len(text) != len(pos) - 1:  # pragma: no cover - one entry per character
        raise _Mismatch("position map")
    return text, pos


def _join_surrogates(text: str, pos: list[int]) -> tuple[str, list[int]]:
    """json.loads joins an escaped surrogate pair ("\\ud83d\\ude00") into one
    character. Do the same, keeping the start of the first half."""
    out: list[str] = []
    opos: list[int] = []
    i = 0
    n = len(text)
    while i < n:
        c = text[i]
        if ("\ud800" <= c <= "\udbff" and i + 1 < n and "\udc00" <= text[i + 1] <= "\udfff"):
            out.append(chr(0x10000 + ((ord(c) - 0xD800) << 10) + (ord(text[i + 1]) - 0xDC00)))
            opos.append(pos[i])
            i += 2
            continue
        out.append(c)
        opos.append(pos[i])
        i += 1
    opos.append(pos[n])
    return "".join(out), opos


Part = tuple[str, str, int, "list[int] | None"]


def _within(part: Part, base: int, pos: list[int] | None) -> Part:
    """A part of a document that is a string value of another one, with its
    place in the outer document. ``base`` and ``pos`` place that string."""
    text, key, start, ipos = part
    if ipos is not None:
        ipos = [base + p for p in ipos] if pos is None else [pos[p] for p in ipos]
        return text, key, ipos[0], ipos
    if pos is None:
        return text, key, base + start, None
    end = start + len(text)
    if pos[end] - pos[start] == len(text):  # no escape in it
        return text, key, pos[start], None
    return text, key, pos[start], pos[start:end + 1]


def parts(text: str, key: str, name_keys: bool, groups: list | None = None,
          numbers: dict[tuple[int, int], int] | None = None, depth: int = 1) -> list[Part] | None:
    """The keys and values of the JSON document ``text`` as (text, key,
    start, positions): ``start`` is where the value starts in ``text`` and
    ``positions`` maps each of its characters to ``text`` when they differ
    (escapes), else None. Keys get the enclosing key as context, values
    their own key, as for a parsed payload. None when ``text`` is not a
    JSON object or array, has a key twice, or is nested too deep.

    ``name_keys``: mark plain "name" keys by their object (see
    ``_names.mark``), as detection does when key names are on.

    ``groups``: when a list, the values that may be one value split across
    fields are added to it (see _split), as (entity type, joined value, key,
    indices into the returned parts).

    ``numbers``: when a dict, it gets the place of every bare number, and how
    many strings deep it is (0: a number of ``text`` itself, 1: of a document
    in one of its strings). ``depth``: how deep ``text`` itself is nested.
    """
    try:
        doc = json.loads(text, object_pairs_hook=_no_duplicates)
    except (ValueError, RecursionError, _Mismatch):
        return None
    if not isinstance(doc, (dict, list)):
        return None
    tokens = _TOKEN.finditer(text)
    out: list[Part] = []

    def string() -> tuple[str, int, list[int] | None]:
        m = next(tokens, None)
        if m is None or text[m.start()] != '"':
            raise _Mismatch("token")
        base = m.start() + 1
        raw = text[base:m.end() - 1]
        if "\\" not in raw:
            return raw, base, None
        decoded, pos = _unescape(raw, base)
        if "\\u" in raw:
            decoded, pos = _join_surrogates(decoded, pos)
        return decoded, base, pos

    def nested(v: str, k: str, depth: int, base: int, pos: list[int] | None) -> bool:
        """Read a string value that is a JSON document itself."""
        if not looks_like(v):
            return False
        sub_groups: list | None = None if groups is None else []
        sub_numbers: dict[tuple[int, int], int] | None = None if numbers is None else {}
        sub = parts(v, k, name_keys, sub_groups, sub_numbers, depth)
        if sub is None:
            return False
        n0 = len(out)
        out.extend(_within(p, base, pos) for p in sub)
        if groups is not None and sub_groups:
            groups.extend((etype, joined, ckey, [n0 + i for i in idx])
                          for etype, joined, ckey, idx in sub_groups)
        if numbers is not None and sub_numbers:
            for (a, b), level in sub_numbers.items():
                at = (base + a, base + b) if pos is None else (pos[a], pos[b])
                numbers[at] = level + 1
        return True

    def walk(v: Any, k: str, depth: int) -> None:
        if depth > MAX_DEPTH:
            raise _Mismatch("too deep")
        t = type(v)
        if t is dict:
            kids: list[tuple[str, str, int]] | None = [] if groups is not None else None
            for name, x in v.items():
                decoded, base, pos = string()
                if decoded != name:
                    raise _Mismatch("key")
                if name:
                    out.append((name, k, base, pos))
                n0 = len(out)
                if name_keys and name in _names.PLAIN_NAME_KEYS:
                    walk(x, _names.mark(name, v, k), depth + 1)
                else:
                    walk(x, value_key(v, name), depth + 1)
                if kids is not None and len(out) == n0 + 1:
                    p = _split.part_text(x)
                    if p is not None:
                        kids.append((name, p, n0))
            if kids and groups is not None:
                for etype, joined, ckey, idx in _split.dict_groups([(n, p) for n, p, _ in kids], k):
                    groups.append((etype, joined, ckey, [kids[i][2] for i in idx]))
        elif t is list:
            n0 = len(out)
            for x in v:
                walk(x, k, depth + 1)
            if (groups is not None and 2 <= len(v) <= _split.MAX_PARTS
                    and len(out) == n0 + len(v)):
                texts = [_split.part_text(x) for x in v]
                if all(p is not None for p in texts):
                    for etype, joined, ckey, idx in _split.list_group(texts, k):  # type: ignore[arg-type]
                        groups.append((etype, joined, ckey, [n0 + i for i in idx]))
        elif t is str:
            decoded, base, pos = string()
            if decoded != v:
                raise _Mismatch("value")
            if v and not nested(v, k, depth, base, pos):
                out.append((v, k, base, pos))
        else:
            m = next(tokens, None)
            if m is None or m.group()[:1] == '"':
                raise _Mismatch("token")
            if t is int or t is float:
                out.append((m.group(), k, m.start(), None))
                if numbers is not None:
                    numbers[m.span()] = 0

    try:
        walk(doc, key, depth)
    except (_Mismatch, RecursionError):
        return None
    if next(tokens, None) is not None:
        return None
    return out


_NUMBER = re.compile(r"-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][-+]?[0-9]+)?")


def is_number(text: str) -> bool:
    return _NUMBER.fullmatch(text) is not None


def bare_numbers(text: str, spans: list[tuple[int, int]]) -> dict[tuple[int, int], int]:
    """The spans that are a whole number of the JSON document ``text`` (a
    value such as ``"ssn": 536228491``, not digits inside a string), or of a
    document in one of its strings. Their replacement must be quoted, or the
    document is no longer JSON: see :func:`quoted`. The value is how many
    strings deep the number is."""
    if text.lstrip()[:1] not in ("{", "["):
        return {}
    cand = {(a, b) for a, b in spans if _NUMBER.fullmatch(text, a, b)}
    if not cand:
        return {}
    numbers: dict[tuple[int, int], int] = {}
    if parts(text, "", False, None, numbers) is None:
        try:
            json.loads(text)
        except (ValueError, RecursionError):
            return {}
        # a key twice or too deep: still JSON
        numbers = {m.span(): 0 for m in _TOKEN.finditer(text) if m.group()[:1] in "-0123456789"}
    return {s: numbers[s] for s in cand if s in numbers}


def quoted(value: str, level: int) -> str:
    """``value`` as a JSON string, written ``level`` strings deep."""
    out = json.dumps(value)
    for _ in range(level):
        out = json.dumps(out)[1:-1]
    return out


def real_values(text: str, spans: list[tuple[int, int]]) -> dict[tuple[int, int], str]:
    """The real value of each span of the JSON document ``text`` that has an
    escape in it: "12 Main St\\nX" there is "12 Main St" + newline + "X". The
    placeholder map keeps the real value, and restore escapes it again where
    it writes into JSON; otherwise the value came back with its escapes
    doubled. Spans without an escape, and text that is not JSON, are left
    out."""
    todo = [(a, b) for a, b in spans if text.find("\\", a, b) >= 0]
    if not todo or text.lstrip()[:1] not in ("{", "["):
        return {}
    out: dict[tuple[int, int], str] = {}
    escaped = [(p[0], p[3]) for p in parts(text, "", False) or () if p[3] is not None]
    starts = [pos[0] for _, pos in escaped]
    left = []
    for a, b in todo:
        i = bisect_right(starts, a) - 1
        if i >= 0:
            value, pos = escaped[i]
            lo, hi = bisect_left(pos, a), bisect_left(pos, b)
            if hi < len(pos) and pos[lo] == a and pos[hi] == b:
                out[a, b] = value[lo:hi]
                continue
        left.append((a, b))
    if left:
        # a key twice in one object, or a span that is not inside one value
        try:
            json.loads(text)
        except (ValueError, RecursionError):
            return out
        for a, b in left:
            try:
                real = json.loads(f'"{text[a:b]}"')
            except ValueError:
                continue
            if isinstance(real, str):
                out[a, b] = real
    return out


# "password": "x", 'first_name': 'Anna', "token"=>"x". The quotes may have
# backslashes before them: JSON inside a string of other text.
_PAIR = re.compile(r"""(\\{0,7})(["'])([^"'\\\n]{1,64})\1\2\s{0,3}(?::|=>)\s{0,16}\1(["'])""")
_PAIR_MAX = 200


def quoted_pairs(text: str) -> Iterator[tuple[str, str, int, int]]:
    """The ``"key": "value"`` pairs of a text, as (key, value, start, end):
    the value with its JSON escapes decoded, and where it is in ``text``,
    without spaces around it. Values over 200 characters are left out."""
    if ":" not in text and "=>" not in text:
        return
    for m in _PAIR.finditer(text):
        run, quote, start = len(m.group(1)), m.group(4), m.end()
        stop = start + _PAIR_MAX + run + 1
        end = text.find(quote, start, stop)
        while end >= 0:
            # The closing quote has the same backslashes as the opening one;
            # more of them are part of the value.
            n = end
            while n > start and text[n - 1] == "\\":
                n -= 1
            if (end - n) % (2 * run + 2) == run:
                break
            end = text.find(quote, end + 1, stop)
        if end < 0:
            continue
        end -= run
        while start < end and text[start].isspace():
            start += 1
        while end > start and text[end - 1].isspace():
            end -= 1
        value = text[start:end]
        if "\\" in value and quote == '"':
            try:
                for _ in range((run + 1).bit_length()):
                    value = json.loads(f'"{value}"')
            except ValueError:
                value = text[start:end]
        if value:
            yield m.group(3), value, start, end


def span(part: Part, a: int, b: int) -> tuple[int, int]:
    """Where characters ``a:b`` of a part are in the document."""
    _, _, base, pos = part
    if pos is None:
        return base + a, base + b
    return pos[a], pos[b]
