"""A string that holds a JSON document, read as JSON.

Tools often return their data as JSON text (``return json.dumps(rows)``),
and model messages carry tool results that way. Read as one long string,
the JSON keys are lost as context (``"ssn"``, ``"full_name"``), and a big
document is slow to scan or over the size limit. :func:`parts` lists the
keys and values of such a string in document order, each with its exact
place in the string, so detection can read them one by one, with their
keys, and still report spans in the original text. Redaction and masking
then work on the original string as before.

Two kinds of JSON stay plain text: a key twice in one object (parsed, only
the last value would be seen) and nesting deeper than MAX_DEPTH. So does
anything this module cannot line up exactly with the parsed document.

:func:`value_key` is the context rule for field/value records
(``{"field": "ssn", "value": "536228491"}``, AWS tags ``{"Key": ...,
"Value": ...}``): the value is read under the label, not under "value".
"""

from __future__ import annotations

import json
import re
from typing import Any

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


def parts(text: str, key: str, name_keys: bool, groups: list | None = None) -> list[Part] | None:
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
            if v:
                out.append((v, k, base, pos))
        else:
            m = next(tokens, None)
            if m is None or m.group()[:1] == '"':
                raise _Mismatch("token")
            if t is int or t is float:
                out.append((m.group(), k, m.start(), None))

    try:
        walk(doc, key, 1)
    except (_Mismatch, RecursionError):
        return None
    if next(tokens, None) is not None:
        return None
    return out


_NUMBER = re.compile(r"-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][-+]?[0-9]+)?")


def is_number(text: str) -> bool:
    return _NUMBER.fullmatch(text) is not None


def bare_numbers(text: str, spans: list[tuple[int, int]]) -> set[tuple[int, int]]:
    """The spans that are a whole number of the JSON document ``text`` (a
    value such as ``"ssn": 536228491``, not digits inside a string). Their
    replacement must be quoted, or the document is no longer JSON."""
    if text.lstrip()[:1] not in ("{", "["):
        return set()
    cand = {(a, b) for a, b in spans if _NUMBER.fullmatch(text, a, b)}
    if not cand:
        return set()
    try:
        json.loads(text)
    except (ValueError, RecursionError):
        return set()
    tokens = {m.span() for m in _TOKEN.finditer(text)
              if m.group()[:1] in "-0123456789"}
    return cand & tokens


def span(part: Part, a: int, b: int) -> tuple[int, int]:
    """Where characters ``a:b`` of a part are in the document."""
    _, _, base, pos = part
    if pos is None:
        return base + a, base + b
    return pos[a], pos[b]
