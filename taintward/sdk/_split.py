"""Values split across JSON fields.

An SSN, a card number or a key can be stored in parts: ``{"ssn_area":
"234", "ssn_group": "12", "ssn_serial": "1234"}``, ``{"pan_parts":
["4111", "1111", "1111", "1111"]}``, ``{"key_prefix": "AKIAIOSF",
"key_suffix": "ODNN7EXAMPLE"}``. No part is sensitive on its own, so each
part used to pass.

A group is either sibling values whose keys share their first word
(``ssn_area`` and ``ssn_group``: "ssn"; ``part1`` and ``part2``: "part"),
or the items of a short list. Every part must be short and made of letters
and digits only. The parts are joined in their order, and the joined value
counts only when a recognizer finds it whole as one of ``TYPES`` (with its
checksum or rules); an SSN or a card number also needs a word for it in
the keys, so a list of four years is never a card.

``find`` and ``dict_groups`` / ``list_group`` only propose candidates;
detect.py runs the joined values through the recognizers and marks the
parts.
"""

from __future__ import annotations

import re
from typing import Any

# What a joined value may be: (entity type, the shape it must have, the
# words one of which a key must contain, or None when the shape and its
# check are strong enough alone, the key it is checked under).
_SSN_WORDS = frozenset({"ssn", "ssns", "social", "socialsecurity"})
_CARD_WORDS = frozenset({"card", "cards", "pan", "cc", "ccn", "credit", "creditcard", "cardnumber",
                         "kreditkarte", "karte", "carte", "tarjeta", "carta", "kaart", "kort"})
TYPES = (
    ("US_SSN", re.compile(r"\d{9}"), _SSN_WORDS, "ssn"),
    ("CREDIT_CARD", re.compile(r"\d{13,19}"), _CARD_WORDS, "credit_card"),
    ("IBAN_CODE", re.compile(r"[A-Z]{2}\d{2}[A-Z0-9]{11,30}"), None, "iban"),
    ("AWS_ACCESS_KEY", re.compile(r"(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASCA)[A-Z0-9]{16}"),
     None, "aws_access_key"),
)

_PART = re.compile(r"[A-Za-z0-9]{1,12}")
MAX_PARTS = 8
# Words of a key: "ssn_area" -> ssn, area; "keyPrefix" -> key, prefix;
# "part1" -> part, 1.
_KEY_WORD = re.compile(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])|\d+")
_plans: dict[tuple, tuple] = {}

# (entity type, joined value, key to check it under, part indices)
Candidate = tuple[str, str, str, list[int]]


def _words(key: str) -> list[str]:
    return [w.lower() for w in _KEY_WORD.findall(key)]


def part_text(v: Any) -> str | None:
    """The text of a value that can be one part, else None."""
    t = type(v)
    if t is str:
        return v if _PART.fullmatch(v) else None
    if t is int and v >= 0:
        s = str(v)
        return s if len(s) <= 12 else None
    return None


def _plan(keys: tuple) -> tuple:
    """The groups of keys (in order) that share their first word, with the
    words of all of them. Every row of a table has the same keys."""
    plan = _plans.get(keys)
    if plan is not None:
        return plan
    by_stem: dict[str, list[int]] = {}
    words: dict[str, set[str]] = {}
    for i, k in enumerate(keys):
        if type(k) is not str:
            continue
        ws = _words(k)
        if len(ws) < 2:
            continue
        by_stem.setdefault(ws[0], []).append(i)
        words.setdefault(ws[0], set()).update(ws)
    plan = tuple((idx, frozenset(words[s])) for s, idx in by_stem.items()
                 if 2 <= len(idx) <= MAX_PARTS)
    if len(_plans) > 4096:
        _plans.clear()
    _plans[keys] = plan
    return plan


def _match(texts: list[str], words: frozenset | set) -> tuple[str, str, str] | None:
    """(entity type, joined value, key) when the joined parts have the shape
    of one of TYPES and the keys have its word."""
    joined = "".join(texts)
    for etype, shape, need, key in TYPES:
        if shape.fullmatch(joined) and (need is None or not need.isdisjoint(words)):
            return etype, joined, key
    return None


def dict_groups(items: list[tuple[str, str]], context: str) -> list[Candidate]:
    """Candidates among the (key, part text) children of one object;
    ``context`` is the key of the object itself. Indices are into ``items``."""
    if len(items) < 2:
        return []
    plan = _plan(tuple(k for k, _ in items))
    out = []
    outer = set(_words(context)) if context else set()
    for idx, words in plan:
        hit = _match([items[i][1] for i in idx], words | outer if outer else words)
        if hit:
            out.append((hit[0], hit[1], hit[2], list(idx)))
    return out


def list_group(texts: list[str], context: str) -> list[Candidate]:
    """A candidate made of all the items of one list, under ``context``."""
    if not 2 <= len(texts) <= MAX_PARTS or not context:
        return []
    hit = _match(texts, set(_words(context)))
    return [(hit[0], hit[1], hit[2], list(range(len(texts))))] if hit else []


def find(payload: Any) -> list[tuple[str, str, str, list[str]]]:
    """Candidates in a parsed payload, as (entity type, joined value, key,
    part texts)."""
    out: list[tuple[str, str, str, list[str]]] = []
    stack: list[tuple[Any, str, int]] = [(payload, "", 0)]
    while stack:
        node, key, depth = stack.pop()
        if depth > 100:
            continue
        t = type(node)
        if t is dict:
            parts: list[tuple[str, str]] = []
            for k, v in node.items():
                tv = type(v)
                if tv is dict or tv is list or tv is tuple:
                    stack.append((v, k if type(k) is str else str(k), depth + 1))
                elif type(k) is str:
                    p = part_text(v)
                    if p is not None:
                        parts.append((k, p))
            for etype, joined, ckey, idx in dict_groups(parts, key):
                out.append((etype, joined, ckey, [parts[i][1] for i in idx]))
        elif t is list or t is tuple:
            if 2 <= len(node) <= MAX_PARTS:
                texts = [part_text(v) for v in node]
                if all(x is not None for x in texts):
                    for etype, joined, ckey, _ in list_group(texts, key):  # type: ignore[arg-type]
                        out.append((etype, joined, ckey, texts))  # type: ignore[arg-type]
                    continue
            for v in node:
                tv = type(v)
                if tv is dict or tv is list or tv is tuple:
                    stack.append((v, key, depth + 1))
    return out
