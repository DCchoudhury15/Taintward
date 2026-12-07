"""Which characters every match of a regex must contain.

Detection runs each pattern recognizer over all values of a payload joined
together. A recognizer whose every match must contain a digit (an SSN, a
card number, a date) can never match a value with no digit in it, so it only
needs to scan the values that have one. The same holds for ``@`` and email
addresses. That gives the same matches on much less text.

The answer comes from the parsed pattern, not from tests, and it is
conservative: anything this module does not fully understand (lookarounds,
back references, syntax it cannot parse) counts as "no requirement", and
the recognizer then scans every value as before.
"""

from __future__ import annotations

import importlib
import re
from typing import Callable

# The standard library's own regex parser. It is internal (no type stubs),
# so it is loaded by name: re._parser since Python 3.11, sre_parse before.
try:
    _c = importlib.import_module("re._constants")
    _p = importlib.import_module("re._parser")
except ImportError:  # pragma: no cover - older Pythons
    _c = importlib.import_module("sre_constants")
    _p = importlib.import_module("sre_parse")

# Name -> test for one character. "digit" is what ``\d`` matches on str
# patterns: any Unicode decimal digit (category Nd), the same as
# ``str.isdecimal`` for one character.
NEEDS: dict[str, Callable[[str], bool]] = {
    "digit": str.isdecimal,
    "at": lambda ch: ch == "@",
    "colon": lambda ch: ch == ":",
}

# Text-level tests matching NEEDS, used to pick the values to scan.
HAS: dict[str, Callable[[str], bool]] = {
    "digit": re.compile(r"\d").search,  # type: ignore[dict-item]
    "at": lambda s: "@" in s,
    "colon": lambda s: ":" in s,
}

# The rarer character first: it leaves the least text to scan.
_PREFER = ("at", "colon", "digit")

# regex-module syntax that the standard parser would read differently (set
# operations, version 1 behaviour). A pattern using any of it is not
# analysed.
_UNSAFE = ("(?V1", "&&", "--[", "||", "~~")


def _in_set(items, ok: Callable[[str], bool]) -> bool:
    """True when every character a character class can match passes ``ok``."""
    for op, av in items:
        if op is _c.LITERAL:
            if not ok(chr(av)):
                return False
        elif op is _c.RANGE:
            lo, hi = av
            if hi - lo > 4096 or not all(ok(chr(c)) for c in range(lo, hi + 1)):
                return False
        elif op is _c.CATEGORY:
            if not (av is _c.CATEGORY_DIGIT and ok is NEEDS["digit"]):
                return False
        else:  # NEGATE, character class names we do not model
            return False
    return True


def _must(seq, ok: Callable[[str], bool]) -> bool:
    """True when every string matched by ``seq`` contains a character passing ``ok``."""
    for op, av in seq:
        if op is _c.LITERAL:
            if ok(chr(av)):
                return True
        elif op is _c.IN:
            if _in_set(av, ok):
                return True
        elif op is _c.SUBPATTERN:
            if _must(av[-1], ok):
                return True
        elif op is _c.BRANCH:
            if all(_must(branch, ok) for branch in av[1]):
                return True
        elif op in (_c.MAX_REPEAT, _c.MIN_REPEAT) or op is getattr(_c, "POSSESSIVE_REPEAT", None):
            lo, _hi, body = av
            if lo >= 1 and _must(body, ok):
                return True
        elif op is getattr(_c, "ATOMIC_GROUP", None):
            if _must(av, ok):
                return True
        # AT, ASSERT, ASSERT_NOT, GROUPREF, ANY, NOT_LITERAL, CATEGORY outside
        # a class, ...: they add no guaranteed character.
    return False


def pattern_needs(pattern: str, flags: int = 0) -> frozenset[str]:
    """The names in NEEDS that every match of ``pattern`` must contain."""
    if not isinstance(pattern, str) or any(u in pattern for u in _UNSAFE):
        return frozenset()
    try:
        tree = _p.parse(pattern, int(flags) & (re.IGNORECASE | re.MULTILINE | re.DOTALL
                                               | re.VERBOSE | re.ASCII))
    except Exception:  # noqa: BLE001 - syntax the standard parser does not know
        return frozenset()
    if int(flags) & re.ASCII:
        return frozenset()  # \d then means [0-9] only; keep it simple
    return frozenset(name for name, ok in NEEDS.items() if _must(tree, ok))


def recognizer_need(patterns: list[tuple[str, int]]) -> str | None:
    """What every match of every pattern of a recognizer must contain, or None.

    The answer is one name from NEEDS ("digit") when all patterns share it,
    or several joined by "|" ("colon|digit": an IPv4 pattern needs a digit,
    an IPv6 one a colon, so a value with neither cannot match). ``tester``
    turns it into a test for a value.
    """
    sets = [pattern_needs(regex, flags) for regex, flags in patterns]
    if not sets or not all(sets):
        return None
    common = frozenset.intersection(*sets)
    for name in _PREFER:
        if name in common:
            return name
    picked = {next(name for name in _PREFER if name in s) for s in sets}
    return "|".join(sorted(picked))


def tester(need: str) -> Callable[[str], bool]:
    """A test for one value: can it hold a match, given ``need``?"""
    tests = [HAS[name] for name in need.split("|")]
    if len(tests) == 1:
        return tests[0]
    return lambda s: any(t(s) for t in tests)


# --- where in a long value a match can be ---------------------------------------
#
# Every match holds a needed character (above). When a match is also at most
# W characters long, it lies within W characters of one of them; when it can
# never hold a whitespace character, it lies inside the run of non-space
# characters around one. A long value then only needs scanning in those
# windows, and the windows are widened to the next whitespace (or the end of
# the value), where a word boundary (\b) or the edge of the text behaves the
# same. Anything else that looks at what is around a match (lookarounds, ^,
# $, \A, \Z, back references) makes the answer None: scan the whole value.

# A match this long or longer is not worth a width window.
_MAX_WINDOW = 256

# Windows are cut only at these: every regex engine and both Python
# definitions of whitespace agree on them (str.isspace and the regex
# module differ on a few control characters).
SPACES = " \t\n\r\x0b\x0c"
_SPACES = frozenset(SPACES)
_OK_AT = {getattr(_c, n) for n in ("AT_BOUNDARY", "AT_NON_BOUNDARY", "AT_UNI_BOUNDARY",
                                   "AT_UNI_NON_BOUNDARY") if hasattr(_c, n)}
_NO_SPACE_CATEGORIES = {getattr(_c, n) for n in (
    "CATEGORY_DIGIT", "CATEGORY_WORD", "CATEGORY_NOT_SPACE", "CATEGORY_UNI_DIGIT",
    "CATEGORY_UNI_WORD", "CATEGORY_UNI_NOT_SPACE") if hasattr(_c, n)}


def _local(seq) -> bool:
    """True when what ``seq`` matches at a place does not change when the
    text is cut at whitespace next to it. \\b and \\B qualify, and so does a
    lookaround that cannot match whitespace: across the cut it sees a space
    in the whole text and the end of the window (or the newlines that join
    windows), and fails on both. A back reference only looks inside the
    match. ^, $, \\A and \\Z do not qualify."""
    for op, av in seq:
        if op is _c.AT:
            if av not in _OK_AT:
                return False
        elif op in (_c.ASSERT, _c.ASSERT_NOT):
            body = av[1]
            if not _local(body) or _has_space(body):
                return False
        elif op is _c.GROUPREF_EXISTS:
            if not all(_local(b) for b in av[1:] if b is not None):
                return False
        elif op is _c.SUBPATTERN:
            if not _local(av[-1]):
                return False
        elif op is _c.BRANCH:
            if not all(_local(b) for b in av[1]):
                return False
        elif op in (_c.MAX_REPEAT, _c.MIN_REPEAT) or op is getattr(_c, "POSSESSIVE_REPEAT", None):
            if not _local(av[2]):
                return False
        elif op is getattr(_c, "ATOMIC_GROUP", None):
            if not _local(av):
                return False
    return True


def _set_has_space(items) -> bool:
    for op, av in items:
        if op is _c.LITERAL:
            if chr(av) in _SPACES:
                return True
        elif op is _c.RANGE:
            lo, hi = av
            if any(lo <= ord(s) <= hi for s in _SPACES):
                return True
        elif op is _c.CATEGORY:
            if av not in _NO_SPACE_CATEGORIES:
                return True
        else:  # NEGATE and anything else: assume it can
            return True
    return False


def _has_space(seq) -> bool:
    """True when ``seq`` may match a whitespace character (conservative)."""
    for op, av in seq:
        if op is _c.LITERAL:
            if chr(av) in _SPACES:
                return True
        elif op is _c.IN:
            if _set_has_space(av):
                return True
        elif op is _c.SUBPATTERN:
            if _has_space(av[-1]):
                return True
        elif op is _c.BRANCH:
            if any(_has_space(b) for b in av[1]):
                return True
        elif op in (_c.MAX_REPEAT, _c.MIN_REPEAT) or op is getattr(_c, "POSSESSIVE_REPEAT", None):
            if _has_space(av[2]):
                return True
        elif op is getattr(_c, "ATOMIC_GROUP", None):
            if _has_space(av):
                return True
        elif op in (_c.AT, _c.ASSERT, _c.ASSERT_NOT):
            continue  # zero width: adds no character to the match
        elif op is _c.CATEGORY:
            if av not in _NO_SPACE_CATEGORIES:
                return True
        else:  # ANY, NOT_LITERAL, ...
            return True
    return False


def window(patterns: list[tuple[str, int]]) -> int | None:
    """How far around a needed character a match of these patterns can
    reach: a width W (every match is at most W characters), 0 (a match
    never holds whitespace: the run of non-space characters around the
    character), or None (no limit known: scan the whole value)."""
    if not patterns:
        return None
    widest = 0
    spaces = False
    for regex, flags in patterns:
        if not isinstance(regex, str) or any(u in regex for u in _UNSAFE) or int(flags) & re.ASCII:
            return None
        try:
            tree = _p.parse(regex, int(flags) & (re.IGNORECASE | re.MULTILINE | re.DOTALL
                                                 | re.VERBOSE))
        except Exception:  # noqa: BLE001
            return None
        if not _local(tree):
            return None
        widest = max(widest, tree.getwidth()[1])
        spaces = spaces or _has_space(tree)
    if widest < _MAX_WINDOW:
        return max(widest, 1)
    return None if spaces else 0


# The characters each need is found by, as a regex over a value.
_FIND = {"digit": r"\d+", "at": "@+", "colon": ":+"}


def finder(need: str) -> re.Pattern:
    """Runs of the characters ``need`` asks for ("digit", "colon|digit")."""
    return re.compile("|".join(_FIND[n] for n in need.split("|")))


def bucket(width: int | None) -> int | None:
    """``window`` rounded up, so recognizers can share one set of windows."""
    if width is None or width == 0:
        return width
    return 64 if width <= 64 else _MAX_WINDOW
