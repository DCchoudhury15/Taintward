"""Email addresses, alone or inside something else.

Presidio's rule takes every character an address may have by the standard,
``/``, ``=``, ``?`` and ``|`` too, so in ``/users/alice@example.com`` or
``user=alice@example.com`` it took the path or the key as a part of the
address. Its domain check then read that text as a URL, and an address in a
URL or a path was not found at all. Its regex also needs quadratic time.

:func:`find` looks at each ``@``: the domain behind it has to end in a real
top level domain, and the address starts after the last character that
separates it from what is before it.
"""

from __future__ import annotations

import re
from typing import Callable

_DOMAIN = re.compile(r"\w+(?:-+\w+)*(?:\.\w+(?:-+\w+)*)+")
_LOCAL = frozenset(".!#$%&'*+-/=?^_`{|}~")
# No address has one of these before the "@", but for the standard. In a URL,
# a path or a table they are what the address is next to.
_BEFORE = "/?&|#{}!*^`$"
# The longest part before the "@" that is looked at. 64 is the limit for a
# mailbox; a mailing list writes a longer one (see _start).
_LOCAL_MAX = 256
# A domain longer than this does not exist.
_DOMAIN_MAX = 253
# "email%3Dalice@example.com": the end of an encoded "=". Codes for characters
# that an address can have are not one ("alice%2Btag").
_ENCODED = re.compile(r"%(?!2[bBdDeE]|5[fF])[0-9a-fA-F]{2}(?=[\w'])")
_FORWARDED = re.compile(r"srs[01][=+-]", re.I)

_extract: Callable | None = None


def _domain_ok(host: str) -> bool:
    """Whether ``host`` is a name under a public suffix ("example.co.uk").
    Uses the list that comes with tldextract: ``tldextract.extract`` downloads
    it on first use, and behind a firewall that drops packets the call hung
    there. Without tldextract, any top level domain of letters will do."""
    global _extract
    if _extract is None:
        try:
            import tldextract

            _extract = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)
        except ImportError:
            _extract = False  # type: ignore[assignment]
    if not _extract:
        return re.search(r"[^\W_]\.[^\W\d_]{2,}$", host) is not None
    name = _extract(host)
    # No domain that somebody registered has a "_": "example.org_backup.zip"
    return bool(name.suffix and name.domain) and "_" not in name.domain


def _end(text: str, start: int, end: int) -> int:
    """Where the domain that starts at ``start`` ends: at ``end``, or earlier
    when it is part of a name ("example.com.pdf", "example.com_old"). 0 when
    it has no real top level domain."""
    if _domain_ok(text[start:end]):
        return end
    for _ in range(8):
        end = max(text.rfind(c, start, end) for c in "._-")
        if text.find(".", start, end) < 0:
            return 0
        if text[end - 1].isalnum() and _domain_ok(text[start:end]):
            return end
    return 0


def _start(text: str, at: int) -> int:
    """Where the address with its "@" at ``at`` starts; ``at`` when there is
    nothing in front of it."""
    a = at
    low = max(0, at - _LOCAL_MAX)
    while a > low and (text[a - 1].isalnum() or text[a - 1] in _LOCAL):
        a -= 1
    a = max(a, *(text.rfind(c, a, at) + 1 for c in _BEFORE))
    if _FORWARDED.match(text, a, at) is None:
        # "user=alice@", but not "bounce+alice=example.com@": a mailing list
        # writes the address of the reader into its own.
        eq = text.rfind("=", a, at)
        if a <= eq < at - 1 and not ("." in text[eq + 1:at] and _domain_ok(text[eq + 1:at])):
            a = eq + 1
        for m in _ENCODED.finditer(text, a, at):
            a = m.end()
    while a < at and text[a] in "'.-+~%=":
        a += 1
    return a


def find(text: str) -> list[tuple[str, int, int, float]]:
    """The addresses in ``text`` as (entity type, start, end, score)."""
    out = []
    at = text.find("@")
    while at >= 0:
        m = _DOMAIN.match(text, at + 1, at + 1 + _DOMAIN_MAX)
        if m is not None:
            start = _start(text, at)
            end = _end(text, at + 1, m.end()) if start < at else 0
            if end:
                n = 0  # _alice@example.com_ in Markdown
                while start + n < at - 1 and text[start + n] == "_" == text[end + n:end + n + 1]:
                    n += 1
                start += n
                out.append(("EMAIL_ADDRESS", start, end, 1.0))
        at = text.find("@", at + 1)
    return out
