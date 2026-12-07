"""Patterns that read their first character before looking back.

Several recognizer patterns start with the class of their first character
and check what stands before it one character back ("[2-9](?<![\\w-][2-9])"
instead of "(?<![\\w-])[2-9]"). The regex engine can then jump to the next
character that can start a match instead of trying a lookbehind at every
position: 3 to 60 times faster on long text.

* Each pattern finds exactly what its plain form (kept here) finds, on
  random text built to hit the edges.
* None of them starts with a lookbehind again.
"""

from __future__ import annotations

import random
import re

import pytest

from taintward.sdk import recognizers_extra as X
from taintward.sdk import recognizers_intl as I

_BEFORE = r"(?<![\w-])(?<!\d[ -])"
_AFTER = r"(?![\w-])(?![ -]\d)"
PLAIN = {
    (I, "_AADHAAR"): _BEFORE + r"[2-9]\d{3}([ -])\d{4}\1\d{4}" + _AFTER,
    (I, "_AADHAAR_PLAIN"): r"(?<![\w-])[2-9]\d{11}(?![\w-])",
    (I, "_DNI"): r"(?<![\w-])(?:\d{8}|[XYZ]\d{7})-?[A-Z](?![\w-])",
    (I, "_NIR"): _BEFORE + r"[12] ?\d{2} ?\d{2} ?(?:\d{2}|2[AB]) ?\d{3} ?\d{3} ?\d{2}" + _AFTER,
    (I, "_AHV"): _BEFORE + r"756[. ]?\d{4}[. ]?\d{4}[. ]?\d{2}" + _AFTER,
    (I, "_NINO"): _BEFORE + r"[A-Z]{2} ?\d{2} ?\d{2} ?\d{2} ?[A-D]" + _AFTER,
    (I, "_PAN"): r"(?<![\w-])[A-Z]{3}[PCHFATBLJG][A-Z]\d{4}[A-Z](?![\w-])",
    (I, "_ID_ACRONYM"): r"(?<![A-Za-z])(?:SSN|DNI|NIE|NIF|CNI|BSN|NIR|PAN|AHV|AVS|NINO|TIN|"
                        r"CPF|PESEL|CURP|RUT|NHS)(?![A-Za-z])",
    (I, "_ID_VALUE"): r"(?<![\w./-])(?=[A-Z0-9./ -]*\d[A-Z0-9./ -]*\d[A-Z0-9./ -]*\d[A-Z0-9./ -]*\d)"
                      r"[A-Z0-9]{1,20}(?:[ ./-][A-Z0-9]{1,12}){0,5}(?![\w-]|[./][A-Z0-9])",
    (I, "_INTL_PHONE"): r"(?<![\w+])\+\d{1,3}(?:[ .\-/]?\(?\d{1,5}\)?){1,7}(?!\w)",
    (I, "_LOCAL_PHONE"): r"(?<![\w+.,/-])(?:\(?0\d{1,4}\)?(?:[ .\-/]?\d{2,6}){1,5}"
                         r"|\(?[1-9]\d{1,3}\)?(?:[ .\-/]\d{2,6}){2,5})(?![\w-]|[.,]\d)",
    (X, "_SPACED_RUN"): r"(?<![\w+])(?:\+ ?)?\d(?:(?: {1,3}- {1,3}| {1,3})\d){8,18}(?![\w])",
}

_SAMPLES = ["2345 6789 0123", "234567890123", "12345678Z", "X1234567L", "1 85 05 78 006 084 36",
            "756.1234.5678.97", "AB 12 34 56 C", "ABCPD1234E", "SSN", "NINO", "NIF", "AB-12/34.567",
            "+49 30 1234567", "+1 (212) 736-5000", "(0)30 12345", "030/123456", "(212) 736 5000",
            "0 6 12 34 56 78", "+ 4 1 2 3 4 5 6 7 8 9", "5 4 1 2 3 4 5 6 7 8"]
_CHARS = (list("0123456789") * 8 + list("ABCDEFGHIJKLMNOPQRSTUVWXYZ") * 2 + list("abcxyz")
          + list(" -.\n\t_/(),+") * 3 + ["٣", "ſ", "K", "ı", "É"])


def _texts(n: int = 4000) -> list[str]:
    rng = random.Random(20261207)
    out = []
    for _ in range(n):
        parts = []
        for _ in range(rng.randint(1, 20)):
            if rng.random() < 0.5:
                s = rng.choice(_SAMPLES)
                parts.append("".join(c if rng.random() > 0.1 else rng.choice(_CHARS) for c in s))
            else:
                parts.append("".join(rng.choice(_CHARS) for _ in range(rng.randint(0, 10))))
        out.append("".join(rng.choice(["", " ", "-", "\n", "x", "1", "(", "+", ". "]) + p
                           for p in parts))
    return out


TEXTS = _texts()


@pytest.mark.parametrize("where", list(PLAIN), ids=lambda w: w[1])
def test_same_matches_as_the_plain_form(where):
    mod, name = where
    new, old = getattr(mod, name), re.compile(PLAIN[where])
    found = 0
    for i, t in enumerate(TEXTS):
        a = [(m.span(), m.groups()) for m in old.finditer(t)]
        assert [(m.span(), m.groups()) for m in new.finditer(t)] == a, t
        p = i % (len(t) + 1)  # a search that starts inside the text looks back the same way
        assert ([m.span() for m in new.finditer(t, p)] == [m.span() for m in old.finditer(t, p)]), t
        found += len(a)
    assert found > 50  # the texts do reach the pattern


@pytest.mark.parametrize("where", list(PLAIN), ids=lambda w: w[1])
def test_does_not_start_with_a_lookbehind(where):
    mod, name = where
    assert not getattr(mod, name).pattern.startswith("(?<")


def test_the_secret_word_gate_uses_the_lower_case_twin():
    assert I.inline_secret("x" * 100 + " Password: hunter2x9", "") != []
    assert I.inline_secret("PASSWORD = Tr0ub4dor&3", "") != []
    assert I._SECRET_WORD_LOW.pattern == I._SECRET_WORD.pattern[4:]
