"""Recognizers for data outside the US formats (gap G9).

All are plain-Python context recognizers with the same signature as the ones
in ``recognizers_extra``: ``fn(text, key_words) -> [(entity_type, start, end,
score)]``. Each one starts with a cheap test so most values cost almost
nothing.

* **National ids with a check digit** are found anywhere, because the check
  digit keeps false alarms rare: Indian Aadhaar (Verhoeff), Italian codice
  fiscale, Spanish DNI / NIE, French NIR, Swiss AHV, UK National Insurance
  numbers (letter rules), Indian PAN (fixed letter layout). A value that
  fails its check is not flagged, the same rule as for cards and IBANs.
* **Any id next to an id word** ("Passnummer:", "numéro de passeport",
  "Codice fiscale", "driver's license", ...) in English, German, French,
  Spanish, Italian, Dutch and Swedish, or under such a JSON key
  (``passport_number``, ``tax_id``). The plain word "id" is not enough:
  order, user and request ids are everywhere in tool data.
* **Phone numbers** written with a ``+`` country code, or after a phone
  word in one of those languages ("Tel.", "Handy", "portable", "móvil").
* **Street addresses** in the usual European forms ("Musterstraße 12",
  "12 rue de la Paix", "Via Roma 10", "Calle Mayor 5", "Kerkstraat 12",
  "Storgatan 5"), joined with a postal code and city right after them.
* **Passwords and API keys written inline** ("Passwort: ...", "wachtwoord
  is ...", "API key: ...", ``<password>...</password>``). The value must
  have a digit or a symbol, so "Password: Required" is left alone.
"""

from __future__ import annotations

import re
import sys

# ---------------------------------------------------------------------------
# Check digits
# ---------------------------------------------------------------------------

_VERHOEFF_D = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9), (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6), (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8), (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2), (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4), (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)
_VERHOEFF_P = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9), (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2), (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0), (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5), (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)


def verhoeff_ok(digits: str) -> bool:
    c = 0
    for i, ch in enumerate(reversed(digits)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[i % 8][int(ch)]]
    return c == 0


def luhn_ok(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        n = int(ch)
        if i % 2 == 1:
            n = n * 2 - 9 if n > 4 else n * 2
        total += n
    return total % 10 == 0


def aadhaar_ok(digits: str) -> bool:
    """12 digits, not starting with 0 or 1, Verhoeff check digit."""
    return (len(digits) == 12 and digits[0] not in "01" and digits != digits[::-1]
            and verhoeff_ok(digits))


_CF_ODD = dict(zip("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ",
                   (1, 0, 5, 7, 9, 13, 15, 17, 19, 21, 1, 0, 5, 7, 9, 13, 15, 17, 19, 21,
                    2, 4, 18, 20, 11, 3, 6, 8, 12, 14, 16, 10, 22, 25, 24, 23)))


def codice_fiscale_ok(code: str) -> bool:
    """Italian fiscal code: 15 characters plus a check letter."""
    code = code.upper()
    # ASCII letters and digits only: the pattern's \d also matches digits of
    # other scripts, which are not in the table (and are not a fiscal code).
    if len(code) != 16 or any(ch not in _CF_ODD for ch in code):
        return False
    total = 0
    for i, ch in enumerate(code[:15]):
        if i % 2 == 0:  # 1st, 3rd, ... (odd positions, counting from 1)
            total += _CF_ODD[ch]
        else:
            total += int(ch) if ch.isdigit() else ord(ch) - 65
    return chr(65 + total % 26) == code[15]


_DNI_LETTERS = "TRWAGMYFPDXBNJZSQVHLCKE"


def dni_ok(code: str) -> bool:
    """Spanish DNI (8 digits + letter) or NIE (X/Y/Z + 7 digits + letter)."""
    code = code.upper().replace("-", "").replace(" ", "")
    if len(code) != 9:
        return False
    head = code[:8]
    if head[0] in "XYZ":
        head = str("XYZ".index(head[0])) + head[1:]
    if not head.isdigit():
        return False
    return _DNI_LETTERS[int(head) % 23] == code[8]


def nir_ok(code: str) -> bool:
    """French social security number (NIR): 13 characters + 2-digit key."""
    code = re.sub(r"[\s.-]", "", code).upper()
    if len(code) != 15 or code[0] not in "12":
        return False
    body, key = code[:13], code[13:]
    body = body.replace("2A", "19").replace("2B", "18")
    if not body.isdigit() or not key.isdigit():
        return False
    month = int(code[3:5])
    if not (1 <= month <= 12 or 20 <= month <= 42 or 50 <= month <= 99):
        return False
    return 97 - int(body) % 97 == int(key)


def ahv_ok(code: str) -> bool:
    """Swiss social security number: 756 + 9 digits + EAN-13 check digit."""
    digits = re.sub(r"\D", "", code)
    if len(digits) != 13 or not digits.startswith("756"):
        return False
    total = sum(int(d) * (3 if i % 2 else 1) for i, d in enumerate(digits[:12]))
    return (10 - total % 10) % 10 == int(digits[12])


_NINO_BAD_PREFIX = {"BG", "GB", "KN", "NK", "NT", "TN", "ZZ"}


def nino_ok(code: str) -> bool:
    """UK National Insurance number letter rules."""
    code = code.replace(" ", "").upper()
    if len(code) != 9:
        return False
    p = code[:2]
    return (p not in _NINO_BAD_PREFIX and p[0] not in "DFIQUV" and p[1] not in "DFIOQUV"
            and code[2:8].isdigit() and code[8] in "ABCD")


# ---------------------------------------------------------------------------
# National ids found anywhere (check digit or strict layout)
# ---------------------------------------------------------------------------

# Grouped numbers must stand alone: not the first 12 digits of a spaced card
# number ("4111 1111 1111 1111") or a slice of a spaced IBAN.
# Most patterns in this file start with the class of their first character
# and check what stands before it one character back ("[2-9](?<![\w-][2-9])"
# instead of "(?<![\w-])[2-9]"). Both find the same matches, but a pattern
# that starts with a lookbehind makes the regex engine try it at every
# position, while one that starts with a character class lets it jump to the
# next character that can start a match: 3 to 60 times faster on long text.
# tests/test_regex_hoist.py compares each one with its plain form.


def _alone_before(first: str) -> str:
    """``first`` (one character class) standing alone: not after a word
    character, a dash, or a digit and a space or dash."""
    return rf"{first}(?<![\w-]{first})(?<!\d[ -]{first})"


_ALONE_AFTER = r"(?![\w-])(?![ -]\d)"
_AADHAAR = re.compile(_alone_before("[2-9]") + r"\d{3}([ -])\d{4}\1\d{4}" + _ALONE_AFTER)
_AADHAAR_PLAIN = re.compile(r"[2-9](?<![\w-][2-9])\d{11}(?![\w-])")
_CF = re.compile(r"(?<![\w-])[A-Z]{6}[\dLMNPQRSTUV]{2}[ABCDEHLMPRST][\dLMNPQRSTUV]{2}"
                 r"[A-Z][\dLMNPQRSTUV]{3}[A-Z](?![\w-])", re.IGNORECASE)
# eight digits and a letter, or X, Y or Z, seven digits and a letter
_DNI = re.compile(r"[\dXYZ](?<![\w-][\dXYZ])\d{7}-?[A-Z](?![\w-])")
_NIR = re.compile(_alone_before("[12]") + r" ?\d{2} ?\d{2} ?(?:\d{2}|2[AB]) ?\d{3} ?\d{3} ?\d{2}"
                  + _ALONE_AFTER)
_AHV = re.compile(_alone_before("756") + r"[. ]?\d{4}[. ]?\d{4}[. ]?\d{2}" + _ALONE_AFTER)
_NINO = re.compile(_alone_before("[A-Z]") + r"[A-Z] ?\d{2} ?\d{2} ?\d{2} ?[A-D]" + _ALONE_AFTER)
_PAN = re.compile(r"[A-Z](?<![\w-][A-Z])[A-Z]{2}[PCHFATBLJG][A-Z]\d{4}[A-Z](?![\w-])")
_AADHAAR_WORD = re.compile(r"(?i)aadhaa?r|\buid\b|आधार")

_DIGIT_HINT = re.compile(r"\d{2}")
_aadhaar_key_memo: dict[str, bool] = {}


def _aadhaar_key(key_words: str) -> bool:
    """Is the JSON key an Aadhaar word?"""
    if not key_words:
        return False
    hit = _aadhaar_key_memo.get(key_words)
    if hit is None:
        hit = _AADHAAR_WORD.search(key_words) is not None
        if len(_aadhaar_key_memo) > 4096:
            _aadhaar_key_memo.clear()
        _aadhaar_key_memo[key_words] = hit
    return hit


def national_id(text: str, key_words: str) -> list[tuple]:
    if not _DIGIT_HINT.search(text):
        return []
    out = []
    for m in _AADHAAR.finditer(text):
        if aadhaar_ok(re.sub(r"\D", "", m.group(0))):
            out.append(("IN_AADHAAR", m.start(), m.end(), 0.6))
    key_hit = _aadhaar_key(key_words)
    low = None if key_hit else _ascii_lower(text)
    if key_hit or _has(_AADHAAR_WORD, _AADHAAR_WORD_LOW, text, low):
        for m in _AADHAAR_PLAIN.finditer(text):
            if aadhaar_ok(m.group(0)) and (
                    key_hit or _has(_AADHAAR_WORD, _AADHAAR_WORD_LOW, text, low,
                                    max(0, m.start() - 48), m.start())):
                out.append(("IN_AADHAAR", m.start(), m.end(), 0.6))
    for m in _CF.finditer(text):
        if codice_fiscale_ok(_cf_digits(m.group(0))) or codice_fiscale_ok(m.group(0)):
            out.append(("IT_FISCAL_CODE", m.start(), m.end(), 0.6))
    for m in _DNI.finditer(text):
        if dni_ok(m.group(0)):
            etype = "ES_NIE" if m.group(0)[0] in "XYZ" else "ES_NIF"
            out.append((etype, m.start(), m.end(), 0.6))
    for m in _NIR.finditer(text):
        if nir_ok(m.group(0)):
            out.append(("FR_NIR", m.start(), m.end(), 0.6))
    for m in _AHV.finditer(text):
        if ahv_ok(m.group(0)):
            out.append(("CH_AHV", m.start(), m.end(), 0.6))
    for m in _NINO.finditer(text):
        if nino_ok(m.group(0)):
            out.append(("UK_NINO", m.start(), m.end(), 0.6))
    for m in _PAN.finditer(text):
        out.append(("IN_PAN", m.start(), m.end(), 0.6))
    return out


# Omocodia: in a codice fiscale shared by two people, digits are swapped for
# these letters. The check letter is computed on the code as written, so this
# is only used to read the date; kept for completeness.
def _cf_digits(code: str) -> str:
    return code


# ---------------------------------------------------------------------------
# Any id next to an id word
# ---------------------------------------------------------------------------

_ID_WORDS = (
    # passports
    r"passport|passeport|pasaporte|passaporto|paspoort|reisepass|passnummer|passnr|pass-nr"
    # driving licences
    r"|driv\w*(?:['’]s?)?[\s-]*licen[cs]e|licen[cs]e\s*(?:number|no|nr|#)|führerschein|fahrerlaubnis"
    r"|permis\s+de\s+conduire|licencia\s+de\s+conducir|carn[eé]t?\s+de\s+conducir"
    r"|patente\s+di\s+guida|numero\s+di\s+patente|rijbewijs|körkort"
    # identity cards and generic national ids
    r"|id[\s_-]*(?:card|number|no\b|nr\b|nummer|numero|número|numéro|kort)|identity\s*card"
    r"|national[\s_-]*id|personalausweis|ausweisnummer|carte\s+d['’]identit|documento\s+de\s+identidad"
    r"|carta\s+d['’]identit|identiteitskaart|identitetskort|legitimation"
    # social security, tax and citizen numbers
    r"|social[\s_-]*security|sécurité\s+sociale|securite\s+sociale|seguridad\s+social"
    r"|previdenza\s+sociale|sozialversicherung|personnummer|personnr|samordningsnummer"
    r"|burgerservicenummer|sofinummer|codice\s+fiscale|codice_fiscale|tax[\s_-]*(?:id|number|no\b)"
    r"|steuer[\s-]*id|steuernummer|steueridentifikationsnummer|identifiant\s+fiscal"
    r"|num[ée]ro\s+fiscal|n[uú]mero\s+fiscal|national\s+insurance|aadhaa?r"
)
_ID_WORD = re.compile(r"(?i)(?:" + _ID_WORDS + r")")
# Short acronyms only count in capitals ("DNI", not "dni" inside a word).
_ID_ACRONYMS = ("SSN", "DNI", "NIE", "NIF", "CNI", "BSN", "NIR", "PAN", "AHV", "AVS", "NINO", "TIN",
                "CPF", "PESEL", "CURP", "RUT", "NHS")
_ID_ACRONYM = re.compile("(?:" + "|".join(rf"{a[0]}(?<![A-Za-z]{a[0]}){a[1:]}" for a in _ID_ACRONYMS)
                         + r")(?![A-Za-z])")
# An id: letters and digits, maybe split by spaces, dots, dashes or slashes,
# with at least four digits. Upper case only, so words are not picked up.
# (The first character is read first: then three more digits are needed
# after a digit, four after a letter.)
_ID_VALUE = re.compile(
    r"[A-Z0-9](?<![\w./-][A-Z0-9])"
    r"(?:(?<=\d)(?=[A-Z0-9./ -]*\d[A-Z0-9./ -]*\d[A-Z0-9./ -]*\d)"
    r"|(?<=[A-Z])(?=[A-Z0-9./ -]*\d[A-Z0-9./ -]*\d[A-Z0-9./ -]*\d[A-Z0-9./ -]*\d))"
    r"[A-Z0-9]{0,19}(?:[ ./-][A-Z0-9]{1,12}){0,5}(?![\w-]|[./][A-Z0-9])")
# A value that starts with a date ("2024-03-02 10:30", "02.03.2024 10").
_STARTS_DATE = re.compile(r"(?:\d{4}[./-]\d{1,2}[./-]\d{1,2}|\d{1,2}[./-]\d{1,2}[./-]\d{2,4})(?!\d)")
_ID_WINDOW = 40


# A US social security number is left to the SSN recognizers, which know
# its rules (no area 000, 666 or 9xx, ...), so an invalid one stays unflagged.
_US_SSN_WORD = re.compile(r"(?i)ssn|social[\s_-]*security")
_US_SSN_SHAPE = re.compile(r"\d{3}-?\d{2}-?\d{4}")


def _id_words(text: str, start: int) -> list[str]:
    """The id words in the same line, at most _ID_WINDOW characters before."""
    lo = max(0, start - _ID_WINDOW)
    nl = text.rfind("\n", lo, start)
    lo = nl + 1 if nl >= 0 else lo
    return ([m.group(0) for m in _ID_WORD.finditer(text, lo, start)]
            + [m.group(0) for m in _ID_ACRONYM.finditer(text, lo, start)])


def _lower_twin(rx: re.Pattern) -> re.Pattern:
    """``rx`` (an IGNORECASE pattern written in lower case) without
    IGNORECASE, for lower-cased ASCII text. On ASCII text the two find
    matches at the same places, and the twin is 5 to 7 times faster: Python
    folds the case of every character it compares under IGNORECASE."""
    src = rx.pattern
    if not src.startswith("(?i)") or any(c.isupper() for c in src):
        raise ValueError("needs an IGNORECASE pattern written in lower case")
    return re.compile(src[4:], rx.flags & ~re.IGNORECASE)


def _has(rx: re.Pattern, twin: re.Pattern, text: str, low: str | None,
         pos: int = 0, endpos: int = sys.maxsize) -> bool:
    """Does ``rx`` match in text[pos:endpos]? ``low`` is ``text.lower()``
    when the text is ASCII (same length, so the same positions), else None."""
    if low is not None:
        return twin.search(low, pos, endpos) is not None
    return rx.search(text, pos, endpos) is not None


def _ascii_lower(text: str) -> str | None:
    return text.lower() if text.isascii() else None


_ID_WORD_LOW = _lower_twin(_ID_WORD)
_AADHAAR_WORD_LOW = _lower_twin(_AADHAAR_WORD)


def _key_id_words(key_words: str) -> list[str]:
    if not key_words:
        return []
    hit = _key_id_memo.get(key_words)
    if hit is None:  # every row of a table has the same keys
        hit = ([m.group(0) for m in _ID_WORD.finditer(key_words.replace("_", " "))]
               + [m.group(0) for m in _ID_ACRONYM.finditer(key_words.upper())])
        if len(_key_id_memo) > 4096:
            _key_id_memo.clear()
        _key_id_memo[key_words] = hit
    return list(hit)


_key_id_memo: dict[str, list[str]] = {}


def keyed_id(text: str, key_words: str) -> list[tuple]:
    """An id-shaped value right after an id word, or under an id key."""
    key_words_found = _key_id_words(key_words)
    if not key_words_found and not (_has(_ID_WORD, _ID_WORD_LOW, text, _ascii_lower(text))
                                    or _ID_ACRONYM.search(text)):
        return []
    out = []
    for m in _ID_VALUE.finditer(text):
        value = m.group(0).strip()
        if len(re.sub(r"[^A-Z0-9]", "", value)) < 5 or _STARTS_DATE.match(value):
            continue
        if key_words_found and len(value) >= len(text.strip()) - 2:
            words = key_words_found
        else:
            words = _id_words(text, m.start())
        if not words:
            continue
        if _US_SSN_SHAPE.fullmatch(value) and all(_US_SSN_WORD.fullmatch(w) for w in words):
            continue
        out.append(("ID_NUMBER", m.start(), m.start() + len(value), 0.6))
    return out


# ---------------------------------------------------------------------------
# Phone numbers
# ---------------------------------------------------------------------------

_INTL_PHONE = re.compile(r"\+(?<![\w+]\+)\d{1,3}(?:[ .\-/]?\(?\d{1,5}\)?){1,7}(?!\w)")
_PHONE_WORD = re.compile(
    r"(?i)(?:phone|telephone|tel\b|tel\.|mobile|cell|fax|whatsapp|sms|contact|call\b|calling"
    r"|reach|dial|landline|hotline"
    r"|telefon|rufnummer|handy|mobil|anrufen|rufen|téléphone|tél\b|tél\.|portable|appeler"
    r"|contacter|teléfono|telefono|móvil|celular|llamar|contactar|cellulare|chiamare|chiamaci"
    r"|contattare|contattaci|telefoon|mobiel|gsm|bellen|mobilnummer|mobiltelefon|ringa|ring\b)")
_PHONE_WORD_LOW = _lower_twin(_PHONE_WORD)
_phone_key_memo: dict[str, bool] = {}


def _phone_key(key_words: str) -> bool:
    """Is the JSON key a phone word ("phone", "mobil", "tel")?"""
    if not key_words:
        return False
    hit = _phone_key_memo.get(key_words)
    if hit is None:
        hit = _PHONE_WORD.search(key_words) is not None
        if len(_phone_key_memo) > 4096:
            _phone_key_memo.clear()
        _phone_key_memo[key_words] = hit
    return hit


# A local number: starts with 0, or is written in groups ("(797) 230 2377").
# (The first character is read first: "(" opens either form, "0" starts the
# first, 1 to 9 the second.)
_LOCAL_PHONE_0 = r"\d{1,4}\)?(?:[ .\-/]?\d{2,6}){1,5}"
_LOCAL_PHONE_1 = r"\d{1,3}\)?(?:[ .\-/]\d{2,6}){2,5}"
_LOCAL_PHONE = re.compile(
    r"[(0-9](?<![\w+.,/-][(0-9])"
    rf"(?:(?<=\()(?:0{_LOCAL_PHONE_0}|[1-9]{_LOCAL_PHONE_1})|(?<=0){_LOCAL_PHONE_0}"
    rf"|(?<=[1-9]){_LOCAL_PHONE_1})(?![\w-]|[.,]\d)")
_PHONE_WINDOW = 40


def _phone_possible(number: str, *, valid: bool = False) -> bool:
    try:
        import phonenumbers
    except ImportError:  # pragma: no cover - presidio depends on it
        return 8 <= len(re.sub(r"\D", "", number)) <= 15
    try:
        num = phonenumbers.parse(number, None)
    except phonenumbers.NumberParseException:
        return False
    return phonenumbers.is_valid_number(num) if valid else phonenumbers.is_possible_number(num)


# A date right behind a number, as in a log line.
_THEN_DATE = re.compile(r"[ .,/-](?:(?:19|20)\d\d-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\d|3[01])"
                        r"|\d\d?([./])\d\d?\1(?:19|20)\d\d)(?!\d)")
_GROUP_END = re.compile(r"\d\)?(?!\d)")


def _phone_end(text: str, start: int, end: int, most: int) -> int | None:
    """Where the phone number ends that was found at ``start``. Digits of the
    next number can be in it: "+1 415 555 0134 2025-12-01", "+91 98765 43210
    12345". ``most``: the digits that it can have. None: it is none."""
    def digits(stop: int) -> int:
        return sum(c.isdigit() for c in text[start:stop])

    date = _THEN_DATE.search(text, start, end + 12)
    if date is not None and date.start() < end and digits(date.start()) >= 8:
        end = date.start()
    if digits(end) <= most:
        return end
    if text[start] != "+":
        return None
    ends = [m.end() for m in _GROUP_END.finditer(text, start, end) if 8 <= digits(m.end()) <= most]
    return next((stop for stop in reversed(ends) if _phone_possible(text[start:stop], valid=True)), None)


def intl_phone(text: str, key_words: str) -> list[tuple]:
    """+CC numbers (any country), and local numbers after a phone word or
    under a phone key.

    A ``+`` followed by 9 to 15 digits in phone-style groups is taken as a
    phone number even when the number plan says it cannot exist: nothing
    else in tool data is written that way, and a made-up or mistyped number
    is still someone's contact detail."""
    out = []
    if "+" in text:
        for m in _INTL_PHONE.finditer(text):
            end = _phone_end(text, *m.span(), 15)
            number = text[m.start():end]
            digits = re.sub(r"\D", "", number)
            if end is not None and (len(digits) >= 9 or len(digits) == 8 and _phone_possible(number)):
                out.append(("PHONE_NUMBER", m.start(), end, 0.6))
    key_hit = _phone_key(key_words)
    low = None if key_hit else _ascii_lower(text)
    if key_hit or _has(_PHONE_WORD, _PHONE_WORD_LOW, text, low):
        for m in _LOCAL_PHONE.finditer(text):
            end = _phone_end(text, *m.span(), 13)
            if end is None or sum(c.isdigit() for c in text[m.start():end]) < 8 or _STARTS_DATE.match(
                    m.group(0).lstrip("(")):
                continue
            if key_hit or _has(_PHONE_WORD, _PHONE_WORD_LOW, text, low,
                               max(0, m.start() - _PHONE_WINDOW), m.start()):
                out.append(("PHONE_NUMBER", m.start(), end, 0.6))
    return out


# ---------------------------------------------------------------------------
# Street addresses
# ---------------------------------------------------------------------------

_CAP = r"[A-ZÀ-ÖØ-Þ][\wÀ-ÖØ-öø-ÿ'’.-]*"
_LOW = r"[\wÀ-ÖØ-öø-ÿ'’.-]+"
_HOUSE = r"\d{1,5}(?:[ \t]?[a-zA-Z](?![\w]))?(?:[ \t]?(?:bis|ter))?"
# Words of one address stay on one line; only the postal code and city may
# follow on the next line.
_SP = r"[ \t]{1,2}"
# German, Dutch and Swedish: the street type is the end of the word. Endings
# that are also common word endings ("ring": Engineering, "ufer": Verkäufer)
# are left out.
_GLUED = (r"(?:straße|strasse|str\.|weg|platz|gasse|allee|damm|chaussee"
          r"|straat|laan|plein|gracht|kade|singel|dijk|steeg"
          r"|gatan|vägen|gränd|torget|backe|stigen|platsen|allén)")
# Street words that come before the name (French, Italian, Spanish,
# Portuguese), in either case: "rue", "Via", "calle".
_PREFIX = (r"(?i:rue|avenue|av\.|boulevard|bd|place|chemin|allée|impasse|quai|route|cours|via|viale"
           r"|piazza|piazzale|corso|largo|vicolo|strada|calle|c/|avenida|avda\.|plaza|paseo|camino"
           r"|carrera|ronda|travesía|rambla|carretera|urbanización|rua|praça)")
_PARTICLES = r"(?:(?:de|du|des|la|le|les|l['’]|del|della|di|dei|degli|las|los|el)[ \t]*){0,3}"
_EN_SUFFIX = r"(?:Street|Avenue|Road|Lane|Drive|Boulevard|Way|Court|Place)"
_STREET_FORMS = (
    # Musterstraße 12, Lange Straße 5, Kerkstraat 12a, Storgatan 5, Towner Avenue 15
    rf"{_CAP}{_GLUED}{_SP}{_HOUSE}",
    rf"(?:{_CAP}{_SP}){{1,3}}(?:Straße|Strasse|Str\.|Weg|Platz|Gasse|Allee|{_EN_SUFFIX})"
    rf"{_SP}{_HOUSE}",
    # 7 Hauensteinstrasse, 73 Morrisbaan (number first, also seen in Europe)
    rf"{_HOUSE}{_SP}{_CAP}{_GLUED}",
    # 12 rue de la Paix, 4 bis avenue Foch, 61 Via Nicolò
    rf"{_HOUSE},?{_SP}{_PREFIX}{_SP}{_PARTICLES}{_CAP}(?:{_SP}{_CAP}){{0,3}}",
    # Via Roma 10, Piazza San Marco 1, Calle Mayor 5, Chemin de Bellevue 2
    rf"{_PREFIX}{_SP}{_PARTICLES}{_CAP}(?:(?:{_SP}|-){_CAP}){{0,3}},?{_SP}(?:n[º°.]?[ \t]*)?{_HOUSE}",
)
# A flat or unit after the street: ", Apt. 96", " Wohnung 3", ", piso 2".
_UNIT = re.compile(r"(?:,[ \t]*|[ \t]+)(?i:apt\.?|apartment|appartamento|appartement|app\.?"
                   r"|wohnung|whg\.?|piso|planta|flat|unit|suite|ste\.?|lgh|interno|int\.)"
                   r"[ \t]*#?\w{1,6}")
_STREET_RX = re.compile(r"(?<![\w])(?:" + "|".join(_STREET_FORMS) + r")(?![\w])")
# Every street form has a capitalized word (_CAP), so a value without one of
# these letters cannot match. Much cheaper to check than _STREET_RX itself.
_STREET_CAP = re.compile(r"[A-ZÀ-ÖØ-Þ]")
# Postal code and city after the street: ", 10115 Berlin", "\n75001 Paris",
# "1012 AB Amsterdam", "114 55 Stockholm", "D-10115 Berlin".
_POST_CITY = re.compile(
    r"(?:,[ \t]*|[ \t]*\n[ \t]*|[ \t]+)(?:[A-Z]{1,2}-)?(?:\d{5}|\d{4}[ \t]?[A-Z]{2}|\d{3} \d{2}"
    rf"|\d{{4}})[ \t]+{_CAP}(?:[ -]{_CAP}){{0,2}}")
_STREET_HINT = re.compile(r"\d")


def intl_street_address(text: str, key_words: str) -> list[tuple]:
    if not _STREET_HINT.search(text) or not _STREET_CAP.search(text):
        return []
    out = []
    for m in _STREET_RX.finditer(text):
        end = m.end()
        unit = _UNIT.match(text, end)
        if unit:
            end = unit.end()
        tail = _POST_CITY.match(text, end)
        if tail:
            end = tail.end()
        out.append(("STREET_ADDRESS", m.start(), end, 0.7))
    return out


# ---------------------------------------------------------------------------
# Passwords and keys written inline
# ---------------------------------------------------------------------------

_SECRET_WORDS = (r"password|passwort|passwd|kennwort|mot\s+de\s+passe|contraseña|contrasena"
                 r"|parola\s+d['’]ordine|wachtwoord|lösenord|api[\s_-]?key|api[\s_-]?schlüssel"
                 r"|api[\s_-]?nyckel|clé\s+api|clave\s+api|chiave\s+api|api[\s_-]?sleutel"
                 r"|secret[\s_-]?key|access[\s_-]?key|access[\s_-]?token|auth[\s_-]?token")
_SECRET_WORD = re.compile(r"(?i)" + _SECRET_WORDS)
_SECRET_WORD_LOW = _lower_twin(_SECRET_WORD)
# "Password: x", "Passwort = x", "wachtwoord is x", "API key utilizzata: x".
_INLINE_SECRET = re.compile(
    r"(?i)(?:" + _SECRET_WORDS + r")(?:[ \t]+\w{1,12})?[ \t]*(?::|=|[ \t](?:is|ist|est|es|è|är|lautet))"
    r"[ \t]*[\"'“”«]?[ \t]*([^\s\"'“”»<>\[\]{}()|,;]{6,200})")
# <password>x</password>, <ns:apiKey>x</ns:apiKey>
_XML_SECRET = re.compile(r"(?i)<((?:\w+:)?(?:password|passwd|secret|api_?key|access_?token|token))>"
                         r"([^<\s]{4,200})</\1>")


# "?user=x&access_token=": the key is a part of a URL, where "&" ends a value.
_URL_KEY = re.compile(r"[?&][\w.\-]{0,64}$")

# The same score as the generic "api_key=..." pattern, so when both fire on
# the same key only the longer hit is kept.
_INLINE_SCORE = 0.5


def secret_like(value: str) -> bool:
    """Has a digit or a symbol, so a plain word ("Required") is not taken."""
    value = value.rstrip(".")
    return (len(value) >= 6 and len(set(value)) > 2
            and any(not c.isalpha() for c in value) and any(c.isalnum() for c in value))


def inline_secret(text: str, key_words: str) -> list[tuple]:
    """A password or API key written after its label in running text, or
    inside an XML element named like one."""
    if "<" not in text and not _has(_SECRET_WORD, _SECRET_WORD_LOW, text, _ascii_lower(text)):
        return []
    out = []
    for m in _INLINE_SECRET.finditer(text):
        value = m.group(1)
        if ("&" in value and text[m.start(1) - 1] == "="
                and _URL_KEY.search(text, max(0, m.start() - 65), m.start())):
            value = value[:value.index("&")]
        value = value.rstrip(".")
        if secret_like(value):
            out.append(("GENERIC_API_KEY", m.start(1), m.start(1) + len(value), _INLINE_SCORE))
    if "<" in text:
        for m in _XML_SECRET.finditer(text):
            out.append(("GENERIC_API_KEY", m.start(2), m.end(2), _INLINE_SCORE))
    return out


INTL_RECOGNIZERS = (national_id, keyed_id, intl_phone, intl_street_address, inline_secret)

# The ones that can only find something in a value with a digit in it (each
# returns [] otherwise). detect.py does not call them for other values.
# tests/test_detect_speed.py checks this for every function listed here.
INTL_DIGIT_ONLY = frozenset({national_id, keyed_id, intl_phone, intl_street_address})

# Keys that make one of these recognizers fire on a value.
INTL_KEY_PATTERNS = (_ID_WORD, _PHONE_WORD)


# Entity types added here; all are PII.
INTL_TYPES = frozenset({"IN_AADHAAR", "IN_PAN", "IT_FISCAL_CODE", "ES_NIF", "ES_NIE", "FR_NIR",
                        "CH_AHV", "UK_NINO", "ID_NUMBER"})
