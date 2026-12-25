"""Names under a JSON key that says the value is a person.

spaCy finds a name by the words around it. A value on its own in a JSON
payload (``{"customer": "Helmar Biyikli"}``) has no words around it, and
spaCy found only about a third of such names (docs/benchmark.md, round 6).
The key is the missing context. Two kinds of key are told apart:

* "name": a key that holds a person's name or a part of it (``first_name``,
  ``surname``, ``full_name``, ``cardholder_name``, ``vorname``). The value
  counts when it is one to five words of letters and is not a placeholder
  ("Unknown", "N/A") or a company ("Acme Corp").
* "role": a key that often holds a person, but also a company, a team or a
  thing (``customer``, ``owner``, ``created_by``). The value counts
  only when it is shaped like a full name: two to four capitalized words, at
  least one of them not an English dictionary word, and spaCy did not call
  it an organization or a place. "Helmar Biyikli" counts; "Premium Plan",
  "Golden Gate Bridge" and "Platform Team" do not. A common English name
  ("John Smith") is left to spaCy, which knows those well; when spaCy finds
  only part of it ("John"), the whole value is taken.

A plain ``name`` key holds anything: a person, a company, a city, a
product. Founders' names make many companies look like people ("Hewlett
Packard", "Rolls Royce"), so the value cannot decide. The other keys of the
same object do (see ``mark``): ``{"name": ..., "date_of_birth": ...}`` is a
person, ``{"name": ..., "ticker": ...}`` is not. Without such a key a plain
``name`` value is left to spaCy alone, as before. A full name whose words
make up the email address next to it (``"Sofia Khan"``, ``sofia.khan@``) is
read as a role without the dictionary-word check (see ``_in_email``).

detect.py runs this after spaCy, on every value whose key is one of these.
"""

from __future__ import annotations

import re
import unicodedata

NAME = "name"
ROLE = "role"

# --- keys -------------------------------------------------------------------

# A key in words: "customerName", "FIRST_NAME", "created-by" ->
# ["customer", "name"], ["first", "name"], ["created", "by"].
_KEY_SPLIT = re.compile(r"[^0-9A-Za-z]+|(?<=[a-z])(?=[A-Z])")

# The word for "name" in the languages detection covers.
_NAME_NOUNS = frozenset({"name", "names", "nombre", "nom", "nome", "naam", "namn"})

# Keys written as one word that hold a name or part of one.
_NAME_WORDS = frozenset("""
firstname lastname surname surnames forename forenames givenname givennames familyname
middlename maidenname fullname legalname birthname
vorname vornamen nachname familienname zuname geburtsname rufname
prenom prenoms nomdefamille nomcomplet
cognome nomecompleto
apellido apellidos nombrecompleto
sobrenome
achternaam voornaam voornamen familienaam roepnaam
efternamn fornamn tilltalsnamn
""".split())

# Word before "name" that makes it part of a person's name: first_name, full_name.
_NAME_PART = frozenset({"first", "given", "middle", "last", "family", "maiden", "full", "legal",
                        "birth", "christian", "sur", "fore", "complete"})

# A role that is a person, so "<role>_name" holds a person's name.
_PERSON_ROLES = frozenset("""
cardholder holder patient employee contact passenger guest applicant student pupil teacher
doctor physician nurse insured policyholder borrower guarantor cosigner signatory witness
spouse parent mother father child person candidate kin tenant member caller requester
requestor attendee participant
""".split())

# A role that is often a person and sometimes a company, team or program.
_ROLE_WORDS = frozenset("""
customer client owner assignee reporter author contact agent patient employee user sender
recipient beneficiary applicant passenger guest member driver tenant cardholder holder insured
policyholder borrower spouse person attendee participant requester requestor approver reviewer
manager supervisor rep representative salesperson doctor physician nurse teacher student
signatory witness buyer seller payer payee shipper consignee
cliente kunde klant kund titular inhaber titulaire destinatario empfanger destinataire
remitente absender expediteur paciente patiente mitarbeiter empleado employe dipendente
medewerker autor auteur autore propietario eigentumer proprietaire besitzer solicitante
antragsteller demandeur richiedente aanvrager
""".split())

# "created_by", "assigned_to".
_BY_VERBS = frozenset("""
created updated modified approved requested submitted reviewed signed issued prepared processed
handled resolved closed opened reported assigned sent written owned edited deleted uploaded
completed verified authorized authorised
""".split())

# A plain "name" key gets one of these added by detect._leaves, after looking
# at the other keys of its object (see mark).
NAME_MARK = "\x00"
ROLE_MARK = "\x01"
# A role whose value's words make up an email address next to it (see
# _in_email): read as a role, without the dictionary-word check.
EMAIL_MARK = "\x02"

PLAIN_NAME_KEYS = frozenset(
    [v for w in ("name", "nombre", "nom", "nome", "naam", "namn")
     for v in (w, w.capitalize(), w.upper())]
    # Jira, Confluence, Microsoft Graph: {"assignee": {"displayName": ...}}
    + ["displayName", "display_name", "DisplayName"])

_kind_memo: dict[str, str] = {}


def _fold(word: str) -> str:
    """Lower case without accents: "Prénom" -> "prenom"."""
    word = unicodedata.normalize("NFKD", word.lower())
    return "".join(c for c in word if not unicodedata.combining(c))


def key_kind(key: str) -> str:
    """NAME, ROLE or "" for a JSON key."""
    if not key:
        return ""
    hit = _kind_memo.get(key)
    if hit is None:
        hit = _key_kind(key)
        if len(_kind_memo) > 4096:
            _kind_memo.clear()
        _kind_memo[key] = hit
    return hit


def _key_kind(key: str) -> str:
    if key.endswith(NAME_MARK):
        return NAME
    if key.endswith(ROLE_MARK) or key.endswith(EMAIL_MARK):
        return ROLE
    folded = _fold(key)
    words = [w.lower() for w in _KEY_SPLIT.split(
        unicodedata.normalize("NFKD", key).encode("ascii", "ignore").decode()) if w]
    if not words or len(words) > 6:
        return ""
    if "".join(words) in _NAME_WORDS or folded in _NAME_WORDS:
        return NAME
    for w in words:
        if w in _NAME_WORDS:
            return NAME
    for a, b in zip(words, words[1:]):
        if b in _NAME_NOUNS and (a in _NAME_PART or a in _PERSON_ROLES):
            return NAME
        if a in _NAME_NOUNS and b in ("first", "last", "given", "family", "full", "completo",
                                      "complet", "famille"):
            return NAME
    if "nom" in words and "famille" in words:
        return NAME
    last = words[-1]
    if last in _ROLE_WORDS:
        return ROLE
    if last in _NAME_NOUNS and len(words) > 1 and words[-2] in _ROLE_WORDS:
        return ROLE
    if len(words) >= 2 and last in ("by", "to") and words[-2] in _BY_VERBS:
        return ROLE
    return ""


# --- the object around a plain "name" ----------------------------------------

# Key words that only a person has: {"name": ..., "dob": ...}.
_PERSON_FIELDS = frozenset("""
dob birth birthday birthdate born age gender sex ssn passport nationality citizenship marital
salary mrn pronouns pronoun spouse ethnicity religion blood diagnosis surname firstname lastname
geburtsdatum geburtstag geschlecht nacimiento naissance nascita geboortedatum fodelsedatum
personnummer sexo genero edad
""".split())
# Key words a person usually has, and a company sometimes: {"name": ..., "email": ...}.
_CONTACT_FIELDS = frozenset("""
email mail phone mobile cell telephone tel address street zip postcode postal username login
avatar profile linkedin twitter handle
""".split())
# Key words that make the object a company, a place or a product.
_THING_FIELDS = frozenset("""
website url homepage domain industry sector ticker symbol exchange isin cusip revenue employees
headcount founded vat ein duns sku price cost currency stock inventory population latitude
longitude lat lng lon timezone elevation iso capital area brand vendor manufacturer model
version category
""".split())
# Parent keys that hold people: {"customers": [{"name": ...}]}.
_PEOPLE = frozenset("""
people persons users members contacts employees patients customers clients authors attendees
participants passengers guests students teachers tenants applicants recipients senders owners
assignees reviewers approvers reporters staff team_members
""".split())

_field_memo: dict[str, str] = {}


def _field(key: str) -> str:
    """"person", "contact", "thing" or "" for a key next to a plain name."""
    hit = _field_memo.get(key)
    if hit is None:
        words = [w.lower() for w in _KEY_SPLIT.split(key) if w]
        if _key_kind(key) == NAME or any(w in _PERSON_FIELDS for w in words):
            hit = "person"
        elif any(w in _THING_FIELDS for w in words):
            hit = "thing"
        elif any(w in _CONTACT_FIELDS for w in words):
            hit = "contact"
        else:
            hit = ""
        if len(_field_memo) > 4096:
            _field_memo.clear()
        _field_memo[key] = hit
    return hit


def mark(key: str, obj, parent: str) -> str:
    """The key to use for the value of a plain name key ``key`` of ``obj``
    (a mapping) whose own key is ``parent``: ``key`` + NAME_MARK when another
    key says the object is a person, ``key`` + EMAIL_MARK when the value's
    words make up an email address of the object, ``key`` + ROLE_MARK when
    another key says it is likely a person, else ``key`` unchanged (left to
    spaCy)."""
    thing = contact = False
    for k in obj:
        if k == key or not isinstance(k, str):
            continue
        f = _field_memo.get(k)
        if f is None:
            f = _field(k)
        if f == "person":
            return key + NAME_MARK
        thing = thing or f == "thing"
        contact = contact or f == "contact"
    if contact and _in_email(obj, key):
        return key + EMAIL_MARK
    if thing:
        return key
    if contact:
        return key + ROLE_MARK
    if parent:
        p = parent.lower()
        if p in _PEOPLE or key_kind(parent) in (NAME, ROLE) or (
                p.endswith("s") and key_kind(parent[:-1]) == ROLE):
            return key + ROLE_MARK
    return key


# The part of an email address before the @, when the whole value is one.
_EMAIL = re.compile(r"\s*([^@\s]{1,64})@[^@\s]+\.[A-Za-z]{2,}\s*")
_LETTERS = re.compile(r"[a-z]+")


def _in_email(obj, key: str) -> bool:
    """The value of ``key`` is a full name whose words make up an email
    address next to it, as in ``{"name": "Sofia Khan", "email":
    "sofia.khan@example.com"}``. Then it names that person, even when every
    word of it is also a dictionary word or a city, which the role rule
    leaves to spaCy. The address must hold the first and the last word
    ("sofia.khan", "khan_sofia", "sofiakhan"), or one of them with the
    other's first letter ("skhan", "sofiak"), or be the first or the last
    word alone ("sofia"). The rest of the role rule still applies: the
    value must be shaped like a full name, and spaCy must not call it an
    organization or a place ("Rolls Royce" with rolls.royce@)."""
    value = obj.get(key)
    if type(value) is not str or " " not in value:
        return False
    words: list[str] | None = None
    for k, v in obj.items():
        if k == key or type(v) is not str or "@" not in v:
            continue
        m = _EMAIL.fullmatch(v)
        if m is None:
            continue
        if words is None:
            low = value.lower() if value.isascii() else _plain(value)
            words = ["".join(_LETTERS.findall(w)) for w in low.split()]
            if not 2 <= len(words) <= 5 or len(words[0]) < 2 or len(words[-1]) < 2 or (
                    words[0] in _PARTICLES or words[-1] in _PARTICLES):
                return False
        first, last = words[0], words[-1]
        local = m.group(1).lower().split("+", 1)[0]
        if not local.isascii():
            local = _plain(local)
        local = "".join(_LETTERS.findall(local))
        if local in (first, last):
            return True
        if first in local and last in local and len(local) <= len(first) + len(last) + 2:
            return True
        if local in (first[0] + last, first + last[0], last + first[0], last[0] + first):
            return True
    return False


# --- values -----------------------------------------------------------------

# Characters a name never has.
_NOT_IN_NAME = re.compile(r"[\d@_=:;<>{}\[\]\\/|#$%^&*+!?\"()]")
_JOINERS = "'’.-"

# Lower-case words inside a name: "Ludwig van Beethoven", "Ana de la Cruz".
_PARTICLES = frozenset("""
van von der den de del della dei degli di da das do dos du la le les lo bin binti bint ibn
al el ben ter ten te y e zu af av
""".split())

# A whole value that stands for "no name".
_PLACEHOLDERS = frozenset("""
unknown n/a na none null nil undefined test tester testing anonymous anon guest user customer
client admin administrator root system bot redacted hidden withheld private confidential tbd
todo sample example demo default nobody someone somebody unassigned pending various multiple
other everyone all
""".split())

# Words that make a value a company, a team, a place or a thing (compared
# in lower case without accents, after splitting a word at ' and -).
_NOT_PERSON_WORDS = frozenset("""
inc corp corporation co company companies ltd ltda limited llc llp plc gmbh ag kg sa sas sarl
srl spa bv nv ab hb oy asa pty pvt sl sau slu cv bank banco banque banca bancorp group gruppe
groupe grupo gruppo holdings holding partners associates services service solutions systems
technologies technology tech labs lab studio studios foundation fund fonds fondo trust capital
ventures university universidad universite universitat universita universitet college school
academy hospital clinic klinik center centre team dept department office store shop branch
insurance assurance international global consulting agency agence agenzia network media
industries enterprises airlines airline hotel hotels restaurant pharmacy motors logistics energy
bureau ministry council committee association society societe societa sociedad club church
firm factory garden tours flowers sweets trends research parts pay cash transfer lines
healthcare health care bio praxis empresa entreprise ditta azienda bedrijf taller
comune gemeente gemeinde municipio commune kommun ciudad stadt
fort mount mt sankt san santa santo sant saint st villa park harbour harbor port lake bay
beach valley heights springs falls island isle tehsil taluka block nagar zona zone colonia
etapa kalan khurd pada
app apps cyber online web website blog email software digital cloud data platform portal
com net org io s.a s.l s.p.a s.r.l s.a.s s.c b.v n.v e.v a.g
""".split())

# Longer parts of a company or place word that also show up inside compound
# words ("Försäkringsaktiebolaget", "Tandartspraktijk"). Long enough that
# they are not part of a person's name.
_NOT_PERSON_STEMS = (
    "aktiebolag", "versicher", "forsakring", "assuran", "insuranc", "universi", "hospital",
    "ziekenhuis", "stiftung", "stichting", "fundacion", "fondazione", "foundation", "gemeente",
    "gemeinde", "municipal", "ministe", "gesellschaft", "compagnie", "compania", "company",
    "empresa", "entreprise", "azienda", "industri", "innovat", "innovac", "solution", "soluci",
    "technolog", "tecnolog", "consult", "logisti", "krankenkasse", "praktijk", "organizz",
    "organisa", "organiza", "institut", "associa", "asociaci", "corporat", "financ", "finanz",
    "investi", "investm", "restaurant", "trattoria", "pizzeria", "bakery", "panader", "pharmac",
    "farmaci", "apothek", "educati", "educaci", "communic", "internat", "steueramt", "finanzamt",
    "verwaltung", "forvaltning", "skatte", "kunst", "cultu", "transport", "shipping", "energi",
    "mobili", "muebles", "textil", "banking", "netflix", "amazon", "studio", "internet",
    "rehabilit",
)

_STEMS = re.compile("|".join(map(re.escape, _NOT_PERSON_STEMS)))
_PART_SPLIT = re.compile(r"['’.-]")

# A first word that makes the value a place or a company, not a person.
_ARTICLES = frozenset("the le la les el los las il lo gli het een das die der den".split())


def _word_ok(word: str) -> bool:
    """One word of a name: letters (with the vowel signs of scripts such as
    Devanagari), maybe joined by ' ’ . or -, maybe a final dot ("D.", "Jr.")
    or comma ("Garcia, Maria")."""
    w = word[:-1] if word.endswith(",") else word
    w = w[:-1] if w.endswith(".") else w
    if w.isalpha():
        return True  # the common case
    if not w or not w[0].isalpha() or w[-1] in _JOINERS:
        return False
    prev_joiner = False
    for c in w:
        if c in _JOINERS:
            if prev_joiner:
                return False
            prev_joiner = True
        elif c.isalpha() or unicodedata.category(c) in ("Mn", "Mc"):
            prev_joiner = False
        else:
            return False
    return True


def _token(word: str) -> str:
    return word.rstrip(",").rstrip(".").lower()


def _plain(word: str) -> str:
    """Lower case without accents, for comparing with the word lists."""
    w = _token(word)
    if w.isascii():
        return w
    w = unicodedata.normalize("NFKD", w)
    return "".join(c for c in w if not unicodedata.combining(c))


# Dwayne "Rock" Stone
_NICKNAME = re.compile(r"""(?<=\s)["\u201c]([^\W\d_]+)["\u201d](?=\s)""")


def _tokens(value: str) -> tuple[list[str], list[str]] | None:
    """The words of a value that can be a name, and the same words in lower
    case without a final dot or comma, or None."""
    if '"' in value or "\u201c" in value:
        value = _NICKNAME.sub(r"\1", value)
    if len(value) > 80 or _NOT_IN_NAME.search(value):
        return None
    words = value.split()
    if not words or len(words) > 5:
        return None
    ascii_value = value.isascii()
    low = []
    for w in words:
        if not _word_ok(w):
            return None
        t = w.rstrip(",").rstrip(".").lower()
        p = t if ascii_value else _plain(t)
        if p in _NOT_PERSON_WORDS or (len(p) >= 6 and _STEMS.search(p)) or (
                len(p) > 4 and p.endswith("bank")):  # "Citibank", "Bundesbank"
            return None
        if _PART_SPLIT.search(p) and any(x in _NOT_PERSON_WORDS for x in _PART_SPLIT.split(p)):
            return None
        low.append(t)
    if " ".join(low) in _PLACEHOLDERS or all(t in _PLACEHOLDERS for t in low):
        return None
    if len(words) > 1 and (low[0] if ascii_value else _plain(low[0])) in _ARTICLES:
        return None  # "La Société", "El Corte Inglés", "The Olive Garden"
    return words, low


def _capitalized(word: str) -> bool:
    """"Garcia", "O'Brien", "Jean-Luc", "D." (an initial)."""
    if word.isalpha():  # the common case, without a loop in Python
        if word.lower() == word.upper():
            return True  # a script without case
        rest = word[1:]
        return word[0].isupper() and (not rest or rest != rest.upper())
    letters = [c for c in word if c.isalpha()]
    if not letters:
        return False
    if not any(c.isupper() or c.islower() for c in letters):
        return True  # a script without case (Devanagari, Telugu, Arabic, ...)
    if not letters[0].isupper():
        return False
    return len(letters) == 1 or any(c.islower() for c in letters[1:])


def _uncased(word: str) -> bool:
    if word.isalpha():
        return word.lower() == word.upper()
    return not any(c.isupper() or c.islower() for c in word)


def span(text: str) -> tuple[int, int]:
    """The value without the spaces around it."""
    a = len(text) - len(text.lstrip())
    return a, len(text.rstrip())


def name_value(text: str) -> bool:
    """A value under a NAME key: one to five words of letters, written all in
    one case ("maria garcia", "MARIA GARCIA") or capitalized but for
    particles ("Ana de la Cruz"). "Richards and Sons" is not."""
    got = _tokens(text.strip())
    if got is None:
        return False
    words, low = got
    if all(t in _PARTICLES for t in low):
        return False
    if len(words) > 1:
        caps = [_capitalized(w) for w in words]
        if any(caps):
            return all(c or t in _PARTICLES for c, t in zip(caps, low))
    return True


def role_shape(text: str) -> list[str] | None:
    """The words of a value under a ROLE key, when it is shaped like a full
    name (two to four words, all capitalized but for particles such as
    "van", at least two longer than an initial), else None."""
    got = _tokens(text.strip())
    if got is None:
        return None
    words, low = got
    if not 2 <= len(words) <= 4 or _particle(words[0]):
        return None  # "de la Cruz", "De Bescherming"
    caps = 0
    for w, t in zip(words, low):
        if _capitalized(w):
            caps += len(t) > 1
        elif not _particle(w):
            return None
    return words if caps >= 2 else None


def _particle(word: str) -> bool:
    """"van", "de", "De"; not an initial such as "E."."""
    return word.rstrip(",").lower() in _PARTICLES


def uncommon(words: list[str], common: frozenset) -> bool:
    """True when at least one word is not an English dictionary word (or is
    in a script without case), and the words together are not a dictionary
    entry either ("Golden Gate Bridge", "New York"). A value with a particle
    is left to spaCy: "Medina de Pomar" and "Novara di Sicilia" are towns."""
    low = [_token(w) for w in words]
    if any(_particle(w) for w in words) or "_".join(low) in common:
        return False
    for w, word in zip(low, words):
        if len(w) <= 1:
            continue  # an initial
        if _uncased(word):
            return True
        w = w.replace("’", "'")
        if w.endswith("'s"):
            w = w[:-2]
        if w in common:
            continue
        if w.endswith("ies") and w[:-3] + "y" in common:
            continue
        if w.endswith("es") and w[:-2] in common:
            continue
        if w.endswith("s") and w[:-1] in common:
            continue
        if _inflected(w, common):
            continue
        return True
    return False


def _inflected(w: str, common: frozenset) -> bool:
    """"cancelling", "printed", "planner": a dictionary word with -ing, -ed or -er."""
    for end in ("ing", "ed", "er", "ers"):
        if len(w) > len(end) + 2 and w.endswith(end):
            stem = w[:-len(end)]
            if stem in common or stem + "e" in common:
                return True
            if len(stem) > 2 and stem[-1] == stem[-2] and stem[:-1] in common:
                return True
    return False


# --- names after a greeting ---------------------------------------------------

# "Hallo Mircho,", "Dear Ms. Okafor,", "Sehr geehrte Frau Puiatti,": a letter,
# an email or a chat message names the person it is written to. spaCy misses
# many of these names on their own (rare names, one word, no sentence
# around them). Only a greeting at the start of the text, of a line or of a
# sentence counts, and the name must end the greeting (a comma, "!", ":" or
# the end of the line follows). In Hindi and Telugu text only a name in Latin
# letters is taken ("प्रिय Seny,"): there is no list here of the Hindi and
# Telugu words a greeting names that are not a person ("प्रिय मित्र").
_TITLES = (r"(?:mr|mrs|ms|miss|dr|prof|herr|frau|hr|fr|m|mme|mlle|sr|sra|srta|sig|sig\.ra|dott|"
           r"dott\.ssa|heer|mevrouw|mevr|dhr|señor|señora|signor|signora|monsieur|madame)")
_GREETING = re.compile(
    r"(?:^|(?<=[\n.!?:\"'“«(।]))[ \t]*"
    r"(?i:hi|hello|hey|dear|hallo|liebe[rs]?|sehr[ \t]+geehrte[rs]?(?:/r)?|guten[ \t]+tag|"
    r"bonjour|salut|cher|ch[eè]re|chers|ciao|caro|cara|gentile|gentil[ei]|salve|buongiorno|"
    r"hola|estimad[oa]s?|querid[oa]s?|buenos[ \t]+d[ií]as|beste|geachte|hoi|hej|k[äa]ra|"
    r"b[äa]sta|प्रिय|नमस्ते|नमस्कार|ప్రియమైన|నమస్తే|నమస్కారం)"
    r"[ \t]+(?i:" + _TITLES + r"\.?[ \t]+)?"
    r"([^\W\d_][\w'’.-]*(?:[ \t]+[^\W\d_][\w'’.-]*){0,4})[ \t]*(?=[,!:\n]|$)")

# Words a greeting names that are not a person's name: groups, roles, a
# sign-off ("Liebe Grüße,"), voice assistants. Compared in lower case
# without accents. The role and people words above and _PLACEHOLDERS count
# too.
_GREETING_STOP = frozenset("""
sir sirs madam madame ladies gentlemen colleague colleagues friend friends there folks guys
everybody world hiring manager managers team teams mom mum dad mother father mama papa grandma
grandpa diary professor president director editor recruiter coach captain officer judge
committee board admissions support sales billing hr
damen herren zusammen alle leute kollegen kolleginnen kollege freunde eltern kinder nachbarn
gemeinde mitglieder schuler teilnehmer teilnehmende mitarbeiter mitarbeitende gaste leser kunden
geschaftsleitung mannschaft verein welt grusse gruss gruesse gruße gruß
mesdames messieurs tous toutes amis collegues clients membres parents monde
signore signori tutti colleghi amici clienti genitori mondo
senores senoras todos amigos clientes companeros colegas padres mundo
collega's collegas iedereen heren dames klanten ouders wereld groeten
vanner kollegor alla kunder foraldrar varlden halsningar
siri alexa cortana bixby google chatgpt gemini copilot assistant bot
investor investors shareholder shareholders stakeholder stakeholders partner partners vendor
vendors supplier suppliers contractor subscriber subscribers reader readers viewer viewers
listener listeners visitor visitors donor donors sponsor sponsors volunteer volunteers landlord
homeowner resident residents neighbor neighbors neighbour neighbours citizen citizens authority
authorities regulator regulators auditor auditors commission helpdesk servicedesk
kundin kundinnen anleger aktionar aktionare behorde kommission partnerin vermieter mieter
mieterin bewohner versicherte versicherter versicherungsnehmer versicherungsnehmerin
policyhouder polishouder verzekerde huurder aandeelhouder
assure assuree souscripteur investisseur investisseurs actionnaire actionnaires locataire
asegurado asegurada inversor inversores accionista accionistas inquilino
assicurato assicurata investitore investitori azionista azionisti inquilina
forsakringstagare investerare aktieagare hyresgast
""".split())

_GREETING_SCORE = 0.85  # the score spaCy's names get in detect.py


# "Hi Priya and Wei,", "Dear Mr. Smith and Mrs. Jones,": each name on its
# own; "Hi Priya and team," keeps Priya.
_AND = re.compile(r"[ \t]+(?:and|und|et|y|e|en|och|&)[ \t]+")
_TITLE = re.compile(_TITLES + r"\.?[ \t]+", re.IGNORECASE)


def greeting_names(text: str) -> list[tuple[int, int]]:
    """Spans of the names after a greeting in ``text``."""
    out = []
    for m in _GREETING.finditer(text):
        a, b = m.span(1)
        start = a
        for part in [*_AND.finditer(text, a, b), None]:
            end = part.start() if part is not None else b
            title = _TITLE.match(text, start, end)
            span = _greeting_name(text, title.end() if title else start, end)
            if span is not None:
                out.append(span)
            start = part.end() if part is not None else b
    return out


def _greeting_name(text: str, a: int, b: int) -> tuple[int, int] | None:
    """The span ``a:b`` when it holds one person's name, else None."""
    value = text[a:b].rstrip(".")
    got = _tokens(value)
    if got is None:
        return None
    words, low = got
    # "De Vries" and "Van Dijk" start with a particle written in capitals. A
    # word in a script without capitals ("कमल") does not count (see above).
    if _uncased(words[0]) or not _capitalized(words[0]) or all(_particle(w) for w in words):
        return None
    if not all(_capitalized(w) or _particle(w) for w in words):
        return None
    # Each word, and each part of a word joined by "-" ("IT-support").
    plain = [x for w in words for x in [_plain(w), *_plain(w).split("-")] if x]
    if any(p in _GREETING_STOP or p in _ROLE_WORDS or p in _PERSON_ROLES or p in _PEOPLE
           or p in _PLACEHOLDERS for p in plain):
        return None
    return a, a + len(value)


def greeting_name(text: str, key_words: str) -> list[tuple]:
    """A context recognizer (see recognizers_extra.CONTEXT_RECOGNIZERS)."""
    return [("PERSON", a, b, _GREETING_SCORE) for a, b in greeting_names(text)]
