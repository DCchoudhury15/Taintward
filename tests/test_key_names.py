"""Tests for names found by their JSON key (taintward/sdk/_names.py).

* A key that holds a person's name or part of it (first_name, surname,
  vorname, cardholder_name) makes the whole value a PERSON.
* A key that often holds a person (customer, owner, created_by) does so only
  for a value shaped like a full name with a word that is not an English
  dictionary word, and not when spaCy called it an organization or a place.
* A plain "name" key is decided by the other keys of its object.
* TAINTWARD_KEY_NAMES=0 / set_key_names(False) turns all of it off.

If the rule stops finding these names, or starts flagging the values it
should leave alone, a test here fails.
"""

from __future__ import annotations

import pytest

from taintward.sdk import _names, detect
from taintward.sdk.redact import redact_payload


def _analyzer_available() -> bool:
    try:
        detect._get_analyzer()
        return True
    except Exception:
        return False


needs_presidio = pytest.mark.skipif(not _analyzer_available(),
                                    reason="Presidio / spaCy model not installed")


@pytest.fixture(autouse=True)
def _key_names_on():
    detect.set_key_names(True)
    yield
    detect.set_key_names(True)


def _persons(payload) -> dict[str, list[tuple[int, int]]]:
    detect.clear_cache()
    return {text: [(d.start, d.end) for d in dets if d.entity_type == "PERSON"]
            for text, dets in detect.detect_leaves(payload)}


def _without_rule(payload) -> dict[str, list[tuple[int, int]]]:
    detect.set_key_names(False)
    try:
        return _persons(payload)
    finally:
        detect.set_key_names(True)


# --- keys -----------------------------------------------------------------------

@pytest.mark.parametrize("key,kind", [
    ("first_name", "name"), ("firstName", "name"), ("FIRSTNAME", "name"), ("LastName", "name"),
    ("surname", "name"), ("full_name", "name"), ("cardholder_name", "name"),
    ("account_holder_name", "name"), ("emergencyContactFirstName", "name"),
    ("Prénom", "name"), ("nom_de_famille", "name"), ("Vorname", "name"), ("cognome", "name"),
    ("customer", "role"), ("customer_name", "role"), ("customerName", "role"),
    ("owner", "role"), ("ticket_owner", "role"), ("assignee", "role"), ("created_by", "role"),
    ("createdBy", "role"), ("assignedTo", "role"), ("cliente", "role"), ("patient", "role"),
    # a plain "name" is decided by its object, see mark
    ("name", ""), ("Name", ""), ("nombre", ""),
    ("product_name", ""), ("file_name", ""), ("hostname", ""), ("username", ""),
    ("display_name", ""), ("company_name", ""), ("customer_id", ""), ("owner_id", ""),
    ("status", ""), ("plan", ""), ("title", ""), ("", ""),
])
def test_key_kind(key, kind):
    assert _names.key_kind(key) == kind


@pytest.mark.parametrize("obj,parent,kind", [
    ({"name": 1, "date_of_birth": 1}, "", "name"),       # only a person has a birth date
    ({"name": 1, "firstName": 1}, "", "name"),
    ({"name": 1, "dob": 1, "website": 1}, "", "name"),    # a person with a website
    ({"name": 1, "email": 1}, "", "role"),                # a person, or a company with an email
    ({"name": 1}, "customers", "role"),
    ({"name": 1}, "assignee", "role"),
    ({"displayName": 1}, "assignee", "role"),             # Jira, Microsoft Graph
    ({"name": 1, "ticker": 1}, "", ""),                   # a company
    ({"name": 1, "email": 1, "website": 1}, "", ""),
    ({"name": 1, "population": 1}, "", ""),               # a city
    ({"name": 1, "price": 1}, "", ""),                    # a product
    ({"name": 1, "status": 1}, "", ""),                   # nothing to go by
    ({"name": 1}, "products", ""),
])
def test_plain_name_is_decided_by_its_object(obj, parent, kind):
    key = next(iter(obj))
    assert key in _names.PLAIN_NAME_KEYS
    assert _names.key_kind(_names.mark(key, obj, parent)) == kind


# --- values ---------------------------------------------------------------------

@pytest.mark.parametrize("value,ok", [
    ("Helmar", True), ("Helmar Biyikli", True), ("maria garcia", True), ("MARIA GARCIA", True),
    ("Ana de la Cruz", True), ("O'Brien", True), ("Garcia, Maria", True), ("Zakaria D. Wolffel", True),
    ("ఉమా మహేశ్వరి", True), ("राम कुमार", True),
    ("Unknown", False), ("N/A", False), ("test", False), ("Maria2", False), ("", False),
    ("Acme Corp", False), ("ABC Bank", False), ("Citibank", False), ("Universität Heidelberg", False),
    ("Richards and Sons", False), ("Hope for the Homeless", False), ("La Société", False),
    ("BitIt S.r.l.", False), ("maria@example.com", False), ("a b c d e f", False),
])
def test_name_value(value, ok):
    assert _names.name_value(value) is ok


@pytest.mark.parametrize("value,ok", [
    ("Helmar Biyikli", True), ("Jean-Luc Picard", True), ("Zakaria D. Wolffel", True),
    ("Ludwig van Beethoven", True), ("Premium Plan", True),  # the dictionary decides that one
    ("Helmar", False), ("helmar biyikli", False), ("HELMAR BIYIKLI", False),
    ("de la Cruz", False), ("De Bescherming", False), ("Platform Team", False),
    ("San Sebastián", False), ("Fort Lupton", False), ("The Olive Garden", False),
    ("Comune di Roma", False), ("Försäkringsaktiebolaget Skåne", False),
])
def test_role_shape(value, ok):
    assert (_names.role_shape(value) is not None) is ok


def test_uncommon_needs_a_word_outside_the_dictionary():
    common = frozenset({"premium", "plan", "golden", "gate", "bridge", "golden_gate_bridge",
                        "noise", "cancel", "headphone", "maria"})
    assert _names.uncommon(["Helmar", "Biyikli"], common)
    assert _names.uncommon(["Maria", "Garcia"], common)
    assert not _names.uncommon(["Premium", "Plans"], common)           # plural
    assert not _names.uncommon(["Noise", "Cancelling", "Headphones"], common)  # -ing, plural
    assert not _names.uncommon(["Golden", "Gate", "Bridge"], common)
    assert not _names.uncommon(["Medina", "de", "Pomar"], common)      # particle: left to spaCy
    assert _names.uncommon(["Piedad", "E.", "Cerro"], common)          # "E." is an initial
    assert _names.uncommon(["ఉమా", "మహేశ్వరి"], common)                  # no case: not English


# --- the rule on one value (_keyed_name) ------------------------------------------

def _seg(text, key, results=(), other=False):
    seg = detect._Segment(text, key)
    seg.results = list(results)
    seg.ner_other = other
    return seg


def test_name_key_takes_the_whole_value_even_when_spacy_says_org():
    seg = _seg("Helmar Biyikli", "full_name", other=True)
    detect._keyed_name(seg)
    assert ("PERSON", 0, 14, detect._NER_SCORE, ()) in seg.results


def test_role_key_takes_the_whole_value_when_spacy_found_part_of_it():
    # spaCy read only "Chen": without the rule "Priya" would be left in the clear
    seg = _seg("Priya Chen", "customer", [("PERSON", 6, 10, detect._NER_SCORE, ())])
    detect._keyed_name(seg)
    assert ("PERSON", 0, 10, detect._NER_SCORE, ()) in seg.results


def test_role_key_leaves_a_value_spacy_called_an_organization(monkeypatch):
    monkeypatch.setattr(detect, "_common_words", lambda: frozenset({"plan"}))
    seg = _seg("Helmar Biyikli", "customer", other=True)
    detect._keyed_name(seg)
    assert seg.results == []
    seg = _seg("Helmar Biyikli", "customer")
    detect._keyed_name(seg)
    assert seg.results == [("PERSON", 0, 14, detect._NER_SCORE, ())]


def test_role_key_needs_the_dictionary(monkeypatch):
    """Without the spaCy model's word list (regex-only mode) a role key
    cannot tell "Premium Plan" from a name, so it is left alone."""
    monkeypatch.setattr(detect, "_common_words", lambda: frozenset())
    seg = _seg("Helmar Biyikli", "customer")
    detect._keyed_name(seg)
    assert seg.results == []
    seg = _seg("Helmar", "first_name")
    detect._keyed_name(seg)
    assert seg.results == [("PERSON", 0, 6, detect._NER_SCORE, ())]


# --- a name in the email address next to it -------------------------------------

@pytest.mark.parametrize("email,marked", [
    ("sofia.khan@example.com", True), ("khan_sofia@example.com", True),
    ("sofiakhan@example.com", True), ("skhan@example.com", True), ("sofiak@example.com", True),
    ("sofia@example.com", True), ("Sofia.Khan+news@example.com", True),
    ("info@example.com", False), ("sofia.khanberg@example.com", False),
    ("write to sofia.khan@example.com", False),  # not an address on its own
    ("sofia.khan", False),
])
def test_a_name_whose_words_make_up_its_email(email, marked):
    key = _names.mark("name", {"name": "Sofia Khan", "email": email}, "")
    assert key == "name" + (_names.EMAIL_MARK if marked else _names.ROLE_MARK)
    assert _names.key_kind(key) == "role"


@pytest.mark.parametrize("obj,marked", [
    ({"name": "José García", "email": "jose.garcia@example.es"}, True),
    ({"name": "Ana de la Cruz", "email": "ana.cruz@example.es"}, True),
    ({"displayName": "Wei Chen", "emailAddress": "wchen@example.com"}, True),
    ({"name": "Wei Chen", "mail": "wei.chen@example.com", "version": "2"}, True),
    ({"name": "Sofia", "email": "sofia@example.com"}, False),  # one word
    ({"name": "Sofia ", "email": "sofia@example.com"}, False),
    ({"name": "de la Cruz", "email": "de.cruz@example.com"}, False),
    ({"name": "Sofia Khan", "website": "sofia.khan@example.com"}, False),  # no contact key
])
def test_email_rule_cases(obj, marked):
    key = next(iter(obj))
    assert _names.mark(key, obj, "").endswith(_names.EMAIL_MARK) is marked


def test_a_name_in_its_email_needs_no_word_outside_the_dictionary(monkeypatch):
    # Every word of "Sofia Khan" is a dictionary word (Sofia is a city, a
    # khan a ruler), so the role rule left it to spaCy, which often missed it.
    monkeypatch.setattr(detect, "_common_words", lambda: frozenset({"sofia", "khan"}))
    seg = _seg("Sofia Khan", "name" + _names.ROLE_MARK)
    detect._keyed_name(seg)
    assert seg.results == []
    seg = _seg("Sofia Khan", "name" + _names.EMAIL_MARK)
    detect._keyed_name(seg)
    assert seg.results == [("PERSON", 0, 10, detect._NER_SCORE, ())]
    # The rest of the role rule stays: spaCy's organization or place, a name's shape.
    seg = _seg("Rolls Royce", "name" + _names.EMAIL_MARK, other=True)
    detect._keyed_name(seg)
    assert seg.results == []
    seg = _seg("Support Team", "name" + _names.EMAIL_MARK)
    detect._keyed_name(seg)
    assert seg.results == []


@needs_presidio
def test_names_in_their_email_are_found_in_a_table():
    people = ["Sofia Khan", "Wei Chen", "Maria Chen", "Sofia Smith", "James Johnson"]
    rows = [{"id": i, "name": n, "email": n.lower().replace(" ", ".") + "@example.com",
             "plan": "pro"} for i, n in enumerate(people)]
    persons = _persons(rows)
    assert all(persons[n] == [(0, len(n))] for n in people)
    out = redact_payload(rows, "external")
    assert not any(n in str(out) for n in people)


def test_span_skips_spaces_around_the_value():
    seg = _seg("  Helmar  ", "first_name")
    detect._keyed_name(seg)
    assert [(r[1], r[2]) for r in seg.results] == [(2, 8)]


@needs_presidio
def test_dictionary_comes_from_the_spacy_model():
    detect._get_engine()  # the rule runs after spaCy, so the model is loaded by then
    words = detect._common_words()
    assert {"plan", "bridge", "team"} <= words
    assert "biyikli" not in words


# --- whole payloads -------------------------------------------------------------

@needs_presidio
def test_name_keys_in_a_payload():
    rows = [{"first_name": "Helmar", "last_name": "Biyikli", "vorname": "Issei"},
            {"full_name": "helmar biyikli"}]  # lower case never reaches spaCy
    got = _persons(rows)
    for v in ("Helmar", "Biyikli", "Issei", "helmar biyikli"):
        assert got[v] == [(0, len(v))], v
    assert _without_rule(rows)["helmar biyikli"] == []


@needs_presidio
def test_role_keys_and_plain_names_in_a_payload():
    payload = {
        "tickets": [{"id": 1, "assignee": "Selvarasa Lupisella", "status": "open"}],
        "customers": [{"name": "Helmar Biyikli"}],
        "contacts": [{"name": "Luisangela Jobari", "email": "lj@example.org"}],
    }
    got = _persons(payload)
    for v in ("Selvarasa Lupisella", "Helmar Biyikli", "Luisangela Jobari"):
        assert got[v] == [(0, len(v))], v


@needs_presidio
@pytest.mark.parametrize("payload", [
    {"customer": "Premium Plan"},
    {"owner": "Platform Team"},
    {"customer": "Acme Corp"},
    {"first_name": "Unknown"},
    {"assignee": "Golden Gate Bridge"},
    {"name": "Helmar Biyikli", "ticker": "HB"},           # a company record
    {"name": "Helmar Biyikli", "status": "active"},       # nothing says it is a person
    {"product": "Helmar Biyikli"},                         # not a person key
    {"plan": "Selvarasa Lupisella"},
])
def test_rule_adds_nothing_where_it_should_not(payload):
    assert _persons(payload) == _without_rule(payload)


@needs_presidio
def test_a_place_that_is_one_word_of_the_value_does_not_stop_the_rule():
    # spaCy reads "Austin" as a city and finds no person. Any place label
    # on the value used to stop the rule, and the name went out in the clear.
    assert _persons({"customer": "Austin Mbeki"})["Austin Mbeki"] == [(0, 12)]


@needs_presidio
@pytest.mark.parametrize("value", ["Samsung Electronics", "Kuala Lumpur"])
def test_a_company_or_place_that_is_the_whole_value_stops_the_rule(value):
    # Both pass the shape and dictionary checks; only spaCy's label on the
    # whole value keeps them out.
    assert _names.role_shape(value) is not None
    assert _persons({"customer": value})[value] == []


@needs_presidio
def test_a_found_name_is_redacted():
    out = redact_payload({"customer": "Helmar Biyikli", "plan": "pro"}, "external")
    assert out == {"customer": "[PII]", "plan": "pro"}


# --- the switch -----------------------------------------------------------------

def test_switch_off_skips_the_rule_and_the_key(monkeypatch):
    called = []
    monkeypatch.setattr(detect, "_keyed_name", lambda seg: called.append(seg.key))
    detect.set_key_names(False)
    assert not detect.key_names()
    detect.clear_cache()
    assert detect._key_context("first_name") == ""  # values share one cache entry again
    payload = [{"first_name": "helmar"}, {"name": "helmar", "email": "x"}]
    detect.detect_leaves(payload)
    assert called == []
    detect.set_key_names(True)
    detect.clear_cache()
    detect.detect_leaves(payload)
    assert "first_name" in called and "name" + _names.ROLE_MARK in called


@needs_presidio
def test_switch_is_part_of_the_cache_key(monkeypatch):
    payload = {"full_name": "helmar biyikli"}
    assert _persons(payload)["helmar biyikli"] == [(0, 14)]
    # Flip the flag without set_key_names, which would clear the cache: a
    # cached answer from before must not be used.
    monkeypatch.setattr(detect, "_key_names", False)
    got = {t: [d for d in ds if d.entity_type == "PERSON"]
           for t, ds in detect.detect_leaves(payload)}
    assert got["helmar biyikli"] == []
