"""Names after a greeting (taintward/sdk/_names.py, greeting_names).

A letter, an email or a chat message names the person it is written to
("Hallo Mircho,", "Dear Ms. Okafor,"). spaCy misses many of these names
because they are rare, one word, and have no sentence around them.

* A greeting at the start of the text, of a line or of a sentence, in the
  languages detection covers, followed by a capitalized name that ends the
  greeting, makes the name a PERSON.
* Groups, roles, sign-offs and voice assistants are not names ("Dear Hiring
  Manager,", "Sehr geehrte Damen und Herren,", "Liebe Grüße,", "Hey Siri,").

If the rule stops finding these names, or starts flagging what it should
leave alone, a test here fails.
"""

from __future__ import annotations

import pytest

from taintward.sdk import _names, detect
from taintward.sdk.recognizers_extra import CONTEXT_DIGIT_ONLY, CONTEXT_RECOGNIZERS
from taintward.sdk.redact import redact_payload


def _names_in(text: str) -> list[str]:
    return [text[a:b] for a, b in _names.greeting_names(text)]


@pytest.mark.parametrize("text,names", [
    ("Hallo Mircho, ich habe deine Email-Adresse.", ["Mircho"]),
    ("Sehr geehrte/r Sree Kouroche Puiatti,  die geplante Reise", ["Sree Kouroche Puiatti"]),
    ("Dear Ms. Okafor,\nThank you for your letter.", ["Okafor"]),
    ("Hi Priya!", ["Priya"]),
    ("Bonjour Jean-Luc, merci.", ["Jean-Luc"]),
    ("Hola María José: gracias.", ["María José"]),
    ("Dear Ana de la Cruz,", ["Ana de la Cruz"]),
    ("Geachte heer De Vries,", ["De Vries"]),
    ("Ciao Giulia!\nCome stai?", ["Giulia"]),
    ("Hej Astrid,", ["Astrid"]),
    ("Thanks for that. Dear Ofer, I can confirm it.", ["Ofer"]),  # after a sentence
    ("Re: offer\nHi Kenji,\nsee below", ["Kenji"]),               # after a line break
    ("Hi Priya and Wei,", ["Priya", "Wei"]),                       # two people
    ("Dear Mr. Smith and Mrs. Jones,", ["Smith", "Jones"]),
    ("Hallo Anna und Lukas!", ["Anna", "Lukas"]),
    ("Hi Priya and team,", ["Priya"]),                             # the team is not a name
    ("प्रिय Seny, कृपया अपना फ़ॉर्म भेजें।", ["Seny"]),
    ("धन्यवाद। नमस्ते Rahul Sharma, ok", ["Rahul Sharma"]),
    ("ప్రియమైన Kiran, మీ", ["Kiran"]),
])
def test_a_name_after_a_greeting_is_found(text, names):
    assert _names_in(text) == names


@pytest.mark.parametrize("text", [
    "Dear Sir or Madam,", "Dear Hiring Manager,", "Hi Team,", "Hi all,", "Hello World",
    "Sehr geehrte Damen und Herren,", "Liebe Grüße,\nMax", "Liebe Grüsse,", "Liebe Kunden,",
    "Dear Valued Customer,", "Estimado Cliente,", "Dear Policyholder,", "Dear Members,",
    "Hey Siri, call home", "Dear Acme Corp,", "Hallo De,", "Dear de la Cruz,",
    "Dear Investor,", "Sehr geehrte Kundin,", "Geachte Policyhouder,", "Hoi IT-support,",
    "Hi Priya Sharma 42,",         # a digit: not a name
    "the dear Leader, said so",    # not at the start of a sentence
    "Hi priya,",                   # not capitalized
    "Hallo Mircho wie gehts,",     # words after the name that are not a name
    "Dear Sir and Madam,",
    "प्रिय कमल,", "प्रिय मित्र,",   # names in Devanagari are not taken (no stop list for them)
])
def test_what_is_not_a_name(text):
    assert _names_in(text) == []


def test_the_rule_runs_on_values_without_a_digit():
    assert _names.greeting_name in CONTEXT_RECOGNIZERS
    assert _names.greeting_name not in CONTEXT_DIGIT_ONLY


def test_a_greeting_name_is_detected_and_redacted():
    text = "Hallo Mircho, deine Bestellung ist unterwegs."
    detect.clear_cache()
    found = [(d.entity_type, text[d.start:d.end]) for d in detect.detect_text(text)]
    assert ("PERSON", "Mircho") in found
    out = redact_payload({"body": text}, "external")
    assert "Mircho" not in str(out)


def test_a_longer_greeting_name_replaces_a_part_spacy_found():
    # spaCy finds one word of the name at most; the greeting gives the whole of it.
    text = "Sehr geehrte Frau Biancarosa Milijanka, vielen Dank."
    detect.clear_cache()
    persons = [text[d.start:d.end] for d in detect.detect_text(text) if d.entity_type == "PERSON"]
    assert persons == ["Biancarosa Milijanka"]
