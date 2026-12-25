"""Two numbers with nothing but a space or a slash between them, as in log
lines and in columns. A rule for one kind of number must not read into the
next number and then give up."""

from __future__ import annotations

import pytest

from taintward.sdk import detect

CARD, AMEX = "4111 1111 1111 1111", "3782 822463 10005"
PHONES = ["+1 415 555 0134", "+49 30 901820", "+91 98765 43210", "+44 20 7946 0958", "+1 (415) 555-0134"]
NUMBERS = ["2025-12-01", "12/01/2025", "2025-12-01T10:22:33Z", "94107", "94107-1234", "2025", "42", "12345",
           "1234567", "1234567890", "3456", "1234", "12.50", "$12.50", "15%", "1.2.3", "17.", "10:22"]


def found(text: str, kind: str) -> list[str]:
    return [text[d.start:d.end] for d in detect.detect_text(text) if d.entity_type == kind]


@pytest.mark.parametrize("number", [*NUMBERS, "234-12-1235", "10.1.2.3"])
@pytest.mark.parametrize("card", [CARD, CARD.replace(" ", "-"), CARD.replace(" ", ""), AMEX, "5555 5555 5555 4444",
                                  "6011 1111 1111 1117"])
def test_a_card_next_to_a_number(card, number):
    for text in (f"{number} {card}", f"{card} {number}", f"{number} {card} 12/27 123"):
        assert any(card in hit for hit in found(f"seen {text} ok", "CREDIT_CARD")), text


@pytest.mark.parametrize("number", [*NUMBERS, "234-12-1235", "10.1.2.3", CARD, "+1 212 555 0100", "(212) 555-0100"])
@pytest.mark.parametrize("sep", [" ", "/", ", ", "\t"])
@pytest.mark.parametrize("phone", PHONES)
def test_a_phone_number_next_to_a_number(phone, sep, number):
    for text in (f"{phone}{sep}{number}", f"{number}{sep}{phone}"):
        assert any(phone in hit for hit in found(f"seen {text} ok", "PHONE_NUMBER")), text


@pytest.mark.parametrize("phone", ["030 901820", "020 7946 0958", "415 555 0134"])
def test_a_local_number_in_front_of_a_date(phone):
    for date in ("2025-12-01", "01.12.2025", "12/01/2025 10:22"):
        text = f"tel {phone} {date} ok"
        assert any(phone in hit for hit in found(text, "PHONE_NUMBER")), text


def test_only_the_number_is_taken():
    for text, phone in ((f"{PHONES[0]} 2025-12-01", PHONES[0]), (f"{PHONES[1]} 2025-12-01", PHONES[1]),
                        (f"{PHONES[0]} 94107", PHONES[0]), (f"{PHONES[2]} 1234567", PHONES[2])):
        assert found(f"seen {text} ok", "PHONE_NUMBER") == [phone]
    assert found(f"seen 1234 {CARD} ok", "CREDIT_CARD") == [CARD]


@pytest.mark.parametrize("text", [
    # In a table of numbers every tenth group of four has the check digit of a card.
    " ".join(str(4000 + 7 * n) for n in range(60)),
    " ".join(str(5100 + 3 * n) for n in range(60)),
    "ids 4111 1111 1111 1111 1111 1111 1111 1111 and more",
])
def test_a_table_of_numbers_is_read_as_before(text):
    """Only the last four numbers of a line can be a card behind a number."""
    hits = found(text, "CREDIT_CARD")
    assert len(hits) <= len(text.split()) // 4 / 3 + 1


@pytest.mark.parametrize("text", ["a+1 2025-12-01 2025-12-02 2025-12-03",
                                  "+2025-12-01 10 20 30 40 50 60"])
def test_other_numbers_with_a_plus(text):
    assert found(text, "PHONE_NUMBER") == []
