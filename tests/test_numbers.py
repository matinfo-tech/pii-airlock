"""Numbers in JSON data are scanned with their key as context (fake scrubber)."""

import re

from pii_scrub.numbers import scrub_numbers


def fake_scrub(text: str) -> str:
    """A phone needs its key ("phone: ..."); a card number is found on its own."""
    text = re.sub(r"(?<=phone: )\d+", "<PHONE_NUMBER_1>", text)
    return text.replace("4111111111111111", "<CREDIT_CARD_1>").replace("Jean", "<PERSON_1>")


def test_a_number_is_replaced_only_when_it_is_personal():
    data = {"phone": 33612345678, "card": 4111111111111111, "cards": [4111111111111111],
            "id": 33612345678, "Jean": 1234567, "age": 30, "ratio": 0.5, "ok": True}
    assert scrub_numbers(data, fake_scrub) == {
        "phone": "<PHONE_NUMBER_1>", "card": "<CREDIT_CARD_1>", "cards": ["<CREDIT_CARD_1>"],
        "id": 33612345678, "Jean": 1234567, "age": 30, "ratio": 0.5, "ok": True}


def test_a_number_with_no_key_is_scanned_alone():
    assert scrub_numbers([4111111111111111, 33612345678], fake_scrub) == [
        "<CREDIT_CARD_1>", 33612345678]  # no "phone" before it: not a phone


def test_a_document_costs_one_scrub_call_and_small_numbers_none():
    calls = []

    def scrub(text):
        calls.append(text)
        return fake_scrub(text)

    rows = [{"id": i, "qty": 3, "amount": 9.5, "phone": 33612345678 + i} for i in range(50)]
    out = scrub_numbers({"rows": rows}, scrub)
    assert len(calls) == 1 and calls[0].count("\n") == 49  # only the 50 phones
    assert out["rows"][7] == {"id": 7, "qty": 3, "amount": 9.5, "phone": "<PHONE_NUMBER_1>"}
    assert scrub_numbers({"qty": 3, "amount": 9.5}, scrub) == {"qty": 3, "amount": 9.5}
    assert len(calls) == 1


def test_a_replacement_across_lines_falls_back_to_one_line_at_a_time():
    def scrub(text):  # a detection that took the line break between two numbers
        return fake_scrub(text.replace("33612345678\nphone: ", "<PHONE_NUMBER_1> "))

    out = scrub_numbers({"a": {"phone": 33612345678}, "b": {"phone": 33698765432}}, scrub)
    assert out == {"a": {"phone": "<PHONE_NUMBER_1>"}, "b": {"phone": "<PHONE_NUMBER_1>"}}
