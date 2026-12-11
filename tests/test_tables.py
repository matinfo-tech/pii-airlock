"""Tables and forms in text: column titles type their cells, offline (fake data)."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from pii_scrub import tables
from pii_scrub.config import Config
from pii_scrub.engine import ScrubEngine
from pii_scrub.mapping import Mapping

FR_CSV = ("Nom,Prénom,Ville,Téléphone\n"
          "Martin,Paul,Lyon,06 12 34 56 78\n"
          "Petit,Marc,Lille,06 11 22 33 44\n")


def _values(text: str) -> list[tuple[str, str]]:
    return [(entity, text[s:e]) for s, e, entity in tables.find(text).values]


def _titles(text: str) -> list[str]:
    return [text[s:e] for s, e in tables.find(text).titles]


def test_a_csv_column_titled_nom_types_its_one_word_cells():
    assert _values(FR_CSV) == [
        ("PERSON", "Martin"), ("PERSON", "Paul"), ("PHONE_NUMBER", "06 12 34 56 78"),
        ("PERSON", "Petit"), ("PERSON", "Marc"), ("PHONE_NUMBER", "06 11 22 33 44")]
    assert _titles(FR_CSV) == ["Nom", "Prénom", "Téléphone"]


@pytest.mark.parametrize("text,expected", [
    ("id\tname\temail\tcity\n1\tGarcia\tm.garcia@example.com\tDenver\n",
     [("PERSON", "Garcia"), ("EMAIL_ADDRESS", "m.garcia@example.com")]),
    ("| Name | Email |\n|---|---|\n| Rossi | rossi@example.com |\n| **Bianchi** | - |\n",
     [("PERSON", "Rossi"), ("EMAIL_ADDRESS", "rossi@example.com"), ("PERSON", "Bianchi")]),
    ('name,phone\n"Dupont, Jean",+33 6 12 34 56 78\nJean de La Fontaine,\n',
     [("PERSON", "Dupont, Jean"), ("PHONE_NUMBER", "+33 6 12 34 56 78"),
      ("PERSON", "Jean de La Fontaine")]),
    ("Nom;Date de naissance;AVS\nMARTIN;12.03.1985;756.1234.5678.97\n",
     [("PERSON", "MARTIN"), ("DATE_OF_BIRTH", "12.03.1985"),
      ("NATIONAL_ID", "756.1234.5678.97")]),
    ("Nom :\nMartin\nPrénom :\nPaul\n", [("PERSON", "Martin"), ("PERSON", "Paul")]),
    ("**Date of birth:**\n1985-03-12\n", [("DATE_OF_BIRTH", "1985-03-12")]),
], ids=["tsv", "markdown", "quoted-csv", "semicolons", "form", "form-markdown"])
def test_tables_and_forms_type_their_cells(text, expected):
    assert _values(text) == expected


@pytest.mark.parametrize("text", [
    # "Name" alone also titles options and services.
    "| Name | Description |\n|---|---|\n| Engine | Runs detection |\n| PERSON | A name |\n",
    "Name,Version\nDjango,4.2\n",
    # Cells that are no name, no value of their column.
    "name,email\n`timeout`,n/a\nTotal,-\nTODO,\nPython,\nA,\nsee below,\n",
    "| Name | IP address |\n|---|---|\n| Gateway | localhost:8080 |\n",
    # Placeholders already there: scrubbing a scrubbed table finds nothing new.
    "name,email,phone\n<PERSON_1>,<EMAIL_ADDRESS_2>,<PHONE_NUMBER_3>\n",
    # No row under the titles, or rows of another width.
    "name,email\n\nMartin,martin@example.com\n",
    "name,email\nMartin,Petit,martin@example.com\n",
    # Prose, and a YAML key: no title.
    "Ship it to Lyon, then Lille.\nCall Martin, then Petit.\n",
    "name:\n  Install dependencies\n",
])
def test_no_value_without_a_title_naming_it(text):
    assert _values(text) == []


@pytest.mark.parametrize("text,expected", [
    ("id,Nom,Ville\n1,Moreau,Lyon\n2,Lefort,Nantes\n", ["Moreau", "Lefort"]),
    ("id,Name,Status\n1,Girard,active\n2,Fontaine,left\n", ["Girard", "Fontaine"]),
    ("| Name | Team |\n|---|---|\n| Garcia | Backend |\n| **White** | Data |\n",
     ["Garcia", "White"]),
    # An empty cell is no evidence either way.
    ("id\tname\tcity\n1\tMoreau\tLyon\n2\t\tLille\n3\tLefort\tNantes\n", ["Moreau", "Lefort"]),
], ids=["csv-nom", "csv-name", "markdown", "empty-cell"])
def test_a_name_column_of_names_alone_types_its_cells(text, expected):
    # "Name" or "Nom" with no other personal column: its cells are people when they all
    # read as names and no other title says the rows are things.
    assert _values(text) == [("PERSON", name) for name in expected]


@pytest.mark.parametrize("text", [
    # Another title says the rows are things.
    "| Name | Type |\n|---|---|\n| Moreau | string |\n| Lefort | int |\n",
    "name,default\nGirard,on\nFontaine,off\n",
    # A cell that is no name: the column lists things.
    "| Name | Status |\n|---|---|\n| Moreau | ready |\n| auth-service | down |\n",
    # One name is too little to call the column people.
    "id,Nom,Ville\n1,Moreau,Lyon\n",
], ids=["type", "default", "not-a-name", "one-row"])
def test_a_name_column_that_may_list_things_is_left_to_the_model(text):
    assert _values(text) == []


@pytest.mark.parametrize("title,entity", [
    ("Home address", "ADDRESS"), ("IP address", None), ("mac_address", None),
    ("Email address", "EMAIL_ADDRESS"),
])
def test_a_machines_address_is_no_personal_column(title, entity):
    assert tables.column_entity(title) == entity


def test_rows_end_where_the_width_changes():
    text = "name,email\nMartin,m@example.com\nnotes: call Petit, later\n"
    assert _values(text) == [("PERSON", "Martin"), ("EMAIL_ADDRESS", "m@example.com")]


def test_the_columns_settle_titles_and_their_values():
    columns = tables.find(FR_CSV)
    at = FR_CSV.index
    assert columns.settle(FR_CSV, 0, len("Nom,Prénom"))
    assert columns.settle(FR_CSV, at("Petit"), at("Petit") + 5)
    assert not columns.settle(FR_CSV, 0, len("Nom,Prénom,Ville"))
    assert not columns.settle(FR_CSV, at("Lyon"), at("Lyon") + 4)
    assert not columns.settle(FR_CSV, at("Paul"), at("Lyon") + 4)
    assert not columns.settle(FR_CSV, at("06") - 1, at("06") + 2)


def _engine(*found: tuple[str, str]) -> ScrubEngine:
    """A model that reads each (entity, value) wherever the value stands."""
    def analyze(text, language, entities):
        return [SimpleNamespace(entity_type=entity, start=i, end=i + len(value), score=0.85)
                for entity, value in found
                for i in range(len(text)) if text.startswith(value, i)]

    eng = ScrubEngine(Config(languages=["en"], builtin_recognizers=False))
    eng.__dict__["_analyzer"] = SimpleNamespace(analyze=analyze)
    return eng


def test_a_name_the_model_misses_in_a_table_is_replaced():
    out = _engine().scrub(FR_CSV, Mapping())
    assert "Petit" not in out and "Martin" not in out and "06 11" not in out
    assert out.startswith("Nom,Prénom,Ville,Téléphone\n")


def test_a_title_is_no_name_and_a_cell_takes_its_columns_type():
    eng = _engine(("PERSON", "Prénom"), ("ORGANIZATION", "Nom,Prénom"),
                  ("LOCATION", "Marc"), ("LOCATION", "Ville"))
    found = {(d.entity_type, d.text(FR_CSV)) for d in eng.detect(FR_CSV)}
    assert not {v for _, v in found} & {"Prénom", "Nom,Prénom"}
    assert ("LOCATION", "Ville") in found  # not a title of personal data: the model decides
    out = eng.scrub(FR_CSV, Mapping())
    assert "Marc" not in out and "<LOCATION_" not in out.split("\n", 1)[1]


def test_scrubbing_a_scrubbed_table_changes_nothing():
    eng = _engine()
    once = eng.scrub(FR_CSV, Mapping())
    assert eng.scrub(once, Mapping()) == once
