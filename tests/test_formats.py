"""Format handler tests using a fake scrubber (no Presidio needed)."""

import json

import pytest

from pii_scrub.formats import get_handler_class
from pii_scrub.formats.csv_json import CsvHandler, JsonHandler
from pii_scrub.formats.text import TextHandler


def fake_scrub(s: str) -> str:
    # Pretend "Jean" is PII.
    return s.replace("Jean", "<PERSON_1>")


def test_dispatch_by_extension():
    assert get_handler_class("a.txt") is TextHandler
    assert get_handler_class("a.csv") is CsvHandler
    assert get_handler_class("a.json") is JsonHandler
    assert get_handler_class(None) is TextHandler
    assert get_handler_class("weird.xyz") is TextHandler


def test_explicit_format_overrides_extension():
    assert get_handler_class("a.txt", fmt="json") is JsonHandler


def test_text_handler():
    assert TextHandler("hi Jean").scrub(fake_scrub) == "hi <PERSON_1>"


def test_csv_handler_preserves_columns():
    raw = "name,city\nJean,Paris\n"
    out = CsvHandler(raw).scrub(fake_scrub)
    assert "<PERSON_1>" in out
    assert "city" in out
    assert out.count("\n") >= 2


def test_json_handler_walks_strings_only():
    raw = json.dumps({"name": "Jean", "age": 30, "tags": ["Jean", "x"]})
    out = json.loads(JsonHandler(raw).scrub(fake_scrub))
    assert out["name"] == "<PERSON_1>"
    assert out["age"] == 30  # a number with nothing personal stays a number
    assert out["tags"] == ["<PERSON_1>", "x"]


def test_json_handler_scans_numbers_with_their_key():
    from tests.test_numbers import fake_scrub as scrub

    raw = json.dumps({"phone": 33612345678, "age": 30, "cards": [4111111111111111, 7]})
    out = json.loads(JsonHandler(raw).scrub(scrub))
    assert out == {"phone": "<PHONE_NUMBER_1>", "age": 30, "cards": ["<CREDIT_CARD_1>", 7]}


def test_json_handler_scrubs_keys():
    raw = json.dumps({"Jean": {"role": "admin"}})
    out = json.loads(JsonHandler(raw).scrub(fake_scrub))
    assert out == {"<PERSON_1>": {"role": "admin"}}


def test_json_handler_changes_only_the_values_it_replaces():
    raw = ('{\n    "name": "Jean",\t"city": "Gen\\u00e8ve",\n    "url": "https:\\/\\/x.ch",\n'
           '    "price": 1.10, "big": 1e3, "phone": 33612345678,\n    "tags": [ "Jean" ]\n}\n')
    from tests.test_numbers import fake_scrub as scrub  # names and phone numbers

    assert JsonHandler(raw).scrub(scrub) == raw.replace('"Jean"', '"<PERSON_1>"').replace(
        "33612345678", '"<PHONE_NUMBER_1>"')


def test_json_handler_keeps_an_escaped_file_escaped():
    out = JsonHandler('{"who": "Jos\\u00e9 Jean"}').scrub(fake_scrub)
    assert out == '{"who": "Jos\\u00e9 <PERSON_1>"}'
    assert JsonHandler('{"who": "José Jean"}').scrub(fake_scrub) == '{"who": "José <PERSON_1>"}'


def test_json_handler_refuses_a_broken_file_without_quoting_it():
    from pii_scrub.formats import Unreadable

    with pytest.raises(Unreadable) as err:
        JsonHandler('{"name": "Jean Dupont", "x": ').scrub(fake_scrub)
    assert "Jean" not in str(err.value) and "line 1" in str(err.value)


@pytest.mark.parametrize("raw,expected", [
    # The delimiter of the file, not always a comma.
    ('nom;ville\n"Jean";Paris\n', 'nom;ville\n"<PERSON_1>";Paris\n'),
    ("nom\tville\nJean\tParis\n", "nom\tville\n<PERSON_1>\tParis\n"),
    # Line endings and quotes as they were; a cell is quoted only when it must be.
    ('a,b\r\n"x",Jean\r\n', 'a,b\r\n"x",<PERSON_1>\r\n'),
    ('a,b\n"Jean, Paul",y\n', 'a,b\n"<PERSON_1>, Paul",y\n'),
    ("a,b\nJean,y", "a,b\n<PERSON_1>,y"),
], ids=["semicolons", "tabs", "crlf-quotes", "quoted-delimiter", "no-final-newline"])
def test_csv_handler_changes_only_the_cells_it_replaces(raw, expected):
    assert CsvHandler(raw).scrub(fake_scrub) == expected


def test_docx_handler_covers_headers_tables_hyperlinks_and_metadata():
    import io

    import pytest

    docx = pytest.importorskip("docx")
    from pii_scrub.formats.docx import DocxHandler

    doc = docx.Document()
    para = doc.add_paragraph("Dear ")
    para.add_run("Je")
    para.add_run("an,")  # entity split across runs
    doc.add_table(rows=1, cols=1).cell(0, 0).text = "Jean in table"
    doc.sections[0].header.paragraphs[0].text = "Header Jean"
    doc.sections[0].footer.paragraphs[0].text = "Footer Jean"
    doc.core_properties.author = "Jean Author"
    doc.core_properties.title = "Notes about Jean"
    buf = io.BytesIO()
    doc.save(buf)

    out = docx.Document(io.BytesIO(DocxHandler(buf.getvalue()).scrub(fake_scrub)))
    assert out.paragraphs[0].text == "Dear <PERSON_1>,"
    assert out.tables[0].cell(0, 0).text == "<PERSON_1> in table"
    assert out.sections[0].header.paragraphs[0].text == "Header <PERSON_1>"
    assert out.sections[0].footer.paragraphs[0].text == "Footer <PERSON_1>"
    assert out.core_properties.author == ""
    assert out.core_properties.title == "Notes about <PERSON_1>"


def test_csv_pii_columns_tokenized_by_header():
    from pii_scrub.formats.csv_json import column_entity
    from pii_scrub.mapping import Mapping

    assert column_entity("Prénom") == "PERSON"
    assert column_entity("work_email") == "EMAIL_ADDRESS"
    assert column_entity("Date de naissance") == "DATE_OF_BIRTH"
    assert column_entity("customer_id") is None
    assert column_entity("Status") is None

    m = Mapping()
    raw = "id,Nom,Téléphone,notes\n1,Martin,079 123 45 67,ok\n2,Rossi,,call Martin\n"
    out = CsvHandler(raw).scrub(fake_scrub, m.token_for)
    lines = out.splitlines()
    assert lines[0] == "id,Nom,Téléphone,notes"  # header kept
    assert lines[1] == "1,<PERSON_1>,<PHONE_NUMBER_1>,ok"
    assert lines[2].startswith("2,<PERSON_2>,,")
    assert m.restore(out) == raw


def test_csv_without_tokenizer_scrubs_cells():
    out = CsvHandler("Nom\nJean\n").scrub(fake_scrub)
    assert out.splitlines() == ["Nom", "<PERSON_1>"]


def _docx_with_blob_parts():
    """A document whose footnotes/comments python-docx keeps as raw bytes, with
    authors, a field code and a mailto link."""
    import io
    import zipfile

    import docx

    d = docx.Document()
    para = d.add_paragraph("Body.")
    para.part.relate_to("mailto:jean@acme.fr", "http://schemas.openxmlformats.org/"
                        "officeDocument/2006/relationships/hyperlink", is_external=True)
    buf = io.BytesIO()
    d.save(buf)
    ns = 'xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"'
    parts = {
        "word/footnotes.xml": (
            f'<w:footnotes {ns}><w:footnote w:id="1"><w:p><w:r><w:t>See Jean Dupont</w:t>'
            "</w:r></w:p></w:footnote></w:footnotes>",
            "application/vnd.openxmlformats-officedocument.wordprocessingml.footnotes+xml",
            "footnotes"),
        "word/comments.xml": (
            f'<w:comments {ns}><w:comment w:id="0" w:author="Marie Dubois" w:initials="MD">'
            "<w:p><w:r><w:t>Ask Jean Dupont</w:t></w:r></w:p></w:comment></w:comments>",
            "application/vnd.openxmlformats-officedocument.wordprocessingml.comments+xml",
            "comments"),
    }
    out = io.BytesIO()
    with zipfile.ZipFile(buf) as zin, zipfile.ZipFile(out, "w") as zout:
        for item in zin.infolist():
            data = zin.read(item.filename)
            if item.filename == "[Content_Types].xml":
                text = data.decode()
                for name, (_, ctype, _) in parts.items():
                    override = f'<Override PartName="/{name}" ContentType="{ctype}"/>'
                    text = text.replace("</Types>", override + "</Types>")
                data = text.encode()
            elif item.filename == "word/_rels/document.xml.rels":
                text = data.decode()
                for i, (name, (_, _, kind)) in enumerate(parts.items()):
                    base = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
                    rel = (f'<Relationship Id="rIdX{i}" Type="{base}/{kind}" '
                           f'Target="{name.split("/")[1]}"/>')
                    text = text.replace("</Relationships>", rel + "</Relationships>")
                data = text.encode()
            zout.writestr(item, data)
        for name, (xml, _, _) in parts.items():
            zout.writestr(name, xml)
    return out.getvalue()


def test_docx_blob_parts_authors_and_link_targets_are_scrubbed():
    import io
    import zipfile

    from pii_scrub.formats.docx import DocxHandler

    def scrub(text):
        for real, fake in (("Jean Dupont", "[P1]"), ("jean@acme.fr", "[E1]")):
            text = text.replace(real, fake)
        return text

    result = DocxHandler(_docx_with_blob_parts()).scrub(scrub)
    with zipfile.ZipFile(io.BytesIO(result)) as z:
        everything = b"".join(z.read(n) for n in z.namelist())
        assert b"[P1]" in z.read("word/footnotes.xml") and b"[P1]" in z.read("word/comments.xml")
    assert b"Jean Dupont" not in everything and b"jean@acme.fr" not in everything
    assert b"Marie Dubois" not in everything and b'w:initials="MD"' not in everything


_REL = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
_W = 'xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"'


def _docx_with(parts: dict, edits: dict) -> bytes:
    """A python-docx document with extra parts and edited ones.

    parts: zip name -> (xml, content type, relationship type, rels file, target)
    edits: zip name -> (old, new) text replacement
    """
    import io
    import zipfile

    import docx

    buf = io.BytesIO()
    docx.Document().save(buf)
    out = io.BytesIO()
    with zipfile.ZipFile(buf) as zin, zipfile.ZipFile(out, "w") as zout:
        for item in zin.infolist():
            data = zin.read(item.filename)
            if not item.filename.endswith((".xml", ".rels")):
                zout.writestr(item, data)
                continue
            text = data.decode()
            if item.filename == "[Content_Types].xml":
                for name, (_, ctype, *_rest) in parts.items():
                    text = text.replace("</Types>", f'<Override PartName="/{name}" '
                                                    f'ContentType="{ctype}"/></Types>')
            for i, (_, (_, _, kind, rels, target)) in enumerate(parts.items()):
                if item.filename == rels:
                    text = text.replace("</Relationships>", f'<Relationship Id="rIdZ{i}" '
                                        f'Type="{kind}" Target="{target}"/></Relationships>')
            if item.filename in edits:
                old, new = edits[item.filename]
                assert old in text, (item.filename, old)
                text = text.replace(old, new)
            zout.writestr(item, text.encode())
        for name, (xml, *_rest) in parts.items():
            zout.writestr(name, xml)
    return out.getvalue()


def test_docx_scrubs_every_part_and_attribute_that_holds_text():
    import io
    import zipfile

    import pytest

    docx = pytest.importorskip("docx")
    from pii_scrub.formats.docx import DocxHandler

    found = {"Jean Dupont": "[P1]", "jean@acme.fr": "[E1]", "Microsoft": "[O1]"}

    def scrub(text):
        for real, fake in found.items():
            text = text.replace(real, fake)
        return text

    doc_rels, root_rels = "word/_rels/document.xml.rels", "_rels/.rels"
    w15 = 'xmlns:w15="http://schemas.microsoft.com/office/word/2012/wordml"'
    vt = "http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes"
    parts = {
        "word/people.xml": (
            f'<w15:people {w15}><w15:person w15:author="Jean Dupont"><w15:presenceInfo '
            'w15:providerId="AD" w15:userId="S::jean@acme.fr::1"/></w15:person></w15:people>',
            "application/vnd.openxmlformats-officedocument.wordprocessingml.people+xml",
            "http://schemas.microsoft.com/office/2011/relationships/people", doc_rels,
            "people.xml"),
        "word/charts/chart1.xml": (
            '<c:chartSpace xmlns:c="http://schemas.openxmlformats.org/drawingml/2006/chart" '
            'xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"><c:chart><c:title>'
            "<c:tx><c:rich><a:p><a:r><a:t>Sales by Jean Dupont</a:t></a:r></a:p></c:rich></c:tx>"
            "</c:title><c:strCache><c:pt><c:v>Jean Dupont</c:v></c:pt></c:strCache></c:chart>"
            "</c:chartSpace>",
            "application/vnd.openxmlformats-officedocument.drawingml.chart+xml",
            f"{_REL}/chart", doc_rels, "charts/chart1.xml"),
        "customXml/item9.xml": (
            "<contract><!-- for Jean Dupont --><client>Jean Dupont</client> or "
            "Jean Dupont<mail>jean@acme.fr</mail></contract>",
            "application/xml", f"{_REL}/customXml", doc_rels, "../customXml/item9.xml"),
        "docProps/custom.xml": (
            '<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/'
            f'custom-properties" xmlns:vt="{vt}"><property fmtid="{{D5CDD505-2E9C-101B-9397-'
            '08002B2CF9AE}" pid="2" name="Client"><vt:lpwstr>Jean Dupont</vt:lpwstr>'
            "</property></Properties>",
            "application/vnd.openxmlformats-officedocument.custom-properties+xml",
            f"{_REL}/custom-properties", root_rels, "docProps/custom.xml"),
    }
    edits = {
        "docProps/app.xml": ("</Properties>", "<Manager>Jean Dupont</Manager>"
                                              "<Company>Dupont SA</Company></Properties>"),
        "word/settings.xml": ("</w:settings>", '<w:docVars><w:docVar w:name="client" '
                                               'w:val="Jean Dupont"/></w:docVars></w:settings>'),
        "word/document.xml": ("<w:sectPr", (
            '<w:p><w:r><w:drawing><wp:inline><wp:docPr id="9" name="Picture 9" '
            'descr="Photo of Jean Dupont" title="Jean Dupont"/></wp:inline></w:drawing></w:r></w:p>'
            '<w:sdt><w:sdtPr><w:alias w:val="Jean Dupont"/></w:sdtPr><w:sdtContent><w:p><w:r>'
            "<w:t>Body text</w:t></w:r></w:p></w:sdtContent></w:sdt>"
            '<w:p><w:hyperlink w:anchor="top" w:tooltip="Call Jean Dupont"><w:r><w:t>top</w:t>'
            '</w:r></w:hyperlink><w:fldSimple w:instr=\' AUTHOR "Jean Dupont" \'/></w:p>'
            '<w:sdt><w:sdtPr><w:dropDownList><w:listItem w:displayText="Jean Dupont" '
            'w:value="Jean Dupont"/></w:dropDownList></w:sdtPr><w:sdtContent><w:p/></w:sdtContent>'
            '</w:sdt><w:tbl><w:tblPr><w:tblCaption w:val="Jean Dupont"/><w:tblDescription '
            'w:val="Pay of Jean Dupont"/></w:tblPr><w:tblGrid><w:gridCol w:w="100"/></w:tblGrid>'
            "<w:tr><w:tc><w:p/></w:tc></w:tr></w:tbl><w:sectPr")),
    }
    result = DocxHandler(_docx_with(parts, edits)).scrub(scrub)
    with zipfile.ZipFile(io.BytesIO(result)) as z:
        leaks = [n for n in z.namelist() if b"Dupont" in z.read(n) or b"jean@acme" in z.read(n)]
        app = z.read("docProps/app.xml")
        chart = z.read("word/charts/chart1.xml")
    assert leaks == []
    assert b"<Company/>" in app or b"<Company></Company>" in app
    assert b"Sales by [P1]" in chart
    assert b"<Application>Microsoft" in app  # written by the program: kept
    assert docx.Document(io.BytesIO(result)).paragraphs  # still a valid document


_DOCX_TYPE = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
_XLSX_TYPE = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
_DOC_RELS = "word/_rels/document.xml.rels"
_BODY = "word/document.xml"


def _embedding(name: str, blob: bytes, content_type: str) -> dict:
    return {f"word/embeddings/{name}": (blob, content_type, f"{_REL}/package", _DOC_RELS,
                                        f"embeddings/{name}")}


def _with_body(text: str, parts: dict | None = None) -> bytes:
    """A Word file whose body holds `text`, with extra parts."""
    pytest.importorskip("docx")
    body = f"<w:p><w:r><w:t>{text}</w:t></w:r></w:p><w:sectPr"
    return _docx_with(parts or {}, {_BODY: ("<w:sectPr", body)})


def _entries(raw: bytes) -> dict[str, bytes]:
    import io
    import zipfile

    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        return {n: z.read(n) for n in z.namelist()}


def test_docx_cleans_embedded_word_files_and_reports_what_it_cannot_read():
    from pii_scrub.formats.docx import DocxHandler

    sheet = _embedding("Sheet1.xlsx", b"PK\x03\x04 a spreadsheet", _XLSX_TYPE)
    inner = _with_body("Salary of Jean Dupont", sheet)
    parts = {
        **_embedding("Doc1.docx", inner, _DOCX_TYPE),
        "word/afchunk.htm": (b"<html><body>Call Jean Dupont</body></html>", "text/html",
                             f"{_REL}/aFChunk", _DOC_RELS, "afchunk.htm"),
        "word/media/image9.png": (b"\x89PNG\r\n\x1a\n" + bytes(64), "image/png",
                                  f"{_REL}/image", _DOC_RELS, "media/image9.png"),
    }
    handler = DocxHandler(_with_body("Quarterly report", parts))
    entries = _entries(handler.scrub(lambda t: t.replace("Jean Dupont", "[P1]")))

    inner_out = _entries(entries["word/embeddings/Doc1.docx"])
    assert b"Salary of [P1]" in inner_out[_BODY]
    assert entries["word/afchunk.htm"] == b"<html><body>Call [P1]</body></html>"
    assert not [n for n, v in {**entries, **inner_out}.items() if b"Dupont" in v]
    # A picture of the first page, made before scrubbing: removed.
    assert "docProps/thumbnail.jpeg" not in entries
    assert sorted(handler.unchecked) == [
        ("/word/embeddings/Doc1.docx/word/embeddings/Sheet1.xlsx", _XLSX_TYPE),
        ("/word/media/image9.png", "image/png"),
    ]


def test_docx_does_not_open_an_embedded_word_file_past_the_limits(monkeypatch):
    from pii_scrub.formats import docx as handler_module

    raw = _with_body("Report", _embedding("Doc1.docx", _with_body("Jean Dupont"), _DOCX_TYPE))
    for limit in ("_MAX_DEPTH", "_MAX_UNPACKED"):
        with monkeypatch.context() as m:
            m.setattr(handler_module, limit, 0)
            handler = handler_module.DocxHandler(raw)
            handler.scrub(lambda t: t)
            assert handler.unchecked == [("/word/embeddings/Doc1.docx", _DOCX_TYPE)], limit
    broken = _with_body("Report", _embedding("Doc1.docx", b"PK\x03\x04 broken", _DOCX_TYPE))
    handler = handler_module.DocxHandler(broken)
    handler.scrub(lambda t: t)
    assert handler.unchecked == [("/word/embeddings/Doc1.docx", _DOCX_TYPE)]


def test_a_block_inside_an_embedded_word_file_is_not_swallowed():
    from pii_scrub.formats.docx import DocxHandler

    class Blocked(Exception):
        pass

    def scrub(text):
        if "Jean Dupont" in text:
            raise Blocked
        return text

    raw = _with_body("Report", _embedding("Doc1.docx", _with_body("Jean Dupont"), _DOCX_TYPE))
    with pytest.raises(Blocked):
        DocxHandler(raw).scrub(scrub)
