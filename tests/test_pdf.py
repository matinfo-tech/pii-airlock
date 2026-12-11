"""PDF reader: every text a PDF carries is checked, what cannot be read is listed."""

from __future__ import annotations

import pytest

from pii_scrub.engine import collect_texts
from pii_scrub.formats.pdf import PdfHandler
from tests.pdfs import PICTURE, SHAPES, UNMAPPED, pdf, stream, text

pytest.importorskip("pdfminer")


def _read(raw: bytes) -> tuple[str, list[str], list[tuple[str, str]]]:
    """(output, every text passed to the scrubber after the pages, unchecked parts)."""
    handler = PdfHandler(raw)
    texts = collect_texts(lambda grab: handler.scrub(grab, lambda _e, v: v))
    return handler.scrub(lambda t: t), texts[1:], handler.unchecked


def test_the_output_is_the_page_text_and_the_other_texts_are_checked():
    props = b"<</Author(Jean Dupont)/Title<feff004a00e9>/Subject<efbbbf4ac3a97a>>>"
    field = b"<</FT/Tx/T(email)/V(jean@acme.ch)/TU(Your e-mail)>>"
    comment = (b"<</Type/Annot/Subtype/Text/Rect[0 0 9 9]/T(Marie Curie)/Contents(call me)"
               b"/RC(<body><p>call <b>me</b></p></body>)>>")
    raw = pdf(text("Quarterly report"), catalog=b"/AcroForm<</Fields[5 0 R]>>",
              page=b"/Annots[6 0 R]", objects=(props, field, comment), info=4)
    out, texts, unchecked = _read(raw)
    assert out.strip() == "Quarterly report"
    assert {"Jean Dupont", "Jé", "Jéz", "jean@acme.ch", "Your e-mail", "email",
            "Marie Curie", "call me"} <= set(texts)
    assert unchecked == []


def test_strings_that_are_not_text_are_left_out():
    props = (b"<</Producer(Acme PDF Library)/Creator(Acme Writer)/CreationDate(D:20080613100021)"
             b"/ModDate(20080613100021)/Saved(D:20251008180320)/MSIP_Label_1234_Name(Internal)"
             b"/Keywords(budget)/Key<00ff10e3>>>")
    raw = pdf(text("Report"), objects=(props,), info=4)
    assert _read(raw)[1] == ["budget"]


def test_xmp_properties_are_read_but_not_the_technical_ones():
    xmp = b"""<?xpacket begin="" id="W5M0MpCehiHzreSzNTczkc9d"?>
<x:xmpmeta xmlns:x="adobe:ns:meta/" x:xmptk="Acme XMP Core">
 <rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">
  <rdf:Description rdf:about="" xmlns:dc="http://purl.org/dc/elements/1.1/"
    xmlns:xap="http://ns.adobe.com/xap/1.0/" xmlns:pdf="http://ns.adobe.com/pdf/1.3/"
    xmlns:xmpRights="http://ns.adobe.com/xap/1.0/rights/"
    xmlns:xmpG="http://ns.adobe.com/xap/1.0/g/" xmlns:pdfx="http://ns.adobe.com/pdfx/1.3/"
    xap:CreatorTool="Acme Illustrator" pdfx:Manager="Paul Martin">
   <dc:creator><rdf:Seq><rdf:li>Jean &amp; Marie</rdf:li></rdf:Seq></dc:creator>
   <xmpRights:Owner><rdf:Bag><rdf:li>Lucie Bernard</rdf:li></rdf:Bag></xmpRights:Owner>
   <pdf:Producer>Acme PDF Library</pdf:Producer>
   <xmpG:swatchName>CMYK Red</xmpG:swatchName>
   <xap:CreateDate>2024-01-01T10:00:00+01:00</xap:CreateDate>
  </rdf:Description>
 </rdf:RDF>
</x:xmpmeta>
<?xpacket end="w"?>"""
    raw = pdf(text("Report"), catalog=b"/Metadata 4 0 R",
              objects=(stream(xmp, b"/Type/Metadata/Subtype/XML"),))
    assert sorted(_read(raw)[1]) == ["Jean & Marie", "Lucie Bernard", "Paul Martin"]


def test_a_page_that_shows_something_but_has_no_text_is_unchecked():
    raw = pdf(text("Cover page"), PICTURE, SHAPES, UNMAPPED, b"")
    out, _texts, unchecked = _read(raw)
    assert out.split("\f")[0].strip() == "Cover page" and out.count("\f") == 5
    assert "cid" not in out  # the unmapped glyphs are not written as (cid:N)
    assert unchecked == [("page 2", "application/pdf"), ("page 3", "application/pdf"),
                         ("page 4", "application/pdf")]  # not the blank page 5


@pytest.mark.parametrize("filespec,kind,read", [
    (b"<</Type/EmbeddedFile/Subtype/text#2Fxml", None, True),
    (b"<</Type/EmbeddedFile/Subtype/application#2Fzip", "application/zip", False),
    (b"<</Subtype/application#2Fpdf", "application/pdf", False),  # no /Type: found by /EF
    # A name that is not UTF-8: pdfminer keeps it as bytes, shown as text all the same.
    (b"<</Type/EmbeddedFile/Subtype/caf#E9", "café", False),
])
def test_attached_files_are_read_when_they_are_text(filespec, kind, read):
    data = b"<b>jean@acme.ch</b>"
    attachment = (b"<</Type/Filespec/F(notes.xml)/UF(notes.xml)/EF<</F 5 0 R>>>>",
                  filespec[2:].join([b"<<", b"/Length %d>>stream\n%s\nendstream"
                                     % (len(data), data)]))
    raw = pdf(text("Invoice"), catalog=b"/Names<</EmbeddedFiles<</Names[(notes.xml) 4 0 R]>>>>",
              objects=attachment)
    _out, texts, unchecked = _read(raw)
    assert "notes.xml" in texts
    assert (data.decode() in texts) is read
    assert unchecked == ([] if read else [("attached file 1", kind)])


def test_a_file_is_read_once_however_often_it_is_scrubbed(monkeypatch):
    from pii_scrub.formats import pdf as module

    calls = []
    real = module._pages
    monkeypatch.setattr(module, "_pages", lambda doc: calls.append(1) or real(doc))
    handler = PdfHandler(pdf(text("Report")))
    handler.scrub(lambda t: t)
    handler.scrub(lambda t: t)
    assert calls == [1]
