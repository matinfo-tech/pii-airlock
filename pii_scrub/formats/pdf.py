"""PDF: read every text it carries, scrub it, emit the text of its pages.

Reads with pdfminer.six (a core dependency). A PDF cannot be rewritten safely, so the
output is plain text: the scrubbed text of its pages. The other texts a PDF carries
(properties such as the author and title, XMP metadata, form field values, comments,
bookmarks, the names and text of attached files) are scrubbed too, so they are checked,
but they are not written out. Strings that are not text are left out: the program that
wrote the file (as for Word), font and appearance settings, dates, sensitivity labels.

What cannot be read is listed in ``unchecked``: a page that shows something but has no
readable text (a scan, text drawn as shapes, a font with no character map), and an
attached file that is not text. Pictures on a page that has text are not read.
"""

from __future__ import annotations

import html
import io
import re
from collections.abc import Iterator
from functools import cached_property

from ..content_types import PDF as PDF_TYPE
from .base import Handler, MissingExtra, Scrubber, Tokenizer, Unreadable

# pdfminer writes a glyph it cannot map to a character as (cid:N)
_CID = re.compile(r"\(cid:\d+\)")
_WORD = re.compile(r"\w")
# A string holding binary data (an id, a key, a signature) rather than text
_BINARY = re.compile(r"[\x00-\x08\x0b\x0e-\x1f]")
_PDF_DATE = re.compile(r"D:\d{4}")
#: dictionary keys whose strings are not text: the program that wrote the file (kept,
#: as Word's Application), dates, font and appearance settings
_NOT_TEXT = frozenset({"Producer", "Creator", "CreationDate", "ModDate", "M",
                       "Registry", "Ordering", "FontFamily", "DA", "DS"})
_SENSITIVITY_LABEL = "MSIP_Label_"  # Microsoft's sensitivity labels: ids and settings
#: XMP namespaces that describe the file, not its content: the program, dates and ids
#: (xmp, xmpMM), edit history, fonts, colour swatches, page sizes, thumbnails. Matched by
#: URI: older programs write them with other prefixes (xap, xapMM). Not xmpRights.
_XMP_TECHNICAL = frozenset({
    "adobe:ns:meta/", "http://www.w3.org/1999/02/22-rdf-syntax-ns#",
    "http://ns.adobe.com/xap/1.0/", "http://ns.adobe.com/xap/1.0/mm/", "xml", "xmlns",
})
_XMP_TECHNICAL_PREFIXES = (
    "http://ns.adobe.com/xap/1.0/sType/", "http://ns.adobe.com/xap/1.0/g/",
    "http://ns.adobe.com/xap/1.0/t/", "http://ns.adobe.com/illustrator/",
    "http://ns.adobe.com/camera-raw-settings/",
)
# In XML: a tag (its name, then its attributes) and the text after it
_TAG = re.compile(r"<([^<>]*)>([^<]*)")
_MARKUP = re.compile(r"<[^<>]*>")
_ATTRIBUTE = re.compile(r"""([\w.:-]+)\s*=\s*(["'])(.*?)\2""", re.S)
_NAMESPACE = re.compile(r"""xmlns:([\w.-]+)\s*=\s*(["'])(.*?)\2""")
_BOMS = ((b"\xfe\xff", "utf-16-be"), (b"\xff\xfe", "utf-16-le"), (b"\xef\xbb\xbf", "utf-8"))
_TEXT_FILES = ("text/", "application/xml", "application/json")


class PdfHandler(Handler):
    reads_binary = True
    binary_output = False
    out_suffix = ".txt"
    many_texts = True

    def scrub(self, scrub: Scrubber, tokenize: Tokenizer | None = None) -> str:
        pages, hidden, unchecked = self._content
        self.unchecked = list(unchecked)
        out = scrub(pages)
        for text in hidden:
            scrub(text)
        return out

    @cached_property
    def _content(self) -> tuple[str, list[str], list[tuple[str, str]]]:
        """(page text, the other texts, unreadable parts), read once per file."""
        try:
            from pdfminer.pdfdocument import PDFDocument
            from pdfminer.pdfparser import PDFParser
        except ImportError as exc:  # pragma: no cover - depends on install
            raise MissingExtra("pdf", "pdfminer.six") from exc

        assert isinstance(self.raw, (bytes, bytearray))
        try:
            doc = PDFDocument(PDFParser(io.BytesIO(bytes(self.raw))))
            pages, unreadable = _pages(doc)
            strings, files = _strings(doc)
        except Exception:  # noqa: BLE001 - any parser error: not a readable PDF
            raise Unreadable("it is not a valid PDF") from None
        hidden = list(dict.fromkeys(text for key, text in strings if _is_text(key, text)))
        return pages, hidden, unreadable + files


def _pages(doc) -> tuple[str, list[tuple[str, str]]]:
    """The text of every page, as pdfminer's extract_text writes it, and the pages that
    show something but have no readable text."""
    from pdfminer.converter import TextConverter
    from pdfminer.layout import LAParams
    from pdfminer.pdfinterp import PDFPageInterpreter, PDFResourceManager
    from pdfminer.pdfpage import PDFPage

    class Pages(TextConverter):
        """Collects each page's text, and whether the page draws a picture or a shape."""

        def __init__(self, rsrcmgr) -> None:
            self.out = io.StringIO()
            super().__init__(rsrcmgr, self.out, laparams=LAParams())
            self.pages: list[tuple[str, bool]] = []
            self.drawn = False

        def render_image(self, name, stream) -> None:
            self.drawn = True

        def paint_path(self, gstate, stroke, fill, evenodd, path) -> None:
            self.drawn = True

        def receive_layout(self, ltpage) -> None:
            super().receive_layout(ltpage)
            self.pages.append((self.out.getvalue(), self.drawn))
            self.out.seek(0)
            self.out.truncate()
            self.drawn = False

    rsrcmgr = PDFResourceManager()
    device = Pages(rsrcmgr)
    interpreter = PDFPageInterpreter(rsrcmgr, device)
    for page in PDFPage.create_pages(doc):
        interpreter.process_page(page)
    texts, unreadable = [], []
    for number, (text, drawn) in enumerate(device.pages, 1):
        if _WORD.search(_CID.sub("", text)):
            texts.append(text)
        else:
            texts.append("\f")
            if drawn or text.strip():
                unreadable.append((f"page {number}", PDF_TYPE))
    return "".join(texts), unreadable


def _strings(doc) -> tuple[list[tuple[str, str]], list[tuple[str, str]]]:
    """(key, string) for every string stored outside the pages, and the attached files
    that cannot be read.

    Walks every object of the file, so a property, a form value or a comment is found
    wherever the producer put it. An array's strings take the key of the array.
    """
    from pdfminer.pdftypes import PDFObjectNotFound, PDFObjRef, PDFStream
    from pdfminer.psparser import PSLiteral

    def name(value) -> str:
        if not isinstance(value, PSLiteral):
            return ""
        # pdfminer keeps a name that is not UTF-8 as bytes
        return value.name if isinstance(value.name, str) else value.name.decode("latin-1")

    stack: list[tuple[str, object]] = [("Info", info) for info in doc.info]
    seen: set[int] = set()
    for xref in doc.xrefs:
        for objid in xref.get_objids():
            if objid in seen:
                continue
            seen.add(objid)
            try:
                stack.append(("", doc.getobj(objid)))
            except PDFObjectNotFound:
                continue  # a broken entry: no reader can show it either

    strings: list[tuple[str, str]] = []
    attached: set[int] = set()  # the streams of attached files (/Type is optional on them)
    while stack:
        key, obj = stack.pop()
        if isinstance(obj, bytes):
            text = _text(obj)
            if key == "RC":  # a comment as rich text: its words, not its markup
                text = html.unescape(" ".join(_MARKUP.sub(" ", text).split()))
            strings.append((key, text))
        elif isinstance(obj, list):
            stack.extend((key, item) for item in obj)
        elif isinstance(obj, dict):
            stack.extend(obj.items())
            files = obj.get("EF")
            if isinstance(files, dict):
                attached.update(r.objid for r in files.values() if isinstance(r, PDFObjRef))
        elif isinstance(obj, PDFStream):
            stack.extend(obj.attrs.items())
            kind = name(obj.attrs.get("Type"))
            if kind == "Metadata":
                xmp = obj.get_data().decode("utf-8", "replace")
                strings.extend(("XMP", value) for value in _xmp(xmp))
            elif kind == "EmbeddedFile" and obj.objid is not None:
                attached.add(obj.objid)

    unchecked: list[tuple[str, str]] = []
    for number, objid in enumerate(sorted(attached), 1):
        try:
            stream = doc.getobj(objid)
        except PDFObjectNotFound:
            continue
        if not isinstance(stream, PDFStream):
            continue
        kind = name(stream.attrs.get("Subtype")) or "application/octet-stream"
        if kind.startswith(_TEXT_FILES):
            try:
                strings.append(("", stream.get_data().decode("utf-8-sig")))
                continue
            except UnicodeDecodeError:
                pass
        unchecked.append((f"attached file {number}", kind))
    return strings, unchecked


def _xmp(xml: str) -> Iterator[str]:
    """The values of an XMP packet's properties, but those of technical namespaces.

    A property's value is the text of its element, or an attribute (`dc:format="..."`);
    a value inside an rdf:Seq, rdf:Bag or rdf:Alt belongs to the property around it.
    """
    namespaces = {prefix: uri for prefix, _q, uri in _NAMESPACE.findall(xml)}

    def kept(name: str) -> bool:
        prefix, _, local = name.rpartition(":")
        uri = namespaces.get(prefix, prefix)
        return not (uri in _XMP_TECHNICAL or uri.startswith(_XMP_TECHNICAL_PREFIXES)
                    or local in _NOT_TEXT)

    open_elements: list[str] = []
    for tag, text in _TAG.findall(xml):
        if tag.startswith(("?", "!")):  # <?xpacket ...?>, a comment
            continue
        name, *attributes = tag.split(maxsplit=1) or [""]
        if name.startswith("/"):
            if open_elements:
                open_elements.pop()
        else:
            yield from (html.unescape(value) for attr, _q, value in
                        _ATTRIBUTE.findall(" ".join(attributes)) if kept(attr))
            if not tag.endswith("/"):
                open_elements.append(name)
        prop = next((n for n in reversed(open_elements) if not n.startswith("rdf:")), "")
        if kept(prop):
            yield html.unescape(text)


def _is_text(key: str, text: str) -> bool:
    return bool(text.strip()) and key not in _NOT_TEXT and not (
        key.startswith(_SENSITIVITY_LABEL) or _BINARY.search(text) or _PDF_DATE.match(text))


def _text(raw: bytes) -> str:
    """A PDF string as text: UTF-16 or UTF-8 with a byte order mark, else PDFDocEncoding."""
    from pdfminer.utils import decode_text

    for bom, codec in _BOMS:
        if raw.startswith(bom):
            return raw[len(bom):].decode(codec, "replace")
    return decode_text(raw)
