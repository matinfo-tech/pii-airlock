"""Small PDFs written by hand for the tests: no PDF library needed, fake data only."""

from __future__ import annotations

import zlib

PICTURE = b"q 100 0 0 100 0 0 cm /Im1 Do Q"
SHAPES = b"10 10 m 300 90 l S"
# Glyphs of a font with no character map: pdfminer reads them as (cid:N)
UNMAPPED = b"BT /F2 12 Tf 10 50 Td <00010002> Tj ET"

_IMAGE = (b"<</Type/XObject/Subtype/Image/Width 1/Height 1/ColorSpace/DeviceGray"
          b"/BitsPerComponent 8/Length 1>>stream\n\x80\nendstream")
_F1 = b"/F1<</Type/Font/Subtype/Type1/BaseFont/Helvetica>>"
_F2 = (b"/F2<</Type/Font/Subtype/Type0/BaseFont/X/Encoding/Identity-H"
       b"/DescendantFonts[<</Type/Font/Subtype/CIDFontType2/BaseFont/X"
       b"/CIDSystemInfo<</Registry(Adobe)/Ordering(Identity)/Supplement 0>>>>]>>")


def text(value: str) -> bytes:
    """A page content stream that writes `value`."""
    return f"BT /F1 12 Tf 10 50 Td ({value}) Tj ET".encode("latin-1")


def utf16(value: str) -> bytes:
    """A PDF string in UTF-16 written in hex, as Word writes properties: unreadable as
    plain bytes."""
    return b"<FEFF%s>" % value.encode("utf-16-be").hex().upper().encode()


def stream(data: bytes, attrs: bytes = b"") -> bytes:
    return b"<<%s/Length %d>>stream\n%s\nendstream" % (attrs, len(data), data)


def pdf(*pages: bytes, catalog: bytes = b"", page: bytes = b"",
        objects: tuple[bytes, ...] = (), info: int | None = None,
        compress: bool = False) -> bytes:
    """A PDF whose pages draw `pages` (content streams), compressed as most are if
    `compress`.

    `objects` are numbered from 4, so `catalog` (added to the catalog), `page` (added to
    every page) and `info` (the number of the document properties object) can refer to
    them.
    """
    first_page = 4 + len(objects)
    kids = b" ".join(b"%d 0 R" % (first_page + 2 * i) for i in range(len(pages)))
    fonts = b"/Font<<%s%s>>" % (_F1, _F2 if any(b"/F2" in p for p in pages) else b"")
    objs = [b"<</Type/Catalog/Pages 2 0 R%s>>" % catalog,
            b"<</Type/Pages/Kids[%s]/Count %d>>" % (kids, len(pages)),
            _IMAGE, *objects]
    for i, content in enumerate(pages):
        objs.append(b"<</Type/Page/Parent 2 0 R/MediaBox[0 0 400 100]/Contents %d 0 R"
                    b"/Resources<<%s/XObject<</Im1 3 0 R>>>>%s>>"
                    % (first_page + 2 * i + 1, fonts, page))
        objs.append(stream(zlib.compress(content), b"/Filter/FlateDecode") if compress
                    else stream(content))
    out, offsets = b"%PDF-1.4\n", []
    for n, obj in enumerate(objs, 1):
        offsets.append(len(out))
        out += b"%d 0 obj\n%s\nendobj\n" % (n, obj)
    xref = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objs) + 1)
    out += b"".join(b"%010d 00000 n \n" % o for o in offsets)
    trailer = b"/Size %d/Root 1 0 R" % (len(objs) + 1)
    if info is not None:
        trailer += b"/Info %d 0 R" % info
    return out + b"trailer<<%s>>\nstartxref\n%d\n%%%%EOF\n" % (trailer, xref)
