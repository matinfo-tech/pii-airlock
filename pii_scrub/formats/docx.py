"""Word .docx — scrub every text-bearing part, keep document structure.

Reads with python-docx (a core dependency).

Every XML part is visited with one rule set: the body, headers and footers,
notes, comments, charts, custom XML, people and the document properties.

- Paragraph text is scrubbed per paragraph, so an entity split across runs is
  still found; a changed paragraph is collapsed into its first text node
  (formatting within it is not kept).
- Every other text node is scrubbed: field codes, tracked deletions, chart
  values, custom properties.
- Attributes that name a person (``author``, ``initials``, ``userId``, in any
  namespace) and the author, manager and company properties are replaced
  outright: they identify a person but are too short for reliable detection.
- Free-text attributes are scrubbed: alt text, tooltips, field instructions,
  document variables, content control names. Ids and style names are kept.
- External link targets (``mailto:`` ...) are scrubbed.
"""

from __future__ import annotations

import io

from .base import Handler, MissingExtra, Scrubber, Tokenizer

_W = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
_A = "http://schemas.openxmlformats.org/drawingml/2006/main"
#: paragraph tag -> the tag of its text runs; a paragraph is scrubbed as one string
_PARAGRAPHS = {f"{{{_W}}}p": f"{{{_W}}}t", f"{{{_A}}}p": f"{{{_A}}}t"}
_RUN_TEXT = {text: para for para, text in _PARAGRAPHS.items()}
_EXT = "{http://schemas.openxmlformats.org/officeDocument/2006/extended-properties}"
#: properties that name a person: emptied
_CLEAR_ELEMENTS = frozenset({
    "{http://purl.org/dc/elements/1.1/}creator",
    "{http://schemas.openxmlformats.org/package/2006/metadata/core-properties}lastModifiedBy",
    f"{_EXT}Manager",
    f"{_EXT}Company",
})
#: the name of the program that wrote the file ("Microsoft Office Word"): kept
_APPLICATION = f"{_EXT}Application"
#: attributes that name a person, by local name: replaced with a constant
_PERSON_ATTRS = {"author": "Author", "initials": "A", "userId": ""}
#: attributes that hold free text, by local name, on any element
_TEXT_ATTRS = frozenset({"descr", "title", "tooltip", "instr", "displayText"})
#: element local name -> its attribute that holds free text
_TEXT_VALUES = {
    "docVar": "val", "alias": "val", "tblCaption": "val", "tblDescription": "val",
    "listItem": "value", "docPr": "name", "cNvPr": "name",
}


class DocxHandler(Handler):
    reads_binary = True
    many_texts = True
    binary_output = True
    out_suffix = ".docx"

    def scrub(self, scrub: Scrubber, tokenize: Tokenizer | None = None) -> bytes:
        try:
            import docx  # type: ignore
            from docx.opc.part import XmlPart  # type: ignore
            from docx.oxml import parse_xml  # type: ignore
            from lxml import etree  # type: ignore
        except ImportError as exc:  # pragma: no cover - depends on install
            raise MissingExtra("docx", "python-docx") from exc

        assert isinstance(self.raw, (bytes, bytearray))
        doc = docx.Document(io.BytesIO(self.raw))

        for part in doc.part.package.iter_parts():
            if isinstance(part, XmlPart):
                _scrub_element(part.element, scrub)
            elif _is_xml(part):
                # Loaded as raw bytes (python-docx has no class for it): parse,
                # scrub and serialize back.
                root = parse_xml(part.blob)
                _scrub_element(root, scrub)
                part._blob = etree.tostring(
                    root, xml_declaration=True, encoding="UTF-8", standalone=True
                )
            for rel in part.rels.values():
                if rel.is_external and rel.target_ref:  # hyperlink targets
                    rel._target = scrub(rel.target_ref)

        out = io.BytesIO()
        doc.save(out)
        return out.getvalue()


def _is_xml(part) -> bool:
    content_type = getattr(part, "content_type", "") or ""
    return hasattr(part, "_blob") and (
        content_type.endswith("+xml") or content_type in ("application/xml", "text/xml")
    )


def _local(name: str) -> str:
    return name.rpartition("}")[2]


def _scrub_element(root, scrub: Scrubber) -> None:
    from lxml import etree  # type: ignore

    # The raw text node: python-docx redefines .text on runs and paragraphs,
    # and setting it there rebuilds the element under the walk.
    raw = etree._Element.text
    for node in root.iter():
        if node.tail and node.tail.strip():
            node.tail = scrub(node.tail)
        if not isinstance(node.tag, str):  # a comment or processing instruction
            if node.text and node.text.strip():
                node.text = scrub(node.text)
            continue
        _scrub_attributes(node, scrub)
        text = raw.__get__(node)
        if node.tag in _PARAGRAPHS:
            # Only this paragraph's own runs; a nested paragraph (text box) is
            # visited on its own.
            text_tag = _PARAGRAPHS[node.tag]
            runs = [t for t in node.iter(text_tag) if _owner(t, node.tag) is node]
            _scrub_nodes(runs, scrub, raw)
        elif node.tag in _RUN_TEXT and _owner(node, _RUN_TEXT[node.tag]) is not None:
            continue  # scrubbed with its paragraph
        elif node.tag in _CLEAR_ELEMENTS:
            if text:
                raw.__set__(node, "")
        elif text and text.strip() and node.tag != _APPLICATION:
            raw.__set__(node, scrub(text))


def _scrub_attributes(node, scrub: Scrubber) -> None:
    text_value = _TEXT_VALUES.get(_local(node.tag))
    for key, value in node.attrib.items():
        name = _local(key)
        if name in _PERSON_ATTRS:
            node.set(key, _PERSON_ATTRS[name])
        elif (name in _TEXT_ATTRS or name == text_value) and value.strip():
            node.set(key, scrub(value))


def _owner(node, paragraph_tag: str):
    return next(node.iterancestors(paragraph_tag), None)


def _scrub_nodes(nodes, scrub: Scrubber, raw) -> None:
    original = "".join(raw.__get__(t) or "" for t in nodes)
    if not original.strip():
        return
    cleaned = scrub(original)
    if cleaned == original:
        return
    raw.__set__(nodes[0], cleaned)
    nodes[0].set("{http://www.w3.org/XML/1998/namespace}space", "preserve")
    for t in nodes[1:]:
        raw.__set__(t, "")
