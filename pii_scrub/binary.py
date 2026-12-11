"""What the gateway does with images, audio and files inside a request.

Text can be rewritten; a PDF or a picture cannot, safely. So binary parts are
never altered: under ``binary_parts: scan`` (the default) documents whose text can
be extracted (PDF, Word) are scanned, and the request is refused if they hold
personal data, or a part that cannot be read (a PDF page that is a picture, a file
attached to a PDF, a spreadsheet inside a Word file); images, audio and video are
forwarded with a warning (they cannot be read without OCR or speech recognition); any
other file is refused, since what it holds is unknown. ``block`` refuses every binary
part, ``allow`` forwards them all.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import logging
from collections import Counter, OrderedDict
from collections.abc import Callable, Iterable

from .formats.docx import DOCX_TYPE as _DOCX
from .formats.pdf import PDF_TYPE as _PDF

log = logging.getLogger("pii_airlock.binary")

MEDIA = ("image/", "audio/", "video/")
#: documents whose text can be read: content type -> name in messages
DOCUMENTS = {_PDF: "PDF", _DOCX: "Word"}
_MAGIC = (
    (b"%PDF", _PDF),
    (b"\x89PNG", "image/png"), (b"\xff\xd8\xff", "image/jpeg"), (b"GIF8", "image/gif"),
    (b"RIFF", "audio/wav"), (b"ID3", "audio/mpeg"), (b"OggS", "audio/ogg"),
    (b"fLaC", "audio/flac"),
)

#: texts -> entity type counts (the engine with the project's policy)
Detect = Callable[[list[str]], Counter]
#: (entity counts, the (name, content type) of each part it could not read)
Verdict = tuple[Counter, tuple[tuple[str, str], ...]]

# Agents resend the whole conversation on every turn, attachments included: remember
# each document's verdict (entity counts only, never its text) by content digest.
_VERDICTS: OrderedDict[tuple[bytes, int], Verdict] = OrderedDict()
_MAX_VERDICTS = 64


def _verdict(raw: bytes, mime: str, detect: Detect) -> Verdict:
    key = (hashlib.blake2b(raw, digest_size=16).digest(), id(detect))
    if key in _VERDICTS:
        _VERDICTS.move_to_end(key)
        return _VERDICTS[key]
    texts, unchecked = document_texts(raw, mime)
    found = (detect(texts), tuple(unchecked))
    _VERDICTS[key] = found
    while len(_VERDICTS) > _MAX_VERDICTS:
        _VERDICTS.popitem(last=False)
    return found


def sniff(raw: bytes) -> str | None:
    """The MIME type a file's first bytes give away, if any."""
    for magic, mime in _MAGIC:
        if raw.startswith(magic):
            if mime == "audio/wav" and raw[8:12] == b"WEBP":
                return "image/webp"
            return mime
    if raw.startswith(b"PK\x03\x04") and b"word/" in raw[:4096]:
        return _DOCX
    if raw[4:12] in (b"ftypmp42", b"ftypisom", b"ftypM4A "):
        return "video/mp4"
    return None


def _decode(data: str) -> bytes | None:
    try:
        return base64.b64decode(data + "=" * (-len(data) % 4), validate=False)
    except (binascii.Error, ValueError):
        return None


def document_texts(raw: bytes, mime: str) -> tuple[list[str], list[tuple[str, str]]]:
    """Every text of a PDF or Word document, and the (name, content type) of each part
    that cannot be read: pictures, files inside it, pages with no readable text."""
    from .engine import collect_texts
    from .formats.docx import DocxHandler
    from .formats.pdf import PdfHandler

    handler = PdfHandler(raw) if mime == _PDF else DocxHandler(raw)
    texts = collect_texts(lambda grab: handler.scrub(grab, lambda _e, v: v))
    return texts, handler.unchecked


def unreadable(unchecked: Iterable[tuple[str, str]]) -> list[str]:
    """The names of the parts that are not pictures or sound, which `scan` lets through."""
    return [name.lstrip("/") for name, kind in unchecked if not kind.startswith(MEDIA)]


def listing(names: list[str], most: int = 5) -> str:
    """`names` for a message: the first few, then how many more."""
    shown = ", ".join(names[:most])
    return f"{shown} and {len(names) - most} more" if len(names) > most else shown


def check(parts: list[tuple[str | None, str]], mode: str, detect: Detect) -> str | None:
    """A refusal message for the request's binary parts, or None to forward it.

    Never includes the data or any value found in it: only types and counts.
    """
    if mode == "allow" or not parts:
        return None
    if mode == "block":
        return (f"pii-airlock: request not sent — it carries {len(parts)} image, audio or "
                "file part(s) and `binary_parts: block` is set. Remove them, or set "
                "`binary_parts: scan`.")
    found: Counter = Counter()
    media = 0
    for declared, data in parts:
        raw = _decode(data) or b""
        mime = (declared or "").lower() or sniff(raw) or "application/octet-stream"
        if mime.startswith(MEDIA):
            media += 1
            continue
        if mime not in DOCUMENTS:
            return (f"pii-airlock: request not sent — it carries a `{mime}` file that "
                    "cannot be checked for personal data. Send its text instead, or set "
                    "`binary_parts: allow`.")
        try:
            counts, unchecked = _verdict(raw, mime, detect)
        except RuntimeError as exc:  # MissingExtra, or a model that will not load
            return (f"pii-airlock: request not sent — a {DOCUMENTS[mime]} document could "
                    f"not be checked: {exc}")
        except Exception as exc:  # a broken file: never forward what was not read
            return (f"pii-airlock: request not sent — a {DOCUMENTS[mime]} document could "
                    f"not be read ({type(exc).__name__}).")
        hidden = unreadable(unchecked)
        if hidden:
            return (f"pii-airlock: request not sent — a {DOCUMENTS[mime]} document holds "
                    f"parts that cannot be checked for personal data: {listing(hidden)}. "
                    "Send its text instead (a scanned page needs OCR first), or set "
                    "`binary_parts: allow`.")
        found += counts
        media += len(unchecked) - len(hidden)
    if found:
        kinds = ", ".join(f"{t}×{n}" for t, n in sorted(found.items()))
        return (f"pii-airlock: request not sent — an attached document contains personal "
                f"data ({kinds}). Documents cannot be rewritten safely: remove it, or "
                "scrub its text with `pii-airlock scrub` and send that instead.")
    if media:
        log.warning("pii-airlock: forwarded %d image/audio part(s) unchecked "
                    "(binary_parts: scan cannot read pictures or sound)", media)
    return None
