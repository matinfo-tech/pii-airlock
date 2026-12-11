"""Content types of the documents whose text can be read.

Its own module, without the handlers: the gateway and the hooks name these types on
every request, and only a document actually read needs the code that reads it.
"""

from __future__ import annotations

PDF = "application/pdf"
DOCX = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
