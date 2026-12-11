"""The PDF container signature, shared by every lane that stores bytes as ``kind="pdf"``.

Magic bytes only. A PDF file begins ``%PDF-`` (ISO 32000-1 §7.5.2), so ``is_pdf_bytes`` answers
"is this a PDF container" and never "is this paper parseable" -- the parser answers the second
question (``pdf_unreadable``). The local admission lane and the DOI acquisition lane both call
it, so a future tightening changes both at once.
"""

from __future__ import annotations

from typing import Final

__all__ = ["PDF_SIGNATURE", "is_pdf_bytes"]

# The four-byte PDF header (design C-09 / card C3).
PDF_SIGNATURE: Final = b"%PDF-"


def is_pdf_bytes(blob: bytes) -> bool:
    """True when ``blob`` begins with the PDF signature; the rest of the bytes are not read."""
    return blob.startswith(PDF_SIGNATURE)
