"""The canonical markdown body: sentences one per line, page markers, NFC (design §B.1).

The parser writes ``markdown.md`` into ``spool/out`` and the engine copies it into CAS as the
``markdown`` object; this module is the engine-side half of the one body contract
(``martes.markdown/1``). It has three jobs, and each is falsifiable:

* **Re-assemble the body.** :func:`assemble_body` writes one ``<!-- page: N -->`` marker per page —
  even a page that yields no sentence — then that page's sentences, one per line, NFC-normalised.
  It is the same layout :func:`martes.parse.worker.assemble_markdown` writes, so the engine can add
  a transcribed page's sentences and still hold the one byte layout. A test asserts the two
  implementations agree byte for byte, which is what makes "re-parsing yields byte-identical
  markdown" checkable rather than asserted.
* **Read the body back.** :func:`read_body` returns every page marker and every sentence line with
  its byte offset, so section offsets and caption anchors are positions in one body, not in a
  second copy of it.
* **Verify the body against its sidecar.** The sidecar carries no text (design §B.10.1): it
  carries ``markdown_sha256``, ``page_offsets``, ``sentence_count`` and one hash per span. So the
  body is checked against those four facts — the hash, the marker positions, the sentence count and
  the set of sentence hashes. A body that lost, gained or reordered a sentence fails even when the
  parser's own hash is stale.

No paper text is logged or stored here; the body is a CAS content sink and this module only reads
and writes its bytes.
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Final

from martes.contracts.parse import PageOffset, Parse
from martes.parse.worker import normalise, sentence_hash

__all__ = [
    "BodyLine",
    "BodyMarker",
    "CanonicalMismatch",
    "PAGE_MARKER_PREFIX",
    "PAGE_MARKER_SUFFIX",
    "assemble_body",
    "body_sha256",
    "page_marker",
    "read_body",
    "sentences_by_page",
    "verify_body",
]

PAGE_MARKER_PREFIX: Final = "<!-- page: "
PAGE_MARKER_SUFFIX: Final = " -->"


class CanonicalMismatch(Exception):  # noqa: N818 -- a contract's "invalid" signal, not an Error
    """The body does not satisfy ``martes.markdown/1`` against its sidecar. Code only."""

    def __init__(self, reason_code: str) -> None:
        super().__init__(reason_code)
        self.reason_code = reason_code


@dataclass(frozen=True)
class BodyMarker:
    """One ``<!-- page: N -->`` line: its page and the byte offset it starts at."""

    page: int
    byte_offset: int


@dataclass(frozen=True)
class BodyLine:
    """One sentence line: the page marker governing it, its text and its byte offset."""

    page: int
    text: str
    byte_offset: int


def page_marker(page: int) -> bytes:
    """The one marker spelling; ``N`` is the 1-based page number."""
    return f"{PAGE_MARKER_PREFIX}{page}{PAGE_MARKER_SUFFIX}\n".encode()


def assemble_body(
    page_count: int, lines_by_page: Mapping[int, Sequence[str]]
) -> tuple[bytes, list[PageOffset]]:
    """The canonical body and its page offsets: a marker per page, then its sentences.

    A page with no sentence still gets its marker, so ``page_offsets`` covers ``1..page_count``
    exactly as ``martes.parse/1`` requires. Every sentence is NFC-normalised first, so the same
    input text always produces the same bytes.
    """
    if page_count < 1:
        raise ValueError("a body has at least one page")
    unknown = sorted(set(lines_by_page) - set(range(1, page_count + 1)))
    if unknown:
        raise ValueError("a body line names a page the document does not have")
    buffer = bytearray()
    offsets: list[PageOffset] = []
    for number in range(1, page_count + 1):
        offsets.append(PageOffset(page=number, byte_offset=len(buffer)))
        buffer += page_marker(number)
        for sentence in lines_by_page.get(number, ()):
            text = normalise(sentence)
            if not text:
                continue
            buffer += (text + "\n").encode("utf-8")
    return bytes(buffer), offsets


def body_sha256(body: bytes) -> str:
    """The ``markdown_sha256`` of the body bytes (the one hash every reader compares)."""
    return hashlib.sha256(body).hexdigest()


def read_body(body: bytes) -> tuple[list[BodyMarker], list[BodyLine]]:
    """Every marker and every sentence line of ``body``, each with its byte offset.

    A line is a marker when it is exactly one marker spelling; anything else that is not empty is
    a sentence line. The parser writes no blank lines, but a blank line is ignored rather than
    read as an empty sentence, so a body cannot smuggle a sentence past the count check.
    """
    markers: list[BodyMarker] = []
    lines: list[BodyLine] = []
    offset = 0
    current: int | None = None
    for chunk in body.split(b"\n"):
        start = offset
        offset += len(chunk) + 1
        if not chunk:
            continue
        text = chunk.decode("utf-8")
        marker = _marker_page(text)
        if marker is not None:
            markers.append(BodyMarker(page=marker, byte_offset=start))
            current = marker
            continue
        if current is None:
            raise CanonicalMismatch("markdown_line_before_page")
        lines.append(BodyLine(page=current, text=text, byte_offset=start))
    if not markers:
        raise CanonicalMismatch("markdown_marker_absent")
    return markers, lines


def _marker_page(text: str) -> int | None:
    """The page a marker line names, or ``None`` when the line is not a marker."""
    if not (text.startswith(PAGE_MARKER_PREFIX) and text.endswith(PAGE_MARKER_SUFFIX)):
        return None
    digits = text[len(PAGE_MARKER_PREFIX) : -len(PAGE_MARKER_SUFFIX)]
    if not digits.isdigit():
        raise CanonicalMismatch("markdown_marker_malformed")
    number = int(digits)
    if number < 1:
        raise CanonicalMismatch("markdown_marker_malformed")
    return number


def sentences_by_page(lines: Sequence[BodyLine]) -> dict[int, list[str]]:
    """The body's sentences grouped by the page marker governing each of them."""
    grouped: dict[int, list[str]] = {}
    for line in lines:
        grouped.setdefault(line.page, []).append(line.text)
    return grouped


def verify_body(body: bytes, side: Parse) -> None:
    """Check ``body`` against the sidecar's four facts, or raise :class:`CanonicalMismatch`.

    The sidecar carries no text, so this is the strongest check the engine can make without
    re-parsing the PDF: the bytes hash to ``markdown_sha256``, one marker per page sits exactly at
    each recorded ``page_offset``, the sentence count matches, and every sentence line's hash is
    one the sidecar records for a span. A sentence that is not in the sidecar, or a sidecar span
    with no body line, fails.
    """
    if body_sha256(body) != side.markdown_sha256:
        raise CanonicalMismatch("markdown_sha256_mismatch")
    markers, lines = read_body(body)
    if [marker.page for marker in markers] != list(range(1, side.page_count + 1)):
        raise CanonicalMismatch("markdown_page_markers")
    offsets = {offset.page: offset.byte_offset for offset in side.page_offsets}
    for marker in markers:
        if offsets.get(marker.page) != marker.byte_offset:
            raise CanonicalMismatch("markdown_page_offset")
    if len(lines) != side.sentence_count:
        raise CanonicalMismatch("markdown_sentence_count")
    recorded = {span.sentence_hash for span in side.spans}
    for line in lines:
        if sentence_hash(line.text) not in recorded:
            raise CanonicalMismatch("markdown_sentence_unrecorded")
