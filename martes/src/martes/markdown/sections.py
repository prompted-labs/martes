"""The closed ``section`` vocabulary and the deterministic heading map (design §B.4).

The sidecar's ``section`` is a metadata sink, so it may not carry a heading string: it is one of
eleven words or ``None`` (round 3 §B.4). This module is the one place that decides which word a
line earns, and it is deliberately mechanical:

* the line is casefolded and stripped of leading numbering (``2.``, ``2.1``, ``IV.``) and a
  trailing colon — no stemming, no scoring, no model;
* a keyword match yields that keyword's section, and a line that is *heading-shaped* but matches no
  keyword yields ``"other"``;
* a line that is not heading-shaped yields ``None``, and the reader keeps the preceding section.

Heading-shaped means short and punctuation-light: at most twelve words, at most eighty
characters, and no terminal sentence punctuation. That is what keeps a wrapped body sentence such
as "results were reproducible." from being read as a heading.

:func:`section_offsets` turns the map into ``martes.parse/1``'s ``sections`` list — a byte offset
at each section start, in body order, with a run of equal sections collapsed to one. That list is
what the span's own ``section`` field is derived from, by sentence hash, so both views of a
sentence's section share one decision.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Final, Literal

from martes.contracts.parse import PageOffset, ParseSpan, SectionOffset
from martes.markdown.canonical import BodyLine, read_body
from martes.parse.worker import sentence_hash

__all__ = [
    "SECTION_VOCABULARY",
    "SectionName",
    "classify_heading",
    "section_offsets",
    "section_positions",
    "spans_with_sections",
]

SectionName = Literal[
    "abstract",
    "introduction",
    "methods",
    "results",
    "discussion",
    "conclusion",
    "references",
    "appendix",
    "acknowledgements",
    "supplementary",
    "other",
]

SECTION_VOCABULARY: Final[tuple[SectionName, ...]] = (
    "abstract",
    "introduction",
    "methods",
    "results",
    "discussion",
    "conclusion",
    "references",
    "appendix",
    "acknowledgements",
    "supplementary",
    "other",
)

# Ordered so the longest spelling of a family wins (``materials and methods`` before ``methods``).
_KEYWORDS: Final[tuple[tuple[str, SectionName], ...]] = (
    ("abstract", "abstract"),
    ("introduction", "introduction"),
    ("materials and methods", "methods"),
    ("material and methods", "methods"),
    ("experimental", "methods"),
    ("experimental section", "methods"),
    ("methods", "methods"),
    ("methodology", "methods"),
    ("results and discussion", "results"),
    ("results", "results"),
    ("discussion", "discussion"),
    ("conclusions", "conclusion"),
    ("conclusion", "conclusion"),
    ("references", "references"),
    ("bibliography", "references"),
    ("appendices", "appendix"),
    ("appendix", "appendix"),
    ("acknowledgements", "acknowledgements"),
    ("acknowledgments", "acknowledgements"),
    ("acknowledgement", "acknowledgements"),
    ("acknowledgment", "acknowledgements"),
    ("supplementary material", "supplementary"),
    ("supplementary information", "supplementary"),
    ("supplementary", "supplementary"),
    ("supporting information", "supplementary"),
)

_NUMBERING: Final = re.compile(r"^(?:[0-9]+(?:\.[0-9]+)*\.?|[ivxc]+\.)\s+", re.IGNORECASE)
_TERMINAL: Final = frozenset(".!?;")
_MAX_HEADING_CHARS: Final = 80
_MAX_HEADING_WORDS: Final = 12


def _clean(line: str) -> str:
    """Casefold, drop leading numbering, drop a trailing colon and collapse whitespace."""
    text = " ".join(line.casefold().split())
    text = _NUMBERING.sub("", text)
    return text.rstrip(":").strip()


def classify_heading(line: str) -> SectionName | None:
    """The section a line heads, ``"other"`` for an unmatched heading, ``None`` for body text."""
    text = _clean(line)
    if not text or not _is_heading_shaped(text):
        return None
    for keyword, section in _KEYWORDS:
        if text == keyword or text.startswith(keyword + " "):
            return section
    return "other"


def _is_heading_shaped(text: str) -> bool:
    """Short, punctuation-light and unterminated: a heading's shape, not a sentence's."""
    if len(text) > _MAX_HEADING_CHARS:
        return False
    if text[-1] in _TERMINAL:
        return False
    words = text.split()
    if not words or len(words) > _MAX_HEADING_WORDS:
        return False
    # A heading has no sentence-internal full stop ("e.g." is two characters, not a sentence end).
    return ". " not in text


@dataclass(frozen=True)
class SectionPosition:
    """One section start in the body: name, byte offset and the page it sits on."""

    section: SectionName
    byte_offset: int
    page: int


def section_positions(lines: Sequence[BodyLine]) -> list[SectionPosition]:
    """Every section start in body order, a run of equal sections collapsed to its first line.

    The first line of the body that heads a section opens it; a later line that heads the *same*
    section again does not re-open it, because a repeated run carries no new offset. A body whose
    first section is not one of the eleven words yields no offsets, which is the design's
    ``null``-section case, not an error.
    """
    positions: list[SectionPosition] = []
    current: SectionName | None = None
    for line in lines:
        section = classify_heading(line.text)
        if section is None or section == current:
            continue
        positions.append(
            SectionPosition(section=section, byte_offset=line.byte_offset, page=line.page)
        )
        current = section
    return positions


def section_offsets(body: bytes) -> list[SectionOffset]:
    """The sidecar's ``sections`` list for ``body`` — name and byte offset, in body order."""
    _, lines = read_body(body)
    return [
        SectionOffset(section=position.section, byte_offset=position.byte_offset)
        for position in section_positions(lines)
    ]


def spans_with_sections(spans: Sequence[ParseSpan], body: bytes) -> list[ParseSpan]:
    """The spans with their ``section`` set from the body's section map, by sentence hash.

    A span whose sentence opens a section inherits that section; a span before the first heading
    keeps ``None`` (the design's "section (or null)"). The hash — not the line index — is the key,
    so the mapping survives the parser's one-span-per-line layout and a repeated sentence.
    """
    _, lines = read_body(body)
    by_hash: dict[str, SectionName] = {}
    current: SectionName | None = None
    for line in lines:
        section = classify_heading(line.text)
        if section is not None:
            current = section
        if current is not None:
            by_hash[sentence_hash(line.text)] = current
    return [
        span
        if span.section is not None
        else span.model_copy(update={"section": by_hash.get(span.sentence_hash)})
        for span in spans
    ]


def page_offsets(body: bytes) -> list[PageOffset]:
    """The body's page offsets (the marker start of every page)."""
    markers, _ = read_body(body)
    return [PageOffset(page=marker.page, byte_offset=marker.byte_offset) for marker in markers]
