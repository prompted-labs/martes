"""The canonical body and its sidecar → the ``martes.prompt_input.extraction/1`` document.

The extraction prompt's input is one JSON document: the profile, the property units, the
publication id, and ``passages`` — sentences grouped by the page, section and origin they come
from. Every sentence is a line of the canonical body, and every line has exactly one
``martes.parse/1`` span; this module pairs them by position within a page and refuses a body that
has drifted from its sidecar, so a passage never names a sentence the sidecar cannot resolve.

Version ``/1`` adds each sentence's **stage-global short id** (``s1..sN``, body order): the model
cites that id in its reply and code maps it back to the sentence and its 64-hex hash, so a model
never copies an opaque hash (the ``martes.claim_selection/2`` seam). The labeller is local to this
module: ``claims.documents`` imports the extraction lane, so the reverse import would be a cycle.

The pairing is not a heuristic. ``martes.parse.worker.make_spans`` emits one span per sentence and
``assemble_markdown`` writes those spans' sentences, one per line, page by page; the markdown lane
re-assembles the body with the same layout (``martes.markdown.canonical``). Within a page the two
sequences are therefore the same sequence, and a count or hash disagreement is a defect
(``markdown_sidecar_mismatch``), not something to guess around.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Final, Literal

from martes.contracts.parse import Parse, ParseSpan
from martes.extraction.errors import ExtractionError
from martes.extraction.profile import M3Profile
from martes.markdown.canonical import CanonicalMismatch, read_body, verify_body
from martes.parse.worker import sentence_hash

__all__ = [
    "INPUT_FORMAT",
    "Passage",
    "in_scope",
    "Sentence",
    "extraction_document",
    "passages",
    "read_sentences",
    "sentence_ids",
]

INPUT_FORMAT: Final = "martes.prompt_input.extraction/1"
Origin = Literal["text", "table", "figure"]


@dataclass(frozen=True)
class Sentence:
    """One canonical sentence with the span that resolves it."""

    page: int
    text: str
    sentence_hash: str
    section: str | None
    origin: Origin
    span_id: str


@dataclass(frozen=True)
class Passage:
    """One prompt passage: consecutive sentences sharing page, section and origin."""

    page: int
    section: str | None
    origin: Origin
    sentences: tuple[Sentence, ...]


def read_sentences(body: bytes, sidecar: Parse) -> list[Sentence]:
    """Every sentence of ``body`` paired with its sidecar span; refuse a drifted body."""
    try:
        verify_body(body, sidecar)
    except CanonicalMismatch:
        raise ExtractionError("markdown_not_canonical") from None
    _, lines = read_body(body)
    spans = _spans_by_page(sidecar.spans)
    paired: list[Sentence] = []
    for page in range(1, sidecar.page_count + 1):
        page_lines = [line for line in lines if line.page == page]
        page_spans = spans.get(page, ())
        if len(page_lines) != len(page_spans):
            raise ExtractionError("markdown_sidecar_mismatch")
        for line, span in zip(page_lines, page_spans, strict=True):
            digest = sentence_hash(line.text)
            if digest != span.sentence_hash:
                raise ExtractionError("markdown_sentence_hash_mismatch")
            paired.append(
                Sentence(
                    page=page,
                    text=line.text,
                    sentence_hash=digest,
                    section=span.section,
                    origin=span.origin,
                    span_id=span.span_id,
                )
            )
    return paired


def _spans_by_page(spans: Iterable[ParseSpan]) -> dict[int, tuple[ParseSpan, ...]]:
    grouped: dict[int, list[ParseSpan]] = {}
    for span in spans:
        grouped.setdefault(span.page, []).append(span)
    return {page: tuple(items) for page, items in grouped.items()}


def passages(sentences: Sequence[Sentence]) -> list[Passage]:
    """Group consecutive sentences by ``(page, section, origin)``, preserving body order."""
    grouped: list[Passage] = []
    for sentence in sentences:
        if grouped:
            last = grouped[-1]
            if (
                last.page == sentence.page
                and last.section == sentence.section
                and last.origin == sentence.origin
            ):
                grouped[-1] = Passage(
                    page=last.page,
                    section=last.section,
                    origin=last.origin,
                    sentences=(*last.sentences, sentence),
                )
                continue
        grouped.append(
            Passage(
                page=sentence.page,
                section=sentence.section,
                origin=sentence.origin,
                sentences=(sentence,),
            )
        )
    return grouped


def in_scope(grouped: Sequence[Passage], profile: M3Profile) -> list[Passage]:
    """The passages the profile's ``sections`` scope admits.

    ``sections`` is the profile's "paper sections to read" (design §B.4.1). A passage whose section
    the profile does not list is out of scope — a reference list is where a paper *cites* a value,
    not where it reports one — and unclassified text is kept: the pipeline reads the corrected
    sidecar, where the parser's unmatched-heading case is ``"other"``, and both ``None`` and
    ``"other"`` are unclassified — dropping them would lose values from papers whose headings the
    parser could not classify. ``references`` and ``supplementary`` remain excluded. The filter is
    an implementation reading of the profile's semantics (recorded in the S11 report);
    the prompt owner owns the profile and may refine it.
    """
    allowed = set(profile.sections)
    return [
        passage
        for passage in grouped
        if (passage.section is None or passage.section == "other" or passage.section in allowed)
    ]


def sentence_ids(grouped: Sequence[Passage]) -> dict[str, Sentence]:
    """Number the document's sentences ``s1..sN`` in body order: short id → sentence.

    The numbering is stage-global over the extraction stage's own input list — the in-scope
    passages it sends — and never restarts per passage, so a reply's ``sentence_id`` resolves to
    exactly one sentence. It is pure in the passage order: the same passages always get the same
    ids.
    """
    return {
        f"s{index}": sentence
        for index, sentence in enumerate(
            (sentence for passage in grouped for sentence in passage.sentences), start=1
        )
    }


def extraction_document(
    profile: M3Profile, *, publication_id: str, grouped: Sequence[Passage]
) -> str:
    """The prompt's one user message: JSON, no pretty printing, no paper text outside it."""
    numbered = list(sentence_ids(grouped).items())
    passages_payload: list[dict[str, object]] = []
    cursor = 0
    for passage in grouped:
        end = cursor + len(passage.sentences)
        passages_payload.append(
            {
                "page": passage.page,
                "section": passage.section,
                "origin": passage.origin,
                "sentences": [
                    {
                        "sentence_id": sentence_id,
                        "sentence_hash": sentence.sentence_hash,
                        "text": sentence.text,
                    }
                    for sentence_id, sentence in numbered[cursor:end]
                ],
            }
        )
        cursor = end
    document = {
        "input": INPUT_FORMAT,
        "profile": profile.prompt_view(),
        "properties": profile.properties(),
        "publication_id": publication_id,
        "passages": passages_payload,
    }
    return json.dumps(document, separators=(",", ":"))
