"""The Claimify front door: the canonical body split into sentence units with their context (D6).

D6's first Claimify stage is **sentence splitting with context, deterministic**. The canonical
body already writes one sentence per line, but this module does not assume that: it runs the
parser's own splitter (``martes.parse.worker.split_sentences``) over every body line, pairs each
resulting unit with the sidecar span that records it, and refuses the publication when the split
and the sidecar disagree. A body line that holds two sentences therefore yields two units paired
with two spans; a line whose split does not match the recorded spans is a defect
(``markdown_sidecar_mismatch``), never something to guess around. The split is a pure function of
the body bytes, so two runs yield the same sentence set and the same hashes.

**Context.** Each unit carries the text of the sentences immediately before it on the same page.
That is the "with context" half of the stage: a pronoun or an elided subject in one sentence is
readable against what came before it. The three frozen prompt assets
(``martes.prompt_input.claimify_select/1``, ``…claimify_disambiguate/1`` and
``…claim_set/0``) each document a sentence object with a fixed set of keys and no context key;
adding one would be an edit to the prompt assets, which is outside this lane. The context
is therefore preserved on the candidate and reported on the stage outcome as evidence, and the
prompt documents carry exactly what their formats say (recorded as an implementation reading in
the S16 report).

The package imports the extraction lane's :class:`~martes.extraction.passages.Sentence` rather
than declaring a second sentence type: S16 consumes S11's sentence pairing, and one concept keeps
one home (lane rule 2). Nothing here logs or stores paper text.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Final

from martes.claims.errors import ClaimError
from martes.contracts.parse import Parse, ParseSpan
from martes.extraction.passages import Sentence
from martes.markdown.canonical import CanonicalMismatch, body_sha256, read_body
from martes.parse.worker import sentence_hash, split_sentences

__all__ = ["ClaimCandidate", "CONTEXT_SENTENCES", "claim_candidates"]

# How many preceding same-page sentences a unit carries as context. Two is enough to resolve a
# pronoun whose antecedent is the previous sentence and a "this value" that refers one further
# back, without turning the candidate list into a sliding window of the whole paper.
CONTEXT_SENTENCES: Final = 2


@dataclass(frozen=True)
class ClaimCandidate:
    """One deterministic sentence unit: the sentence, its span, and the text before it."""

    sentence: Sentence
    context: tuple[str, ...]


def claim_candidates(body: bytes, sidecar: Parse) -> tuple[ClaimCandidate, ...]:
    """Split ``body`` into sentence units, verify each against the sidecar, attach its context.

    Raises :class:`ClaimError` (never ``CanonicalMismatch``) when the body does not hash to the
    sidecar's ``markdown_sha256``, when a page marker is malformed, or when the split and the
    recorded spans do not agree.
    """
    if body_sha256(body) != sidecar.markdown_sha256:
        raise ClaimError("markdown_sha256_mismatch")
    try:
        markers, lines = read_body(body)
    except CanonicalMismatch as mismatch:
        raise ClaimError(mismatch.reason_code) from None
    if [marker.page for marker in markers] != list(range(1, sidecar.page_count + 1)):
        raise ClaimError("markdown_page_markers")
    spans = _spans_by_page(sidecar.spans)
    sentences: list[Sentence] = []
    for page in range(1, sidecar.page_count + 1):
        pieces = [
            text
            for line in lines
            if line.page == page
            for text in split_sentences(line.text)
        ]
        page_spans = spans.get(page, ())
        if len(pieces) != len(page_spans):
            raise ClaimError("markdown_sidecar_mismatch")
        for text, span in zip(pieces, page_spans, strict=True):
            digest = sentence_hash(text)
            if digest != span.sentence_hash:
                raise ClaimError("markdown_sentence_hash_mismatch")
            sentences.append(
                Sentence(
                    page=page,
                    text=text,
                    sentence_hash=digest,
                    section=span.section,
                    origin=span.origin,
                    span_id=span.span_id,
                )
            )
    return tuple(
        ClaimCandidate(sentence=sentence, context=_context(sentences, index))
        for index, sentence in enumerate(sentences)
    )


def _spans_by_page(spans: Iterable[ParseSpan]) -> dict[int, tuple[ParseSpan, ...]]:
    grouped: dict[int, list[ParseSpan]] = {}
    for span in spans:
        grouped.setdefault(span.page, []).append(span)
    return {page: tuple(items) for page, items in grouped.items()}


def _context(sentences: Sequence[Sentence], index: int) -> tuple[str, ...]:
    """The preceding same-page sentences' text, at most :data:`CONTEXT_SENTENCES`, oldest first."""
    page = sentences[index].page
    preceding = [sentence for sentence in sentences[:index] if sentence.page == page]
    return tuple(sentence.text for sentence in preceding[-CONTEXT_SENTENCES:])
