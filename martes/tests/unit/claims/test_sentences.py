"""Sentence splitting with context: deterministic, verified against the sidecar (D6).

Each test fails for one reason: the body has drifted from its hash, or the split and the recorded
spans disagree, or the context is not the preceding same-page sentences.
"""

from __future__ import annotations

import hashlib
from typing import Any, cast

import pytest

from martes.claims.errors import ClaimError
from martes.claims.sentences import CONTEXT_SENTENCES, claim_candidates
from martes.contracts.parse import Parse, ParsedPage, ParseSpan
from martes.markdown.canonical import assemble_body, body_sha256, page_marker
from martes.parse.worker import make_spans, sentence_hash, span_id

PUBLICATION_ID = "pub_" + "a" * 32
PDF_SHA = "a" * 64
BOX = [0.0, 0.0, 10.0, 10.0]
CAPACITY = "The specific capacity of LiFePO4 is 150 mAh/g."
VOLTAGE = "LiFePO4 delivers an average voltage of 3.45 V."
DEFAULT_LINES = {
    1: [CAPACITY],
    2: [VOLTAGE],
    3: ["The electrode was annealed at 700 C."],
    4: [
        "The specific capacity of LiFePO4 is 140 mAh/g.",
        "The average voltage of LiFePO4 is 3.40 V.",
    ],
}


def _body(world: Any) -> bytes:
    assert world.publication.markdown_sha256 is not None
    return cast(bytes, world.store.get(world.publication.markdown_sha256))


def test_candidates_carry_their_page_hash_and_span(world: Any) -> None:
    candidates = claim_candidates(_body(world), world.sidecar)
    assert len(candidates) == len(world.sidecar.spans)
    for candidate in candidates:
        span = next(
            span
            for span in world.sidecar.spans
            if span.page == candidate.sentence.page
            and span.sentence_hash == candidate.sentence.sentence_hash
        )
        assert candidate.sentence.span_id == span.span_id
        assert candidate.sentence.sentence_hash == sentence_hash(candidate.sentence.text)


def test_context_is_the_preceding_sentences_on_the_same_page(world: Any) -> None:
    candidates = claim_candidates(_body(world), world.sidecar)
    page_four = [candidate for candidate in candidates if candidate.sentence.page == 4]
    assert len(page_four) == 2
    assert page_four[0].sentence.text == DEFAULT_LINES[4][0]
    assert page_four[0].context == ()
    assert page_four[1].sentence.text == DEFAULT_LINES[4][1]
    assert page_four[1].context == (DEFAULT_LINES[4][0],)


def test_context_is_bounded(world: Any) -> None:
    candidates = claim_candidates(_body(world), world.sidecar)
    page_four = [candidate for candidate in candidates if candidate.sentence.page == 4]
    assert len(page_four[1].context) <= CONTEXT_SENTENCES


def test_a_line_holding_two_sentences_splits_into_two_units() -> None:
    line = f"{CAPACITY} {VOLTAGE}"
    body, offsets = assemble_body(1, {1: [line]})
    spans = make_spans(PUBLICATION_ID, 1, [(line, (0.0, 0.0, 10.0, 10.0), "text")])
    assert len(spans) == 2
    sidecar = Parse(
        publication_id=PUBLICATION_ID,
        pdf_sha256=PDF_SHA,
        parser_version="0.1.0",
        splitter_version="martes.split/1",
        markdown_sha256=body_sha256(body),
        page_count=1,
        transcription_applied=[],
        pages=[ParsedPage.model_validate({"page": 1, "class": "digital"})],
        page_offsets=list(offsets),
        sections=[],
        sentence_count=len(spans),
        span_count=len(spans),
        title_sha256="b" * 64,
        abstract_sha256="c" * 64,
        spans=[
            ParseSpan(
                span_id=span_id(PUBLICATION_ID, 1, BOX, sentence_hash(span.text)),
                page=1,
                section="results",
                origin=span.origin,
                bbox=list(BOX),
                sentence_hash=sentence_hash(span.text),
            )
            for span in spans
        ],
    )
    candidates = claim_candidates(body, sidecar)
    assert [candidate.sentence.sentence_hash for candidate in candidates] == [
        span.sentence_hash for span in sidecar.spans
    ]
    assert candidates[1].context == (candidates[0].sentence.text,)


def test_a_body_that_drifted_from_its_hash_is_refused(world: Any) -> None:
    drifted = _body(world) + b"a line the sidecar never recorded\n"
    with pytest.raises(ClaimError) as refusal:
        claim_candidates(drifted, world.sidecar)
    assert refusal.value.reason_code == "markdown_sha256_mismatch"


def test_a_body_with_a_line_before_its_page_marker_is_refused(world: Any) -> None:
    orphan = b"orphan line\n"
    sidecar = Parse.model_validate(
        {**world.sidecar.model_dump(), "markdown_sha256": hashlib.sha256(orphan).hexdigest()}
    )
    with pytest.raises(ClaimError) as refusal:
        claim_candidates(orphan, sidecar)
    assert refusal.value.reason_code == "markdown_line_before_page"


def test_claim_candidates_refuses_a_missing_page_marker(world: Any) -> None:
    body = _body(world).replace(page_marker(2), b"")
    sidecar = Parse.model_validate(
        {**world.sidecar.model_dump(), "markdown_sha256": hashlib.sha256(body).hexdigest()}
    )
    with pytest.raises(ClaimError) as refusal:
        claim_candidates(body, sidecar)
    assert refusal.value.reason_code == "markdown_page_markers"


def test_claim_candidates_refuses_a_page_whose_span_count_disagrees(world: Any) -> None:
    first = world.sidecar.spans[0]
    extra = first.model_copy(update={"span_id": "spn_" + "f" * 32, "sentence_hash": "e" * 64})
    sidecar = Parse.model_validate(
        {
            **world.sidecar.model_dump(),
            "span_count": world.sidecar.span_count + 1,
            "spans": [*(span.model_dump() for span in world.sidecar.spans), extra.model_dump()],
        }
    )
    with pytest.raises(ClaimError) as refusal:
        claim_candidates(_body(world), sidecar)
    assert refusal.value.reason_code == "markdown_sidecar_mismatch"


def test_claim_candidates_refuses_a_span_hash_that_disagrees(world: Any) -> None:
    first = world.sidecar.spans[0]
    spans = [first.model_copy(update={"sentence_hash": "e" * 64}), *world.sidecar.spans[1:]]
    sidecar = Parse.model_validate(
        {**world.sidecar.model_dump(), "spans": [span.model_dump() for span in spans]}
    )
    with pytest.raises(ClaimError) as refusal:
        claim_candidates(_body(world), sidecar)
    assert refusal.value.reason_code == "markdown_sentence_hash_mismatch"
