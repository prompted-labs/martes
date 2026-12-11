"""The canonical body: its layout, its readers and its check against the sidecar (S09).

The load-bearing test is the first one: :func:`martes.markdown.canonical.assemble_body` and
:func:`martes.parse.worker.assemble_markdown` are two implementations of one body contract, and
they must produce the same bytes for the same sentences. That is what makes "re-parsing the same
PDF yields byte-identical markdown" an engine-side check instead of an assertion about a process
this test cannot run.
"""

from __future__ import annotations

import hashlib
from typing import Any

import pytest

from martes.contracts.parse import Parse, ParsedPage
from martes.markdown.canonical import (
    CanonicalMismatch,
    assemble_body,
    body_sha256,
    page_marker,
    read_body,
    sentences_by_page,
    verify_body,
)
from martes.parse import worker

PUBLICATION = "pub_" + "a" * 32
BOX = (10.0, 20.0, 110.0, 32.0)


def _spans(sentences_by_page: dict[int, list[str]]) -> list[worker.Span]:
    return [
        worker.Span(page=page, bbox=BOX, origin="text", text=sentence)
        for page, sentences in sorted(sentences_by_page.items())
        for sentence in sentences
    ]


def _sidecar(
    sentences_by_page: dict[int, list[str]],
    *,
    page_count: int | None = None,
    classes: dict[int, tuple[str, str | None]] | None = None,
) -> tuple[Parse, bytes]:
    """A real ``martes.parse/1`` sidecar and its parser-written body for the given sentences."""
    count = page_count if page_count is not None else max(sentences_by_page, default=1)
    spans = _spans(sentences_by_page)
    markdown, offsets = worker.assemble_markdown(count, spans)
    per_page = classes or {}
    pages = [
        ParsedPage.model_validate(
            {
                "page": page,
                "class": per_page.get(page, ("digital", None))[0],
                "reason_code": per_page.get(page, ("digital", None))[1],
            }
        )
        for page in range(1, count + 1)
    ]
    sidecar = worker.build_sidecar(
        publication_id=PUBLICATION,
        pdf_sha256="b" * 64,
        pages=pages,
        spans=spans,
        markdown=markdown,
        page_offsets=offsets,
        title="A title",
        abstract="An abstract.",
    )
    return sidecar, markdown


def _tamper(sidecar: Parse, **changes: Any) -> Parse:
    values = sidecar.model_dump()
    values.update(changes)
    return Parse.model_validate(values)


def test_the_engine_assembly_is_byte_identical_to_the_parsers() -> None:
    sentences = {
        1: ["First sentence.", "Second sentence."],
        2: ["Page two."],
        3: [],
    }
    expected, expected_offsets = worker.assemble_markdown(3, _spans(sentences))
    body, offsets = assemble_body(3, sentences)
    assert body == expected
    assert [offset.model_dump() for offset in offsets] == [
        offset.model_dump() for offset in expected_offsets
    ]


def test_the_assembly_is_deterministic() -> None:
    sentences = {1: ["Café   delivered\t150 mAh/g."], 2: ["Second page."]}
    first, _ = assemble_body(2, sentences)
    second, _ = assemble_body(2, sentences)
    assert first == second
    assert first == (
        page_marker(1)
        + "Café delivered 150 mAh/g.\n".encode()
        + page_marker(2)
        + b"Second page.\n"
    )


def test_a_page_with_no_sentence_still_gets_its_marker() -> None:
    sentences = {1: ["Only page one."], 3: ["Page three."]}
    body, offsets = assemble_body(3, sentences)
    assert [offset.page for offset in offsets] == [1, 2, 3]
    assert page_marker(2) in body
    assert body.index(page_marker(2)) == offsets[1].byte_offset


def test_the_assembly_refuses_a_page_the_document_does_not_have() -> None:
    with pytest.raises(ValueError):
        assemble_body(2, {3: ["Beyond the document."]})


def test_read_body_returns_every_marker_and_line_at_its_byte_offset() -> None:
    sidecar, body = _sidecar({1: ["One.", "Two."], 2: ["Three."]})
    markers, lines = read_body(body)
    assert [(marker.page, marker.byte_offset) for marker in markers] == [
        (offset.page, offset.byte_offset) for offset in sidecar.page_offsets
    ]
    assert [(line.page, line.text) for line in lines] == [(1, "One."), (1, "Two."), (2, "Three.")]
    for line in lines:
        assert body[line.byte_offset :].startswith((line.text + "\n").encode())


def test_read_body_refuses_a_line_before_any_page_marker() -> None:
    with pytest.raises(CanonicalMismatch) as caught:
        read_body(b"An orphan sentence.\n<!-- page: 1 -->\nOne.\n")
    assert caught.value.reason_code == "markdown_line_before_page"


def test_read_body_refuses_a_marker_with_no_page_number() -> None:
    with pytest.raises(CanonicalMismatch) as caught:
        read_body(b"<!-- page:  -->\n")
    assert caught.value.reason_code == "markdown_marker_malformed"


def test_verify_accepts_the_parsers_own_body() -> None:
    sidecar, body = _sidecar({1: ["One sentence.", "Another sentence."], 2: ["Page two."]})
    verify_body(body, sidecar)
    assert body_sha256(body) == sidecar.markdown_sha256


def test_verify_refuses_a_body_whose_hash_moved() -> None:
    sidecar, body = _sidecar({1: ["One sentence."]})
    mutated = body.replace(b"One sentence.", b"One sentence!")
    with pytest.raises(CanonicalMismatch) as caught:
        verify_body(mutated, sidecar)
    assert caught.value.reason_code == "markdown_sha256_mismatch"


def test_verify_refuses_a_page_offset_that_does_not_match_the_markers() -> None:
    sidecar, body = _sidecar({1: ["One sentence."], 2: ["Two."]})
    shifted = [
        sidecar.page_offsets[0],
        sidecar.page_offsets[1].model_copy(update={"byte_offset": 0}),
    ]
    with pytest.raises(CanonicalMismatch) as caught:
        verify_body(
            body, _tamper(sidecar, page_offsets=[offset.model_dump() for offset in shifted])
        )
    assert caught.value.reason_code == "markdown_page_offset"


def test_verify_refuses_a_body_missing_a_page_marker() -> None:
    sidecar, body = _sidecar({1: ["One sentence."], 2: ["Two."]})
    missing_marker = body.replace(page_marker(2), b"")
    tampered = _tamper(sidecar, markdown_sha256=hashlib.sha256(missing_marker).hexdigest())
    with pytest.raises(CanonicalMismatch) as caught:
        verify_body(missing_marker, tampered)
    assert caught.value.reason_code == "markdown_page_markers"


def test_verify_refuses_a_sentence_the_sidecar_does_not_record() -> None:
    sidecar, body = _sidecar({1: ["One sentence.", "Another sentence."]})
    # keep the counts valid but replace the second span's hash with one no body line carries
    replaced = [
        sidecar.spans[0],
        sidecar.spans[1].model_copy(update={"sentence_hash": "0" * 64}),
    ]
    tampered = _tamper(sidecar, spans=[span.model_dump() for span in replaced])
    with pytest.raises(CanonicalMismatch) as caught:
        verify_body(body, tampered)
    assert caught.value.reason_code == "markdown_sentence_unrecorded"


def test_verify_refuses_a_sentence_count_that_disagrees_with_the_body() -> None:
    sidecar, body = _sidecar({1: ["One sentence.", "Another sentence."]})
    with pytest.raises(CanonicalMismatch) as caught:
        verify_body(body, _tamper(sidecar, sentence_count=1))
    assert caught.value.reason_code == "markdown_sentence_count"


def test_sentences_by_page_groups_by_the_governing_marker() -> None:
    _, body = _sidecar({1: ["One.", "Two."], 2: ["Three."]})
    _, lines = read_body(body)
    assert sentences_by_page(lines) == {1: ["One.", "Two."], 2: ["Three."]}


def test_the_parser_and_the_engine_agree_on_the_body_hash() -> None:
    """A second, independent statement of byte-identity: both hash the same bytes to one digest."""
    sentences = {1: ["Alpha.", "Beta."], 2: ["Gamma."]}
    parser_body, _ = worker.assemble_markdown(2, _spans(sentences))
    engine_body, _ = assemble_body(2, sentences)
    assert hashlib.sha256(parser_body).hexdigest() == body_sha256(engine_body)
