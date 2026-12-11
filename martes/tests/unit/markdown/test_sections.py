"""The closed ``section`` vocabulary and its deterministic heading map (design §B.4; S09).

Each case names a line and the one section it must earn, so a keyword table change that re-routes
"Results and discussion" or stops calling a wrapped sentence body text fails by name. The map is
checked three ways: the classifier, the byte offsets it produces in a real body, and the per-span
assignment derived from those offsets.
"""

from __future__ import annotations

import pytest

from martes.contracts.parse import Parse, ParsedPage
from martes.markdown.canonical import BodyLine, assemble_body, read_body
from martes.markdown.sections import (
    SECTION_VOCABULARY,
    classify_heading,
    page_offsets,
    section_offsets,
    section_positions,
    spans_with_sections,
)
from martes.parse import worker

PUBLICATION = "pub_" + "a" * 32
BOX = (10.0, 20.0, 110.0, 32.0)


def _lines(body: bytes) -> list[BodyLine]:
    return read_body(body)[1]


def _sidecar(sentences_by_page: dict[int, list[str]]) -> tuple[Parse, bytes]:
    count = max(sentences_by_page, default=1)
    spans = [
        worker.Span(page=page, bbox=BOX, origin="text", text=sentence)
        for page, sentences in sorted(sentences_by_page.items())
        for sentence in sentences
    ]
    body, offsets = worker.assemble_markdown(count, spans)
    sidecar = worker.build_sidecar(
        publication_id=PUBLICATION,
        pdf_sha256="b" * 64,
        pages=[
            ParsedPage.model_validate({"page": page, "class": "digital"})
            for page in range(1, count + 1)
        ],
        spans=spans,
        markdown=body,
        page_offsets=offsets,
        title="A title",
        abstract="An abstract.",
    )
    return sidecar, body


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        ("Abstract", "abstract"),
        ("1. Introduction", "introduction"),
        ("2. Materials and methods", "methods"),
        ("2.1 Experimental", "methods"),
        ("3. Results", "results"),
        ("Results and discussion", "results"),
        ("4. Discussion", "discussion"),
        ("5. Conclusions", "conclusion"),
        ("References", "references"),
        ("Bibliography", "references"),
        ("Appendix A", "appendix"),
        ("Acknowledgements", "acknowledgements"),
        ("Supplementary information", "supplementary"),
        ("Some heading the map does not know", "other"),
        ("Results were reproducible.", None),
        ("This is a wrapped body sentence that happens to start with a familiar word", None),
        ("", None),
    ],
)
def test_a_heading_maps_to_one_closed_section(line: str, expected: str | None) -> None:
    assert classify_heading(line) == expected
    if expected is not None:
        assert expected in SECTION_VOCABULARY


def test_a_sentence_internal_full_stop_is_not_a_heading() -> None:
    # "e.g. this" is body prose with a full stop inside it, not a heading-shaped line.
    assert classify_heading("e.g. this continues the sentence") is None


def test_section_offsets_point_at_the_heading_line_in_body_order() -> None:
    sentences = {
        1: ["Abstract", "The abstract body.", "1. Introduction", "The introduction."],
        2: ["2. Results", "A result.", "References", "A reference."],
    }
    _, body = _sidecar(sentences)
    offsets = section_offsets(body)
    assert [offset.section for offset in offsets] == [
        "abstract",
        "introduction",
        "results",
        "references",
    ]
    for offset in offsets:
        assert body[offset.byte_offset :].split(b"\n", 1)[0].decode() in {
            "Abstract",
            "1. Introduction",
            "2. Results",
            "References",
        }


def test_a_repeated_run_of_one_section_does_not_reopen_it() -> None:
    # the two headings map to the same section but are different sentences (the parser refuses a
    # repeated sentence at an identical box: the span id would repeat)
    sentences = {1: ["Abstract", "Body.", "Abstract (continued)", "More body."]}
    _, body = _sidecar(sentences)
    assert [classify_heading(line.text) for line in _lines(body)] == [
        "abstract", None, "abstract", None
    ]
    assert [offset.section for offset in section_offsets(body)] == ["abstract"]


def test_section_positions_carry_the_page_each_section_starts_on() -> None:
    sentences = {1: ["Abstract", "Body."], 2: ["1. Introduction", "Text."]}
    _, body = _sidecar(sentences)
    _, lines = read_body(body)
    positions = section_positions(lines)
    assert [(p.section, p.page) for p in positions] == [("abstract", 1), ("introduction", 2)]


def test_a_span_inherits_the_section_that_governs_its_sentence() -> None:
    sentences = {1: ["Abstract", "An abstract sentence.", "2. Results", "A result sentence."]}
    sidecar, body = _sidecar(sentences)
    spans = spans_with_sections(sidecar.spans, body)
    sections = {span.sentence_hash: span.section for span in spans}
    assert sections[worker.sentence_hash("An abstract sentence.")] == "abstract"
    assert sections[worker.sentence_hash("A result sentence.")] == "results"
    # the heading lines are spans too, and a heading's own sentence is governed by itself
    assert sections[worker.sentence_hash("Abstract")] == "abstract"


def test_a_span_before_any_heading_keeps_a_null_section() -> None:
    sentences = {1: ["Title-ish line.", "Abstract", "Body."]}
    sidecar, body = _sidecar(sentences)
    spans = spans_with_sections(sidecar.spans, body)
    first = next(
        span for span in spans if span.sentence_hash == worker.sentence_hash("Title-ish line.")
    )
    assert first.section is None


def test_page_offsets_are_the_marker_starts() -> None:
    _, body = _sidecar({1: ["One."], 2: ["Two."]})
    offsets = page_offsets(body)
    assert [offset.page for offset in offsets] == [1, 2]
    assert body[offsets[0].byte_offset :].startswith(b"<!-- page: 1 -->")


def test_the_assembly_and_the_section_map_agree_on_offsets() -> None:
    sentences = {1: ["Abstract", "Body.", "1. Introduction", "Text."]}
    body, offsets = assemble_body(1, sentences)
    assert page_offsets(body) == offsets
