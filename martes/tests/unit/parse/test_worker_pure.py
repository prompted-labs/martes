"""The parser worker's pure layer: sentences, ids, markdown, the sidecar and its reasons (S06)."""

from __future__ import annotations

import ast
import hashlib
from pathlib import Path

import pytest

from martes.contracts.parse import Parse
from martes.contracts.parse_job import PARSER_REASON_CODES, ParseCaps
from martes.parse import worker

PUBLICATION = "pub_" + "a" * 32
WORKER_SOURCE = Path(__file__).resolve().parents[3] / "src/martes/parse/worker.py"


def _caps(**overrides: int) -> ParseCaps:
    values = {
        "pdf_bytes": 16_777_216,
        "pages": 500,
        "wall_clock_s": 300,
        "spans": 200_000,
        "decoded_px_per_page": 40_000_000,
        "decompression_ratio": 200,
        "out_bytes": 67_108_864,
        "crops": 256,
    }
    values.update(overrides)
    return ParseCaps(**values)


def _span(text: str, page: int = 1) -> worker.Span:
    return worker.Span(page=page, bbox=(10.0, 20.0, 110.0, 32.0), origin="text", text=text)


def test_normalise_is_nfc_and_collapses_whitespace() -> None:
    decomposed = "Café   delivered\t150 mAh/g."
    assert worker.normalise(decomposed) == "Café delivered 150 mAh/g."


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("One sentence. Two sentences.", ["One sentence.", "Two sentences."]),
        ("The value was 0.5 C. It held.", ["The value was 0.5 C.", "It held."]),
        ("See Fig. 2 for details. Next.", ["See Fig. 2 for details.", "Next."]),
        ("A. Smith wrote this.", ["A. Smith wrote this."]),
        ("e.g. this stays together. Then breaks.", ["e.g. this stays together.", "Then breaks."]),
        ("no terminal punctuation", ["no terminal punctuation"]),
    ],
)
def test_split_sentences_is_deterministic(text: str, expected: list[str]) -> None:
    assert worker.split_sentences(text) == expected


def test_sentence_hash_is_sha256_of_the_normalised_sentence() -> None:
    assert worker.sentence_hash("  One   sentence. ") == hashlib.sha256(
        b"One sentence."
    ).hexdigest()


def test_span_id_is_recomputable_and_shaped_like_an_id() -> None:
    first = worker.span_id(PUBLICATION, 1, (1.0, 2.0, 3.0, 4.0), "a" * 64)
    second = worker.span_id(PUBLICATION, 1, (1.01, 2.0, 3.0, 4.0), "a" * 64)
    assert first == worker.span_id(PUBLICATION, 1, (1.0, 2.0, 3.0, 4.0), "a" * 64)
    assert first != second  # a moved box changes the id
    assert first.startswith("spn_") and len(first) == 36


def test_assemble_markdown_has_one_marker_per_page_and_one_sentence_per_line() -> None:
    spans = [_span("First sentence.", 1), _span("Second sentence.", 1), _span("Page two.", 2)]
    markdown, offsets = worker.assemble_markdown(2, spans)
    lines = markdown.decode("utf-8").splitlines()
    assert lines == [
        "<!-- page: 1 -->",
        "First sentence.",
        "Second sentence.",
        "<!-- page: 2 -->",
        "Page two.",
    ]
    assert [offset.page for offset in offsets] == [1, 2]
    assert markdown[offsets[1].byte_offset :].startswith(b"<!-- page: 2 -->")


def test_assemble_markdown_marks_a_page_with_no_sentences() -> None:
    markdown, offsets = worker.assemble_markdown(2, [_span("Only page one.", 1)])
    assert b"<!-- page: 2 -->" in markdown
    assert [offset.page for offset in offsets] == [1, 2]


def test_build_sidecar_validates_and_matches_the_markdown() -> None:
    spans = [_span("One sentence.", 1)]
    markdown, offsets = worker.assemble_markdown(1, spans)
    from martes.contracts.parse import ParsedPage

    sidecar = worker.build_sidecar(
        publication_id=PUBLICATION,
        pdf_sha256="b" * 64,
        pages=[ParsedPage.model_validate({"page": 1, "class": "digital"})],
        spans=spans,
        markdown=markdown,
        page_offsets=offsets,
        title="A title",
        abstract="An abstract.",
    )
    assert isinstance(sidecar, Parse)
    assert sidecar.markdown_sha256 == hashlib.sha256(markdown).hexdigest()
    assert sidecar.span_count == sidecar.sentence_count == 1
    assert sidecar.spans[0].sentence_hash == worker.sentence_hash("One sentence.")
    assert sidecar.sections == [] and sidecar.transcription_applied == []


def test_parse_failure_refuses_a_reason_outside_the_closed_enum() -> None:
    with pytest.raises(ValueError):
        worker.ParseFailure("a_typo_not_in_the_enum")
    assert worker.ParseFailure("markdown_empty").reason_code == "markdown_empty"


def test_every_reason_the_worker_can_raise_is_in_the_contract_enum() -> None:
    """The source's literal reason codes are a subset of the closed parser enum (a typo fails)."""
    tree = ast.parse(WORKER_SOURCE.read_text(encoding="utf-8"))
    emitted: set[str] = set()
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "ParseFailure"
            and node.args
            and isinstance(node.args[0], ast.Constant)
            and isinstance(node.args[0].value, str)
        ):
            emitted.add(node.args[0].value)
    emitted.add("parser_crashed")  # the crash path's literal, passed by name to _failed_status
    assert emitted <= set(PARSER_REASON_CODES)
    assert emitted  # a scan that finds nothing would prove nothing


def test_default_caps_are_sane_and_positive() -> None:
    caps = worker.DEFAULT_CAPS
    assert caps.wall_clock_s < 320  # the parser reports before the engine's deadline
    assert caps.pages >= 1 and caps.out_bytes >= caps.pdf_bytes
    assert _caps(pages=1).pages == 1
