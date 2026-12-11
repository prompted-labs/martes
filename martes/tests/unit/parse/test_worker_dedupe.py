"""S55: the producer collapses identical span records before the body is assembled.

One line can split into sentences such that a short sentence occurs twice inside it. Both spans
inherit the line's box and origin, so ``span_id`` (which hashes page, rounded box and sentence
hash, never origin) collides and ``Parse`` refuses the whole document with
``parse_span_id_repeated``. ``make_spans`` is the producer that must emit one span per distinct
span identity; the id derivation and the contract's validator stay untouched.

Each test names, in a comment, the mutation that reddens it — a test that no mutation can fail
proves nothing. The pure tests need no PyMuPDF; the PDF-layer tests skip when it is absent (it is
installed in the parser image and in this repo's ``.venv``).
"""

from __future__ import annotations

import hashlib
import json
import logging
from pathlib import Path

import pytest
from pydantic import ValidationError

from martes.contracts.parse import PageOffset, Parse, ParsedPage, ParseSpan
from martes.contracts.parse_job import ParseCaps, ParseJob
from martes.parse import protocol as spool
from martes.parse import worker

PUBLICATION = "pub_" + "a" * 32
JOB = "job_" + "b" * 32
BOX = (10.0, 20.0, 110.0, 32.0)
OTHER_BOX = (10.0, 40.0, 110.0, 52.0)
# "Retention held. Aaaa. Aaaa." splits into three sentences, the last two identical at one box.
DUPLICATE_LINE = "Retention held. Aaaa. Aaaa."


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


def _ids(spans: list[worker.Span]) -> list[str]:
    return [
        worker.span_id(PUBLICATION, span.page, span.bbox, worker.sentence_hash(span.text))
        for span in spans
    ]


def _pdf_with_lines(tmp_path: Path, pages: int, lines: list[str]) -> Path:
    """A synthetic PDF whose every page carries ``lines`` at the same coordinates."""
    pymupdf = pytest.importorskip("pymupdf")
    document = pymupdf.open()
    try:
        for _ in range(pages):
            page = document.new_page(width=612, height=792)
            for index, line in enumerate(lines):
                page.insert_text((72, 100 + 30 * index), line, fontsize=11)
        path = tmp_path / "paper.pdf"
        path.write_bytes(document.tobytes())
    finally:
        document.close()
    return path


def _parse(path: Path) -> tuple[Parse, bytes, dict[str, bytes]]:
    return worker.parse_document(
        path,
        publication_id=PUBLICATION,
        pdf_sha256=worker._sha256_file(path),
        caps=_caps(),
    )


def _spool_request(tmp_path: Path, pdf: Path) -> tuple[Path, Path]:
    admit = tmp_path / "admit"
    out = tmp_path / "out"
    out.mkdir()
    directory = spool.admit_dir(admit, JOB)
    directory.mkdir(parents=True)
    pdf_bytes = pdf.read_bytes()
    (directory / "paper.pdf").write_bytes(pdf_bytes)
    request = ParseJob(
        kind="request",
        parse_job_id=JOB,
        publication_id=PUBLICATION,
        pdf_filename="paper.pdf",
        pdf_sha256=hashlib.sha256(pdf_bytes).hexdigest(),
        pdf_bytes=len(pdf_bytes),
        caps=_caps(),
        splitter_version=worker.SPLITTER_VERSION,
    )
    spool.write_json_atomic(spool.request_path(admit, JOB), json.loads(request.model_dump_json()))
    return admit, out


# --------------------------------------------------------------------------------------------
# P1-P2, P8: the pure producer.
# --------------------------------------------------------------------------------------------


def test_make_spans_collapses_a_line_split_twice() -> None:
    """Mutation: delete the dedupe -> two "Aaaa." spans share one id and this goes red."""
    spans, dropped, overlong = worker._make_spans_counted(
        PUBLICATION, 1, [(DUPLICATE_LINE, BOX, "text")]
    )
    assert [span.text for span in spans] == ["Retention held.", "Aaaa."]
    assert dropped == 1
    assert overlong == 0
    assert len(set(_ids(spans))) == len(spans)
    # the public signature is unchanged: a bare list of spans in the same order.
    assert worker.make_spans(PUBLICATION, 1, [(DUPLICATE_LINE, BOX, "text")]) == spans


def test_make_spans_keeps_a_repeated_sentence_at_a_different_bbox() -> None:
    """Mutation: key on the sentence text alone -> the two boxes collapse and this goes red."""
    lines: list[worker.Line] = [("Aaaa.", BOX, "text"), ("Aaaa.", OTHER_BOX, "text")]
    spans = worker.make_spans(PUBLICATION, 1, lines)
    assert len(spans) == 2
    assert len(set(_ids(spans))) == 2


def test_a_cross_page_repeat_survives(tmp_path: Path) -> None:
    """Mutation: drop ``page`` from the key and share the seen-set across pages -> one span."""
    pdf = _pdf_with_lines(tmp_path, pages=2, lines=["Aaaa."])
    sidecar, _, _ = _parse(pdf)
    assert sidecar.span_count == 2
    assert {span.page for span in sidecar.spans} == {1, 2}
    assert len({span.span_id for span in sidecar.spans}) == 2


# --------------------------------------------------------------------------------------------
# P3: the PDF layer — the duplicate is gone from the body and the counts agree.
# --------------------------------------------------------------------------------------------


def test_parse_document_collapses_the_duplicate_sentence(tmp_path: Path) -> None:
    """Mutation: dedupe after ``assemble_markdown`` -> the body keeps "Aaaa." twice and reddens."""
    pdf = _pdf_with_lines(tmp_path, pages=1, lines=[DUPLICATE_LINE])
    sidecar, markdown, _ = _parse(pdf)
    assert sidecar.span_count == sidecar.sentence_count == len(sidecar.spans) == 2
    assert len({span.span_id for span in sidecar.spans}) == len(sidecar.spans)
    body = markdown.decode("utf-8")
    assert body.count("Retention held.") == 1
    assert body.count("Aaaa.") == 1


# --------------------------------------------------------------------------------------------
# P4, P9: the contract still refuses a shared id loudly.
# --------------------------------------------------------------------------------------------


def test_an_origin_different_collision_still_fails_loudly() -> None:
    """Mutation: drop origin from the key -> the two records merge silently and no refusal fires."""
    lines: list[worker.Line] = [("Aaaa.", BOX, "text"), ("Aaaa.", BOX, "table")]
    spans = worker.make_spans(PUBLICATION, 1, lines)
    assert [span.origin for span in spans] == ["text", "table"]  # both kept, never a silent pick
    markdown, offsets = worker.assemble_markdown(1, spans)
    with pytest.raises(ValidationError) as caught:
        worker.build_sidecar(
            publication_id=PUBLICATION,
            pdf_sha256="b" * 64,
            pages=[ParsedPage.model_validate({"page": 1, "class": "digital"})],
            spans=spans,
            markdown=markdown,
            page_offsets=offsets,
            title="A title",
            abstract="An abstract.",
        )
    assert "parse_span_id_repeated" in str(caught.value)


def test_parse_still_refuses_a_repeated_id() -> None:
    """Mutation: delete the ``parse_span_id_repeated`` validator -> this stops raising."""
    span = ParseSpan(
        span_id="spn_" + "c" * 32,
        page=1,
        section=None,
        origin="text",
        bbox=[0.0, 0.0, 10.0, 10.0],
        sentence_hash="d" * 64,
    )
    with pytest.raises(ValidationError) as caught:
        Parse(
            publication_id=PUBLICATION,
            pdf_sha256="b" * 64,
            parser_version=worker.PARSER_VERSION,
            splitter_version=worker.SPLITTER_VERSION,
            markdown_sha256="e" * 64,
            page_count=1,
            transcription_applied=[],
            pages=[ParsedPage.model_validate({"page": 1, "class": "digital"})],
            page_offsets=[PageOffset(page=1, byte_offset=0)],
            sections=[],
            sentence_count=2,
            span_count=2,
            title_sha256="f" * 64,
            abstract_sha256="a" * 64,
            spans=[span, span],
        )
    assert "parse_span_id_repeated" in str(caught.value)


# --------------------------------------------------------------------------------------------
# P10: the contract's count validators.
# --------------------------------------------------------------------------------------------


def _valid_parse(**overrides: object) -> Parse:
    """A one-page, one-span ``martes.parse/1`` record with any field overridable per test."""
    span = ParseSpan(
        span_id="spn_" + "c" * 32,
        page=1,
        section=None,
        origin="text",
        bbox=[0.0, 0.0, 10.0, 10.0],
        sentence_hash="d" * 64,
    )
    values: dict[str, object] = {
        "publication_id": PUBLICATION,
        "pdf_sha256": "b" * 64,
        "parser_version": worker.PARSER_VERSION,
        "splitter_version": worker.SPLITTER_VERSION,
        "markdown_sha256": "e" * 64,
        "page_count": 1,
        "transcription_applied": [],
        "pages": [ParsedPage.model_validate({"page": 1, "class": "digital"})],
        "page_offsets": [PageOffset(page=1, byte_offset=0)],
        "sections": [],
        "sentence_count": 1,
        "span_count": 1,
        "title_sha256": "f" * 64,
        "abstract_sha256": "a" * 64,
        "spans": [span],
    }
    values.update(overrides)
    return Parse.model_validate(values)


def test_parse_still_refuses_a_span_count_that_disagrees_with_the_list() -> None:
    """Mutation: delete the ``parse_span_count`` validator -> this stops raising."""
    with pytest.raises(ValidationError) as caught:
        _valid_parse(span_count=2)
    assert "parse_span_count" in str(caught.value)


def test_parse_still_refuses_more_sentences_than_spans() -> None:
    """Mutation: delete the ``parse_span_sentence_count`` validator -> this stops raising."""
    with pytest.raises(ValidationError) as caught:
        _valid_parse(sentence_count=2)
    assert "parse_span_sentence_count" in str(caught.value)


# --------------------------------------------------------------------------------------------
# P5, P7: the invariants that must not move.
# --------------------------------------------------------------------------------------------


def test_span_id_is_byte_stable() -> None:
    """Mutation: change ``span_id``'s payload (order, rounding, key names) -> the literal moves."""
    assert (
        worker.span_id(PUBLICATION, 1, (1.0, 2.0, 3.0, 4.0), "a" * 64)
        == "spn_588445caf9dd7d68d34dd48ca493bcca"
    )


def test_parser_version_is_m3_3() -> None:
    """Mutation: revert either constant -> red. They are the only provenance records of this fix.

    Both stamps move together (design §11, interop condition 4): the splitter contract is
    ``martes.split/2`` and the parser image is ``pymupdf-2.2+m3.3``.
    """
    assert worker.PARSER_VERSION == "pymupdf-2.2+m3.3"
    assert worker.SPLITTER_VERSION == "martes.split/2"


# --------------------------------------------------------------------------------------------
# P6: the log line carries the count, and never the text.
# --------------------------------------------------------------------------------------------


def test_parse_job_ok_carries_the_deduplicated_count(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """Mutation: omit the field or hardcode 0 -> red. Counts only: no text, bbox or hash."""
    pdf = _pdf_with_lines(tmp_path, pages=1, lines=[DUPLICATE_LINE])
    admit, out = _spool_request(tmp_path, pdf)
    caplog.set_level(logging.INFO, logger="martes.parse.worker")
    assert worker.run_once(admit, out) == 1
    messages = [
        record.getMessage()
        for record in caplog.records
        if record.getMessage().startswith("parse_job_ok")
    ]
    assert len(messages) == 1
    message = messages[0]
    assert "deduplicated=1" in message
    assert "Aaaa" not in message  # no sentence text
    assert "Retention" not in message


def test_parse_job_ok_reports_zero_when_nothing_was_deduplicated(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """Mutation: log the field only when non-zero -> red. ``0`` must be visible, not absent."""
    pdf = _pdf_with_lines(tmp_path, pages=1, lines=["Capacity retention was 150 mAh/g."])
    admit, out = _spool_request(tmp_path, pdf)
    caplog.set_level(logging.INFO, logger="martes.parse.worker")
    assert worker.run_once(admit, out) == 1
    messages = [
        record.getMessage()
        for record in caplog.records
        if record.getMessage().startswith("parse_job_ok")
    ]
    assert len(messages) == 1
    assert "deduplicated=0" in messages[0]
