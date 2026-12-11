"""The parse stage's spool bound: the pinned caps, the closed reasons and the id shapes (S27).

The parser lane (S06) carries the product-constant bounds in ``DEFAULT_CAPS``. This file pins
their **values** against the G2 constants — "sane and positive" (S06's own check) would pass a
relaxed cap, so a bound that no longer equals the frozen one must turn this red. A cap breach is
a clean refusal: the out directory holds the closed reason code and no output bytes, so the
spool cannot be filled by a refused parse (G1 C3; design §B.7.1). The parser reports before the
engine's deadline, the reason enum is closed, and the two spool ids have fixed shapes
(``job_<32hex>`` for the parse job, ``pub_<32hex>`` for the publication).

The engine-side "cap breach yields a non-zero exit" assertion (amendment 6 §2) is **not** here:
it is the engine stage loop's, which S07 builds after CP-SEAM. This file evidences the closed
reason and the spool bound, which the landed parser already carries.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from martes.contracts.parse_job import PARSER_REASON_CODES, ParseCaps, ParseJob
from martes.parse import protocol as spool
from martes.parse import worker

PUBLICATION = "pub_" + "a" * 32
JOB = "job_" + "b" * 32

# The parser's budget-breach reasons — the ones a cap check raises (§B.7.1).
CAP_BREACH_REASONS = (
    "pdf_bytes_over_budget",
    "pages_over_budget",
    "spans_over_budget",
    "decoded_px_over_budget",
    "decompression_ratio_exceeded",
    "out_bytes_over_budget",
    "crops_over_budget",
    "wall_clock_exceeded",
)


def _caps() -> ParseCaps:
    return ParseCaps(
        pdf_bytes=1024,
        pages=2,
        wall_clock_s=300,
        spans=100,
        decoded_px_per_page=1_000_000,
        decompression_ratio=200,
        out_bytes=1_000_000,
        crops=8,
    )


def _request(*, job: str = JOB, publication: str = PUBLICATION) -> ParseJob:
    return ParseJob(
        kind="request",
        parse_job_id=job,
        publication_id=publication,
        pdf_filename="paper.pdf",
        pdf_sha256="c" * 64,
        pdf_bytes=512,
        caps=_caps(),
        splitter_version="martes.split/1",
    )


def test_default_caps_are_the_pinned_g2_product_constants() -> None:
    caps = worker.DEFAULT_CAPS
    assert (caps.pdf_bytes, caps.pages, caps.wall_clock_s) == (16_777_216, 500, 300)
    assert (caps.spans, caps.decoded_px_per_page, caps.decompression_ratio) == (
        200_000,
        40_000_000,
        200,
    )
    assert (caps.out_bytes, caps.crops) == (67_108_864, 256)


def test_the_parser_reports_before_the_engine_gives_up() -> None:
    # the parser writes its failure status first, so the engine's later deadline can read it
    assert spool.PARSER_WALL_CLOCK_S == worker.DEFAULT_CAPS.wall_clock_s == 300
    assert spool.PARSER_WALL_CLOCK_S < spool.ENGINE_DEADLINE_S


def test_every_cap_breach_reason_is_in_the_closed_parser_enum() -> None:
    assert set(CAP_BREACH_REASONS) <= set(PARSER_REASON_CODES)
    with pytest.raises(ValueError):  # the enum is closed: a typo cannot become a status
        worker.ParseFailure("not_a_parser_reason")


def test_a_failed_status_carries_a_closed_reason_and_leaves_no_output_bytes(
    tmp_path: Path,
) -> None:
    out = tmp_path / "out"
    out.mkdir()
    paths = spool.JobPaths(JOB, tmp_path / "admit" / JOB, spool.out_dir(out, JOB))
    failed = ParseJob(
        kind="status",
        parse_job_id=JOB,
        publication_id=PUBLICATION,
        state="failed",
        reason_code="spans_over_budget",
        sidecar_sha256="0" * 64,
        markdown_sha256="0" * 64,
        markdown_bytes=0,
        crop_count=0,
        span_count=0,
        sentence_count=0,
        page_count=0,
        duration_ms=3,
    )
    spool.write_status(paths, failed)

    stored = json.loads(paths.status.read_text(encoding="utf-8"))
    assert stored["state"] == "failed" and stored["reason_code"] == "spans_over_budget"
    # a refusal leaves the closed reason and nothing else: no paper bytes reach the spool
    assert [item.name for item in paths.out.iterdir()] == [spool.STATUS_NAME]


@pytest.mark.parametrize(
    "bad_job",
    ["job_" + "B" * 32, "job_" + "b" * 31, "job_" + "b" * 33, "pub_" + "b" * 32],
)
def test_a_parse_job_id_that_is_not_job_plus_32_hex_is_refused(bad_job: str) -> None:
    with pytest.raises(ValidationError):
        _request(job=bad_job)
    assert _request(job=JOB).parse_job_id == JOB  # the well-formed shape is accepted


@pytest.mark.parametrize(
    "bad_publication",
    ["pub_" + "B" * 32, "pub_" + "b" * 31, "job_" + "b" * 32, "pub_" + "b" * 33],
)
def test_a_publication_id_that_is_not_pub_plus_32_hex_is_refused(
    bad_publication: str,
) -> None:
    with pytest.raises(ValidationError):
        _request(publication=bad_publication)
    assert _request(publication=PUBLICATION).publication_id == PUBLICATION
