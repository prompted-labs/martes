"""The PDF layer end to end: a synthetic PDF through parse_document and run_once (S06).

PyMuPDF is installed only in the parser image, so this file skips in the ordinary engine lane and
runs wherever the parser's dependency is present (``uv run --with pymupdf==2.2 pytest ...``).
The synthetic PDF carries the word "capacity" and a real numeric sentence; it holds no eval text
(a recorded decision on eval text does not apply to a fixture this run writes).
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from martes.contracts.parse_job import ParseCaps, ParseJob
from martes.parse import protocol as spool
from martes.parse import worker

pymupdf = pytest.importorskip("pymupdf")

PUBLICATION = "pub_" + "a" * 32
JOB = "job_" + "b" * 32


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _pdf(tmp_path: Path, *, pages: int = 1) -> Path:
    document = pymupdf.open()
    for index in range(pages):
        page = document.new_page(width=612, height=792)
        page.insert_text(
            (72, 100), f"Capacity retention was 150 mAh/g on page {index + 1}.", fontsize=11
        )
        page.insert_text((72, 130), "A second sentence follows the first.", fontsize=11)
    path = tmp_path / "paper.pdf"
    path.write_bytes(document.tobytes())
    document.close()
    return path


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


def test_parse_document_round_trip(tmp_path: Path) -> None:
    pdf = _pdf(tmp_path)
    sidecar, markdown, crops = worker.parse_document(
        pdf,
        publication_id=PUBLICATION,
        pdf_sha256=worker._sha256_file(pdf),
        caps=_caps(),
    )
    assert sidecar.page_count == 1
    assert sidecar.sentence_count == sidecar.span_count == 2
    assert sidecar.pages[0].page_class == "digital"
    assert sidecar.markdown_sha256 == sha256_hex(markdown)
    text = markdown.decode("utf-8")
    line_hashes = {sha256_hex(line.encode("utf-8")) for line in text.splitlines()}
    for span in sidecar.spans:
        # every span's sentence hash resolves to one line of the body
        assert span.sentence_hash in line_hashes
    assert crops == {}  # a text-only page has no figure region


def test_parse_document_refuses_more_pages_than_the_budget(tmp_path: Path) -> None:
    pdf = _pdf(tmp_path, pages=2)
    with pytest.raises(worker.ParseFailure) as caught:
        worker.parse_document(
            pdf,
            publication_id=PUBLICATION,
            pdf_sha256=worker._sha256_file(pdf),
            caps=_caps(pages=1),
        )
    assert caught.value.reason_code == "pages_over_budget"


def test_parse_document_refuses_a_non_pdf(tmp_path: Path) -> None:
    path = tmp_path / "paper.pdf"
    path.write_bytes(b"this is not a PDF")
    with pytest.raises(worker.ParseFailure) as caught:
        worker.parse_document(
            path, publication_id=PUBLICATION, pdf_sha256=worker._sha256_file(path), caps=_caps()
        )
    assert caught.value.reason_code == "pdf_unreadable"


def test_run_once_writes_the_sidecar_markdown_and_status_last(tmp_path: Path) -> None:
    admit = tmp_path / "admit"
    out = tmp_path / "out"
    out.mkdir()
    pdf = _pdf(tmp_path)
    directory = spool.admit_dir(admit, JOB)
    directory.mkdir(parents=True)
    pdf_bytes = pdf.read_bytes()
    (directory / "paper.pdf").write_bytes(pdf_bytes)
    request = ParseJob(
        kind="request",
        parse_job_id=JOB,
        publication_id=PUBLICATION,
        pdf_filename="paper.pdf",
        pdf_sha256=sha256_hex(pdf_bytes),
        pdf_bytes=len(pdf_bytes),
        caps=_caps(),
        splitter_version=worker.SPLITTER_VERSION,
    )
    spool.write_json_atomic(
        spool.request_path(admit, JOB), json.loads(request.model_dump_json())
    )
    assert worker.run_once(admit, out) == 1
    paths = spool.JobPaths(JOB, directory, spool.out_dir(out, JOB))
    status = ParseJob.from_untrusted_json(paths.status.read_bytes())
    assert status.state == "ok"
    assert status.sidecar_sha256 == sha256_hex((paths.out / "sidecar.json").read_bytes())
    assert status.markdown_sha256 == sha256_hex((paths.out / "markdown.md").read_bytes())
    assert status.crop_count == 0 and status.sentence_count == 2
    assert worker.run_once(admit, out) == 1  # a second pass sees the status and skips
    assert json.loads(paths.status.read_text(encoding="utf-8"))["state"] == "ok"


def test_run_once_reports_a_sha_mismatch_as_a_failed_status(tmp_path: Path) -> None:
    admit = tmp_path / "admit"
    out = tmp_path / "out"
    out.mkdir()
    directory = spool.admit_dir(admit, JOB)
    directory.mkdir(parents=True)
    (directory / "paper.pdf").write_bytes(b"whatever bytes")
    request = ParseJob(
        kind="request",
        parse_job_id=JOB,
        publication_id=PUBLICATION,
        pdf_filename="paper.pdf",
        pdf_sha256="0" * 64,
        pdf_bytes=14,
        caps=_caps(),
        splitter_version=worker.SPLITTER_VERSION,
    )
    spool.write_json_atomic(
        spool.request_path(admit, JOB), json.loads(request.model_dump_json())
    )
    worker.run_once(admit, out)
    status = ParseJob.from_untrusted_json(
        spool.status_path(out, JOB).read_bytes()
    )
    assert status.state == "failed"
    assert status.reason_code == "pdf_sha256_mismatch"
