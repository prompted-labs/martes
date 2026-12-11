"""The spool protocol: atomic writes, symlink refusal, and the two job documents (S06)."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from martes.contracts.parse_job import ParseCaps, ParseJob
from martes.parse import protocol as spool

PUBLICATION = "pub_" + "a" * 32
JOB = "job_" + "b" * 32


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


def _request(job: str = JOB) -> ParseJob:
    return ParseJob(
        kind="request",
        parse_job_id=job,
        publication_id=PUBLICATION,
        pdf_filename="paper.pdf",
        pdf_sha256="c" * 64,
        pdf_bytes=512,
        caps=_caps(),
        splitter_version="martes.split/1",
    )


def _status(job: str = JOB, state: str = "ok") -> ParseJob:
    return ParseJob(
        kind="status",
        parse_job_id=job,
        publication_id=PUBLICATION,
        state=state,  # type: ignore[arg-type]
        reason_code=None if state == "ok" else "parser_crashed",
        sidecar_sha256="d" * 64,
        markdown_sha256="e" * 64,
        markdown_bytes=12,
        crop_count=0,
        span_count=1,
        sentence_count=1,
        page_count=1,
        duration_ms=5,
    )


def test_write_then_read_request_round_trips(tmp_path: Path) -> None:
    admit = tmp_path / "admit"
    directory = spool.admit_dir(admit, JOB)
    directory.mkdir(parents=True)
    path = spool.request_path(admit, JOB)
    spool.write_json_atomic(path, json.loads(_request().model_dump_json()))
    read = spool.read_request(path)
    assert read == _request()
    assert read.kind == "request"


def test_read_request_refuses_a_symlink(tmp_path: Path) -> None:
    admit = tmp_path / "admit"
    directory = spool.admit_dir(admit, JOB)
    directory.mkdir(parents=True)
    real = tmp_path / "elsewhere.json"
    real.write_text(_request().model_dump_json(), encoding="utf-8")
    link = spool.request_path(admit, JOB)
    os.symlink(real, link)
    with pytest.raises(OSError):
        spool.read_request(link)


def test_read_request_refuses_an_oversized_document(tmp_path: Path) -> None:
    path = tmp_path / "request.json"
    path.write_bytes(b"{" + b" " * (spool.MAX_REQUEST_BYTES + 1) + b"}")
    with pytest.raises(OSError):
        spool.read_request(path)


def test_read_request_refuses_a_status_document(tmp_path: Path) -> None:
    path = tmp_path / "request.json"
    spool.write_json_atomic(path, json.loads(_status().model_dump_json()))
    with pytest.raises(ValueError):
        spool.read_request(path)


def test_iter_requests_finds_directories_only_and_skips_symlinks(tmp_path: Path) -> None:
    admit = tmp_path / "admit"
    admit.mkdir()
    for job in (JOB, "job_" + "1" * 32):
        directory = spool.admit_dir(admit, job)
        directory.mkdir()
        spool.write_json_atomic(spool.request_path(admit, job), {"x": 1})
    (admit / "not-a-job.txt").write_text("no", encoding="utf-8")
    target = tmp_path / "outside"
    target.mkdir()
    spool.write_json_atomic(target / "request.json", {"x": 1})
    os.symlink(target, admit / ("job_" + "2" * 32))
    found = [path.parent.name for path in spool.iter_requests(admit)]
    assert found == sorted([JOB, "job_" + "1" * 32])
    assert list(spool.iter_requests(tmp_path / "missing")) == []


def test_write_bytes_atomic_leaves_no_temporary_file(tmp_path: Path) -> None:
    path = tmp_path / "markdown.md"
    spool.write_bytes_atomic(path, b"one sentence.\n")
    assert path.read_bytes() == b"one sentence.\n"
    assert [item.name for item in tmp_path.iterdir()] == ["markdown.md"]


def test_publish_output_dir_refuses_an_existing_job(tmp_path: Path) -> None:
    temporary = tmp_path / f"{JOB}.tmp"
    final = tmp_path / JOB
    temporary.mkdir()
    final.mkdir()
    with pytest.raises(FileExistsError):
        spool.publish_output_dir(temporary, final)
    assert temporary.is_dir()


def test_write_status_creates_the_out_directory_and_leaves_status_last(tmp_path: Path) -> None:
    out = tmp_path / "out"
    out.mkdir()
    paths = spool.JobPaths(JOB, tmp_path / "admit" / JOB, spool.out_dir(out, JOB))
    spool.write_status(paths, _status())
    assert paths.status.is_file()
    written = json.loads(paths.status.read_text(encoding="utf-8"))
    assert written["kind"] == "status"
    assert written["state"] == "ok"


def test_remove_job_dirs_deletes_both_trees(tmp_path: Path) -> None:
    admit = tmp_path / "admit"
    out = tmp_path / "out"
    for root in (admit, out):
        directory = root / JOB
        (directory / "nested").mkdir(parents=True)
        (directory / "nested" / "file").write_bytes(b"x")
    spool.remove_job_dirs(admit, out, JOB)
    assert not (admit / JOB).exists()
    assert not (out / JOB).exists()


def test_write_status_refuses_a_status_with_a_reason_when_ok() -> None:
    with pytest.raises(Exception):  # noqa: B017 - the contract's PydanticCustomError
        ParseJob(
            kind="status",
            parse_job_id=JOB,
            publication_id=PUBLICATION,
            state="ok",
            reason_code="parser_crashed",
            sidecar_sha256="d" * 64,
            markdown_sha256="e" * 64,
            markdown_bytes=0,
            crop_count=0,
            span_count=0,
            sentence_count=0,
            page_count=0,
            duration_ms=0,
        )
