"""The engine side of the parser spool (S07; design §B.2, §B.6.4).

A real ``ContentStore`` on a temporary data directory: the request is written, the status is
polled at the pinned interval, a terminal status is honoured, the output is verified and ingested
into CAS, and **both** job directories are removed on every path. The parser itself is S06's;
here its output is placed exactly where the worker puts it.

The success path writes the sidecar under the design's ``parse`` CAS kind (§B.10.1, §D.2). The
driver extended this step's fence to admit the three new kinds in ``evidence/cas.py``; the
markdown and crops keep their existing kinds.
"""

from __future__ import annotations

import asyncio
import hashlib
from collections.abc import Callable
from pathlib import Path
from typing import Any

from martes.contracts.parse import PageOffset, Parse, ParsedPage, ParseSpan
from martes.contracts.parse_job import ParseJob
from martes.contracts.publish import Publication
from martes.evidence.cas import ContentStore
from martes.orchestrate.ingest import ParseStage
from martes.orchestrate.stage import Stage
from martes.parse import protocol as spool
from martes.parse import worker
from martes.state.datadir import prepare_data_directory

PUBLICATION = "pub_" + "a" * 32
OTHER_PUBLICATION = "pub_" + "c" * 32
JOB = "job_" + "b" * 32
PDF = b"%PDF-1.7 synthetic paper bytes"
MARKDOWN = b"One sentence.\n"
CROP = b"\x89PNG synthetic crop"
ZERO_SHA = "0" * 64
STAGED_AT = "2026-12-07T00:00:00Z"


class Clock:
    """A monotonic clock the test advances through ``sleep``, so no wall clock is waited on."""

    def __init__(self) -> None:
        self.now = 0.0
        self.capture: Callable[[], None] | None = None

    def __call__(self) -> float:
        return self.now

    async def sleep(self, seconds: float) -> None:
        if self.capture is not None:
            capture, self.capture = self.capture, None
            capture()
        self.now += seconds


def _publication(*, publication_id: str = PUBLICATION, pdf_sha256: str | None) -> Publication:
    values: dict[str, Any] = {
        "publication_id": publication_id,
        "doi": "10.1234/example",
        "inbox_job_id": "inbox:run1:1",
        "pdf_sha256": pdf_sha256,
        "parse_sha256": None,
        "markdown_sha256": None,
        "jsonld_sha256": None,
        "ontology_version": None,
        "graph_iri": None,
        "value_count": 0,
        "crop_count": 0,
        "claim_count": 0,
        "point_count": 0,
        "state": "staged",
        "failed_stage": None,
        "reason_code": None,
        "staged_at": STAGED_AT,
        "committed_at": None,
    }
    return Publication(**values)


def _store(tmp_path: Path) -> tuple[ContentStore, str]:
    store = ContentStore(prepare_data_directory(tmp_path / "data"))
    return store, store.put(PDF, kind="pdf", tainted=False)


def _sidecar(publication_id: str, pdf_sha: str, markdown_sha: str) -> Parse:
    return Parse(
        publication_id=publication_id,
        pdf_sha256=pdf_sha,
        parser_version="pymupdf-2.2+m3.1",
        splitter_version="martes.split/1",
        markdown_sha256=markdown_sha,
        page_count=1,
        transcription_applied=[],
        pages=[ParsedPage.model_validate({"page": 1, "class": "digital"})],
        page_offsets=[PageOffset(page=1, byte_offset=0)],
        sections=[],
        sentence_count=1,
        span_count=1,
        title_sha256="d" * 64,
        abstract_sha256="e" * 64,
        spans=[
            ParseSpan(
                span_id="spn_" + "f" * 32,
                page=1,
                section=None,
                origin="text",
                bbox=[0.0, 0.0, 10.0, 10.0],
                sentence_hash="a" * 64,
            )
        ],
    )


def _paths(admit: Path, out: Path) -> spool.JobPaths:
    return spool.JobPaths(
        parse_job_id=JOB,
        admit=spool.admit_dir(admit, JOB),
        out=spool.out_dir(out, JOB),
    )


def _status(
    *,
    state: str = "ok",
    reason: str | None = None,
    publication_id: str = PUBLICATION,
    sidecar_sha: str = ZERO_SHA,
    markdown_sha: str = ZERO_SHA,
    markdown_bytes: int = 0,
    crop_count: int = 0,
) -> ParseJob:
    return ParseJob(
        kind="status",
        parse_job_id=JOB,
        publication_id=publication_id,
        state=state,  # type: ignore[arg-type]
        reason_code=reason,  # type: ignore[arg-type]
        sidecar_sha256=sidecar_sha,
        markdown_sha256=markdown_sha,
        markdown_bytes=markdown_bytes,
        crop_count=crop_count,
        span_count=1,
        sentence_count=1,
        page_count=1,
        duration_ms=1,
    )


def _place_ok(
    admit: Path,
    out: Path,
    *,
    publication_id: str = PUBLICATION,
    pdf_sha: str,
    crops: tuple[bytes, ...] = (),
    markdown: bytes = MARKDOWN,
    write_markdown: bool = True,
    crop_names: tuple[str, ...] | None = None,
    markdown_sha: str | None = None,
    extra: str | None = None,
) -> ParseJob:
    """Write the parser's ``ok`` output exactly where ``worker._process`` publishes it."""
    paths = _paths(admit, out)
    paths.out.mkdir(parents=True)
    md_sha = hashlib.sha256(markdown).hexdigest()
    sidecar_bytes = _sidecar(publication_id, pdf_sha, md_sha).model_dump_json().encode()
    spool.write_bytes_atomic(paths.output(spool.SIDECAR_NAME), sidecar_bytes)
    if write_markdown:
        spool.write_bytes_atomic(paths.output(spool.MARKDOWN_NAME), markdown)
    if crops:
        crop_dir = paths.output(spool.CROPS_DIRNAME)
        crop_dir.mkdir()
        names = crop_names or tuple(hashlib.sha256(blob).hexdigest() + ".png" for blob in crops)
        for name, blob in zip(names, crops, strict=True):
            spool.write_bytes_atomic(crop_dir / name, blob)
    if extra is not None:
        spool.write_bytes_atomic(paths.output(extra), b"unexpected")
    status = _status(
        publication_id=publication_id,
        sidecar_sha=hashlib.sha256(sidecar_bytes).hexdigest(),
        markdown_sha=markdown_sha if markdown_sha is not None else md_sha,
        markdown_bytes=len(markdown),
        crop_count=len(crop_names) if crop_names is not None else len(crops),
    )
    spool.write_status(paths, status)
    return status


def _stage(
    store: ContentStore, admit: Path, out: Path, clock: Clock, **over: Any
) -> ParseStage:
    return ParseStage(
        store=store,
        admit_root=admit,
        out_root=out,
        clock=clock,
        sleep=clock.sleep,
        new_job_id=lambda: JOB,
        **over,
    )


def _gone(admit: Path, out: Path) -> bool:
    return not _paths(admit, out).admit.exists() and not _paths(admit, out).out.exists()


def test_the_stage_defaults_are_the_pinned_spool_constants(tmp_path: Path) -> None:
    store, _ = _store(tmp_path)
    stage = ParseStage(store=store)

    assert stage.admit_root == spool.SPOOL_ADMIT and stage.out_root == spool.SPOOL_OUT
    assert stage.deadline_s == 320 and stage.poll_interval_s == 0.25
    assert spool.PARSER_WALL_CLOCK_S < stage.deadline_s


def test_the_parse_stage_implements_the_frozen_seam(tmp_path: Path) -> None:
    store, _ = _store(tmp_path)

    stage: Stage = ParseStage(store=store)

    assert isinstance(stage, Stage)


def test_the_request_carries_the_pdf_hash_the_pinned_caps_and_the_splitter_version(
    tmp_path: Path,
) -> None:
    store, pdf_sha = _store(tmp_path)
    admit, out = tmp_path / "admit", tmp_path / "spool"
    admit.mkdir()
    clock = Clock()
    captured: list[tuple[ParseJob, bytes]] = []
    clock.capture = lambda: captured.append(
        (
            spool.read_request(spool.request_path(admit, JOB)),
            (spool.admit_dir(admit, JOB) / "paper.pdf").read_bytes(),
        )
    )

    row = asyncio.run(
        _stage(store, admit, out, clock, deadline_s=0.25, poll_interval_s=0.25).run(
            _publication(pdf_sha256=pdf_sha)
        )
    )

    assert row.state == "failed" and row.reason_code == "parser_timeout"
    request, pdf_bytes = captured[0]
    assert (request.kind, request.parse_job_id, request.publication_id) == (
        "request",
        JOB,
        PUBLICATION,
    )
    assert request.pdf_filename == "paper.pdf"
    assert request.pdf_sha256 == pdf_sha and request.pdf_bytes == len(PDF)
    assert request.caps == worker.DEFAULT_CAPS
    assert request.splitter_version == worker.SPLITTER_VERSION
    assert pdf_bytes == PDF
    assert _gone(admit, out)


def test_a_parser_failure_status_is_recorded_with_its_closed_reason_and_cleans_up(
    tmp_path: Path,
) -> None:
    store, pdf_sha = _store(tmp_path)
    admit, out = tmp_path / "admit", tmp_path / "spool"
    admit.mkdir()
    out.mkdir()
    paths = _paths(admit, out)
    spool.write_status(paths, _status(state="failed", reason="spans_over_budget"))

    row = asyncio.run(
        _stage(store, admit, out, Clock()).run(_publication(pdf_sha256=pdf_sha))
    )

    assert row.state == "failed" and row.reason_code == "spans_over_budget"
    assert _gone(admit, out)


def test_a_missing_status_times_out_with_parser_timeout_and_cleans_up(tmp_path: Path) -> None:
    store, pdf_sha = _store(tmp_path)
    admit, out = tmp_path / "admit", tmp_path / "spool"
    admit.mkdir()
    out.mkdir()

    row = asyncio.run(
        _stage(store, admit, out, Clock(), deadline_s=0.25, poll_interval_s=0.25).run(
            _publication(pdf_sha256=pdf_sha)
        )
    )

    assert row.state == "failed" and row.reason_code == "parser_timeout"
    assert _gone(admit, out)


def test_a_malformed_status_is_a_parser_failure(tmp_path: Path) -> None:
    store, pdf_sha = _store(tmp_path)
    admit, out = tmp_path / "admit", tmp_path / "spool"
    admit.mkdir()
    paths = _paths(admit, out)
    paths.out.mkdir(parents=True)
    paths.status.write_text("not a contract", encoding="utf-8")

    row = asyncio.run(
        _stage(store, admit, out, Clock()).run(_publication(pdf_sha256=pdf_sha))
    )

    assert row.state == "failed" and row.reason_code == "parser_failed"
    assert _gone(admit, out)


def test_a_status_from_another_publication_is_a_parser_failure(tmp_path: Path) -> None:
    store, pdf_sha = _store(tmp_path)
    admit, out = tmp_path / "admit", tmp_path / "spool"
    admit.mkdir()
    _place_ok(admit, out, publication_id=OTHER_PUBLICATION, pdf_sha=pdf_sha)

    row = asyncio.run(
        _stage(store, admit, out, Clock()).run(_publication(pdf_sha256=pdf_sha))
    )

    assert row.state == "failed" and row.reason_code == "parser_failed"
    assert _gone(admit, out)


def test_a_missing_output_is_incomplete(tmp_path: Path) -> None:
    store, pdf_sha = _store(tmp_path)
    admit, out = tmp_path / "admit", tmp_path / "spool"
    admit.mkdir()
    _place_ok(admit, out, pdf_sha=pdf_sha, write_markdown=False)

    row = asyncio.run(
        _stage(store, admit, out, Clock()).run(_publication(pdf_sha256=pdf_sha))
    )

    assert row.state == "failed" and row.reason_code == "parser_output_incomplete"
    assert _gone(admit, out)


def test_an_unexpected_extra_output_is_refused(tmp_path: Path) -> None:
    store, pdf_sha = _store(tmp_path)
    admit, out = tmp_path / "admit", tmp_path / "spool"
    admit.mkdir()
    _place_ok(admit, out, pdf_sha=pdf_sha, extra="extra.bin")

    row = asyncio.run(
        _stage(store, admit, out, Clock()).run(_publication(pdf_sha256=pdf_sha))
    )

    assert row.state == "failed" and row.reason_code == "parser_output_unexpected_extra"
    assert _gone(admit, out)


def test_a_markdown_hash_mismatch_is_refused(tmp_path: Path) -> None:
    store, pdf_sha = _store(tmp_path)
    admit, out = tmp_path / "admit", tmp_path / "spool"
    admit.mkdir()
    _place_ok(admit, out, pdf_sha=pdf_sha, markdown_sha=ZERO_SHA)

    row = asyncio.run(
        _stage(store, admit, out, Clock()).run(_publication(pdf_sha256=pdf_sha))
    )

    assert row.state == "failed" and row.reason_code == "parser_output_hash_mismatch"
    assert _gone(admit, out)


def test_a_crop_count_mismatch_is_incomplete(tmp_path: Path) -> None:
    store, pdf_sha = _store(tmp_path)
    admit, out = tmp_path / "admit", tmp_path / "spool"
    admit.mkdir()
    paths = _paths(admit, out)
    paths.out.mkdir(parents=True)
    sidecar_bytes = _sidecar(PUBLICATION, pdf_sha, hashlib.sha256(MARKDOWN).hexdigest())
    spool.write_bytes_atomic(
        paths.output(spool.SIDECAR_NAME), sidecar_bytes.model_dump_json().encode()
    )
    spool.write_bytes_atomic(paths.output(spool.MARKDOWN_NAME), MARKDOWN)
    spool.write_status(
        paths,
        _status(
            sidecar_sha=hashlib.sha256(sidecar_bytes.model_dump_json().encode()).hexdigest(),
            markdown_sha=hashlib.sha256(MARKDOWN).hexdigest(),
            markdown_bytes=len(MARKDOWN),
            crop_count=1,
        ),
    )

    row = asyncio.run(
        _stage(store, admit, out, Clock()).run(_publication(pdf_sha256=pdf_sha))
    )

    assert row.state == "failed" and row.reason_code == "parser_output_incomplete"
    assert _gone(admit, out)


def test_a_crop_file_not_named_by_its_hash_is_refused(tmp_path: Path) -> None:
    store, pdf_sha = _store(tmp_path)
    admit, out = tmp_path / "admit", tmp_path / "spool"
    admit.mkdir()
    _place_ok(admit, out, pdf_sha=pdf_sha, crops=(CROP,), crop_names=("deadbeef.png",))

    row = asyncio.run(
        _stage(store, admit, out, Clock()).run(_publication(pdf_sha256=pdf_sha))
    )

    assert row.state == "failed" and row.reason_code == "parser_output_unexpected_extra"
    assert _gone(admit, out)


def test_an_oversized_output_is_refused(tmp_path: Path) -> None:
    store, pdf_sha = _store(tmp_path)
    admit, out = tmp_path / "admit", tmp_path / "spool"
    admit.mkdir()
    _place_ok(admit, out, pdf_sha=pdf_sha)
    sidecar_bytes = _sidecar(
        PUBLICATION, pdf_sha, hashlib.sha256(MARKDOWN).hexdigest()
    ).model_dump_json().encode()
    limit = len(sidecar_bytes) + len(MARKDOWN) - 1

    row = asyncio.run(
        _stage(store, admit, out, Clock(), out_limit=limit).run(
            _publication(pdf_sha256=pdf_sha)
        )
    )

    assert row.state == "failed" and row.reason_code == "parser_output_oversized"
    assert _gone(admit, out)


def test_a_publication_without_a_pdf_is_a_parser_failure(tmp_path: Path) -> None:
    store, _ = _store(tmp_path)
    admit, out = tmp_path / "admit", tmp_path / "spool"
    admit.mkdir()

    row = asyncio.run(
        _stage(store, admit, out, Clock()).run(_publication(pdf_sha256=None))
    )

    assert row.state == "failed" and row.reason_code == "parser_failed"
    assert _gone(admit, out)


def test_the_parse_row_is_the_contract_row(tmp_path: Path) -> None:
    store, pdf_sha = _store(tmp_path)
    admit, out = tmp_path / "admit", tmp_path / "spool"
    admit.mkdir()
    _place_ok(admit, out, pdf_sha=pdf_sha, markdown_sha=ZERO_SHA)

    row = asyncio.run(
        _stage(store, admit, out, Clock()).run(_publication(pdf_sha256=pdf_sha))
    )

    assert row.publication_id == PUBLICATION
    assert row.stage == "parse" and row.seq == 2
    assert len(row.started_at) == 20 and row.started_at.endswith("Z")
    assert row.duration_ms >= 0


def test_a_completed_parse_ingests_its_outputs_into_cas_and_deletes_both_dirs(
    tmp_path: Path,
) -> None:
    store, pdf_sha = _store(tmp_path)
    admit, out = tmp_path / "admit", tmp_path / "spool"
    admit.mkdir()
    _place_ok(admit, out, pdf_sha=pdf_sha, crops=(CROP,))

    row = asyncio.run(
        _stage(store, admit, out, Clock()).run(_publication(pdf_sha256=pdf_sha))
    )

    assert row.state == "ok" and row.reason_code is None
    md_sha = hashlib.sha256(MARKDOWN).hexdigest()
    crop_sha = hashlib.sha256(CROP).hexdigest()
    assert store.get(md_sha) == MARKDOWN
    assert store.get(crop_sha) == CROP
    assert _gone(admit, out)
