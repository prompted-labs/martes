"""The engine side of the visual channel (S84b; design 8c §1, 8d §D, 8e §2).

The parse stage already verifies the sidecar, markdown and crops; this file covers the optional
``visuals.json`` the parser writes beside them. The stage accepts it when present, parses it only
through ``contracts.visuals.parse_visuals`` (there is no second closed parse), bounds each
region's ``page`` by the sidecar's page count, and cross-checks each ``image_sha256`` against the
crop set the engine built and hashed itself. A well-formed document is stored under the
``visuals`` CAS kind and its digest lands on ``ParseArtifact.visuals_sha256``.

Every value here is synthetic. The engine reads a real ``ContentStore`` on a temporary data
directory; the parser's output is placed exactly where ``worker._process`` writes it.
"""

from __future__ import annotations

import asyncio
import hashlib
import inspect
import json
from pathlib import Path
from typing import Any

import pytest

from martes.contracts.parse import PageOffset, Parse, ParsedPage, ParseSpan
from martes.contracts.parse_job import ParseJob
from martes.contracts.publish import Publication
from martes.contracts.visuals import parse_visuals as contract_parse_visuals
from martes.evidence.cas import ContentStore
from martes.orchestrate.ingest import ParseArtifact, ParseStage
from martes.parse import protocol as spool
from martes.state.datadir import prepare_data_directory

PUBLICATION = "pub_" + "a" * 32
JOB = "job_" + "b" * 32
PDF = b"%PDF-1.7 synthetic paper bytes"
MARKDOWN = b"One sentence.\n"
CROP = b"\x89PNG synthetic crop"
DPI = 150
ABSENT_SHA = hashlib.sha256(b"no such crop").hexdigest()


def _publication(*, pdf_sha256: str | None) -> Publication:
    return Publication(
        publication_id=PUBLICATION,
        doi="10.1234/example",
        inbox_job_id="inbox:run1:1",
        pdf_sha256=pdf_sha256,
        parse_sha256=None,
        markdown_sha256=None,
        jsonld_sha256=None,
        ontology_version=None,
        graph_iri=None,
        value_count=0,
        crop_count=0,
        claim_count=0,
        point_count=0,
        state="staged",
        failed_stage=None,
        reason_code=None,
        staged_at="2026-12-07T00:00:00Z",
        committed_at=None,
    )


def _sidecar(pdf_sha: str, markdown_sha: str, *, page_count: int = 1) -> Parse:
    return Parse(
        publication_id=PUBLICATION,
        pdf_sha256=pdf_sha,
        parser_version="pymupdf-2.2+m3.1",
        splitter_version="martes.split/1",
        markdown_sha256=markdown_sha,
        page_count=page_count,
        transcription_applied=[],
        pages=[
            ParsedPage.model_validate({"page": page, "class": "digital"})
            for page in range(1, page_count + 1)
        ],
        page_offsets=[PageOffset(page=page, byte_offset=0) for page in range(1, page_count + 1)],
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


def _region(
    image_sha256: str,
    *,
    page: int = 1,
    bbox: list[float] | None = None,
) -> dict[str, Any]:
    """One ``VisualRegion`` as the parser's own document writes it (the exact key set)."""
    return {
        "page": page,
        "bbox": bbox if bbox is not None else [0.0, 0.0, 100.0, 100.0],
        "image_sha256": image_sha256,
        "pixel_width": 64,
        "pixel_height": 64,
        "dpi": DPI,
    }


def _visuals_document(figures: list[dict[str, Any]]) -> bytes:
    document = {"schema": "martes.visuals/1", "figures": figures}
    return json.dumps(document).encode()


def _paths(out: Path) -> spool.JobPaths:
    return spool.JobPaths(parse_job_id=JOB, admit=out.parent / "admit" / JOB, out=out / JOB)


def _status(
    *,
    sidecar_sha: str,
    markdown_sha: str,
    crop_count: int,
    page_count: int = 1,
) -> ParseJob:
    return ParseJob(
        kind="status",
        parse_job_id=JOB,
        publication_id=PUBLICATION,
        state="ok",
        sidecar_sha256=sidecar_sha,
        markdown_sha256=markdown_sha,
        markdown_bytes=len(MARKDOWN),
        crop_count=crop_count,
        span_count=1,
        sentence_count=1,
        page_count=page_count,
        duration_ms=1,
    )


def _place(
    out: Path,
    pdf_sha: str,
    *,
    page_count: int = 1,
    crops: tuple[bytes, ...] = (),
    visuals: bytes | None = None,
) -> tuple[spool.JobPaths, ParseJob]:
    """Write the parser's ``ok`` output exactly where ``worker._process`` publishes it."""
    paths = _paths(out)
    paths.out.mkdir(parents=True)
    md_sha = hashlib.sha256(MARKDOWN).hexdigest()
    sidecar_bytes = _sidecar(pdf_sha, md_sha, page_count=page_count).model_dump_json().encode()
    spool.write_bytes_atomic(paths.output(spool.SIDECAR_NAME), sidecar_bytes)
    spool.write_bytes_atomic(paths.output(spool.MARKDOWN_NAME), MARKDOWN)
    if crops:
        crop_dir = paths.output(spool.CROPS_DIRNAME)
        crop_dir.mkdir()
        for blob in crops:
            name = hashlib.sha256(blob).hexdigest() + ".png"
            spool.write_bytes_atomic(crop_dir / name, blob)
    if visuals is not None:
        spool.write_bytes_atomic(paths.output(spool.VISUALS_NAME), visuals)
    status = _status(
        sidecar_sha=hashlib.sha256(sidecar_bytes).hexdigest(),
        markdown_sha=md_sha,
        crop_count=len(crops),
        page_count=page_count,
    )
    spool.write_status(paths, status)
    return paths, status


def _ingest(
    tmp_path: Path,
    *,
    page_count: int = 1,
    crops: tuple[bytes, ...] = (),
    visuals: bytes | None = None,
    out_limit: int | None = None,
) -> tuple[str | None, ParseArtifact | None, ContentStore]:
    store = ContentStore(prepare_data_directory(tmp_path / "data"))
    pdf_sha = store.put(PDF, kind="pdf", tainted=False)
    paths, status = _place(
        tmp_path / "spool", pdf_sha, page_count=page_count, crops=crops, visuals=visuals
    )
    over: dict[str, Any] = {} if out_limit is None else {"out_limit": out_limit}
    stage = ParseStage(store=store, **over)
    reason, artifact = stage._ingest(paths, status, _publication(pdf_sha256=pdf_sha))
    return reason, artifact, store


class _Sink:
    """The wire pass's seat: keeps the artifact an ``ok`` parse delivered."""

    def __init__(self) -> None:
        self.artifacts: list[ParseArtifact] = []

    def deliver(self, artifact: ParseArtifact) -> None:
        self.artifacts.append(artifact)


def test_a_parse_carrying_visuals_succeeds_and_stores_the_document(tmp_path: Path) -> None:
    crop_sha = hashlib.sha256(CROP).hexdigest()
    visuals = _visuals_document([_region(crop_sha)])

    reason, artifact, store = _ingest(tmp_path, crops=(CROP,), visuals=visuals)

    assert reason is None and artifact is not None
    assert artifact.crop_count == 1
    assert artifact.visuals_sha256 == hashlib.sha256(visuals).hexdigest()
    assert store.get(artifact.visuals_sha256) == visuals


def test_the_visuals_document_is_optional_and_the_field_is_none_without_it(tmp_path: Path) -> None:
    reason, artifact, _ = _ingest(tmp_path, crops=(CROP,))

    assert reason is None and artifact is not None
    assert artifact.visuals_sha256 is None
    # The field is declared with a default, so every existing producer stays valid (S84b).
    assert ParseArtifact("a" * 64, "b" * 64, 0).visuals_sha256 is None


def test_a_parse_with_visuals_flows_through_the_stage_to_the_sink(tmp_path: Path) -> None:
    store = ContentStore(prepare_data_directory(tmp_path / "data"))
    pdf_sha = store.put(PDF, kind="pdf", tainted=False)
    crop_sha = hashlib.sha256(CROP).hexdigest()
    visuals = _visuals_document([_region(crop_sha)])
    _place(tmp_path / "spool", pdf_sha, crops=(CROP,), visuals=visuals)
    (tmp_path / "admit").mkdir()
    sink = _Sink()

    row = asyncio.run(
        ParseStage(
            store=store,
            admit_root=tmp_path / "admit",
            out_root=tmp_path / "spool",
            new_job_id=lambda: JOB,
            sink=sink,
        ).run(_publication(pdf_sha256=pdf_sha))
    )

    assert row.state == "ok" and row.reason_code is None
    assert len(sink.artifacts) == 1
    artifact = sink.artifacts[0]
    assert artifact.visuals_sha256 == hashlib.sha256(visuals).hexdigest()
    assert store.get(artifact.visuals_sha256) == visuals


def test_a_malformed_visuals_document_is_a_parser_failure(tmp_path: Path) -> None:
    reason, artifact, _ = _ingest(tmp_path, crops=(CROP,), visuals=b"not a contract")

    assert reason == "parser_failed" and artifact is None


def test_a_bad_bbox_is_a_parser_failure(tmp_path: Path) -> None:
    crop_sha = hashlib.sha256(CROP).hexdigest()
    visuals = _visuals_document([_region(crop_sha, bbox=[-1.0, 0.0, 5.0, 5.0])])

    reason, artifact, _ = _ingest(tmp_path, crops=(CROP,), visuals=visuals)

    assert reason == "parser_failed" and artifact is None


def test_a_page_beyond_the_sidecar_is_a_parser_failure(tmp_path: Path) -> None:
    crop_sha = hashlib.sha256(CROP).hexdigest()
    visuals = _visuals_document([_region(crop_sha, page=2)])

    reason, artifact, _ = _ingest(tmp_path, page_count=1, crops=(CROP,), visuals=visuals)

    assert reason == "parser_failed" and artifact is None


def test_a_region_on_the_last_page_is_accepted(tmp_path: Path) -> None:
    crop_sha = hashlib.sha256(CROP).hexdigest()
    visuals = _visuals_document([_region(crop_sha, page=2)])

    reason, artifact, _ = _ingest(tmp_path, page_count=2, crops=(CROP,), visuals=visuals)

    assert reason is None and artifact is not None
    assert artifact.visuals_sha256 == hashlib.sha256(visuals).hexdigest()


def test_a_region_naming_no_accepted_crop_is_incomplete(tmp_path: Path) -> None:
    visuals = _visuals_document([_region(ABSENT_SHA)])

    reason, artifact, _ = _ingest(tmp_path, crops=(CROP,), visuals=visuals)

    assert reason == "parser_output_incomplete" and artifact is None


def test_a_region_naming_a_crop_the_engine_did_not_hash_is_incomplete(tmp_path: Path) -> None:
    """The cross-check is reference integrity: the sha must be one this job produced."""
    other = b"\x89PNG a different crop"
    visuals = _visuals_document([_region(hashlib.sha256(other).hexdigest())])

    reason, artifact, _ = _ingest(tmp_path, crops=(CROP,), visuals=visuals)

    assert reason == "parser_output_incomplete" and artifact is None


def test_a_non_hex_sha_is_unexpected_extra(tmp_path: Path) -> None:
    visuals = _visuals_document([_region("z" * 64)])

    reason, artifact, _ = _ingest(tmp_path, crops=(CROP,), visuals=visuals)

    assert reason == "parser_output_unexpected_extra" and artifact is None


def test_a_duplicate_region_is_unexpected_extra(tmp_path: Path) -> None:
    crop_sha = hashlib.sha256(CROP).hexdigest()
    visuals = _visuals_document([_region(crop_sha), _region(crop_sha)])

    reason, artifact, _ = _ingest(tmp_path, crops=(CROP,), visuals=visuals)

    assert reason == "parser_output_unexpected_extra" and artifact is None


def test_the_visuals_bytes_count_against_the_output_limit(tmp_path: Path) -> None:
    crop_sha = hashlib.sha256(CROP).hexdigest()
    visuals = _visuals_document([_region(crop_sha)])
    store = ContentStore(prepare_data_directory(tmp_path / "data"))
    pdf_sha = store.put(PDF, kind="pdf", tainted=False)
    paths, status = _place(tmp_path / "spool", pdf_sha, crops=(CROP,), visuals=visuals)
    sidecar_bytes = paths.output(spool.SIDECAR_NAME).read_bytes()
    limit = len(sidecar_bytes) + len(MARKDOWN) + len(CROP) + len(visuals) - 1

    stage = ParseStage(store=store, out_limit=limit)
    reason, artifact = stage._ingest(paths, status, _publication(pdf_sha256=pdf_sha))

    assert reason == "parser_output_oversized" and artifact is None


def test_ingest_calls_the_one_closed_parse(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    crop_sha = hashlib.sha256(CROP).hexdigest()
    visuals = _visuals_document([_region(crop_sha)])
    calls: list[bytes] = []

    def recording(raw: str | bytes) -> Any:
        calls.append(raw if isinstance(raw, bytes) else raw.encode())
        return contract_parse_visuals(raw)

    monkeypatch.setattr("martes.orchestrate.ingest.parse_visuals", recording)

    reason, artifact, _ = _ingest(tmp_path, crops=(CROP,), visuals=visuals)

    assert reason is None and artifact is not None
    assert calls == [visuals]


def test_ingest_defines_no_second_closed_parse() -> None:
    source = inspect.getsource(ParseStage._ingest)

    # One closed parse of the sidecar, and the one ``parse_visuals`` call — no inline model.
    assert source.count("from_untrusted") == 1
    assert source.count("parse_visuals(") == 1


def test_an_unexpected_exception_from_the_parse_does_not_escape(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``parse_visuals`` may raise only ``ContractInvalid``; any other type is this stage's fault.

    This is SEC-A24-1's contract at the caller: an ``AttributeError`` from a model without
    ``contract_id`` must not reach the stage machine as an untyped fault (which abandons the run).
    """

    def broken(raw: str | bytes) -> Any:
        raise AttributeError("contract_id")

    monkeypatch.setattr("martes.orchestrate.ingest.parse_visuals", broken)
    crop_sha = hashlib.sha256(CROP).hexdigest()
    visuals = _visuals_document([_region(crop_sha)])

    reason, artifact, _ = _ingest(tmp_path, crops=(CROP,), visuals=visuals)

    assert reason == "parser_failed" and artifact is None
