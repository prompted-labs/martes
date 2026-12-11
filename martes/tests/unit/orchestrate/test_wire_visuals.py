"""The carrier: the parse artifact's visuals digest reaches both markdown limbs (S86; F79).

``S84b`` declares and populates ``ParseArtifact.visuals_sha256``; ``S70`` ships the one loader.
This file asserts the join between them, at the wire pass's own seam and nothing wider: the parse
sink declares nothing and **copies** the digest onto the wire state, and ``_wire_pipeline`` — when
the digest is set — reads the document from CAS **once** and builds both lists through
:mod:`martes.markdown.visuals`.

The precedence rule is proven **both ways**, because a one-sided test cannot tell "the CAS set
wins" from "the CAS set is ignored and the caller's arguments happen to be empty":

* digest set + empty caller arguments → both lists are non-empty (the F79 headline);
* digest set + non-empty caller arguments → the CAS values win and the caller's never appear;
* digest unset + non-empty caller arguments → the caller's arguments are the fallback.

The world's digest reaches the state through ``_ParseSink.deliver``, not by assignment, so the
copy itself is on the tested path. The stores are real (a temp data directory, a real SQLite
database): a page render's bytes are the crop blob the document names, so a loader that invented
bytes or an image would redden.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
from dataclasses import dataclass, fields
from pathlib import Path
from typing import Any

import pytest

from martes.contracts.inbox_job import InboxJob, InboxOaLocation
from martes.contracts.parse import Parse, ParsedPage
from martes.contracts.publish import Publication
from martes.contracts.transcription import Transcription
from martes.evidence.cas import ContentStore
from martes.markdown.crops import RenderedFigure
from martes.markdown.transcription import PageRender
from martes.markdown.visuals import page_id_for
from martes.orchestrate.ingest import (
    ParseArtifact,
    _ParseSink,
    _staged_publication,
    _wire_pipeline,
    _WireState,
)
from martes.parse import worker
from martes.state.database import Database
from martes.state.datadir import prepare_data_directory

PUBLICATION = "pub_" + "a" * 32
DOI = "10.1234/wire.visuals.1"
JOB_ID = "inbox:wire-visuals:1"
PDF = b"%PDF-1.7 synthetic carrier paper"
STAGED_AT = "2026-12-07T00:00:00Z"
PAGE_COUNT = 12

BODY_BOX = (10.0, 20.0, 110.0, 32.0)
# Page 11's figure and its caption's box: the caption's top edge sits 20 points under the
# figure's bottom edge, inside ``markdown.crops.MAX_CAPTION_GAP`` (96), so the pair yields one
# parent crop — the proof that the CAS figure list reached the crop limb.
FIGURE_BOX = (72.0, 90.0, 300.0, 300.0)
CAPTION_BOX = (10.0, 320.0, 400.0, 335.0)
CAPTION = "Figure 1 shows the capacity at 150 mAh/g."
# Page 12 is the scanned page; its one region is the page render the transcription limb consumes.
PAGE_12_BOX = (60.0, 150.0, 530.0, 390.0)
PAGE_12_TEXT = "The cell was cycled at 1 C."


# ---- fixtures --------------------------------------------------------------------------------


def _put_crop(store: ContentStore, seed: str) -> str:
    """Put one deterministic crop blob and return its digest."""
    blob = f"crop-png-bytes:{seed}".encode()
    digest = store.put(blob, kind="crop", tainted=False)
    assert digest == hashlib.sha256(blob).hexdigest()
    return digest


def _visuals_document(entries: list[dict[str, Any]]) -> bytes:
    return json.dumps({"schema": "martes.visuals/1", "figures": entries}).encode("utf-8")


def _region(*, page: int, bbox: tuple[float, float, float, float], sha: str) -> dict[str, Any]:
    return {
        "page": page,
        "bbox": list(bbox),
        "image_sha256": sha,
        "pixel_width": 940,
        "pixel_height": 480,
        "dpi": 150,
    }


def _sidecar_and_body() -> tuple[Parse, bytes]:
    """Twelve pages; page 12 is ``scanned_page``; page 11 carries the captioned figure's line."""
    spans = [
        worker.Span(page=page, bbox=BODY_BOX, origin="text", text=f"Page {page} body text.")
        for page in range(1, 11)
    ]
    spans.append(worker.Span(page=11, bbox=CAPTION_BOX, origin="text", text=CAPTION))
    spans.append(worker.Span(page=12, bbox=BODY_BOX, origin="text", text="Page 12 body text."))
    body, offsets = worker.assemble_markdown(PAGE_COUNT, spans)
    sidecar = worker.build_sidecar(
        publication_id=PUBLICATION,
        pdf_sha256=hashlib.sha256(PDF).hexdigest(),
        pages=[
            ParsedPage.model_validate(
                {
                    "page": page,
                    "class": "scanned" if page == 12 else "digital",
                    "reason_code": "scanned_page" if page == 12 else None,
                }
            )
            for page in range(1, PAGE_COUNT + 1)
        ],
        spans=spans,
        markdown=body,
        page_offsets=offsets,
        title="A title",
        abstract="An abstract.",
    )
    return sidecar, body


def _inbox_job(pdf_sha256: str) -> InboxJob:
    return InboxJob(
        job_id=JOB_ID,
        doi=DOI,
        doi_verified_by="crossref",
        resolver="unpaywall",
        oa_status="gold",
        license="cc-by-4.0",
        oa_location=InboxOaLocation(
            host="example.org",
            scheme="https",
            url_without_query_or_fragment="https://example.org/paper.pdf",
        ),
        location_query_stripped=False,
        sha256=pdf_sha256,
        byte_length=len(PDF),
        digest_source="oa_location",
        fetch_run_id="visuals1",
        evidence_id="ev-acquire-9f2c1e",
        created_at=STAGED_AT,
        contract_version="martes.inbox/2",
    )


def _publication() -> Publication:
    return _staged_publication(_inbox_job(hashlib.sha256(PDF).hexdigest()), PUBLICATION)


@dataclass(frozen=True)
class _World:
    """One parse's CAS digests, the wire state they land on, and the two crop blobs' digests."""

    store: ContentStore
    database: Database
    state: _WireState
    parse_sha256: str
    markdown_sha256: str
    visuals_sha256: str | None
    page11_sha: str
    page12_sha: str


def _world(tmp_path: Path, *, visuals: bool) -> _World:
    """A real store and database with one parse's sidecar, body, crops and (optionally) document."""
    directory = prepare_data_directory(tmp_path / "data")
    store = ContentStore(directory)
    database = Database.open(directory)
    sidecar, body = _sidecar_and_body()
    page11_sha = _put_crop(store, "page-11-figure")
    page12_sha = _put_crop(store, "page-12-render")
    inbox_job = _inbox_job(sidecar.pdf_sha256)
    state = _WireState(publication=_staged_publication(inbox_job, PUBLICATION), inbox_job=inbox_job)
    parse_sha256 = store.put(sidecar.model_dump_json().encode("utf-8"), kind="parse", tainted=False)
    markdown_sha256 = store.put(body, kind="markdown", tainted=False)
    visuals_sha256: str | None = None
    if visuals:
        document = _visuals_document(
            [
                _region(page=11, bbox=FIGURE_BOX, sha=page11_sha),
                _region(page=12, bbox=PAGE_12_BOX, sha=page12_sha),
            ]
        )
        visuals_sha256 = store.put(document, kind="visuals", tainted=False)
    return _World(
        store=store,
        database=database,
        state=state,
        parse_sha256=parse_sha256,
        markdown_sha256=markdown_sha256,
        visuals_sha256=visuals_sha256,
        page11_sha=page11_sha,
        page12_sha=page12_sha,
    )


def _deliver_parse(world: _World) -> None:
    """Hand the parse artifact to the wire pass through the sink — the one producer of the field."""
    _ParseSink(world.state).deliver(
        ParseArtifact(
            parse_sha256=world.parse_sha256,
            markdown_sha256=world.markdown_sha256,
            crop_count=2,
            visuals_sha256=world.visuals_sha256,
        )
    )


class _RecordingTranscriber:
    """The vision role's stand-in: returns a transcription and records the render it was given."""

    def __init__(self) -> None:
        self.renders: list[PageRender] = []

    async def transcribe(self, render: PageRender) -> Transcription:
        self.renders.append(render)
        return Transcription(page_id=render.page_id, text=PAGE_12_TEXT, numeric_tokens=[])


# ---- the state declares the digest and the sink copies it --------------------------------------


def test_the_wire_state_declares_the_visuals_digest_beside_the_crop_count() -> None:
    names = [field.name for field in fields(_WireState)]
    # The declaration is the artifact's, not a test's ad-hoc attribute: a plain dataclass accepts
    # an undeclared assignment, so only the field list can pin "S84b declares, S86 copies".
    assert "visuals_sha256" in names
    assert "crop_count" in names


def test_the_parse_sink_copies_the_visuals_digest() -> None:
    state = _WireState(publication=_publication(), inbox_job=_inbox_job("b" * 64))
    sink = _ParseSink(state)

    sink.deliver(
        ParseArtifact(
            parse_sha256="a" * 64,
            markdown_sha256="c" * 64,
            crop_count=2,
            visuals_sha256="d" * 64,
        )
    )
    assert state.visuals_sha256 == "d" * 64

    # A parse that wrote no document clears the field: the value is the artifact's, not a leftover.
    sink.deliver(ParseArtifact(parse_sha256="a" * 64, markdown_sha256="c" * 64, crop_count=0))
    assert state.visuals_sha256 is None


# ---- F79 — both limbs, from CAS, with empty caller arguments -----------------------------------


def test_the_cas_loaded_set_fills_both_limbs_with_empty_caller_arguments(
    tmp_path: Path,
) -> None:
    world = _world(tmp_path, visuals=True)
    _deliver_parse(world)
    transcriber = _RecordingTranscriber()

    pipeline = _wire_pipeline(
        world.state, world.store, world.database, transcriber, figures=(), renders=()
    )
    # Nothing is transcribed until the stage asks; the lists are the pipeline's, not a call's.
    assert transcriber.renders == []

    bundle = asyncio.run(pipeline.transcribe(row=world.state.inbox_job))
    assert [(outcome.page, outcome.page_id) for outcome in bundle.outcomes] == [
        (12, page_id_for(PUBLICATION, 12, world.page12_sha))
    ]
    assert [render.image for render in transcriber.renders] == [world.store.get(world.page12_sha)]

    assembly = pipeline.assemble(bundle)
    assert [(crop.page, crop.image_sha256) for crop in assembly.crops] == [(11, world.page11_sha)]


# ---- precedence, direction one — the CAS set wins ---------------------------------------------


def test_the_cas_set_wins_over_non_empty_caller_arguments(tmp_path: Path) -> None:
    world = _world(tmp_path, visuals=True)
    _deliver_parse(world)
    caller_sha = _put_crop(world.store, "caller-figure")
    caller_render = PageRender(
        page=12,
        page_id=page_id_for(PUBLICATION, 12, caller_sha),
        bbox=(0.0, 0.0, 10.0, 10.0),
        image=b"caller page image",
    )
    caller_figure = RenderedFigure(
        page=11,
        bbox=FIGURE_BOX,
        image_sha256=caller_sha,
        pixel_width=10,
        pixel_height=10,
        dpi=300,
    )
    transcriber = _RecordingTranscriber()

    pipeline = _wire_pipeline(
        world.state,
        world.store,
        world.database,
        transcriber,
        figures=(caller_figure,),
        renders=(caller_render,),
    )
    bundle = asyncio.run(pipeline.transcribe(row=world.state.inbox_job))

    assert bundle.outcomes[0].page_id == page_id_for(PUBLICATION, 12, world.page12_sha)
    assert bundle.outcomes[0].page_id != caller_render.page_id
    assert [render.image for render in transcriber.renders] == [world.store.get(world.page12_sha)]
    assembly = pipeline.assemble(bundle)
    assert [crop.image_sha256 for crop in assembly.crops] == [world.page11_sha]
    assert caller_sha not in {crop.image_sha256 for crop in assembly.crops}


# ---- precedence, direction two — the caller's arguments are the fallback -----------------------


def test_the_callers_arguments_are_the_fallback_when_the_digest_is_unset(tmp_path: Path) -> None:
    world = _world(tmp_path, visuals=False)
    _deliver_parse(world)
    caller_sha = _put_crop(world.store, "caller-figure")
    caller_render = PageRender(
        page=12,
        page_id=page_id_for(PUBLICATION, 12, caller_sha),
        bbox=(0.0, 0.0, 10.0, 10.0),
        image=b"caller page image",
    )
    caller_figure = RenderedFigure(
        page=11,
        bbox=FIGURE_BOX,
        image_sha256=caller_sha,
        pixel_width=10,
        pixel_height=10,
        dpi=300,
    )
    transcriber = _RecordingTranscriber()

    assert world.visuals_sha256 is None
    assert world.state.visuals_sha256 is None
    pipeline = _wire_pipeline(
        world.state,
        world.store,
        world.database,
        transcriber,
        figures=(caller_figure,),
        renders=(caller_render,),
    )
    bundle = asyncio.run(pipeline.transcribe(row=world.state.inbox_job))

    assert bundle.outcomes[0].page_id == caller_render.page_id
    assert [render.image for render in transcriber.renders] == [caller_render.image]
    assembly = pipeline.assemble(bundle)
    assert [crop.image_sha256 for crop in assembly.crops] == [caller_sha]


# ---- the store's refusal is the stage's to map -------------------------------------------------


def test_an_absent_visuals_object_faults_the_pipeline_build(tmp_path: Path) -> None:
    world = _world(tmp_path, visuals=False)
    _deliver_parse(world)
    world.state.visuals_sha256 = "f" * 64

    # ``_TranscribeStage``/``_MarkdownStage`` already map this ``KeyError`` to ``parse_invalid``
    # (the same handler the sidecar read uses); the carrier adds no second taxonomy.
    with pytest.raises(KeyError):
        _wire_pipeline(world.state, world.store, world.database, None)
