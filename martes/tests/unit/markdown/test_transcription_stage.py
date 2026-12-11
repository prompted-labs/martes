"""The transcribe and markdown stages: selection, reconciliation, CAS writes and crops (S09).

Every test here runs the real content store and the real database over a temporary data directory,
so the CAS objects and the crop rows are written and read back rather than mocked. The vision call
is the one seam a test supplies: :class:`ScriptedTranscriber` implements the ``Transcriber``
protocol exactly as the wire pass's daemon-backed one will.
"""

from __future__ import annotations

import asyncio
from collections.abc import Coroutine, Iterator
from pathlib import Path
from typing import Any

import pytest

from martes.contracts.inbox_job import InboxJob, InboxOaLocation
from martes.contracts.parse import Parse, ParsedPage
from martes.contracts.publish import Publication
from martes.contracts.stage import Stage as StageRow
from martes.contracts.transcription import Transcription
from martes.evidence.cas import ContentStore
from martes.markdown.canonical import body_sha256, read_body
from martes.markdown.crops import RenderedFigure
from martes.markdown.stage import (
    MarkdownAssembly,
    MarkdownError,
    MarkdownPipeline,
    MarkdownStage,
    TranscribeStage,
)
from martes.markdown.transcription import (
    PageRender,
    pages_needing_transcription,
    reconcile,
)
from martes.parse import worker
from martes.state import RunStart, start_run
from martes.state.crop_schema import ensure_crop_schema, read_crops_for_publication
from martes.state.database import Database
from martes.state.datadir import DataDirectory, prepare_data_directory
from martes.state.inbox_schema import ensure_inbox_schema, insert_inbox_job
from martes.state.publication_schema import write_publication

PUBLICATION = "pub_" + "a" * 32
STAGED_AT = "2026-12-07T10:00:00Z"
# The run row's timestamp carries milliseconds (``RunStart``); the inbox/stage shapes do not.
RUN_STARTED_AT = "2026-12-07T10:00:00.000Z"
RUN_ID = "run1"
JOB_ID = "inbox:run1:1"
PAGE_BOX = (0.0, 0.0, 612.0, 792.0)
FIGURE_BOX = (60.0, 150.0, 530.0, 390.0)
CAPTION_BOX = (72.0, 400.0, 520.0, 412.0)
TRANSCRIBED = "The alloy was annealed at 1050 C for 2 h."


class ScriptedTranscriber:
    """The test's ``Transcriber``: one recorded transcription, no network, no model."""

    def __init__(self, text: str = TRANSCRIBED) -> None:
        self._text = text
        self.calls: list[PageRender] = []

    async def transcribe(self, render: PageRender) -> Transcription:
        self.calls.append(render)
        return Transcription(page_id=render.page_id, text=self._text, numeric_tokens=["1050", "2"])


def _transcription(text: str) -> Transcription:
    return Transcription(page_id="paper-p01", text=text, numeric_tokens=[])


def inbox_job(**over: Any) -> InboxJob:
    """The publication's inbox row: open and licensed, so the egress gate allows."""
    values: dict[str, Any] = {
        "job_id": JOB_ID,
        "doi": "10.1234/example",
        "doi_verified_by": "crossref",
        "resolver": "unpaywall",
        "oa_status": "gold",
        "license": "cc-by-4.0",
        "oa_location": InboxOaLocation(
            host="example.org",
            scheme="https",
            url_without_query_or_fragment="https://example.org/paper.pdf",
        ),
        "location_query_stripped": False,
        "sha256": "b" * 64,
        "byte_length": 1,
        "digest_source": "oa_location",
        "fetch_run_id": RUN_ID,
        "evidence_id": "ev-acquire-9f2c1e",
        "created_at": STAGED_AT,
        "contract_version": "martes.inbox/2",
    }
    values.update(over)
    return InboxJob(**values)


def make_publication() -> Publication:
    return Publication(
        publication_id=PUBLICATION,
        doi="10.1234/example",
        inbox_job_id=JOB_ID,
        pdf_sha256=None,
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
        staged_at=STAGED_AT,
        committed_at=None,
    )


def _sidecar(
    sentences: dict[int, list[str]],
    *,
    page_count: int,
    classes: dict[int, tuple[str, str | None]] | None = None,
    boxes: dict[str, tuple[float, float, float, float]] | None = None,
) -> tuple[Parse, bytes]:
    placed = boxes or {}
    spans = [
        worker.Span(
            page=page,
            bbox=placed.get(sentence, (10.0, 20.0, 110.0, 32.0)),
            origin="text",
            text=sentence,
        )
        for page, sentences_on_page in sorted(sentences.items())
        for sentence in sentences_on_page
    ]
    body, offsets = worker.assemble_markdown(page_count, spans)
    per_page = classes or {}
    sidecar = worker.build_sidecar(
        publication_id=PUBLICATION,
        pdf_sha256="b" * 64,
        pages=[
            ParsedPage.model_validate(
                {
                    "page": page,
                    "class": per_page.get(page, ("digital", None))[0],
                    "reason_code": per_page.get(page, ("digital", None))[1],
                }
            )
            for page in range(1, page_count + 1)
        ],
        spans=spans,
        markdown=body,
        page_offsets=offsets,
        title="A title",
        abstract="An abstract.",
    )
    return sidecar, body


def _seed(directory: DataDirectory, job: InboxJob) -> tuple[ContentStore, Database]:
    """A real store and database with the publication and the inbox row the gate reads."""
    store = ContentStore(directory)
    database = Database.open(directory)
    ensure_crop_schema(database)
    ensure_inbox_schema(database)
    start_run(
        database,
        RunStart(
            run_id=RUN_ID,
            mode="ingest",
            started_at=RUN_STARTED_AT,
            request_byte_length=0,
            request_keyed_hash="b" * 64,
            key_id="c" * 16,
        ),
    )
    insert_inbox_job(database, job)
    write_publication(database, make_publication())
    return store, database


@pytest.fixture
def workspace(tmp_path: Path) -> Iterator[tuple[ContentStore, Database]]:
    store, database = _seed(prepare_data_directory(tmp_path / "data"), inbox_job())
    try:
        yield store, database
    finally:
        database.close()


def _run[T](coroutine: Coroutine[object, object, T]) -> T:
    return asyncio.run(coroutine)


def test_only_a_page_with_no_repairable_text_layer_is_transcribed() -> None:
    sidecar, _ = _sidecar(
        {1: ["Body."]},
        page_count=3,
        classes={
            1: ("digital", None),
            2: ("scanned", "scanned_page"),
            3: ("digital", "sparse_text"),
        },
    )
    assert pages_needing_transcription(sidecar) == (2,)


def test_a_page_with_no_text_layer_has_no_measurable_rate() -> None:
    result = reconcile("", _transcription("Nothing numeric here."))
    assert (result.total, result.rate, result.disputed) == (0, None, False)
    assert result.reason_code == "numeric_text_layer_absent"


def test_an_exact_numeric_match_is_not_a_dispute() -> None:
    result = reconcile("Annealed at 1050 C for 2 h.", _transcription("1050 C for 2 h."))
    assert (result.matched, result.total, result.rate) == (2, 2, 1.0)
    assert result.disputed is False and result.reason_code is None


def test_a_dropped_number_is_a_dispute() -> None:
    result = reconcile("Annealed at 1050 C for 2 h.", _transcription("Annealed at 1050 C."))
    assert (result.matched, result.total) == (1, 2)
    assert result.rate == 0.5 and result.disputed is True
    assert result.reason_code == "numeric_dispute"


def test_an_invented_number_does_not_raise_the_rate() -> None:
    result = reconcile("One number: 5.", _transcription("One number: 5 and 9."))
    # a multiset intersection, not a set: the invented 9 contributes nothing
    assert (result.matched, result.total, result.rate) == (1, 1, 1.0)
    assert result.disputed is False


def test_the_transcribe_stage_is_skipped_when_no_page_needs_it(
    workspace: tuple[ContentStore, Database],
) -> None:
    store, database = workspace
    sidecar, body = _sidecar({1: ["Body."]}, page_count=1)
    pipeline = MarkdownPipeline(sidecar=sidecar, body=body, store=store, database=database)
    row = _run(TranscribeStage(pipeline).run(make_publication()))
    assert (row.stage, row.state, row.reason_code) == ("transcribe", "skipped", None)


def test_a_page_that_needs_transcription_without_a_render_fails_closed(
    workspace: tuple[ContentStore, Database],
) -> None:
    store, database = workspace
    sidecar, body = _sidecar({}, page_count=1, classes={1: ("scanned", "scanned_page")})
    pipeline = MarkdownPipeline(
        sidecar=sidecar,
        body=body,
        store=store,
        database=database,
        transcriber=ScriptedTranscriber(),
    )
    row = _run(TranscribeStage(pipeline).run(make_publication()))
    assert (row.stage, row.state, row.reason_code) == ("transcribe", "failed", "page_render_absent")


def test_a_page_that_needs_transcription_without_a_transcriber_fails_closed(
    workspace: tuple[ContentStore, Database],
) -> None:
    store, database = workspace
    sidecar, body = _sidecar({}, page_count=1, classes={1: ("scanned", "scanned_page")})
    pipeline = MarkdownPipeline(sidecar=sidecar, body=body, store=store, database=database)
    row = _run(TranscribeStage(pipeline).run(make_publication()))
    assert (row.stage, row.state, row.reason_code) == (
        "transcribe",
        "failed",
        "transcription_unavailable",
    )


def test_the_transcribe_stage_records_the_page_id_and_reconciles(
    workspace: tuple[ContentStore, Database],
) -> None:
    store, database = workspace
    sidecar, body = _sidecar({}, page_count=1, classes={1: ("scanned", "scanned_page")})
    transcriber = ScriptedTranscriber()
    pipeline = MarkdownPipeline(
        sidecar=sidecar,
        body=body,
        store=store,
        database=database,
        renders=[PageRender(page=1, page_id="paper-p01", bbox=PAGE_BOX, image=b"png")],
        transcriber=transcriber,
    )
    row = _run(TranscribeStage(pipeline).run(make_publication()))
    assert (row.stage, row.state) == ("transcribe", "ok")
    assert [call.page_id for call in transcriber.calls] == ["paper-p01"]
    bundle = _run(pipeline.transcribe(row=inbox_job()))
    outcome = bundle.outcomes[0]
    assert outcome.page_id == "paper-p01"
    assert outcome.reconciliation.rate is None  # a scanned page has no text layer to score


def test_a_refused_row_makes_no_vision_call(tmp_path: Path) -> None:
    """The O-SEC-3 gate runs before the vision request: a closed row reaches no transcriber."""
    job = inbox_job(oa_status="closed")
    store, database = _seed(prepare_data_directory(tmp_path / "data"), job)
    try:
        sidecar, body = _sidecar({}, page_count=1, classes={1: ("scanned", "scanned_page")})
        transcriber = ScriptedTranscriber()
        pipeline = MarkdownPipeline(
            sidecar=sidecar,
            body=body,
            store=store,
            database=database,
            renders=[PageRender(page=1, page_id="paper-p01", bbox=PAGE_BOX, image=b"png")],
            transcriber=transcriber,
        )
        row = _run(TranscribeStage(pipeline).run(make_publication()))
        assert (row.stage, row.state, row.reason_code) == (
            "transcribe",
            "failed",
            "egress_refused",
        )
        assert transcriber.calls == []
    finally:
        database.close()


def test_the_markdown_stage_writes_the_body_to_cas(
    workspace: tuple[ContentStore, Database],
) -> None:
    store, database = workspace
    sidecar, body = _sidecar({1: ["An abstract sentence.", "A second sentence."]}, page_count=1)
    pipeline = MarkdownPipeline(sidecar=sidecar, body=body, store=store, database=database)
    row = _run(MarkdownStage(pipeline).run(make_publication()))
    assert (row.stage, row.state, row.seq) == ("markdown", "ok", 4)
    assert store.has(body_sha256(body))
    assert store.get(body_sha256(body)) == body
    # the corrected sidecar is derived on the assembly; CAS has no ``parse`` kind to put it under
    assembly = pipeline.assemble(_run(pipeline.transcribe(row=inbox_job())))
    assert assembly.corrected_sidecar.markdown_sha256 == body_sha256(body)


def test_a_transcribed_page_enters_the_body_and_the_sidecar(
    workspace: tuple[ContentStore, Database],
) -> None:
    store, database = workspace
    sidecar, body = _sidecar({}, page_count=1, classes={1: ("scanned", "scanned_page")})
    pipeline = MarkdownPipeline(
        sidecar=sidecar,
        body=body,
        store=store,
        database=database,
        renders=[PageRender(page=1, page_id="paper-p01", bbox=PAGE_BOX, image=b"png")],
        transcriber=ScriptedTranscriber(),
    )
    row = _run(MarkdownStage(pipeline).run(make_publication()))
    assert (row.stage, row.state) == ("markdown", "ok")
    bundle = _run(pipeline.transcribe(row=inbox_job()))
    assembly: MarkdownAssembly = pipeline.assemble(bundle)
    _, lines = read_body(assembly.body)
    assert [line.text for line in lines] == [TRANSCRIBED]
    assert assembly.transcription_applied == (1,)
    corrected = assembly.corrected_sidecar
    assert corrected.transcription_applied == [1]
    assert corrected.sentence_count == 1
    assert corrected.span_count == 1
    assert corrected.spans[0].bbox == list(PAGE_BOX)
    assert corrected.spans[0].sentence_hash == worker.sentence_hash(TRANSCRIBED)


def test_a_crop_whose_cas_object_is_absent_is_refused(
    workspace: tuple[ContentStore, Database],
) -> None:
    store, database = workspace
    sidecar, body = _sidecar(
        {2: ["Figure 1: the unit cell."]},
        page_count=2,
        boxes={"Figure 1: the unit cell.": CAPTION_BOX},
    )
    figure = RenderedFigure(
        page=2,
        bbox=FIGURE_BOX,
        image_sha256="9" * 64,
        pixel_width=1410,
        pixel_height=720,
        dpi=216,
    )
    pipeline = MarkdownPipeline(
        sidecar=sidecar, body=body, store=store, database=database, figures=[figure]
    )
    row = _run(MarkdownStage(pipeline).run(make_publication()))
    assert (row.stage, row.state, row.reason_code) == ("markdown", "failed", "crop_object_absent")


def test_a_crop_whose_cas_object_exists_is_written(
    workspace: tuple[ContentStore, Database],
) -> None:
    store, database = workspace
    sidecar, body = _sidecar(
        {2: ["Figure 1: the unit cell."]},
        page_count=2,
        boxes={"Figure 1: the unit cell.": CAPTION_BOX},
    )
    digest = store.put(b"figure-bytes", kind="crop", tainted=False)
    figure = RenderedFigure(
        page=2,
        bbox=FIGURE_BOX,
        image_sha256=digest,
        pixel_width=1410,
        pixel_height=720,
        dpi=216,
    )
    pipeline = MarkdownPipeline(
        sidecar=sidecar, body=body, store=store, database=database, figures=[figure]
    )
    row = _run(MarkdownStage(pipeline).run(make_publication()))
    assert (row.stage, row.state) == ("markdown", "ok")
    crops = read_crops_for_publication(database, PUBLICATION)
    assert len(crops) == 1
    assert crops[0].image_sha256 == digest
    assert crops[0].kind == "figure_parent"
    assert crops[0].caption_bbox == list(CAPTION_BOX)


def test_a_markdown_error_carries_a_reason_code_and_no_text() -> None:
    error = MarkdownError("markdown_not_canonical")
    assert error.reason_code == "markdown_not_canonical"
    assert str(error) == "markdown_not_canonical"


def test_the_stage_row_is_the_seam_contract(
    workspace: tuple[ContentStore, Database],
) -> None:
    store, database = workspace
    sidecar, body = _sidecar({1: ["Body."]}, page_count=1)
    row = _run(
        MarkdownStage(
            MarkdownPipeline(sidecar=sidecar, body=body, store=store, database=database)
        ).run(make_publication())
    )
    assert isinstance(row, StageRow)
