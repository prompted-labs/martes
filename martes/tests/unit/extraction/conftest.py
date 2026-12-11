"""Shared fixtures for the extraction lane (S11). Offline throughout: no model call, no network.

``World`` is one publication whose canonical body and ``martes.parse/1`` sidecar are in a real CAS
over a real database; the sidecar's spans are derived with the parser's own ``sentence_hash`` and
``span_id``, so the provenance limbs are exercised against the layout the parser writes rather
than against a hand-made one.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

import pytest

from martes.contracts.inbox_job import InboxJob, InboxOaLocation
from martes.contracts.parse import PageOffset, Parse, ParsedPage, ParseSpan
from martes.contracts.publish import Publication
from martes.evidence.cas import ContentStore
from martes.extraction.passages import Sentence
from martes.extraction.profile import M3Profile
from martes.markdown.canonical import assemble_body, body_sha256
from martes.parse.worker import sentence_hash, span_id
from martes.state import Database, RunStart, prepare_data_directory, start_run
from martes.state.inbox_schema import ensure_inbox_schema, insert_inbox_job
from martes.state.publication_schema import ensure_publication_schema, write_publication
from martes.state.review_schema import ensure_review_schema

PUBLICATION_ID = "pub_" + "a" * 32
PDF_SHA = "a" * 64
STAGED_AT = "2026-12-07T00:00:00Z"
# The run row's timestamp carries milliseconds (``RunStart``); the inbox/stage shapes do not.
RUN_STARTED_AT = "2026-12-07T00:00:00.000Z"
RUN_ID = "run1"
JOB_ID = "inbox:run1:1"
BOX = [0.0, 0.0, 10.0, 10.0]
DEFAULT_LINES: Mapping[int, Sequence[str]] = {
    1: ["The specific capacity is 150 mAh/g."],
    2: ["LiFePO4 operates at an average voltage of 3.45 V versus Li/Li+."],
}
SECTION_BY_PAGE = {1: "results", 2: "results"}


@dataclass(frozen=True)
class World:
    """One publication, its CAS objects, the database and the shipped profile."""

    database: Database
    store: ContentStore
    publication: Publication
    profile: M3Profile


def _sidecar(
    *, publication_id: str, markdown_sha256: str, body_lines: Mapping[int, Sequence[str]]
) -> Parse:
    pages = [
        ParsedPage.model_validate({"page": page, "class": "digital"})
        for page in range(1, len(body_lines) + 1)
    ]
    _, offsets = assemble_body(len(body_lines), body_lines)
    spans: list[ParseSpan] = []
    for page in range(1, len(body_lines) + 1):
        for text in body_lines.get(page, ()):
            digest = sentence_hash(text)
            spans.append(
                ParseSpan(
                    span_id=span_id(publication_id, page, BOX, digest),
                    page=page,
                    section=SECTION_BY_PAGE.get(page),
                    origin="text",
                    bbox=list(BOX),
                    sentence_hash=digest,
                )
            )
    return Parse(
        publication_id=publication_id,
        pdf_sha256=PDF_SHA,
        parser_version="0.1.0",
        splitter_version="martes.split/1",
        markdown_sha256=markdown_sha256,
        page_count=len(body_lines),
        transcription_applied=[],
        pages=pages,
        page_offsets=list(offsets),
        sections=[],
        sentence_count=len(spans),
        span_count=len(spans),
        title_sha256="b" * 64,
        abstract_sha256="c" * 64,
        spans=spans,
    )


def _inbox_job() -> InboxJob:
    """The admitted, open, licensed row the publication names (the egress gate's allow)."""
    return InboxJob(
        job_id=JOB_ID,
        doi="10.1234/example",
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
        sha256=PDF_SHA,
        byte_length=1,
        digest_source="oa_location",
        fetch_run_id=RUN_ID,
        evidence_id="ev-acquire-9f2c1e",
        created_at=STAGED_AT,
        contract_version="martes.inbox/2",
    )


def _seed_inbox(database: Database) -> None:
    """Create the inbox schema, the run its row references and the row the publication names."""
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
    insert_inbox_job(database, _inbox_job())


def make_world(root: Path, lines: Mapping[int, Sequence[str]] = DEFAULT_LINES) -> World:
    """Build the publication, its body and sidecar, and write them to a fresh CAS and database."""
    directory = prepare_data_directory(root / "data")
    database = Database.open(directory)
    ensure_publication_schema(database)
    ensure_review_schema(database)
    _seed_inbox(database)
    store = ContentStore(directory)
    body, _ = assemble_body(len(lines), lines)
    markdown_sha256 = body_sha256(body)
    sidecar = _sidecar(
        publication_id=PUBLICATION_ID, markdown_sha256=markdown_sha256, body_lines=lines
    )
    store.put(body, kind="markdown", tainted=False)
    parse_sha256 = store.put(sidecar.model_dump_json().encode("utf-8"), kind="parse", tainted=False)
    publication = Publication(
        publication_id=PUBLICATION_ID,
        doi="10.1234/example",
        inbox_job_id=JOB_ID,
        pdf_sha256=PDF_SHA,
        parse_sha256=parse_sha256,
        markdown_sha256=markdown_sha256,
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
    write_publication(database, publication)
    return World(
        database=database,
        store=store,
        publication=publication,
        profile=M3Profile.from_package(),
    )


@pytest.fixture
def world(tmp_path: Path) -> Iterator[World]:
    built = make_world(tmp_path)
    try:
        yield built
    finally:
        built.database.close()


@pytest.fixture
def world_factory() -> Callable[..., World]:
    """The builder itself, so a test can vary the body (the condition limb reads its sentence)."""
    return make_world


# --- the synthetic table fixture (V14r) — invented generic labels, never corpus strings ---------
TABLE_PUBLICATION_ID = "pub_" + "b" * 32
TABLE_HEADER = "Specific capacity (column header)"
TABLE_HEADER_SIBLING = "Other column (column header)"
TABLE_CELL_A = "42 mAh/g"
TABLE_CELL_B = "57 mAh/g"
TABLE_ROW_A = "Fe2O3"
TABLE_ROW_B = "MnO2"

# A grid: one declaring-ish header band above both cells (with a baseline sibling in a different
# column so the header participates), and one left label per row. Every span is single-line.
_TABLE_SPANS: tuple[tuple[str, str, list[float]], ...] = (
    ("header", TABLE_HEADER, [50.0, 100.0, 150.0, 110.0]),
    ("header_sibling", TABLE_HEADER_SIBLING, [200.0, 100.0, 300.0, 110.0]),
    ("cell_a", TABLE_CELL_A, [60.0, 130.0, 90.0, 140.0]),
    ("cell_b", TABLE_CELL_B, [60.0, 160.0, 90.0, 170.0]),
    ("row_a", TABLE_ROW_A, [10.0, 130.0, 45.0, 140.0]),
    ("row_b", TABLE_ROW_B, [10.0, 160.0, 45.0, 170.0]),
)


@dataclass(frozen=True)
class TableFixture:
    """One synthetic table page: paired sentences, the sidecar, and the spans by role."""

    sentences: tuple[Sentence, ...]
    sidecar: Parse
    by_role: Mapping[str, Sentence]


def _single_page_parse(spans: Sequence[ParseSpan]) -> Parse:
    return Parse(
        publication_id=TABLE_PUBLICATION_ID,
        pdf_sha256="a" * 64,
        parser_version="0.1.0",
        splitter_version="martes.split/1",
        markdown_sha256="d" * 64,
        page_count=1,
        transcription_applied=[],
        pages=[ParsedPage.model_validate({"page": 1, "class": "digital"})],
        page_offsets=[PageOffset(page=1, byte_offset=0)],
        sections=[],
        sentence_count=len(spans),
        span_count=len(spans),
        title_sha256="b" * 64,
        abstract_sha256="c" * 64,
        spans=list(spans),
    )


def _table_fixture(*, header_text: str = TABLE_HEADER) -> TableFixture:
    sentences: list[Sentence] = []
    spans: list[ParseSpan] = []
    by_role: dict[str, Sentence] = {}
    for role, text, bbox in _TABLE_SPANS:
        if role == "header":
            text = header_text
        digest = sentence_hash(text)
        sentence = Sentence(
            page=1,
            text=text,
            sentence_hash=digest,
            section="results",
            origin="text",
            span_id=span_id(TABLE_PUBLICATION_ID, 1, bbox, digest),
        )
        sentences.append(sentence)
        by_role[role] = sentence
        spans.append(
            ParseSpan(
                span_id=sentence.span_id,
                page=1,
                section="results",
                origin="text",
                bbox=list(bbox),
                sentence_hash=digest,
            )
        )
    return TableFixture(
        sentences=tuple(sentences), sidecar=_single_page_parse(spans), by_role=by_role
    )


PROSE_TEXT = "The sample was heated overnight."
_PROSE_BOX = [0.0, 0.0, 200.0, 10.0]


def _prose_fixture() -> TableFixture:
    """One page holding a single prose span: no row or column sibling, so it cannot participate."""
    digest = sentence_hash(PROSE_TEXT)
    sentence = Sentence(
        page=1,
        text=PROSE_TEXT,
        sentence_hash=digest,
        section="results",
        origin="text",
        span_id=span_id(TABLE_PUBLICATION_ID, 1, _PROSE_BOX, digest),
    )
    span = ParseSpan(
        span_id=sentence.span_id,
        page=1,
        section="results",
        origin="text",
        bbox=list(_PROSE_BOX),
        sentence_hash=digest,
    )
    return TableFixture(
        sentences=(sentence,), sidecar=_single_page_parse([span]), by_role={"prose": sentence}
    )


@pytest.fixture
def table_fixture() -> TableFixture:
    return _table_fixture()


@pytest.fixture
def non_declaring_table_fixture() -> TableFixture:
    """The same grid with a header that does not declare ``specific_capacity``."""
    return _table_fixture(header_text=TABLE_HEADER_SIBLING)


@pytest.fixture
def prose_fixture() -> TableFixture:
    """A table-free page: one prose span that cannot participate."""
    return _prose_fixture()
