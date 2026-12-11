"""Shared fixtures for the claims lane (S16). Offline throughout: no model call, no network.

``World`` is one publication whose canonical body and ``martes.parse/1`` sidecar are in a real CAS
over a real database, with an ``martes.extraction/1`` record for the values the claims restate and
the ``entity_merges`` table created. The sidecar's spans are derived with the parser's own
``sentence_hash`` and ``span_id``, so a claim's provenance resolves against the layout the parser
writes rather than against a hand-made one.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

import pytest

from martes.contracts.extraction import ExtractedValue, Extraction, SourceSpan
from martes.contracts.inbox_job import InboxJob, InboxOaLocation
from martes.contracts.parse import Parse, ParsedPage, ParseSpan
from martes.contracts.publish import Publication
from martes.entity.key import ResolvedMaterial, resolve_mention
from martes.evidence.cas import ContentStore
from martes.extraction.profile import M3Profile
from martes.markdown.canonical import assemble_body, body_sha256
from martes.parse.worker import sentence_hash, span_id
from martes.state import Database, RunStart, prepare_data_directory, start_run
from martes.state.entity_merge_schema import ensure_entity_merge_schema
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
DOI = "10.1234/example"

CAPACITY = "The specific capacity of LiFePO4 is 150 mAh/g."
VOLTAGE = "LiFePO4 delivers an average voltage of 3.45 V."
ANNEAL = "The electrode was annealed at 700 C."
CAPACITY_LOW = "The specific capacity of LiFePO4 is 140 mAh/g."
VOLTAGE_LOW = "The average voltage of LiFePO4 is 3.40 V."

DEFAULT_LINES: Mapping[int, Sequence[str]] = {
    1: [CAPACITY],
    2: [VOLTAGE],
    3: [ANNEAL],
    4: [CAPACITY_LOW, VOLTAGE_LOW],
}
SECTION_BY_PAGE = {1: "results", 2: "results", 3: "methods", 4: "results"}


@dataclass(frozen=True)
class World:
    """One publication, its CAS objects, the database, the profile and the extraction record."""

    database: Database
    store: ContentStore
    publication: Publication
    profile: M3Profile
    sidecar: Parse
    extraction: Extraction


def _sidecar(
    *,
    publication_id: str,
    markdown_sha256: str,
    body_lines: Mapping[int, Sequence[str]],
    bboxes: Sequence[Sequence[float]] | None = None,
) -> Parse:
    pages = [
        ParsedPage.model_validate({"page": page, "class": "digital"})
        for page in range(1, len(body_lines) + 1)
    ]
    _, offsets = assemble_body(len(body_lines), body_lines)
    spans: list[ParseSpan] = []
    index = 0
    for page in range(1, len(body_lines) + 1):
        for text in body_lines.get(page, ()):
            digest = sentence_hash(text)
            box = list(BOX) if bboxes is None else list(bboxes[index])
            index += 1
            spans.append(
                ParseSpan(
                    span_id=span_id(publication_id, page, box, digest),
                    page=page,
                    section=SECTION_BY_PAGE.get(page),
                    origin="text",
                    bbox=box,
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


def _span_for(sidecar: Parse, text: str, *, page: int) -> ParseSpan:
    for span in sidecar.spans:
        if span.page == page and span.sentence_hash == sentence_hash(text):
            return span
    raise AssertionError("the fixture body does not carry this sentence")


def extraction_item(
    sidecar: Parse,
    *,
    index: int,
    property_id: str,
    text: str,
    page: int,
    value: float | None,
    unit: str,
    material_mention: str | None,
    disposition: str = "asserted",
) -> ExtractedValue:
    """One validated extraction value for a sentence the fixture body carries."""
    span = _span_for(sidecar, text, page=page)
    resolution = None if material_mention is None else resolve_mention(material_mention)
    resolved = resolution if isinstance(resolution, ResolvedMaterial) else None
    return ExtractedValue(
        value_id="val_" + f"{index:032x}",
        property_id=property_id,
        value=value,
        unit=unit,
        quote=text,
        confidence="high",
        material_mention=material_mention,
        material_key=None if resolved is None else resolved.material_key,
        material_entity_id=None if resolved is None else resolved.entity_id,
        source=SourceSpan(
            page=page,
            section=span.section,
            sentence_hash=span.sentence_hash,
            origin=span.origin,
            span_id=span.span_id,
        ),
        disposition=disposition,  # type: ignore[arg-type]
        conflict_group_id=None,
        prompt_id="martes.prompt.extraction",
        prompt_version="0.3.0",
        model_tag="glm-5.3-flash:cloud",
    )


def default_extraction(sidecar: Parse) -> Extraction:
    """The extraction record the fixture body supports: two asserted values."""
    return Extraction(
        profile_id="profile.m3.1",
        publication_id=PUBLICATION_ID,
        items=[
            extraction_item(
                sidecar,
                index=1,
                property_id="specific_capacity",
                text=CAPACITY,
                page=1,
                value=150.0,
                unit="mAh/g",
                material_mention="LiFePO4",
            ),
            extraction_item(
                sidecar,
                index=2,
                property_id="average_voltage",
                text=VOLTAGE,
                page=2,
                value=3.45,
                unit="V",
                material_mention="LiFePO4",
            ),
        ],
    )


def _inbox_job() -> InboxJob:
    """The admitted, open, licensed row the publication names (the egress gate's allow)."""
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


def make_world(
    root: Path,
    lines: Mapping[int, Sequence[str]] = DEFAULT_LINES,
    *,
    extraction: Extraction | None = None,
    sidecar_pdf_sha256: str = PDF_SHA,
    bboxes: Sequence[Sequence[float]] | None = None,
) -> World:
    """Build the publication, its body, sidecar and extraction record over a fresh CAS and DB.

    ``bboxes`` is an optional per-span geometry list in body order (one ``[x0, y0, x1, y1]`` per
    body line); the default gives every span the fixed ``BOX``, so existing fixtures are
    byte-unchanged. It exists so a synthetic table layout can be exercised end to end (V14r-C').
    """
    directory = prepare_data_directory(root / "data")
    database = Database.open(directory)
    ensure_publication_schema(database)
    ensure_review_schema(database)
    ensure_entity_merge_schema(database)
    _seed_inbox(database)
    store = ContentStore(directory)
    body, _ = assemble_body(len(lines), lines)
    markdown_sha256 = body_sha256(body)
    sidecar = _sidecar(
        publication_id=PUBLICATION_ID,
        markdown_sha256=markdown_sha256,
        body_lines=lines,
        bboxes=bboxes,
    )
    if sidecar_pdf_sha256 != PDF_SHA:
        sidecar = Parse.model_validate({**sidecar.model_dump(), "pdf_sha256": sidecar_pdf_sha256})
    store.put(body, kind="markdown", tainted=False)
    parse_sha256 = store.put(sidecar.model_dump_json().encode("utf-8"), kind="parse", tainted=False)
    publication = Publication(
        publication_id=PUBLICATION_ID,
        doi=DOI,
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
        sidecar=sidecar,
        extraction=extraction if extraction is not None else default_extraction(sidecar),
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
    """The builder itself, so a test can vary the body or the extraction record."""
    return make_world
