"""World builder for the ``ontology`` stage tests (V7).

A non-``conftest`` module so the test imports it by bare name (pytest's rootdir-less layout)
and mypy resolves it from ``tests/unit/ontology`` (the ``mypy_path`` entry). Offline throughout:
no model call, no network.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from martes.audit import AuditKey, AuditWriter
from martes.contracts._types import Condition
from martes.contracts.extraction import ExtractedValue, Extraction, SourceSpan
from martes.contracts.inbox_job import InboxJob, InboxOaLocation
from martes.contracts.parse import Parse, ParsedPage, ParseSpan
from martes.contracts.publish import Publication
from martes.evidence.cas import ContentStore
from martes.markdown.canonical import assemble_body, body_sha256
from martes.parse.worker import sentence_hash, span_id
from martes.state import Database, RunStart, prepare_data_directory, start_run
from martes.state.crop_schema import ensure_crop_schema
from martes.state.inbox_schema import ensure_inbox_schema, insert_inbox_job
from martes.state.publication_schema import ensure_publication_schema, write_publication
from martes.state.term_occurrence_schema import ensure_term_occurrence_schema

PUBLICATION_ID = "pub_" + "a" * 32
VALUE_ID = "val_" + "c" * 32
PDF_SHA = "a" * 64
STAGED_AT = "2026-12-07T00:00:00Z"
RUN_STARTED_AT = "2026-12-07T00:00:00.000Z"
RUN_ID = "ontology1"
JOB_ID = "inbox:ontology1:1"
BOX = [0.0, 0.0, 10.0, 10.0]
SECTION_BY_PAGE = {1: "results", 2: "results"}
CAPACITY = "The olivine cathode LiFePO4 delivers a specific capacity of 150 mAh/g at 0.2 C."
VOLTAGE = "The average voltage of the olivine cathode is 3.45 V."
DEFAULT_LINES = {1: [CAPACITY], 2: [VOLTAGE]}
AUDIT_KEY_TEXT = "ontology-stage-unit-tests-0123456789"


@dataclass(frozen=True)
class World:
    """One publication, its CAS objects, its database, its extraction record and its audit."""

    database: Database
    store: ContentStore
    publication: Publication
    extraction: Extraction
    audit: AuditWriter


def _sidecar(*, markdown_sha256: str, body_lines: Mapping[int, Sequence[str]]) -> Parse:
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
                    span_id=span_id(PUBLICATION_ID, page, BOX, digest),
                    page=page,
                    section=SECTION_BY_PAGE.get(page),
                    origin="text",
                    bbox=list(BOX),
                    sentence_hash=digest,
                )
            )
    return Parse(
        publication_id=PUBLICATION_ID,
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


def _extraction(sidecar: Parse) -> Extraction:
    span = next(item for item in sidecar.spans if item.sentence_hash == sentence_hash(CAPACITY))
    return Extraction(
        profile_id="profile.m3.1",
        publication_id=PUBLICATION_ID,
        items=[
            ExtractedValue(
                value_id=VALUE_ID,
                property_id="specific_capacity",
                value=150.0,
                unit="mAh/g",
                conditions=[Condition(kind="rate", amount=0.2, unit="C")],
                quote=CAPACITY,
                confidence="high",
                material_mention="LiFePO4",
                material_key=None,
                material_entity_id=None,
                source=SourceSpan(
                    page=1,
                    section="results",
                    sentence_hash=span.sentence_hash,
                    origin="text",
                    span_id=span.span_id,
                ),
                disposition="asserted",
                conflict_group_id=None,
                prompt_id="martes.prompt.extraction",
                prompt_version="1.0.0",
                model_tag="glm-5.3-flash:cloud",
            )
        ],
    )


def make_world(root: Path, lines: Mapping[int, Sequence[str]] = DEFAULT_LINES) -> World:
    """Build the publication, its body and sidecar, and write them to a fresh CAS and database."""
    directory = prepare_data_directory(root / "data")
    database = Database.open(directory)
    ensure_publication_schema(database)
    ensure_crop_schema(database)
    ensure_term_occurrence_schema(database)
    _seed_inbox(database)
    store = ContentStore(directory)
    body, _ = assemble_body(len(lines), lines)
    markdown_sha256 = body_sha256(body)
    sidecar = _sidecar(markdown_sha256=markdown_sha256, body_lines=lines)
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
    audit = AuditWriter(database, AuditKey(AUDIT_KEY_TEXT))
    return World(
        database=database,
        store=store,
        publication=publication,
        extraction=_extraction(sidecar),
        audit=audit,
    )
