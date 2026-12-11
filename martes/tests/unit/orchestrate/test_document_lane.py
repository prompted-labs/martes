"""The document run's propagation through the wired pipeline (S68; DS-D6; F56).

The row's criteria are negative or singular, and each is proved here across the wire rather than
per stage:

* a document run's publication id and IRI derive from its ``document_id`` through the one
  derivation S66 owns (:func:`martes.graph.iri.publication_id_for_document`) — never from a DOI;
* the staged publication row reads the inbox job's origin, so the row carries
  ``publication_origin = 'document'``, its ``document_id`` and a **null** ``doi``;
* the Qdrant payload of every published point carries the origin and the ``document_id`` and no
  DOI (the payload contract omits an absent optional field rather than storing a null, so the
  readback is the authority: ``point_from_payload(payload).doi is None``);
* the run document carries **exactly one** ``DocumentDisposition`` and **exactly one**
  ``synthetic_document`` source — "at least one" is not the criterion;
* ``_sources()`` — the DOI lane's own sources — is unchanged.

The world is honest the way ``test_wire_pipeline.py``'s is: only the parser and the model replies
are scripted; the SQLite components, the content store, the Oxigraph store, the in-memory Qdrant
client, the stage machine and the publish protocol are real. That file is pinned and must not
move — the document-lane tests live here by deliberate split (amendment 21 § table).
"""

from __future__ import annotations

import asyncio
import hashlib
import time
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from qdrant_client import QdrantClient

from martes.audit import AuditKey, AuditWriter
from martes.claims.stage import (
    CLAIMIFY_DECOMPOSE_PROMPT_ID,
    CLAIMIFY_DISAMBIGUATE_PROMPT_ID,
    CLAIMIFY_SELECT_PROMPT_ID,
)
from martes.contracts import ExtractionReply
from martes.contracts.claim_selection import ClaimSelectionReply, SentenceReply
from martes.contracts.claim_set import Claim, ClaimifyTrace, ClaimSet, ClaimSource
from martes.contracts.extraction_reply import ReplyItem
from martes.contracts.inbox_job import (
    SYNTHETIC_DOCUMENT_STATEMENT,
    DocumentOrigin,
    InboxJob,
    InboxOaLocation,
    document_id_for_sha256,
)
from martes.contracts.parse import Parse, ParsedPage, ParseSpan
from martes.contracts.parse_job import ParseJob
from martes.contracts.result import SourceRef
from martes.contracts.vocabulary_assertions import (
    ONTOLOGY_ASSERTIONS_INPUT_FORMAT,
    VocabularyAssertionsReply,
)
from martes.contracts.vocabulary_reply import VocabularyReply
from martes.contracts.vocabulary_terms import VocabularyTermsReply
from martes.evidence.cas import ContentStore
from martes.graph.iri import publication_graph_iri, publication_id_for_document
from martes.graph.store import GraphStore
from martes.llm import ChatResult, DocumentPassRefused, gate
from martes.markdown.canonical import assemble_body, body_sha256
from martes.markdown.crops import RenderedFigure
from martes.obs import run_scope
from martes.ontology.stage import (
    ONTOLOGY_ASSERTIONS_PROMPT_ID,
    ONTOLOGY_INPUT_FORMAT,
    ONTOLOGY_TERMS_PROMPT_ID,
)
from martes.orchestrate.ingest import (
    PipelineOutcome,
    PipelineServices,
    _sources,
    _staged_publication,
    delete_publication_points,
    run_pipeline,
)
from martes.parse import protocol as spool
from martes.parse.worker import sentence_hash, span_id
from martes.state import (
    Database,
    RunStart,
    ensure_inbox_schema,
    insert_inbox_job,
    prepare_data_directory,
    read_publication,
    read_run,
    start_run,
)
from martes.vector.graph_index import OxigraphNodeIndex
from martes.vector.identity import EMBEDDING_DIMENSION
from martes.vector.payload import point_from_payload
from martes.vector.store import VectorStore

PDF = b"%PDF-1.7 synthetic document-lane paper"
# The one derivation of a document id, consumed — never re-derived. The publication id is
# derived the same way, so the id under test is the product's own rule, not this file's.
DOCUMENT_ID = document_id_for_sha256(hashlib.sha256(PDF).hexdigest())
PUBLICATION_ID = publication_id_for_document(DOCUMENT_ID)
GRAPH = publication_graph_iri(PUBLICATION_ID)
RUN_ID = "doclane1"
JOB_ID = "inbox:doclane1:1"
STAGED_AT = "2026-12-09T00:00:00Z"
RUN_STARTED_AT = "2026-12-09T00:00:00.000Z"
BOX = [0.0, 0.0, 10.0, 10.0]
CAPACITY = "The specific capacity of LiFePO4 is 150 mAh/g."
VOLTAGE = "LiFePO4 delivers an average voltage of 3.45 V."
CAPTION = "Figure 1 shows the capacity and voltage."
ANNEAL = "The electrode was annealed at 700 C."
BODY_LINES = {1: [CAPACITY, CAPTION], 2: [VOLTAGE, ANNEAL]}
PAGE_SECTION = {1: "results", 2: "results"}
PROMPT_VERSION = "1.0.0"
EMBED_TAG = "embeddinggemma-2:440m"
# The producer's real form is bare (S89): the point constructor joins ``sha256:`` itself.
EMBED_DIGEST = "e" * 64
AUDIT_KEY_TEXT = "document-lane-unit-tests-0123456789"


# ---- the scripted model ----------------------------------------------------------------------


class ScriptedChat:
    """The ingestion call site's collaborator: one scripted reply per prompt id."""

    def __init__(self, replies: dict[str, Any]) -> None:
        self._replies = replies
        self.calls: list[str] = []

    def set_spend_sink(self, sink: Any) -> None:
        self._spend_sink = sink

    async def chat(self, role: str, prompt_id: str, granted: Any) -> ChatResult:
        self.calls.append(prompt_id)
        reply = self._replies[prompt_id]
        if isinstance(reply, BaseException):
            raise reply
        return ChatResult(
            output=reply,
            role=role,
            model_tag="glm-5.3-flash:cloud",
            prompt_id=prompt_id,
            prompt_version=PROMPT_VERSION,
            prompt_sha256="a" * 64,
            output_mode="tool",
            requests=1,
            input_tokens=100,
            output_tokens=20,
            call_ids=(7,),
            persist_text="never",
        )


class ScriptedEmbedder:
    """The embedding role: a deterministic 768-float vector per input, tagged like the daemon."""

    @staticmethod
    def _vector(seed: str) -> tuple[float, ...]:
        digest = hashlib.sha256(seed.encode("utf-8")).digest()
        return tuple(int(digest[index % len(digest)]) / 255.0 for index in range(768))

    async def embed_text(self, text: str, *, dimension: int | None = None) -> Any:
        from martes.llm.embeddings import EmbeddingResult

        return EmbeddingResult(
            vectors=(self._vector(text),),
            dimension=EMBEDDING_DIMENSION,
            model_tag=EMBED_TAG,
            model_digest=EMBED_DIGEST,
            input_tokens=len(text),
            duration_ms=1.0,
            call_id=1,
            fixture_ids=(),
        )

    async def embed_image(
        self, image: bytes, *, text: str | None = None, dimension: int | None = None
    ) -> Any:
        from martes.llm.embeddings import EmbeddingResult

        return EmbeddingResult(
            vectors=(self._vector(hashlib.sha256(image).hexdigest()),),
            dimension=EMBEDDING_DIMENSION,
            model_tag=EMBED_TAG,
            model_digest=EMBED_DIGEST,
            input_tokens=len(image),
            duration_ms=1.0,
            call_id=2,
            fixture_ids=(),
        )


# ---- the world -------------------------------------------------------------------------------


def _sidecar(body: bytes, lines: dict[int, list[str]]) -> Parse:
    pages = [ParsedPage.model_validate({"page": page, "class": "digital"}) for page in lines]
    _, offsets = assemble_body(len(lines), lines)
    spans: list[ParseSpan] = []
    for page in lines:
        for text in lines[page]:
            digest = sentence_hash(text)
            spans.append(
                ParseSpan(
                    span_id=span_id(PUBLICATION_ID, page, BOX, digest),
                    page=page,
                    section=PAGE_SECTION[page],
                    origin="text",
                    bbox=list(BOX),
                    sentence_hash=digest,
                )
            )
    return Parse(
        publication_id=PUBLICATION_ID,
        pdf_sha256=hashlib.sha256(PDF).hexdigest(),
        parser_version="pymupdf-2.2+m3.1",
        splitter_version="martes.split/1",
        markdown_sha256=body_sha256(body),
        page_count=len(lines),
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


def _document_inbox_job(pdf_sha256: str) -> InboxJob:
    """An admitted document row: no DOI, its four-field origin, operator-supplied bytes."""
    return InboxJob(
        job_id=JOB_ID,
        doi=None,
        doi_verified_by=None,
        resolver=None,
        oa_status=None,
        license=None,
        oa_location=None,
        document_origin=DocumentOrigin(
            kind="synthetic",
            document_id=document_id_for_sha256(pdf_sha256),
            statement=SYNTHETIC_DOCUMENT_STATEMENT,
            authored_by="operator-7",
        ),
        location_query_stripped=False,
        sha256=pdf_sha256,
        byte_length=len(PDF),
        digest_source="operator_local",
        fetch_run_id=RUN_ID,
        evidence_id="ev-document-s68",
        created_at=STAGED_AT,
        contract_version="martes.inbox/2",
    )


def _doi_inbox_job(pdf_sha256: str) -> InboxJob:
    """A DOI row, for the unchanged-lane direction of ``_staged_publication``."""
    return InboxJob(
        job_id=JOB_ID,
        doi="10.1234/wire.1",
        doi_verified_by="crossref",
        resolver="unpaywall",
        oa_status="gold",
        license="cc-by-4.0",
        oa_location=InboxOaLocation(
            host="example.org",
            scheme="https",
            url_without_query_or_fragment="https://example.org/paper.pdf",
        ),
        document_origin=None,
        location_query_stripped=False,
        sha256=pdf_sha256,
        byte_length=len(PDF),
        digest_source="oa_location",
        fetch_run_id=RUN_ID,
        evidence_id="ev-acquire-9f2c1e",
        created_at=STAGED_AT,
        contract_version="martes.inbox/2",
    )


def _extraction() -> ExtractionReply:
    """The extract role's compact reply: content by stage-global short id; code owns the rest."""
    return ExtractionReply(
        input="martes.prompt_input.extraction/1",
        profile_id="profile.m3.1",
        publication_id=PUBLICATION_ID,
        items=[
            ReplyItem(
                sentence_id="s1",
                property_id="specific_capacity",
                value=150.0,
                unit="mAh/g",
                confidence="high",
                material_mention="LiFePO4",
            ),
            ReplyItem(
                sentence_id="s3",
                property_id="average_voltage",
                value=3.45,
                unit="V",
                confidence="high",
                material_mention="LiFePO4",
            ),
        ],
    )


def _selection(entries: Sequence[tuple[str, str | None]]) -> ClaimSelectionReply:
    """A scripted short-id selection/disambiguation reply (ids are positional ``s1..sN``)."""
    return ClaimSelectionReply(
        items=[
            SentenceReply(
                id=f"s{index}",
                decision="dropped" if reason is not None else "selected",
                reason_code=reason,
            )
            for index, (_digest, reason) in enumerate(entries, start=1)
        ],
    )


def _claim(
    *,
    claim_id: str,
    text: str,
    page: int,
    statement: str,
    property_id: str,
    value: float,
    unit: str,
) -> Claim:
    """A model-reply claim; ``doi``/``document_id`` are re-derived by the stage, not trusted."""
    return Claim(
        claim_id=claim_id,
        publication_id=PUBLICATION_ID,
        doi=None,
        document_id=None,
        material_mention="LiFePO4",
        material_key=None,
        material_entity_id=None,
        property_id=property_id,
        value=value,
        unit=unit,
        statement=statement,
        source=ClaimSource(
            sentence_hash=sentence_hash(text),
            span_id="spn_" + "0" * 32,
            page=page,
            section=PAGE_SECTION[page],
            origin="text",
        ),
        decomposition_index=0,
        claimify=ClaimifyTrace(
            selection="dropped",
            disambiguation="ambiguous",
            stage_prompt_ids=["model.invented.prompt"],
        ),
        verification="unverifiable",
        withheld_reason=None,
        graph_node_id=None,
        qdrant_point_id=None,
        prompt_id="model.invented",
        prompt_version="9.9.9",
        model_tag="invented:tag",
    )


def _vocabulary_grounding(text: str) -> dict[str, Any]:
    """The grounding a scripted vocabulary reply cites for one body sentence."""
    page = next(page for page, lines in BODY_LINES.items() if text in lines)
    digest = sentence_hash(text)
    return {
        "sentence_hash": digest,
        "span_id": span_id(PUBLICATION_ID, page, BOX, digest),
        "page": page,
        "origin": "text",
    }


def _vocabulary() -> VocabularyReply:
    """A scripted, grounded vocabulary reply: the publication is the assertion subject."""
    ground = _vocabulary_grounding(CAPACITY)
    return VocabularyReply.model_validate(
        {
            "terms": [
                {
                    "id": "t1",
                    "kind": "class",
                    "applies_to": "value",
                    "canonical_label": "Specific capacity",
                    "canonical_surface_forms": ["specific capacity"],
                    "definition": None,
                    "grounding": ground,
                    "domain_class": None,
                    "spine_anchor": None,
                },
                {
                    "id": "t2",
                    "kind": "predicate",
                    "applies_to": "value",
                    "canonical_label": "Specific capacity value",
                    "canonical_surface_forms": ["specific capacity"],
                    "definition": None,
                    "grounding": ground,
                    "domain_class": "t1",
                    "spine_anchor": None,
                },
                {
                    "id": "t3",
                    "kind": "unit",
                    "applies_to": "value",
                    "canonical_label": "Milliampere hour per gram",
                    "canonical_surface_forms": ["mAh/g"],
                    "definition": None,
                    "grounding": ground,
                    "domain_class": None,
                    "spine_anchor": None,
                },
            ],
            "assertions": [
                {
                    "triple": "type",
                    "subject": {"kind": "publication", "id": PUBLICATION_ID},
                    "term": "t1",
                    "object": None,
                    "evidence": ground,
                },
                {
                    "triple": "predicate",
                    "subject": {"kind": "publication", "id": PUBLICATION_ID},
                    "term": "t2",
                    "object": {"type": "literal", "text": "150 mAh/g", "datatype": "xsd:string"},
                    "evidence": ground,
                },
                {
                    "triple": "predicate",
                    "subject": {"kind": "publication", "id": PUBLICATION_ID},
                    "term": "t3",
                    "object": {"type": "literal", "text": "mAh/g", "datatype": "xsd:string"},
                    "evidence": ground,
                },
            ],
        }
    )


def _ontology_halves() -> tuple[VocabularyTermsReply, VocabularyAssertionsReply]:
    """Split the scripted vocabulary into the stage's two generation replies (V14n)."""
    reply = _vocabulary()
    terms = VocabularyTermsReply.model_validate(
        {"input": ONTOLOGY_INPUT_FORMAT, "publication_id": PUBLICATION_ID, "terms": reply.terms}
    )
    assertions = VocabularyAssertionsReply.model_validate(
        {
            "input": ONTOLOGY_ASSERTIONS_INPUT_FORMAT,
            "publication_id": PUBLICATION_ID,
            "assertions": reply.assertions,
        }
    )
    return terms, assertions


def _replies() -> dict[str, Any]:
    candidates = [
        sentence_hash(CAPACITY),
        sentence_hash(CAPTION),
        sentence_hash(VOLTAGE),
        sentence_hash(ANNEAL),
    ]
    selected = {sentence_hash(CAPACITY), sentence_hash(VOLTAGE)}
    selection = _selection(
        [(digest, None if digest in selected else "not_a_claim") for digest in candidates]
    )
    disambiguation = _selection(
        [(digest, None if digest in selected else "not_a_claim") for digest in selected]
    )
    claim_set = ClaimSet(
        publication_id=PUBLICATION_ID,
        claims=[
            _claim(
                claim_id="clm_" + "1" * 32,
                text=CAPACITY,
                page=1,
                statement="LiFePO4 has a specific capacity of 150 mAh/g.",
                property_id="specific_capacity",
                value=150.0,
                unit="mAh/g",
            ),
            _claim(
                claim_id="clm_" + "2" * 32,
                text=VOLTAGE,
                page=2,
                statement="LiFePO4 has an average voltage of 3.45 V.",
                property_id="average_voltage",
                value=3.45,
                unit="V",
            ),
        ],
    )
    terms_half, assertions_half = _ontology_halves()
    return {
        "martes.prompt.extraction": _extraction(),
        ONTOLOGY_TERMS_PROMPT_ID: terms_half,
        ONTOLOGY_ASSERTIONS_PROMPT_ID: assertions_half,
        CLAIMIFY_SELECT_PROMPT_ID: selection,
        CLAIMIFY_DISAMBIGUATE_PROMPT_ID: disambiguation,
        CLAIMIFY_DECOMPOSE_PROMPT_ID: claim_set,
    }


async def _fake_parser(
    admit_root: Path,
    out_root: Path,
    sidecar: Parse,
    body: bytes,
    crops: dict[str, bytes],
) -> None:
    """Place the parser's output exactly where the container writes it (status last)."""
    deadline = time.monotonic() + 30.0
    while time.monotonic() < deadline:
        for request in spool.iter_requests(admit_root):
            job = spool.read_request(request)
            paths = spool.JobPaths(
                parse_job_id=job.parse_job_id,
                admit=spool.admit_dir(admit_root, job.parse_job_id),
                out=spool.out_dir(out_root, job.parse_job_id),
            )
            paths.out.mkdir(mode=0o700, parents=True, exist_ok=True)
            sidecar_bytes = sidecar.model_dump_json().encode("utf-8")
            if crops:
                crop_dir = paths.output(spool.CROPS_DIRNAME)
                crop_dir.mkdir(mode=0o700)
                for digest, blob in crops.items():
                    spool.write_bytes_atomic(crop_dir / f"{digest}.png", blob)
            spool.write_bytes_atomic(paths.output(spool.SIDECAR_NAME), sidecar_bytes)
            spool.write_bytes_atomic(paths.output(spool.MARKDOWN_NAME), body)
            spool.write_status(
                paths,
                ParseJob(
                    kind="status",
                    parse_job_id=job.parse_job_id,
                    publication_id=job.publication_id,
                    state="ok",
                    sidecar_sha256=hashlib.sha256(sidecar_bytes).hexdigest(),
                    markdown_sha256=hashlib.sha256(body).hexdigest(),
                    markdown_bytes=len(body),
                    crop_count=len(crops),
                    span_count=sidecar.span_count,
                    sentence_count=sidecar.sentence_count,
                    page_count=sidecar.page_count,
                    duration_ms=1,
                ),
            )
            return
        await asyncio.sleep(0.01)
    raise AssertionError("the fake parser never saw a request")


CROP_PNG = b"\x89PNG synthetic document-lane crop"


@dataclass
class World:
    directory: Any
    database: Database
    store: ContentStore
    graph_store: GraphStore
    vectors: VectorStore
    client: QdrantClient
    chat: ScriptedChat
    embedder: ScriptedEmbedder
    inbox_job: InboxJob
    sidecar: Parse
    body: bytes
    crops: dict[str, bytes]

    def services(self) -> PipelineServices:
        return PipelineServices(
            database=self.database,
            store=self.store,
            graph_store=self.graph_store,
            vectors=self.vectors,
            embedder=self.embedder,
            chat=self.chat,
            meter=None,
            delete_points=lambda publication_id: delete_publication_points(
                self.client, publication_id
            ),
            audit=AuditWriter(self.database, AuditKey(AUDIT_KEY_TEXT)),
        )

    async def run(self) -> PipelineOutcome:
        admit_root = self.directory.root / "spool" / "admit"
        out_root = self.directory.root / "spool" / "out"
        admit_root.mkdir(parents=True, exist_ok=True)
        out_root.mkdir(parents=True, exist_ok=True)
        parser = asyncio.create_task(
            _fake_parser(admit_root, out_root, self.sidecar, self.body, self.crops)
        )
        try:
            with run_scope(RUN_ID):
                gate_pass = gate.DocumentIssuer(run_id=RUN_ID).admitting(self.inbox_job)
                return await run_pipeline(
                    services=self.services(),
                    inbox_job=self.inbox_job,
                    run_id=RUN_ID,
                    gate_pass=gate_pass,
                    admit_root=admit_root,
                    out_root=out_root,
                    renders=(),
                    figures=(
                        RenderedFigure(
                            page=1,
                            bbox=(0.0, 0.0, 200.0, 95.0),
                            image_sha256=next(iter(self.crops)),
                            pixel_width=10,
                            pixel_height=10,
                            dpi=300,
                        ),
                    ),
                )
        finally:
            if not parser.done():
                parser.cancel()

    def payloads(self) -> list[dict[str, Any]]:
        records: list[dict[str, Any]] = []
        for collection in ("martes_claims", "martes_crops"):
            points, _ = self.client.scroll(collection_name=collection, limit=100, with_payload=True)
            records.extend(point.payload or {} for point in points)
        return records


@pytest.fixture
def world(tmp_path: Path) -> Iterator[World]:
    directory = prepare_data_directory(tmp_path / "data")
    database = Database.open(directory)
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
    store = ContentStore(directory)
    pdf_sha256 = store.put(PDF, kind="pdf", tainted=False)
    insert_inbox_job(database, _document_inbox_job(pdf_sha256))
    body, _ = assemble_body(len(BODY_LINES), BODY_LINES)
    sidecar = _sidecar(body, BODY_LINES)
    crop_sha = hashlib.sha256(CROP_PNG).hexdigest()
    graph_store = GraphStore(directory)
    client = QdrantClient(":memory:")
    vectors = VectorStore(client, OxigraphNodeIndex(graph_store))
    try:
        yield World(
            directory=directory,
            database=database,
            store=store,
            graph_store=graph_store,
            vectors=vectors,
            client=client,
            chat=ScriptedChat(_replies()),
            embedder=ScriptedEmbedder(),
            inbox_job=_document_inbox_job(pdf_sha256),
            sidecar=sidecar,
            body=body,
            crops={crop_sha: CROP_PNG},
        )
    finally:
        database.close()
        client.close()


# ---- the criteria ----------------------------------------------------------------------------


def test_a_document_run_derives_its_publication_id_from_the_document_id(world: World) -> None:
    outcome = asyncio.run(world.run())

    assert outcome.publication.state == "committed"
    assert outcome.publication.publication_id == PUBLICATION_ID
    # The one derivation (S66): the id is ``publication_id_for_document(document_id)``.
    assert outcome.publication.publication_id == publication_id_for_document(DOCUMENT_ID)
    assert outcome.publication.graph_iri == GRAPH
    assert outcome.publication.graph_iri == publication_graph_iri(
        publication_id_for_document(DOCUMENT_ID)
    )


def test_the_staged_row_reads_the_origin_and_nulls_the_doi(world: World) -> None:
    outcome = asyncio.run(world.run())
    assert outcome.publication.state == "committed"

    row = read_publication(world.database, PUBLICATION_ID)
    assert row is not None
    assert row.doi is None
    assert row.document_origin is not None
    assert row.document_origin.document_id == DOCUMENT_ID

    # The stored columns: origin 'document', the document id, and a NULL doi.
    columns = world.database.query(
        "SELECT publication_origin, document_id, doi FROM publications WHERE publication_id = ?",
        (PUBLICATION_ID,),
    )
    assert columns == [("document", DOCUMENT_ID, None)]

    # The graph's publication node carries the same origin and no fabricated DOI.
    rows = {
        str(row[0].value): row for row in world.graph_store.query_template("publication_graphs")
    }
    node = rows[GRAPH]
    assert node[1].value == "document"
    assert node[2] is None  # ?doi absent
    assert node[3].value == DOCUMENT_ID


def test_every_payload_carries_the_origin_and_no_doi(world: World) -> None:
    outcome = asyncio.run(world.run())
    assert outcome.publication.state == "committed"

    payloads = world.payloads()
    assert payloads
    for payload in payloads:
        assert payload["publication_id"] == PUBLICATION_ID
        assert payload["publication_origin"] == "document"
        assert payload["document_id"] == DOCUMENT_ID
        # ``payload_for`` omits an absent optional field rather than nulling it: no DOI key.
        assert "doi" not in payload
        # The readback is the authority the payload contract itself names.
        assert point_from_payload(payload).doi is None
        assert point_from_payload(payload).document_id == DOCUMENT_ID


def test_the_run_document_carries_one_document_and_one_synthetic_source(world: World) -> None:
    outcome = asyncio.run(world.run())
    assert outcome.publication.state == "committed"

    documents = outcome.document.coverage.documents
    assert len(documents) == 1
    assert documents[0].document_id == DOCUMENT_ID
    assert documents[0].state == "document_admitted"
    # A document run is not DOI-keyed: no DOI disposition rides beside the document one.
    assert outcome.document.coverage.pending_dois == []

    sources = [source.provider for source in outcome.document.sources]
    assert sources == ["synthetic_document"]
    assert len(outcome.document.sources) == 1


def test_the_doi_sources_are_unchanged() -> None:
    """`_sources()` — the DOI lane's two verifiers — is untouched by the document lane."""
    assert _sources() == [SourceRef(provider="crossref"), SourceRef(provider="openalex")]


def test_the_staged_row_names_the_jobs_origin_both_ways() -> None:
    """`_staged_publication` takes its origin from the job: document sets it, DOI does not."""
    pdf_sha256 = hashlib.sha256(PDF).hexdigest()

    document = _staged_publication(_document_inbox_job(pdf_sha256), PUBLICATION_ID)
    assert document.doi is None
    assert document.document_origin is not None
    assert document.document_origin.document_id == DOCUMENT_ID

    doi_row = _staged_publication(_doi_inbox_job(pdf_sha256), "pub_" + "a" * 32)
    assert doi_row.doi == "10.1234/wire.1"
    assert doi_row.document_origin is None


# ---- the mutual-exclusion seam (S88; F-D1, F-D4, F-D13, F-D17, F-D20) ---------------------------


def _schema_tables(world: World) -> set[str]:
    rows = world.database.query("SELECT name FROM sqlite_master WHERE type='table'")
    return {row[0] for row in rows}


def _minted_for(document_id: str) -> Any:
    return gate.DocumentPass(run_id=RUN_ID, document_id=document_id, _mint=gate._MINT)


def test_a_document_row_refuses_a_gate_pass_and_closes_the_run_row(world: World) -> None:
    """F-D1/F-D13: the first act refuses before any database work, and the row closes 4.

    Deleting ``admitted_pass_for_row``'s call from ``run_pipeline`` lets the pipeline run to the
    stage seam under a ``GatePass``; the publication schema would then exist and the "before any
    database work" assertion reddens, while the run row would still close from the outer handler.
    """
    wrong_kind = gate.GatePass(run_id=RUN_ID, _mint=gate._MINT)
    with run_scope(RUN_ID):
        with pytest.raises(DocumentPassRefused) as caught:
            asyncio.run(
                run_pipeline(
                    services=world.services(),
                    inbox_job=world.inbox_job,
                    run_id=RUN_ID,
                    gate_pass=wrong_kind,
                )
            )
    assert caught.value.reason_code == "document_pass_required"
    assert "publications" not in _schema_tables(world)
    run = read_run(world.database, RUN_ID)
    assert run is not None
    assert (run.status, run.exit_code) == ("failed", 4)


def test_a_document_pass_for_another_document_refuses(world: World) -> None:
    """F-D4: the pass is bound to the row's ``document_id``; another document's pass is no pass."""
    other = "doc_" + "f" * 32
    with run_scope(RUN_ID):
        with pytest.raises(DocumentPassRefused) as caught:
            asyncio.run(
                run_pipeline(
                    services=world.services(),
                    inbox_job=world.inbox_job,
                    run_id=RUN_ID,
                    gate_pass=_minted_for(other),
                )
            )
    assert caught.value.reason_code == "document_pass_required"


def test_a_doi_row_refuses_a_document_pass(world: World) -> None:
    """F-D1: a DOI row admits only an admitted ``GatePass``."""
    doi_row = _doi_inbox_job(hashlib.sha256(PDF).hexdigest())
    with run_scope(RUN_ID):
        with pytest.raises(DocumentPassRefused) as caught:
            asyncio.run(
                run_pipeline(
                    services=world.services(),
                    inbox_job=doi_row,
                    run_id=RUN_ID,
                    gate_pass=_minted_for(DOCUMENT_ID),
                )
            )
    assert caught.value.reason_code == "gate_pass_required"


def test_a_malformed_origin_at_the_first_act_is_document_pass_required(world: World) -> None:
    """F-D17/F-D20: a present-but-malformed origin refuses, never ``AttributeError``."""
    values = {name: getattr(world.inbox_job, name) for name in InboxJob.model_fields}
    values["document_origin"] = "synthetic"
    malformed = InboxJob.model_construct(**values)
    with run_scope(RUN_ID):
        with pytest.raises(DocumentPassRefused) as caught:
            asyncio.run(
                run_pipeline(
                    services=world.services(),
                    inbox_job=malformed,
                    run_id=RUN_ID,
                    gate_pass=_minted_for(DOCUMENT_ID),
                )
            )
    assert caught.value.reason_code == "document_pass_required"
