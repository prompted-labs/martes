"""The wire pass end to end (plan S28; design §B.6.2, §B.6.3, §B.9.5).

Only the two external collaborators are scripted: the parser (its output is placed where the
container puts it, exactly as ``test_parse_stage.py`` does) and the ingestion/claimify model
replies. Everything else is real — the SQLite components, the content store, the Oxigraph store,
the local Qdrant client, the stage machine, the publish protocol and the failure path — so the
criteria are exercised across the wire rather than per stage.

The run's two stores are written by stages the wire registers; this file asserts what S28 owns:
one stage row per stage, the commit, the cross-store round-trip, the point counts, the spend
identity, the absence of disputed values and unpublishable claims, and the synchronous failure
path with the idempotent sweep.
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
from martes.contracts.inbox_job import InboxJob, InboxOaLocation
from martes.contracts.parse import Parse, ParsedPage, ParseSpan
from martes.contracts.parse_job import ParseJob
from martes.contracts.publish import Publication
from martes.contracts.vocabulary_assertions import (
    ONTOLOGY_ASSERTIONS_INPUT_FORMAT,
    VocabularyAssertionsReply,
)
from martes.contracts.vocabulary_reply import VocabularyReply
from martes.contracts.vocabulary_terms import VocabularyTermsReply
from martes.evidence.cas import ContentStore
from martes.graph.iri import claim_iri, publication_graph_iri, publication_id_for_doi
from martes.graph.store import GraphStore
from martes.llm import ChatResult, gate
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
    delete_publication_points,
    run_pipeline,
    sweep_publications,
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
    read_stage_spend,
    read_stages_for_publication,
    read_vocabulary_stats,
    start_run,
)
from martes.state.review_schema import read_reviews_for_publication
from martes.vector.graph_index import OxigraphNodeIndex
from martes.vector.identity import EMBEDDING_DIMENSION
from martes.vector.store import VectorStore

DOI = "10.1234/wire.1"
PUBLICATION_ID = publication_id_for_doi(DOI)
GRAPH = publication_graph_iri(PUBLICATION_ID)
RUN_ID = "wire1"
JOB_ID = "inbox:wire1:1"
STAGED_AT = "2026-12-07T00:00:00Z"
RUN_STARTED_AT = "2026-12-07T00:00:00.000Z"
BOX = [0.0, 0.0, 10.0, 10.0]
PDF = b"%PDF-1.7 synthetic wire paper"
CAPACITY = "The specific capacity of LiFePO4 is 150 mAh/g."
VOLTAGE = "LiFePO4 delivers an average voltage of 3.45 V."
DENSITY_A = "The density of LiFePO4 is 3.6 g/cm3."
DENSITY_B = "The density of LiFePO4 is 3.5 g/cm3."
CAPTION = "Figure 1 shows the capacity and voltage."
ANNEAL = "The electrode was annealed at 700 C."
BODY_LINES = {1: [CAPACITY, DENSITY_A], 2: [VOLTAGE, DENSITY_B, CAPTION, ANNEAL]}
PAGE_SECTION = {1: "results", 2: "results"}
PROMPT_VERSION = "1.0.0"
EMBED_TAG = "embeddinggemma-2:440m"
# The producer's real form is bare (S89): the point constructor joins ``sha256:`` itself.
EMBED_DIGEST = "e" * 64
AUDIT_KEY_TEXT = "wire-pipeline-unit-tests-0123456789"


# ---- the scripted model ----------------------------------------------------------------------


class ScriptedChat:
    """The ingestion call site's collaborator: one scripted reply per prompt id.

    ``meter`` is optional; when present the double bills each call at its own call site with the
    bound stage, exactly as ``DaemonClient._record_spend`` does, so the wire's spend identity is
    exercised with non-zero per-call values.
    """

    def __init__(self, replies: dict[str, Any], *, meter: Any = None) -> None:
        self._replies = replies
        self._meter = meter
        self.calls: list[str] = []
        self._spend_sink: Any = None

    def set_spend_sink(self, sink: Any) -> None:
        """The real client's hook: the wire pass installs the writer that persists each entry."""
        self._spend_sink = sink

    async def chat(self, role: str, prompt_id: str, granted: Any) -> ChatResult:
        self.calls.append(prompt_id)
        reply = self._replies[prompt_id]
        if isinstance(reply, list):
            # A queue: one reply per call, so a retried window can miss and then decide.
            reply = reply.pop(0)
        if isinstance(reply, BaseException):
            raise reply
        result = ChatResult(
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
        if self._meter is not None:
            from martes.obs.context import current_stage

            stage = current_stage()
            if stage is not None:
                entry = self._meter.record(
                    "glm-5.3-flash:cloud",
                    result.input_tokens,
                    result.output_tokens,
                    stage=stage,
                    call_kind="chat",
                    model_tag=result.model_tag,
                )
                if self._spend_sink is not None:
                    self._spend_sink(entry)
        return result


class ScriptedEmbedder:
    """The embedding role: a deterministic 768-float vector per input, tagged like the daemon."""

    def __init__(self) -> None:
        self.texts: list[str] = []
        self.images: list[bytes] = []

    @staticmethod
    def _vector(seed: str) -> tuple[float, ...]:
        digest = hashlib.sha256(seed.encode("utf-8")).digest()
        return tuple(int(digest[index % len(digest)]) / 255.0 for index in range(768))

    async def embed_text(self, text: str, *, dimension: int | None = None) -> Any:
        from martes.llm.embeddings import EmbeddingResult

        self.texts.append(text)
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

        self.images.append(image)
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
            ReplyItem(
                sentence_id="s2",
                property_id="density",
                value=3.6,
                unit="g/cm3",
                confidence="high",
                material_mention="LiFePO4",
            ),
            ReplyItem(
                sentence_id="s4",
                property_id="density",
                value=3.5,
                unit="g/cm3",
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
    decomposition_index: int = 0,
    material_mention: str = "LiFePO4",
) -> Claim:
    return Claim(
        claim_id=claim_id,
        publication_id=PUBLICATION_ID,
        doi=DOI,
        material_mention=material_mention,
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
        decomposition_index=decomposition_index,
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


def _grounding(text: str) -> dict[str, Any]:
    """The grounding a scripted vocabulary reply cites for one body sentence."""
    digest = sentence_hash(text)
    return {
        "sentence_hash": digest,
        "span_id": span_id(PUBLICATION_ID, _page_of(text), BOX, digest),
        "page": _page_of(text),
        "origin": "text",
    }


def _page_of(text: str) -> int:
    return next(page for page, lines in BODY_LINES.items() if text in lines)


def _vocabulary() -> VocabularyReply:
    """A scripted, grounded vocabulary reply: terms anchored on the capacity sentence.

    The publication is the assertion subject so the reply needs no derived value id; the unit
    term spells the spine's own ``mAh/g``, and every ``value`` term is instantiated.
    """
    ground = _grounding(CAPACITY)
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


def _unsupported_vocabulary() -> VocabularyReply:
    """The scripted reply with a term whose surface form its cited sentence does not carry."""
    document = _vocabulary().model_dump(mode="json")
    document["terms"][0]["canonical_label"] = "Olivine framework"
    document["terms"][0]["canonical_surface_forms"] = ["olivine framework"]
    return VocabularyReply.model_validate(document)


def _ontology_halves(
    reply: VocabularyReply,
) -> tuple[VocabularyTermsReply, VocabularyAssertionsReply]:
    """Split one scripted reply into the stage's two generation replies (V14n)."""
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
        sentence_hash(DENSITY_A),
        sentence_hash(VOLTAGE),
        sentence_hash(DENSITY_B),
        sentence_hash(CAPTION),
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
    terms_half, assertions_half = _ontology_halves(_vocabulary())
    return {
        "martes.prompt.extraction": _extraction(),
        ONTOLOGY_TERMS_PROMPT_ID: terms_half,
        ONTOLOGY_ASSERTIONS_PROMPT_ID: assertions_half,
        CLAIMIFY_SELECT_PROMPT_ID: selection,
        CLAIMIFY_DISAMBIGUATE_PROMPT_ID: disambiguation,
        CLAIMIFY_DECOMPOSE_PROMPT_ID: claim_set,
    }


def _all_dropped_selection() -> ClaimSelectionReply:
    """Every candidate decided ``dropped`` with a reason: a zero-content paper's correct outcome."""
    exact = _replies()[CLAIMIFY_SELECT_PROMPT_ID]
    assert isinstance(exact, ClaimSelectionReply)
    return ClaimSelectionReply(
        items=[
            SentenceReply(id=item.id, decision="dropped", reason_code="not_a_claim")
            for item in exact.items
        ]
    )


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


CROP_PNG = b"\x89PNG synthetic wire crop"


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

    def services(self, *, meter: Any = None, chat: Any = None) -> PipelineServices:
        return PipelineServices(
            database=self.database,
            store=self.store,
            graph_store=self.graph_store,
            vectors=self.vectors,
            embedder=self.embedder,
            chat=self.chat if chat is None else chat,
            meter=meter,
            delete_points=lambda publication_id: delete_publication_points(
                self.client, publication_id
            ),
            audit=AuditWriter(self.database, AuditKey(AUDIT_KEY_TEXT)),
        )

    async def run(
        self,
        *,
        meter: Any = None,
        chat: Any = None,
        publish_failure: bool = False,
        transcriber: Any = None,
        renders: Sequence[Any] = (),
        run_id: str = RUN_ID,
    ) -> PipelineOutcome:
        admit_root = self.directory.root / "spool" / "admit"
        out_root = self.directory.root / "spool" / "out"
        admit_root.mkdir(parents=True, exist_ok=True)
        out_root.mkdir(parents=True, exist_ok=True)
        parser = asyncio.create_task(
            _fake_parser(admit_root, out_root, self.sidecar, self.body, self.crops)
        )
        services = self.services(meter=meter, chat=chat)
        if publish_failure:
            from martes.vector.errors import PointCountMismatch

            def fail_counts(**_: object) -> None:
                raise PointCountMismatch()

            self.vectors.assert_counts = fail_counts  # type: ignore[method-assign]
        with run_scope(run_id):
            gate_pass = gate.GatePass(run_id=run_id, _mint=gate._MINT)
            try:
                return await run_pipeline(
                    services=services,
                    inbox_job=self.inbox_job,
                    run_id=run_id,
                    gate_pass=gate_pass,
                    admit_root=admit_root,
                    out_root=out_root,
                    transcriber=transcriber,
                    renders=renders,
                    figures=(
                        RenderedFigure(
                            page=2,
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

    def point_counts(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for collection in ("martes_claims", "martes_crops"):
            counts[collection] = (
                int(self.client.count(collection_name=collection, exact=True).count)
                if self.client.collection_exists(collection)
                else 0
            )
        return counts

    def payloads(self) -> list[dict[str, Any]]:
        records: list[dict[str, Any]] = []
        for collection in ("martes_claims", "martes_crops"):
            points, _ = self.client.scroll(collection_name=collection, limit=100, with_payload=True)
            records.extend(point.payload or {} for point in points)
        return records

    def graph_claim_ids(self) -> list[str]:
        rows = self.graph_store.query_template(
            "claims_of_publication", publication_id=PUBLICATION_ID
        )
        return [str(row["claimId"].value) for row in rows]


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
    insert_inbox_job(database, _inbox_job(pdf_sha256))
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
            inbox_job=_inbox_job(pdf_sha256),
            sidecar=sidecar,
            body=body,
            crops={crop_sha: CROP_PNG},
        )
    finally:
        database.close()
        client.close()


# ---- the clean run ---------------------------------------------------------------------------


def test_a_clean_run_wires_every_stage_and_commits(world: World) -> None:
    outcome = asyncio.run(world.run())

    assert outcome.publication.state == "committed"
    row = read_publication(world.database, PUBLICATION_ID)
    assert row is not None and row.state == "committed"
    assert row.graph_iri == GRAPH
    assert row.claim_count == 2
    assert row.point_count == 2 + len(world.crops)
    assert row.value_count == 2  # the two density values are disputed, never asserted
    assert world.graph_store.has_graph(GRAPH) is True

    stages = read_stages_for_publication(world.database, PUBLICATION_ID)
    assert [stage.stage for stage in stages] == [
        "admission",
        "parse",
        "transcribe",
        "markdown",
        "extract",
        "ontology",
        "resolve",
        "graph",
        "claimify",
        "graph_claims",
        "qdrant",
        "publish",
    ]
    assert all(stage.state in ("ok", "skipped") for stage in stages)
    assert stages[2].state == "skipped"  # a digital paper needs no vision call
    assert stages[-1].state == "ok"


def test_the_ingest_result_carries_the_persisted_vocabulary_numbers(world: World) -> None:
    """V11's in-process vocabulary signal mirrors the numbers V7 persisted (red-on-remove)."""
    outcome = asyncio.run(world.run())

    persisted = read_vocabulary_stats(world.database, PUBLICATION_ID)
    assert persisted is not None
    vocabulary = outcome.result.signals.vocabulary
    assert vocabulary is not None
    assert (
        vocabulary.term_count,
        vocabulary.unmapped_count,
        vocabulary.conflicted_count,
        vocabulary.append_refused_count,
    ) == (
        persisted.term_count,
        persisted.unmapped_count,
        persisted.conflicted_count,
        persisted.append_refused_count,
    )
    # The scripted reply's terms reach the row, so the signal is not the empty coalesced default.
    assert vocabulary.term_count > 0


def test_a_run_without_a_vocabulary_leaves_the_signal_none(world: World) -> None:
    """A run whose ``ontology`` stage never delivered reports ``None``, not the row's zeros."""
    replies = _replies()
    unsupported_terms, _ = _ontology_halves(_unsupported_vocabulary())
    replies[ONTOLOGY_TERMS_PROMPT_ID] = unsupported_terms
    # V14n: a grounding refusal makes one bounded terms repair call; the repair fails the same
    # way, so the run stops at ``ontology`` exactly as before.
    outcome = asyncio.run(world.run(chat=ScriptedChat(replies)))

    assert outcome.publication.state == "abandoned"
    assert outcome.result.signals.vocabulary is None


def test_an_unsupported_term_stops_the_run_before_the_graph(world: World) -> None:
    """A vocabulary the paper does not support refuses the run at seq 6 (red-on-revert)."""
    replies = _replies()
    unsupported_terms, _ = _ontology_halves(_unsupported_vocabulary())
    replies[ONTOLOGY_TERMS_PROMPT_ID] = unsupported_terms
    # V14n: the bounded terms repair call fails on the same reply, so the refusal stops the run.
    outcome = asyncio.run(world.run(chat=ScriptedChat(replies)))

    assert outcome.publication.state == "abandoned"
    assert outcome.failed_stage is not None
    assert outcome.failed_stage.stage == "ontology"
    assert outcome.failed_stage.reason_code == "paper_vocabulary_refused"
    stages = read_stages_for_publication(world.database, PUBLICATION_ID)
    assert (stages[-1].stage, stages[-1].state) == ("ontology", "failed")
    assert world.graph_store.has_graph(GRAPH) is False
    assert world.point_counts() == {"martes_claims": 0, "martes_crops": 0}


def test_the_cross_store_counts_and_the_round_trip_hold(world: World) -> None:
    outcome = asyncio.run(world.run())
    assert outcome.publication.state == "committed"

    points = world.vectors.counts(publication_id=PUBLICATION_ID)
    assert points == {"martes_claims": 2, "martes_crops": len(world.crops)}

    # claim -> graph node -> Qdrant point, both halves, for each published claim.
    claim_ids = world.graph_claim_ids()
    assert len(claim_ids) == 2
    graph_iri = outcome.publication.graph_iri
    assert graph_iri is not None
    for claim_id in claim_ids:
        node = claim_iri(graph_iri, claim_id)
        stored = world.vectors.point_for_node("claim", node, publication_id=PUBLICATION_ID)
        assert stored.point.claim_id == claim_id
        assert world.vectors.node_for_point(stored.point) == node
    # The crop has a point too, and its graph node resolves.
    for payload in world.payloads():
        if payload.get("kind") == "crop":
            point = world.vectors.point_for_node(
                "crop", str(payload["graph_node_id"]), publication_id=PUBLICATION_ID
            )
            assert point.point.crop_id == payload["crop_id"]


def test_the_spend_identity_holds_across_the_wire(world: World) -> None:
    from martes.orchestrate.spend import SpendMeter, package_price_table

    meter = SpendMeter(cap=10.0, table=package_price_table())
    chat = ScriptedChat(_replies(), meter=meter)
    outcome = asyncio.run(world.run(meter=meter, chat=chat))

    assert outcome.publication.state == "committed"
    rows = read_stage_spend(world.database, PUBLICATION_ID)
    assert rows  # the chat's call sites wrote one row per metered call
    # The rows are built from the meter's own entries in billing order: the sum is exact.
    assert sum(row.usd for row in rows) == meter.used
    assert outcome.stage_spend
    assert sum(row.usd for row in outcome.stage_spend) == pytest.approx(meter.used, abs=1e-12)
    # The run document's spend is the same figure (``result.coverage.spend_used.total_usd``).
    assert outcome.document.coverage.spend_used.total_usd == meter.used


def test_a_disputed_value_reaches_no_store_and_a_review_row_records_it(world: World) -> None:
    outcome = asyncio.run(world.run())
    assert outcome.publication.state == "committed"

    # The two density values are ``disputed`` in the extraction record: no value node appears.
    document = world.store.get(outcome.publication.jsonld_sha256 or "").decode("utf-8")
    for text in (DENSITY_A, DENSITY_B):
        value_id = _value_id("density", text)
        assert value_id not in document
    # Review rows record the conflict; the graph holds exactly the two asserted values.
    reviews = read_reviews_for_publication(world.database, PUBLICATION_ID)
    assert any(row.reason_code == "conflicting_values" for row in reviews)
    rows = world.graph_store.query_template("triple_count", publication_id=PUBLICATION_ID)
    assert int(str(rows[0][0].value)) > 0


def test_only_publishable_claims_reach_the_graph_and_the_vector_store(world: World) -> None:
    outcome = asyncio.run(world.run())
    assert outcome.publication.state == "committed"

    # The two claims the scripted decompose returned were both verified and publishable; the
    # graph's claim set and the claim collection are that same set, and nothing else.
    claim_ids = set(world.graph_claim_ids())
    point_claim_ids = {
        str(payload["claim_id"]) for payload in world.payloads() if payload.get("kind") == "claim"
    }
    assert claim_ids == point_claim_ids
    assert len(claim_ids) == 2
    assert outcome.publication.claim_count == len(claim_ids)


# ---- the failure path ------------------------------------------------------------------------


def _failing_claims_chat() -> ScriptedChat:
    from martes.llm import TypedOutputFailed

    replies = _replies()
    replies[CLAIMIFY_DECOMPOSE_PROMPT_ID] = TypedOutputFailed(
        "claimify_decompose", "typed_output_failed"
    )
    return ScriptedChat(replies)


def test_a_forced_failure_after_graph_leaves_no_graph_and_no_points(world: World) -> None:
    outcome = asyncio.run(world.run(chat=_failing_claims_chat()))

    assert outcome.publication.state == "abandoned"
    assert outcome.publication.failed_stage == "claimify"
    assert world.graph_store.has_graph(GRAPH) is False
    assert world.point_counts() == {"martes_claims": 0, "martes_crops": 0}
    stages = read_stages_for_publication(world.database, PUBLICATION_ID)
    assert stages[-1].stage == "claimify" and stages[-1].state == "failed"


def test_an_extra_only_run_ends_failed_4_abandons_publication_and_commits_nothing(
    world: World,
) -> None:
    """A terminal surplus fails closed at the end of select: exit 4, nothing committed.

    Both attempts of the one select window carry every expected id plus ``s9999``; the stage
    accepts the window, counts the surplus once, completes the loop, then refuses. Mutation: skip
    the end gate → the run commits → red.
    """
    replies = _replies()
    exact = replies[CLAIMIFY_SELECT_PROMPT_ID]
    assert isinstance(exact, ClaimSelectionReply)
    surplus = ClaimSelectionReply(
        items=[
            *exact.items,
            SentenceReply(id="s9999", decision="dropped", reason_code="not_a_claim"),
        ]
    )
    replies[CLAIMIFY_SELECT_PROMPT_ID] = [surplus, surplus]

    outcome = asyncio.run(world.run(chat=ScriptedChat(replies)))

    assert outcome.committed is False
    assert outcome.publication.state == "abandoned"
    assert outcome.publication.failed_stage == "claimify"
    assert outcome.publication.claim_count == 0
    run = read_run(world.database, RUN_ID)
    assert run is not None and run.exit_code == 4
    stages = read_stages_for_publication(world.database, PUBLICATION_ID)
    claimify = [row for row in stages if row.stage == "claimify"]
    assert claimify[-1].state == "failed"
    assert claimify[-1].reason_code == "selection_sentences_incomplete"
    # Nothing reached either store.
    assert world.graph_store.has_graph(GRAPH) is False
    assert world.point_counts() == {"martes_claims": 0, "martes_crops": 0}


def test_an_all_dropped_run_ends_failed_4_abandons_and_commits_nothing(world: World) -> None:
    """A correct all-dropped selection publishes nothing: the commit refuses the empty product.

    The guard fires on ``claim_count == 0`` inside ``commit_publication``; the row is abandoned,
    the run closes ``failed/4`` and the one irreversible act never happens. Mutation: remove the
    guard → the run commits empty at exit 0.
    """
    from martes.obs.counters import m3_counter

    replies = _replies()
    replies[CLAIMIFY_SELECT_PROMPT_ID] = _all_dropped_selection()
    before = m3_counter("publish_committed_count").value()

    outcome = asyncio.run(world.run(chat=ScriptedChat(replies)))

    assert outcome.committed is False
    assert outcome.publication.state == "abandoned"
    assert outcome.publication.failed_stage == "publish"
    assert outcome.publication.reason_code == "publication_without_claims"
    assert outcome.publication.claim_count == 0
    run = read_run(world.database, RUN_ID)
    assert run is not None and (run.status, run.exit_code) == ("failed", 4)
    stages = read_stages_for_publication(world.database, PUBLICATION_ID)
    claimify = [row for row in stages if row.stage == "claimify"]
    assert claimify[-1].state == "ok"
    publish = [row for row in stages if row.stage == "publish"]
    assert publish[-1].state == "failed"
    assert publish[-1].reason_code == "publication_without_claims"
    assert m3_counter("publish_committed_count").value() == before
    assert world.graph_store.has_graph(GRAPH) is False
    assert world.point_counts() == {"martes_claims": 0, "martes_crops": 0}
    stored = read_publication(world.database, PUBLICATION_ID)
    assert stored is not None and stored.state == "abandoned"
    assert stored.reason_code == "publication_without_claims"


def test_a_selected_but_all_unverifiable_run_ends_failed_4_abandons_and_commits_nothing(
    world: World,
) -> None:
    """Claims exist but none is publishable: the refusal keys on ``claim_count``, not ``withheld``.

    Every sentence is selected, and the decompose reply claims a material no source sentence
    states, so the claim verifies ``unverifiable`` (it carries no ``withheld_reason``).
    Mutation: predicate on selection count or on ``withheld`` → this variant commits.
    """
    from martes.obs.counters import m3_counter

    replies = _replies()
    exact = replies[CLAIMIFY_SELECT_PROMPT_ID]
    assert isinstance(exact, ClaimSelectionReply)
    count = len(exact.items)
    replies[CLAIMIFY_SELECT_PROMPT_ID] = ClaimSelectionReply(
        items=[
            SentenceReply(id=item.id, decision="selected", reason_code=None) for item in exact.items
        ]
    )
    replies[CLAIMIFY_DISAMBIGUATE_PROMPT_ID] = ClaimSelectionReply(
        items=[
            SentenceReply(id=f"s{index}", decision="selected", reason_code=None)
            for index in range(1, count + 1)
        ]
    )
    replies[CLAIMIFY_DECOMPOSE_PROMPT_ID] = ClaimSet(
        publication_id=PUBLICATION_ID,
        claims=[
            _claim(
                claim_id="clm_" + "3" * 32,
                text=CAPACITY,
                page=1,
                statement="LiMn2O4 has a specific capacity of 150 mAh/g.",
                property_id="specific_capacity",
                value=150.0,
                unit="mAh/g",
                material_mention="LiMn2O4",
            ),
        ],
    )
    before = m3_counter("publish_committed_count").value()

    outcome = asyncio.run(world.run(chat=ScriptedChat(replies)))

    assert outcome.committed is False
    assert outcome.publication.state == "abandoned"
    assert outcome.publication.failed_stage == "publish"
    assert outcome.publication.reason_code == "publication_without_claims"
    assert outcome.publication.claim_count == 0
    run = read_run(world.database, RUN_ID)
    assert run is not None and (run.status, run.exit_code) == ("failed", 4)
    publish = [
        row
        for row in read_stages_for_publication(world.database, PUBLICATION_ID)
        if row.stage == "publish"
    ]
    assert publish[-1].state == "failed"
    assert publish[-1].reason_code == "publication_without_claims"
    assert m3_counter("publish_committed_count").value() == before
    assert world.graph_store.has_graph(GRAPH) is False
    assert world.point_counts() == {"martes_claims": 0, "martes_crops": 0}


def test_the_same_doi_is_runnable_after_a_zero_claim_refusal(world: World) -> None:
    """The refusal is reversible where a commit was not: the abandoned row re-stages and runs.

    The first run refuses the empty commit and abandons the row. A second run on the same inbox
    job and DOI re-stages it (``run_pipeline`` refuses only ``committed``) and is refused again,
    reaching ``claimify`` that second time. Mutation: leave the empty commit (no guard) → the
    first run commits and the second raises ``publication_already_committed``.
    """
    replies = _replies()
    replies[CLAIMIFY_SELECT_PROMPT_ID] = _all_dropped_selection()
    first = asyncio.run(world.run(chat=ScriptedChat(replies)))
    assert first.publication.state == "abandoned"
    assert first.publication.reason_code == "publication_without_claims"

    # Mark the abandoned row's staging time, so a re-stage is observable even within one second.
    sentinel = "2000-01-01T00:00:00Z"
    abandoned = read_publication(world.database, PUBLICATION_ID)
    assert abandoned is not None
    from martes.state import write_publication

    write_publication(
        world.database,
        Publication.model_validate({**abandoned.model_dump(), "staged_at": sentinel}),
    )

    second_run = "wire2"
    start_run(
        world.database,
        RunStart(
            run_id=second_run,
            mode="ingest",
            started_at=RUN_STARTED_AT,
            request_byte_length=0,
            request_keyed_hash="b" * 64,
            key_id="c" * 16,
        ),
    )
    second_replies = _replies()
    second_replies[CLAIMIFY_SELECT_PROMPT_ID] = _all_dropped_selection()
    second_chat = ScriptedChat(second_replies)
    second = asyncio.run(world.run(chat=second_chat, run_id=second_run))

    # It did not raise ``publication_already_committed``: the row was abandoned, not committed.
    assert second.publication.state == "abandoned"
    assert second.publication.reason_code == "publication_without_claims"
    # Re-staged, not merely tolerated: the row was written ``staged`` again and the machine ran
    # the whole pipeline a second time (claimify called again), rather than short-circuiting.
    refreshed = read_publication(world.database, PUBLICATION_ID)
    assert refreshed is not None and refreshed.staged_at != sentinel
    assert CLAIMIFY_SELECT_PROMPT_ID in second_chat.calls


def test_a_failure_after_points_are_written_deletes_them(world: World) -> None:
    outcome = asyncio.run(world.run(publish_failure=True))

    assert outcome.publication.state == "abandoned"
    assert outcome.publication.failed_stage == "qdrant"
    assert world.graph_store.has_graph(GRAPH) is False
    assert world.point_counts() == {"martes_claims": 0, "martes_crops": 0}


def test_a_contradicted_claim_gets_a_review_row_and_no_store_write(world: World) -> None:
    replies = _replies()
    good = replies[CLAIMIFY_DECOMPOSE_PROMPT_ID]
    contradicted = _claim(
        claim_id="clm_" + "3" * 32,
        text=CAPACITY,
        page=1,
        statement="LiFePO4 has a specific capacity of 999 mAh/g.",
        property_id="specific_capacity",
        value=999.0,
        unit="mAh/g",
        decomposition_index=1,
    )
    replies[CLAIMIFY_DECOMPOSE_PROMPT_ID] = ClaimSet(
        publication_id=PUBLICATION_ID, claims=[*good.claims, contradicted]
    )
    outcome = asyncio.run(world.run(chat=ScriptedChat(replies)))

    assert outcome.publication.state == "committed"
    assert outcome.publication.claim_count == 2  # the contradicted claim is not published
    reviews = read_reviews_for_publication(world.database, PUBLICATION_ID)
    assert any(row.reason_code == "contradicted_claim" for row in reviews)
    document = world.store.get(outcome.publication.jsonld_sha256 or "").decode("utf-8")
    assert contradicted.claim_id not in document
    assert contradicted.claim_id not in {payload.get("claim_id") for payload in world.payloads()}


def test_a_dependency_fault_gets_a_failed_row_and_abandons(world: World) -> None:
    """A daemon that times out is a terminal stage row, not an escape from the machine.

    The paid run raised ``DependencyUnavailable`` out of ``claimify``: no row was written, the
    publication stayed ``graph_written`` with its graph, and only the next run's sweep cleaned it.
    The machine must turn the fault into the stage's own failed row, so the record seat's failure
    path (graph dropped, points deleted, row ``abandoned``) runs in this process.
    """
    from martes.egress import DependencyUnavailable

    replies = _replies()
    replies[CLAIMIFY_DECOMPOSE_PROMPT_ID] = DependencyUnavailable("ollama-daemon", "egress_timeout")
    outcome = asyncio.run(world.run(chat=ScriptedChat(replies)))

    assert outcome.publication.state == "abandoned"
    assert outcome.publication.failed_stage == "claimify"
    stages = read_stages_for_publication(world.database, PUBLICATION_ID)
    claimify = [row for row in stages if row.stage == "claimify"]
    assert len(claimify) == 1 and claimify[0].state == "failed"
    assert claimify[0].reason_code == "egress_timeout"
    assert world.graph_store.has_graph(GRAPH) is False
    assert world.point_counts() == {"martes_claims": 0, "martes_crops": 0}


def _validation_error() -> Any:
    """A real ``pydantic.ValidationError`` (the class ``failure_of`` cannot classify)."""
    import pydantic

    try:
        pydantic.TypeAdapter(int).validate_python("not an integer")
    except pydantic.ValidationError as exc:
        return exc
    raise AssertionError("the adapter did not raise")


def test_a_pydantic_validation_error_gets_a_failed_row_and_abandons(world: World) -> None:
    """A contract-validation escape inside a stage is failed/4, not a ``running`` row (D2).

    pydantic's ``ValidationError`` has no ``failure_of`` classification, so before S89 it left
    the run row ``running`` at exit 70 -- a code the runs table cannot hold. The machine's
    contract clause turns it into the stage's own failed row, and the record seat's failure path
    (graph dropped, points deleted, row ``abandoned``) runs in this process.
    """
    from martes.state import read_run

    replies = _replies()
    replies[CLAIMIFY_DECOMPOSE_PROMPT_ID] = _validation_error()
    outcome = asyncio.run(world.run(chat=ScriptedChat(replies)))

    assert outcome.publication.state == "abandoned"
    claimify = [
        stage
        for stage in read_stages_for_publication(world.database, PUBLICATION_ID)
        if stage.stage == "claimify"
    ]
    assert [stage.state for stage in claimify] == ["failed"]
    assert claimify[0].reason_code == "validation_failed"
    row = read_run(world.database, RUN_ID)
    assert row is not None
    assert row.status == "failed"
    assert row.exit_code == 4
    assert world.graph_store.has_graph(GRAPH) is False
    assert world.point_counts() == {"martes_claims": 0, "martes_crops": 0}


def test_a_contract_failure_keeps_its_metered_spend(world: World) -> None:
    """The per-call rows are written at each call, not only after the machine returns.

    A contract failure inside a stage is a typed failed row the machine returns (S89, D2), so
    the run still ends normally. The meter's entries must not die with it: the wire pass
    installs the client's call-site sink before the first call, and the row it writes is what
    this test reads.
    """
    from martes.contracts import ContractInvalid
    from martes.orchestrate.spend import SpendMeter, package_price_table

    meter = SpendMeter(cap=10.0, table=package_price_table())
    replies = _replies()
    replies[CLAIMIFY_DECOMPOSE_PROMPT_ID] = ContractInvalid(
        "martes.claim_set/1", "claim_set_invalid", 1
    )
    outcome = asyncio.run(world.run(meter=meter, chat=ScriptedChat(replies, meter=meter)))

    assert outcome.publication.state == "abandoned"
    rows = read_stage_spend(world.database, PUBLICATION_ID)
    assert rows
    assert meter.used > 0.0
    assert sum(row.usd for row in rows) == meter.used


def test_a_contract_failure_closes_its_run_row(world: World) -> None:
    """A contract failure inside a stage is failed/4, never an escape or a ``running`` row (D2)."""
    from martes.contracts import ContractInvalid
    from martes.state import read_run

    replies = _replies()
    replies[CLAIMIFY_DECOMPOSE_PROMPT_ID] = ContractInvalid(
        "martes.claim_set/1", "claim_set_invalid", 1
    )
    outcome = asyncio.run(world.run(chat=ScriptedChat(replies)))

    assert outcome.publication.state == "abandoned"
    row = read_run(world.database, RUN_ID)
    assert row is not None
    assert row.status == "failed"
    assert row.exit_code == 4
    claimify = [
        stage
        for stage in read_stages_for_publication(world.database, PUBLICATION_ID)
        if stage.stage == "claimify"
    ]
    assert [stage.state for stage in claimify] == ["failed"]
    assert claimify[0].reason_code == "validation_failed"


def test_the_startup_sweep_is_idempotent(world: World) -> None:
    from martes.state import ensure_publication_schema, write_publication

    ensure_publication_schema(world.database)
    # A SIGKILL leaves a row in an intermediate state and its graph behind (no commit).
    staged = Publication(
        publication_id=PUBLICATION_ID,
        doi=DOI,
        inbox_job_id=JOB_ID,
        pdf_sha256=hashlib.sha256(PDF).hexdigest(),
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
    write_publication(world.database, staged)
    world.graph_store.publish_quads(GRAPH, [])

    first = sweep_publications(world.services())
    second = sweep_publications(world.services())

    assert first.abandoned == (PUBLICATION_ID,)
    assert second.abandoned == ()
    assert world.graph_store.has_graph(GRAPH) is False
    row = read_publication(world.database, PUBLICATION_ID)
    assert row is not None and row.state == "abandoned"
    assert row.reason_code == "swept_uncommitted"


def test_the_entry_point_sweeps_a_killed_publish_before_dispatching(world: World) -> None:
    """The SIGKILL recovery is reachable at runtime: the pipeline entry sweeps before it stages.

    Calling the sweep by hand proves the function; this proves the *call site*. A row left behind
    by a killed process belongs to no live run, so the next real entry must repair it rather than
    leave it for a caller to remember. The falsifier is deleting the call from ``run_pipeline``:
    this test then sees the dead row still ``staged`` and its graph still in the store.
    """
    from martes.state import ensure_publication_schema, write_publication

    ensure_publication_schema(world.database)
    dead_id = "pub_" + "9" * 32
    dead_graph = publication_graph_iri(dead_id)
    dead = Publication(
        publication_id=dead_id,
        doi=DOI,
        inbox_job_id=JOB_ID,
        pdf_sha256=hashlib.sha256(PDF).hexdigest(),
        parse_sha256=hashlib.sha256(b"dead parse").hexdigest(),
        markdown_sha256=hashlib.sha256(b"dead markdown").hexdigest(),
        jsonld_sha256=None,
        ontology_version=None,
        graph_iri=dead_graph,
        value_count=0,
        crop_count=0,
        claim_count=0,
        point_count=0,
        state="graph_written",
        failed_stage=None,
        reason_code=None,
        staged_at=STAGED_AT,
        committed_at=STAGED_AT,
    )
    write_publication(world.database, dead)
    # A written-but-uncommitted graph, as a process killed after ``graph_written`` leaves it.
    from pyoxigraph import Literal, NamedNode, Quad

    from martes.graph.ontology import NAMESPACE

    node = NamedNode(dead_graph)
    rdf_type = "http://www.w3.org/1999/02/22-rdf-syntax-ns#type"
    world.graph_store.publish_quads(
        dead_graph,
        [
            Quad(node, NamedNode(rdf_type), NamedNode(NAMESPACE + "Publication"), node),
            Quad(node, NamedNode(NAMESPACE + "publicationDoi"), Literal(DOI), node),
        ],
    )
    assert world.graph_store.has_graph(dead_graph) is True

    outcome = asyncio.run(world.run())

    assert outcome.publication.state == "committed"
    repaired = read_publication(world.database, dead_id)
    assert repaired is not None
    assert repaired.state == "abandoned"
    assert repaired.reason_code == "swept_uncommitted"
    assert world.graph_store.has_graph(dead_graph) is False


# ---- the disputed transcription -------------------------------------------------------------


class DisputingTranscriber:
    """A vision role whose numbers do not match the page's text layer (a forced dispute)."""

    async def transcribe(self, render: Any) -> Any:
        from martes.contracts.transcription import Transcription

        return Transcription(
            page_id=render.page_id,
            text="The capacity is 999 mAh/g.",
            numeric_tokens=["999"],
        )


def test_a_disputed_transcription_is_absent_from_the_graph_and_vectors(world: World) -> None:
    from martes.markdown.transcription import PageRender

    scanned = Parse.model_validate(
        {
            **world.sidecar.model_dump(),
            "pages": [
                {"page": 1, "class": "scanned", "reason_code": "scanned_page"},
                {"page": 2, "class": "digital"},
            ],
        }
    )
    world.sidecar = scanned
    outcome = asyncio.run(
        world.run(
            transcriber=DisputingTranscriber(),
            renders=(
                PageRender(
                    page=1,
                    page_id="page-1",
                    bbox=(0.0, 0.0, 200.0, 200.0),
                    image=b"\x89PNG synthetic page",
                ),
            ),
        )
    )

    assert outcome.publication.state == "abandoned"
    assert outcome.publication.failed_stage == "transcribe"
    assert world.graph_store.has_graph(GRAPH) is False
    assert world.point_counts() == {"martes_claims": 0, "martes_crops": 0}
    reviews = read_reviews_for_publication(world.database, PUBLICATION_ID)
    assert any(row.reason_code == "disputed" for row in reviews)


# ---- the hooks the two carried G4 fixtures use ----------------------------------------------


def test_the_two_carried_g4_fixture_hooks_are_present() -> None:
    """S28 provides the hooks; S21 owns the fixtures' assertions (roster amendment 2 §B).

    R1-a (spool-mutation TOCTOU) needs the engine's one read of an untrusted spool file to be
    the bytes it hashes and stores. That hook is ``_read_spool_file``: one ``O_NOFOLLOW`` open,
    one buffer, and ``ParseStage._ingest`` passes that same buffer to ``store.put``. R5-a
    (declared-but-unmatched surface form, all three directions) needs the profile's verdict to
    distinguish declared+matched, declared+unmatched and undeclared. That hook is
    ``M3Profile.surface_verdict`` on the shipped profile.
    """
    from typing import get_type_hints

    from martes.extraction.profile import M3Profile
    from martes.orchestrate.ingest import _read_spool_file

    assert callable(_read_spool_file)
    hints = get_type_hints(_read_spool_file)
    assert hints["path"] is Path and hints["return"] is bytes
    profile = M3Profile.from_package()
    verdict = profile.surface_verdict("specific_capacity", "the specific capacity is 150 mah/g")
    assert verdict.declared is True and verdict.matches is True
    other = profile.surface_verdict("specific_capacity", "the voltage is 3.45 v")
    assert other.declared is True and other.matches is False


# ---- local helpers --------------------------------------------------------------------------


def _value_id(property_id: str, text: str) -> str:
    """The extraction stage's pinned value id for a first-in-sentence-item (design §B.4.1)."""
    import json

    payload = json.dumps(
        {
            "publication_id": PUBLICATION_ID,
            "property_id": property_id,
            "sentence_hash": sentence_hash(text),
            "index": 0,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return "val_" + hashlib.sha256(payload.encode("utf-8")).hexdigest()[:32]
