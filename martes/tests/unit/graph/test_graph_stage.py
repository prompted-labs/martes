"""The ``graph`` and ``graph_claims`` stages: one expansion, one pass, one ``extend`` (D5, D8).

Every test here runs both directions. The conforming pass proves the stage validates *and*
writes; the refusal cases prove that a non-conforming expansion — a claim with no provenance, a
wrong-typed page, a missing value — returns a ``failed`` row and leaves **neither** the JSON-LD
object nor a named graph behind. A stage that wrote before validating fails the second half; a
stage that rejected everything fails the first.

The refusals are driven by one defect planted in a *real* expansion: the stage's ``expand``
parameter wraps the shipped expander, so what is validated is an actual document with exactly one
thing wrong with it, not a hand-built quad soup. The wrapper records the real document's digest,
so "the document was not stored" is asserted against the digest the stage itself would have
written, not against a guessed one.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from pyoxigraph import Literal, NamedNode, Quad

from martes.contracts.claim_set import Claim, ClaimifyTrace, ClaimSource
from martes.contracts.crop import Crop
from martes.contracts.entity_identity import EntityIdentity
from martes.contracts.extraction import ExtractedValue, Extraction, SourceSpan
from martes.contracts.publish import Publication
from martes.contracts.shacl_report import ShaclReport
from martes.evidence.cas import ContentStore
from martes.graph.errors import GraphStageRefused, ShaclViolation
from martes.graph.expand import Expansion, expand_claims, expand_graph
from martes.graph.iri import publication_graph_iri
from martes.graph.ontology import NAMESPACE
from martes.graph.stage import (
    GRAPH_STAGE_REASON_CODES,
    ClaimsGraphStage,
    GraphStage,
    InMemoryClaimsGraphSink,
    InMemoryGraphSink,
)
from martes.graph.store import GraphStore
from martes.orchestrate.stage import Stage
from martes.state.crop_schema import ensure_crop_schema, write_crops
from martes.state.database import Database
from martes.state.datadir import prepare_data_directory
from martes.state.entity_merge_schema import ensure_entity_merge_schema, write_entity_identity
from martes.state.publication_schema import ensure_publication_schema, write_publication

PUBLICATION_ID = "pub_" + "a" * 32
DOI = "10.1234/example"
GRAPH = publication_graph_iri(PUBLICATION_ID)
SENTENCE_HASH = hashlib.sha256(b"the conductivity was 3.2 S/cm").hexdigest()
MARKDOWN = hashlib.sha256(b"canonical body").hexdigest()
MATERIAL = "mat_" + "1" * 32
VALUE_ID = "val_" + "0" * 32
CLAIM_ID = "clm_" + "3" * 32
OTHER_CLAIM_ID = "clm_" + "6" * 32
CROP_ID = "crp_" + "4" * 32
SPAN = "spn_" + "2" * 32
PROMPT_VERSION = "1.0.0"


def publication(**over: object) -> Publication:
    values: dict[str, Any] = {
        "publication_id": PUBLICATION_ID,
        "doi": DOI,
        "inbox_job_id": "inbox:run1:1",
        "pdf_sha256": hashlib.sha256(b"pdf").hexdigest(),
        "parse_sha256": hashlib.sha256(b"parse").hexdigest(),
        "markdown_sha256": MARKDOWN,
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
        "staged_at": "2026-12-07T10:00:00Z",
        "committed_at": None,
    }
    values.update(over)
    return Publication(**values)


def value(**over: object) -> ExtractedValue:
    values: dict[str, Any] = {
        "value_id": VALUE_ID,
        "property_id": "conductivity",
        "value": 3.2,
        "unit": "S/cm",
        "quote": "the conductivity was 3.2 S/cm",
        "confidence": "high",
        "material_mention": "LiFePO4",
        "material_key": "Li1|Fe1|P1|O4",
        "material_entity_id": MATERIAL,
        "source": SourceSpan(
            page=3, section="results", sentence_hash=SENTENCE_HASH, origin="text", span_id=SPAN
        ),
        "disposition": "asserted",
        "conflict_group_id": None,
        "prompt_id": "extraction",
        "prompt_version": PROMPT_VERSION,
        "model_tag": "glm-5.3-flash",
    }
    values.update(over)
    return ExtractedValue(**values)


def crop(**over: object) -> Crop:
    values: dict[str, Any] = {
        "crop_id": CROP_ID,
        "publication_id": PUBLICATION_ID,
        "kind": "figure_parent",
        "parent_crop_id": None,
        "page": 2,
        "bbox": [1.0, 2.0, 3.0, 4.0],
        "caption_sha256": hashlib.sha256(b"caption").hexdigest(),
        "caption_page": 2,
        "caption_bbox": [0.0, 0.0, 1.0, 1.0],
        "image_sha256": hashlib.sha256(b"image").hexdigest(),
        "pixel_width": 10,
        "pixel_height": 10,
        "dpi": 300,
        "detector_version": "martes.crop/1",
        "graph_node_id": GRAPH + "/crop/" + CROP_ID,
    }
    values.update(over)
    return Crop(**values)


def claim(**over: object) -> Claim:
    values: dict[str, Any] = {
        "claim_id": CLAIM_ID,
        "publication_id": PUBLICATION_ID,
        "doi": DOI,
        "material_mention": "LiFePO4",
        "material_key": "Li1|Fe1|P1|O4",
        "material_entity_id": MATERIAL,
        "property_id": "conductivity",
        "value": 3.2,
        "unit": "S/cm",
        "statement": "LiFePO4 has a conductivity of 3.2 S/cm",
        "source": ClaimSource(
            sentence_hash=SENTENCE_HASH, span_id=SPAN, page=3, section="results", origin="text"
        ),
        "decomposition_index": 0,
        "claimify": ClaimifyTrace(
            selection="selected", disambiguation="resolved", stage_prompt_ids=["claimify_select"]
        ),
        "verification": "verified",
        "withheld_reason": None,
        "graph_node_id": None,
        "qdrant_point_id": None,
        "prompt_id": "claim_set",
        "prompt_version": PROMPT_VERSION,
        "model_tag": "glm-5.3-flash",
    }
    values.update(over)
    return Claim(**values)


def entity() -> EntityIdentity:
    return EntityIdentity(
        entity_id=MATERIAL,
        material_key="Li1|Fe1|P1|O4",
        model_assisted=False,
        source_entity_ids=[],
        rule_id=None,
        rule_version=None,
        evidence_ids=[],
        review_status="confirmed",
        prompt_id=None,
        prompt_version=None,
        model_tag=None,
        created_at="2026-12-07T10:00:00Z",
    )


def extraction(**over: object) -> Extraction:
    values: dict[str, Any] = {
        "profile_id": "m3",
        "publication_id": PUBLICATION_ID,
        "items": [value()],
    }
    values.update(over)
    return Extraction(**values)


class World:
    """One data directory with a publication row, a crop row and a confirmed entity row."""

    def __init__(self, root: Path) -> None:
        self.directory = prepare_data_directory(root / "data")
        self.database = Database.open(self.directory)
        ensure_publication_schema(self.database)
        ensure_crop_schema(self.database)
        ensure_entity_merge_schema(self.database)
        self.store = ContentStore(self.directory)
        self.graph_store = GraphStore(self.directory)
        self.context = publication()
        # The crops table's rows belong to a publication row (a foreign key), so the row exists
        # before a crop can. It stays ``staged``: these stages never move it.
        write_publication(self.database, self.context)
        write_crops(self.database, [crop()])
        write_entity_identity(self.database, entity())

    def graph_stage(self, **over: object) -> GraphStage:
        values: dict[str, Any] = {
            "database": self.database,
            "store": self.store,
            "graph_store": self.graph_store,
            "extraction": extraction(),
        }
        values.update(over)
        return GraphStage(**values)


@pytest.fixture
def world(tmp_path: Path) -> Iterator[World]:
    one = World(tmp_path)
    try:
        yield one
    finally:
        one.database.close()


def _node_value(term: object) -> str:
    """The IRI of an expansion's subject or predicate; both are named nodes by construction."""
    if not isinstance(term, NamedNode):
        raise AssertionError("the expansion's subjects and predicates are named nodes")
    return term.value


def _drop(
    quads: tuple[Quad, ...], predicate: str, *, subject: str | None = None
) -> tuple[Quad, ...]:
    """A real expansion with one quad removed — the defect the shapes must catch."""
    kept = [
        quad
        for quad in quads
        if not (
            _node_value(quad.predicate) == NAMESPACE + predicate
            and (subject is None or _node_value(quad.subject) == subject)
        )
    ]
    assert len(kept) == len(quads) - 1, "the planted defect removed exactly one quad"
    return tuple(kept)


def _retype(
    quads: tuple[Quad, ...], predicate: str, replacement: Literal, *, subject: str
) -> tuple[Quad, ...]:
    """A real expansion with one node's object literal swapped for a wrong-typed one."""
    changed = 0
    out: list[Quad] = []
    for quad in quads:
        if (
            _node_value(quad.predicate) == NAMESPACE + predicate
            and _node_value(quad.subject) == subject
            and isinstance(quad.object, Literal)
        ):
            out.append(Quad(quad.subject, quad.predicate, replacement, quad.graph_name))
            changed += 1
        else:
            out.append(quad)
    assert changed == 1, "the planted defect replaced exactly one quad"
    return tuple(out)


class DefectiveExpander:
    """A shipped expander, with one planted defect and a note of the document it produced."""

    def __init__(
        self,
        mutate: Callable[[tuple[Quad, ...]], tuple[Quad, ...]],
        base: Callable[..., Expansion] = expand_graph,
    ) -> None:
        self._mutate = mutate
        self._base = base
        self.document_sha256: str | None = None

    def __call__(self, *args: Any, **kwargs: Any) -> Expansion:
        real = self._base(*args, **kwargs)
        self.document_sha256 = real.document_sha256
        return Expansion(document=real.document, quads=self._mutate(real.quads))


def _cas_objects(world: World) -> list[Path]:
    return [
        path
        for shard in world.store.root.iterdir()
        if shard.is_dir()
        for path in shard.iterdir()
        if path.is_file()
    ]


# ---- the graph stage, in the direction that must validate -------------------------------------


def test_the_graph_stage_validates_then_writes_one_extend(world: World) -> None:
    sink = InMemoryGraphSink()
    stage = world.graph_stage(sink=sink)
    assert isinstance(stage, Stage)  # the S27 seam, not a private shape of its own

    row = asyncio.run(stage.run(world.context))

    assert row.state == "ok"
    assert row.stage == "graph"
    assert row.seq == 8
    assert row.reason_code is None
    assert world.graph_store.has_graph(GRAPH) is True
    outcome = sink.latest
    assert outcome.value_count == 1
    assert outcome.crop_count == 1
    assert outcome.quad_count > 0
    # The document the outcome names is the object in the store, under its own digest.
    assert hashlib.sha256(world.store.get(outcome.jsonld_sha256)).hexdigest() == (
        outcome.jsonld_sha256
    )
    document = json.loads(world.store.get(outcome.jsonld_sha256))
    ids = {node["@id"] for node in document["@graph"]}
    assert GRAPH in ids
    assert GRAPH + "/value/" + VALUE_ID in ids
    # The report is the closed record, and it conforms.
    report = ShaclReport.model_validate_json(world.store.get(outcome.shacl_report_sha256))
    assert report.conforms is True
    assert report.results == []


def test_the_graph_stage_writes_the_value_the_crop_and_the_material(world: World) -> None:
    stage = world.graph_stage()

    row = asyncio.run(stage.run(world.context))

    assert row.state == "ok"
    triples = world.graph_store.query_template("triple_count", publication_id=PUBLICATION_ID)
    assert int(str(triples[0][0].value)) > 0
    crops = world.graph_store.query_template("crop_node", publication_id=PUBLICATION_ID)
    assert [str(row[0].value) for row in crops] == [GRAPH + "/crop/" + CROP_ID]


# ---- the graph stage, in the direction that must be refused ----------------------------------


def test_a_value_with_a_wrong_typed_page_is_refused_and_leaves_no_graph(world: World) -> None:
    expander = DefectiveExpander(
        lambda quads: _retype(quads, "page", Literal("three"), subject=GRAPH + "/value/" + VALUE_ID)
    )
    stage = world.graph_stage(expand=expander)

    row = asyncio.run(stage.run(world.context))

    assert row.state == "failed"
    assert row.reason_code == "shacl_violation"
    assert world.graph_store.has_graph(GRAPH) is False
    # The document is not stored: nothing was published, so nothing names a published record.
    assert expander.document_sha256 is not None
    assert world.store.has(expander.document_sha256) is False


def test_a_missing_value_in_the_expansion_is_refused(world: World) -> None:
    expander = DefectiveExpander(
        lambda quads: _drop(quads, "valueId", subject=GRAPH + "/value/" + VALUE_ID)
    )
    stage = world.graph_stage(expand=expander)

    row = asyncio.run(stage.run(world.context))

    assert row.state == "failed"
    assert row.reason_code == "shacl_violation"
    assert world.graph_store.has_graph(GRAPH) is False
    assert expander.document_sha256 is not None
    assert world.store.has(expander.document_sha256) is False


def test_the_refused_pass_still_stores_its_report_as_evidence(world: World) -> None:
    stage = world.graph_stage(
        expand=DefectiveExpander(lambda quads: _drop(quads, "cropImageSha256"))
    )

    row = asyncio.run(stage.run(world.context))

    assert row.state == "failed"
    # Exactly one object exists: the closed SHACL report, naming the crop shape's focus node.
    objects = _cas_objects(world)
    assert len(objects) == 1
    report = ShaclReport.model_validate_json(objects[0].read_bytes())
    assert report.conforms is False
    assert [result.focus_node for result in report.results] == [GRAPH + "/crop/" + CROP_ID]


def test_an_incomplete_row_is_a_failed_row_not_a_raise(world: World) -> None:
    stage = world.graph_stage()

    row = asyncio.run(stage.run(publication(markdown_sha256=None)))

    assert row.state == "failed"
    assert row.reason_code == "graph_input_incomplete"
    assert world.graph_store.has_graph(GRAPH) is False


def test_an_extraction_for_another_publication_is_refused(world: World) -> None:
    stage = world.graph_stage(extraction=extraction(publication_id="pub_" + "b" * 32))

    row = asyncio.run(stage.run(world.context))

    assert row.state == "failed"
    assert row.reason_code == "graph_publication_mismatch"
    assert world.graph_store.has_graph(GRAPH) is False


def test_every_reason_code_the_stages_name_can_carry_a_row() -> None:
    for code in GRAPH_STAGE_REASON_CODES:
        if code == "shacl_violation":
            report = ShaclReport(conforms=True, shapes_version="1", results=[])
            assert ShaclViolation(report).reason_code == code
        else:
            assert GraphStageRefused(code).reason_code == code


# ---- the graph_claims stage: its own pass, its own terminal state -----------------------------


def test_the_claims_stage_appends_the_publishable_claims(world: World) -> None:
    assert asyncio.run(world.graph_stage().run(world.context)).state == "ok"
    sink = InMemoryClaimsGraphSink()
    stage = ClaimsGraphStage(
        store=world.store,
        graph_store=world.graph_store,
        publication_id=PUBLICATION_ID,
        claims=(claim(),),
        publishable=[CLAIM_ID],
        sink=sink,
    )

    row = asyncio.run(stage.run(world.context))

    assert row.state == "ok"
    assert row.stage == "graph_claims"
    assert row.seq == 10
    assert sink.latest.claim_count == 1
    rows = world.graph_store.query_template("claims_of_publication", publication_id=PUBLICATION_ID)
    assert [str(row[0].value) for row in rows] == [GRAPH + "/claim/" + CLAIM_ID]
    report = ShaclReport.model_validate_json(world.store.get(sink.latest.shacl_report_sha256))
    assert report.conforms is True


def test_only_the_publishable_claims_reach_the_graph(world: World) -> None:
    stage = ClaimsGraphStage(
        store=world.store,
        graph_store=world.graph_store,
        publication_id=PUBLICATION_ID,
        claims=(claim(), claim(claim_id=OTHER_CLAIM_ID, decomposition_index=1)),
        publishable=[CLAIM_ID],
    )

    row = asyncio.run(stage.run(world.context))

    assert row.state == "ok"
    rows = world.graph_store.query_template("claims_of_publication", publication_id=PUBLICATION_ID)
    assert [str(row[0].value) for row in rows] == [GRAPH + "/claim/" + CLAIM_ID]


def test_a_claim_without_provenance_is_refused_and_leaves_no_graph(world: World) -> None:
    expander = DefectiveExpander(lambda quads: _drop(quads, "sourceSentence"), base=expand_claims)
    stage = ClaimsGraphStage(
        store=world.store,
        graph_store=world.graph_store,
        publication_id=PUBLICATION_ID,
        claims=(claim(),),
        publishable=[CLAIM_ID],
        expand=expander,
    )

    row = asyncio.run(stage.run(world.context))

    assert row.state == "failed"
    assert row.reason_code == "shacl_violation"
    assert world.graph_store.has_graph(GRAPH) is False
    assert expander.document_sha256 is not None
    assert world.store.has(expander.document_sha256) is False


def test_a_claim_the_set_does_not_carry_is_a_wiring_refusal(world: World) -> None:
    stage = ClaimsGraphStage(
        store=world.store,
        graph_store=world.graph_store,
        publication_id=PUBLICATION_ID,
        claims=(claim(),),
        publishable=[OTHER_CLAIM_ID],
    )

    row = asyncio.run(stage.run(world.context))

    assert row.state == "failed"
    assert row.reason_code == "claim_ids_mismatch"
    assert world.graph_store.has_graph(GRAPH) is False


def test_a_claim_set_for_another_publication_is_refused(world: World) -> None:
    stage = ClaimsGraphStage(
        store=world.store,
        graph_store=world.graph_store,
        publication_id="pub_" + "b" * 32,
        claims=(),
        publishable=[],
    )

    row = asyncio.run(stage.run(world.context))

    assert row.state == "failed"
    assert row.reason_code == "graph_publication_mismatch"
