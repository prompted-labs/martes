"""Paper evidence: items built from a real Oxigraph store and a real in-memory Qdrant.

Synthetic papers are written with the product's own expanders into a temporary graph store, and
their claim points are written through ``VectorStore.upsert`` over the same graph, so every claim
the vector store knows is a claim node the graph holds. The only double is the embedding boundary,
a recording stand-in that returns a chosen vector. Publications, materials and statements are
invented; nothing here is keyed to a real paper.

The main fixture holds three papers. Papers one and two are published; paper three is committed to
both stores but left out of the set, and its claim's vector is the query vector exactly, so a read
that ignored the published set would return it first.

What each group pins:

* **the published set**: no value, claim or statement of an excluded paper is returned;
* **the channel**: ``retrieved_via`` is ``graph``, ``claims`` or ``both`` on every item;
* **provenance**: an item whose chain does not resolve is dropped and counted on
  ``provenance_unresolved_count``, without an exception; a row with no material key is not joinable
  and is reported, not counted;
* **values and units**: a claim item takes its value and unit from its own graph row only; a half
  pair gives a value-less item; the content hash covers value and unit;
* **the statement**: it comes back beside the items, and not one item, repr, log line or counter
  carries it;
* **no store-query log**, and no registry property or material class named in the product code.
"""

from __future__ import annotations

import ast
import asyncio
import dataclasses
import hashlib
import logging
import math
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

import pytest
from pyoxigraph import Quad
from qdrant_client import QdrantClient

from martes.contracts.claim_set import Claim, ClaimifyTrace, ClaimSource
from martes.contracts.entity_identity import EntityIdentity
from martes.contracts.evidence import EvidenceRecord
from martes.contracts.extraction import ExtractedValue, SourceSpan
from martes.contracts.inbox_job import DocumentOrigin
from martes.contracts.paper_evidence import PaperEvidence
from martes.contracts.publish import Publication
from martes.contracts.vector_point import VectorPoint
from martes.fusion import claims_read, graph_read, paper_evidence, provenance
from martes.fusion.claims_read import QueryEmbedder
from martes.fusion.graph_read import GraphReadRefused, claims_by_property
from martes.fusion.paper_evidence import (
    PaperEvidenceRead,
    build_paper_evidence,
    read_paper_evidence,
)
from martes.graph.expand import expand_claims, expand_graph
from martes.graph.iri import claim_iri, publication_graph_iri
from martes.graph.store import GraphStore
from martes.llm.embeddings import EmbeddingResult
from martes.obs import counters_snapshot
from martes.obs.counters import m4_counter
from martes.registry import package_registry
from martes.state.datadir import prepare_data_directory
from martes.vector.graph_index import OxigraphNodeIndex
from martes.vector.store import VECTOR_DIMENSION, PendingPoint, VectorStore

MARKDOWN = hashlib.sha256(b"synthetic document body").hexdigest()
EMBEDDING_DIGEST: Final = "sha256:" + "4" * 64
KEY_A: Final = "Ga4|Nb2|Se7"
KEY_B: Final = "Hf3|S9|Sc2"
KEY_C: Final = "O9|Ru3|Tm2"


def pub_id(n: int) -> str:
    return f"pub_{n:032x}"


def doi_of(n: int) -> str:
    return f"10.5555/synthetic.{n}"


def entity_id(n: int) -> str:
    return f"mat_{n:032x}"


def claim_id(n: int) -> str:
    return f"clm_{n:032x}"


def value_id(n: int) -> str:
    return f"val_{n:032x}"


def sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def unit_vector(angle: float) -> tuple[float, ...]:
    return (math.cos(angle), math.sin(angle)) + (0.0,) * (VECTOR_DIMENSION - 2)


QUERY_VECTOR = unit_vector(0.0)


@dataclass(frozen=True)
class ValueSpec:
    n: int
    entity: int
    value: float = 2.5
    unit: str = "eV"
    property_id: str = "band_gap"


@dataclass(frozen=True)
class ClaimSpec:
    n: int
    entity: int | None
    value: float | None = 2.4
    unit: str | None = "eV"
    property_id: str = "band_gap"
    angle: float | None = None  # the claim's vector, as an angle from the query vector


@dataclass(frozen=True)
class PaperSpec:
    n: int
    entities: dict[int, str]
    values: tuple[ValueSpec, ...] = ()
    claims: tuple[ClaimSpec, ...] = ()
    document_origin: bool = False
    drop_sentence_nodes: bool = False


def statement_of(n: int) -> str:
    """A distinctive synthetic statement, so a leak anywhere is a plain substring match."""
    return f"Zorblat-{n} sample reports an invented reading of {n}.{n} units."


def publication(spec: PaperSpec) -> Publication:
    fields: dict[str, Any] = {
        "publication_id": pub_id(spec.n),
        "doi": doi_of(spec.n),
        "inbox_job_id": "inbox:run1:1",
        "pdf_sha256": None,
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
        "staged_at": "2026-12-07T10:00:00Z",
        "committed_at": None,
    }
    if spec.document_origin:
        fields["doi"] = None
        fields["document_origin"] = DocumentOrigin(
            kind="synthetic",
            document_id=f"doc_{spec.n:032x}",
            statement="synthetic-document-v1",
            authored_by="operator",
        )
    return Publication(**fields)


def identity(n: int, key: str) -> EntityIdentity:
    return EntityIdentity(
        entity_id=entity_id(n),
        material_key=key,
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


def extracted(spec: PaperSpec, item: ValueSpec) -> ExtractedValue:
    quote = f"Quote for value {item.n}."
    return ExtractedValue(
        value_id=value_id(item.n),
        property_id=item.property_id,
        value=item.value,
        unit=item.unit,
        quote=quote,
        confidence="high",
        material_mention=f"Sample {item.entity}",
        material_key=spec.entities[item.entity],
        material_entity_id=entity_id(item.entity),
        source=SourceSpan(
            page=2,
            section="results",
            sentence_hash=sha(quote),
            origin="text",
            span_id=f"spn_{item.n:032x}",
        ),
        disposition="asserted",
        conflict_group_id=None,
        prompt_id="extraction",
        prompt_version="1.0.0",
        model_tag="synthetic-model",
    )


def stated(spec: PaperSpec, item: ClaimSpec) -> Claim:
    return Claim(
        claim_id=claim_id(item.n),
        publication_id=pub_id(spec.n),
        doi=None if spec.document_origin else doi_of(spec.n),
        document_id=f"doc_{spec.n:032x}" if spec.document_origin else None,
        material_mention=f"Sample {item.entity}" if item.entity is not None else "Sample",
        material_key=spec.entities[item.entity] if item.entity is not None else None,
        material_entity_id=entity_id(item.entity) if item.entity is not None else None,
        property_id=item.property_id,
        value=item.value,
        unit=item.unit,
        statement=statement_of(item.n),
        source=ClaimSource(
            sentence_hash=sha(statement_of(item.n)),
            span_id=f"spn_{1000 + item.n:032x}",
            page=3,
            section="results",
            origin="text",
        ),
        decomposition_index=0,
        claimify=ClaimifyTrace(
            selection="selected", disambiguation="resolved", stage_prompt_ids=["claimify_select"]
        ),
        verification="verified",
        withheld_reason=None,
        graph_node_id=None,
        qdrant_point_id=None,
        prompt_id="claim_set",
        prompt_version="1.0.0",
        model_tag="synthetic-model",
    )


def write_paper(store: GraphStore, spec: PaperSpec) -> None:
    row = publication(spec)
    graph_part = expand_graph(
        row,
        values=[extracted(spec, item) for item in spec.values],
        crops=[],
        entities=[identity(n, key) for n, key in spec.entities.items()],
        markdown_sha256=MARKDOWN,
        ontology_version="1.2",
    )
    claims_part = expand_claims(
        row,
        claims=[stated(spec, item) for item in spec.claims],
        markdown_sha256=MARKDOWN,
        ontology_version="1.2",
    )
    quads: list[Quad] = [*graph_part.quads, *claims_part.quads]
    if spec.drop_sentence_nodes:
        quads = [q for q in quads if "/sentence/" not in q.subject.value]  # type: ignore[union-attr]
    store.publish_quads(publication_graph_iri(pub_id(spec.n)), quads)


def point_for(spec: PaperSpec, item: ClaimSpec) -> VectorPoint:
    return VectorPoint(
        kind="claim",
        graph_node_id=claim_iri(publication_graph_iri(pub_id(spec.n)), claim_id(item.n)),
        publication_id=pub_id(spec.n),
        doi=doi_of(spec.n),
        page=3,
        origin="text",
        claim_id=claim_id(item.n),
        sentence_hash=sha(statement_of(item.n)),
        span_id=f"spn_{1000 + item.n:032x}",
        section="results",
        claim_text_sha256=sha(statement_of(item.n)),
        prompt_id="martes.prompt.claim_set",
        prompt_version="0.2.0",
        model_tag="glm-5.3-flash:cloud",
        embedding_tag="embeddinggemma-2:440m",
        embedding_digest=EMBEDDING_DIGEST,
        embedding_dim=VECTOR_DIMENSION,
        embedding_source="text",
    )


@dataclass
class World:
    graph: GraphStore
    vectors: VectorStore


def build_world(tmp_path: Path, papers: Sequence[PaperSpec]) -> World:
    graph = GraphStore(prepare_data_directory((tmp_path / "data").resolve()))
    client = QdrantClient(":memory:")
    vectors = VectorStore(client, OxigraphNodeIndex(graph))
    vectors.preflight()
    pending: list[PendingPoint] = []
    for paper in papers:
        write_paper(graph, paper)
        pending.extend(
            PendingPoint(point_for(paper, item), unit_vector(item.angle))
            for item in paper.claims
            if item.angle is not None
        )
    vectors.upsert(pending)
    return World(graph, vectors)


class RecordingEmbedder:
    def __init__(self, vector: Sequence[float] = QUERY_VECTOR) -> None:
        self._result = EmbeddingResult(
            vectors=(tuple(vector),),
            dimension=VECTOR_DIMENSION,
            model_tag="embeddinggemma-2:440m",
            model_digest="4" * 64,
            input_tokens=3,
            duration_ms=1.0,
            call_id=1,
            fixture_ids=(),
        )
        self.calls = 0

    async def embed(self, parts: Sequence[Any]) -> EmbeddingResult:
        self.calls += 1
        return self._result


def record(formula: str, *, space_group: int | None = 62) -> EvidenceRecord:
    digest = sha(f"{formula}|{space_group}")
    return EvidenceRecord(
        evidence_id=f"db:materials_project:{digest[:16]}",
        kind="composition",
        provider="materials_project",
        source_record_id=f"mp-{digest[:8]}",
        formula=formula,
        space_group=space_group,
        property=None,
        value=None,
        unit=None,
        database_version="2026.09.28",
        source_url=f"https://example.org/{digest[:8]}",
        retrieved_at="2026-12-06T10:00:00Z",
        content_hash=digest,
    )


PAPER_ONE = PaperSpec(
    1,
    {1: KEY_A},
    values=(
        ValueSpec(1, 1, 2.5),
        ValueSpec(2, 1, 1.7, property_id="refractive_index", unit="1"),
    ),
    claims=(
        ClaimSpec(1, 1, 2.4, angle=0.10),
        ClaimSpec(2, 1, 2.9, angle=0.50),
        ClaimSpec(3, 1, 1.7, "1", "refractive_index", angle=0.20),
    ),
)
PAPER_TWO = PaperSpec(
    2, {1: KEY_B}, values=(ValueSpec(3, 1, 1.1),), claims=(ClaimSpec(4, 1, 1.1, angle=0.30),)
)
PAPER_THREE = PaperSpec(
    3, {1: KEY_C}, values=(ValueSpec(4, 1, 4.4),), claims=(ClaimSpec(5, 1, 4.4, angle=0.00),)
)
PUBLISHED: Final = frozenset({pub_id(1), pub_id(2)})
CANDIDATES: Final = ["Ga4Nb2Se7"]


@pytest.fixture
def world(tmp_path: Path) -> World:
    return build_world(tmp_path, (PAPER_ONE, PAPER_TWO, PAPER_THREE))


def read(
    world: World,
    *,
    published: frozenset[str] = PUBLISHED,
    properties: Sequence[str] = ("band_gap",),
    candidates: Sequence[str] = CANDIDATES,
    embedder: QueryEmbedder | None = None,
    limit: int = 2,
    ingested: frozenset[str] = frozenset(),
) -> PaperEvidenceRead:
    return asyncio.run(
        read_paper_evidence(
            graph=world.graph,
            vectors=world.vectors,
            embedder=embedder or RecordingEmbedder(),
            published=published,
            property_ids=properties,
            provider_records=[record(f) for f in candidates],
            candidate_formulas=candidates,
            ingested_publication_ids=ingested,
            search_limit=limit,
        )
    )


def by_id(result: PaperEvidenceRead) -> dict[str, PaperEvidence]:
    return {item.evidence_id: item for item in result.items}


def _provenance_drops() -> int:
    return m4_counter("provenance_unresolved_count").total()


# ------------------------------------------------------------------ the published set


def test_only_published_papers_are_read_though_an_excluded_claim_is_the_nearest(
    world: World,
) -> None:
    result = read(world)
    ids = set(by_id(result))
    assert ids == {
        value_id(1),
        value_id(3),
        claim_id(1),
        claim_id(2),
        claim_id(3),
        claim_id(4),
    }
    assert not ids & {value_id(4), claim_id(5)}
    assert {item.publication_id for item in result.items} == PUBLISHED
    assert claim_id(5) not in result.statements


def test_an_excluded_paper_is_read_when_it_is_in_the_set(world: World) -> None:
    result = read(world, published=PUBLISHED | {pub_id(3)})
    assert {value_id(4), claim_id(5)} <= set(by_id(result))


def test_an_empty_published_set_reads_nothing_and_embeds_nothing(world: World) -> None:
    embedder = RecordingEmbedder()
    result = read(world, published=frozenset(), embedder=embedder)
    assert result.items == () and dict(result.statements) == {}
    assert embedder.calls == 0


def test_a_property_that_is_not_a_registry_id_is_refused_before_any_read(world: World) -> None:
    embedder = RecordingEmbedder()
    with pytest.raises(GraphReadRefused):
        read(world, properties=("band_gap", "not_a_registry_property"), embedder=embedder)
    assert embedder.calls == 0


# ------------------------------------------------------------------ the channel


def test_retrieved_via_is_set_on_every_item_to_the_channel_that_found_it(world: World) -> None:
    items = by_id(read(world))
    assert {item.retrieved_via for item in items.values()} <= {"graph", "claims", "both"}
    assert items[value_id(1)].retrieved_via == "graph"
    assert items[value_id(3)].retrieved_via == "graph"
    # Within the two nearest hits (claim 1 and claim 3): claim 1 is also a band-gap claim.
    assert items[claim_id(1)].retrieved_via == "both"
    assert items[claim_id(2)].retrieved_via == "graph"
    assert items[claim_id(4)].retrieved_via == "graph"
    # Claim 3 states another property, so only the similarity search reaches it.
    assert items[claim_id(3)].retrieved_via == "claims"
    assert items[claim_id(3)].property_id == "refractive_index"


def test_a_claim_in_no_top_hit_is_graph_only_and_a_wide_search_marks_every_claim_both(
    world: World,
) -> None:
    items = by_id(read(world, limit=100))
    assert {items[claim_id(n)].retrieved_via for n in (1, 2, 4)} == {"both"}
    assert items[claim_id(3)].retrieved_via == "claims"


# ------------------------------------------------------------------ the item


def test_an_item_carries_its_provenance_and_identity_and_no_text(world: World) -> None:
    result = read(world, ingested=frozenset({pub_id(2)}))
    claim = by_id(result)[claim_id(1)]
    assert claim.kind == "claim" and claim.publication_id == pub_id(1)
    assert (claim.doi, claim.page, claim.span_id) == (doi_of(1), 3, f"spn_{1001:032x}")
    assert claim.sentence_hash == sha(statement_of(1))
    assert claim.material_entity_id == entity_id(1)
    assert claim.reduced_key == KEY_A
    assert claim.property_id == "band_gap" and (claim.value, claim.unit) == (2.4, "eV")
    assert claim.ingested_this_run is False
    value = by_id(result)[value_id(3)]
    assert value.kind == "value" and value.ingested_this_run is True
    assert (value.doi, value.page, value.value, value.unit) == (doi_of(2), 2, 1.1, "eV")
    assert value.statement_sha256 is None
    assert [item.evidence_id for item in result.items] == sorted(by_id(result))


def test_the_identity_join_gives_the_match_class_of_each_item(world: World) -> None:
    items = by_id(read(world))
    assert items[claim_id(1)].match_class == "exact_unique"
    assert items[claim_id(4)].match_class == "unmatched"
    polymorphs = by_id(read(world, candidates=["Ga4Nb2Se7", "Ga8Nb4Se14"]))
    assert polymorphs[claim_id(1)].match_class == "polymorph_ambiguous"
    assert polymorphs[claim_id(4)].match_class == "unmatched"


# ------------------------------------------------------------------ provenance and the drops


def test_an_item_whose_chain_does_not_resolve_is_dropped_and_counted_never_raised(
    tmp_path: Path,
) -> None:
    broken = PaperSpec(
        4,
        {1: KEY_A},
        values=(ValueSpec(10, 1),),
        claims=(ClaimSpec(10, 1, angle=0.10),),
        drop_sentence_nodes=True,
    )
    document = PaperSpec(
        5, {1: KEY_A}, values=(ValueSpec(11, 1),), claims=(ClaimSpec(11, 1),), document_origin=True
    )
    world = build_world(tmp_path, (PAPER_ONE, broken, document))
    published = frozenset({pub_id(1), pub_id(4), pub_id(5)})
    before = _provenance_drops()
    result = read(world, published=published)
    ids = set(by_id(result))
    # The sound paper's items are kept; each broken or DOI-less paper's value and claim are not.
    assert {value_id(1), claim_id(1), claim_id(2)} <= ids
    assert not ids & {value_id(10), claim_id(10), value_id(11), claim_id(11)}
    assert result.provenance_unresolved == 4
    assert _provenance_drops() == before + 4
    assert claim_id(10) not in result.statements and claim_id(11) not in result.statements


def test_a_claim_hit_that_does_not_resolve_is_dropped_and_counted_on_its_own_counter(
    tmp_path: Path,
) -> None:
    """A vector point whose graph node is gone: the point was written, then the node vanished."""
    world = build_world(tmp_path, (PAPER_ONE,))
    ghost = PaperSpec(6, {1: KEY_A}, claims=(ClaimSpec(60, 1, angle=0.01),))
    write_paper(world.graph, ghost)
    world.vectors.upsert([PendingPoint(point_for(ghost, ghost.claims[0]), unit_vector(0.01))])
    world.graph.drop_graph(publication_graph_iri(pub_id(6)))
    before = m4_counter("claim_unresolved_count").total()
    result = read(world, published=frozenset({pub_id(1), pub_id(6)}))
    assert result.claim_unresolved == 1
    assert m4_counter("claim_unresolved_count").total() == before + 1
    assert claim_id(60) not in by_id(result)


def test_a_row_with_no_material_key_is_not_joinable_and_is_reported_not_counted(
    tmp_path: Path,
) -> None:
    unkeyed = PaperSpec(
        7, {1: KEY_A}, claims=(ClaimSpec(70, None, angle=0.10), ClaimSpec(71, 1, angle=0.20))
    )
    world = build_world(tmp_path, (unkeyed,))
    before = _provenance_drops()
    result = read(world, published=frozenset({pub_id(7)}))
    # Claim 70 names no material; claim 71 names one, but no value in this paper wrote its formula.
    assert result.items == ()
    assert result.not_joinable == 2
    assert _provenance_drops() == before


# ------------------------------------------------------------------ values and units


def test_a_claim_takes_its_value_and_unit_from_its_own_row_only(world: World) -> None:
    items = by_id(read(world))
    # Two claims of one material and one property keep their own values...
    assert (items[claim_id(1)].value, items[claim_id(2)].value) == (2.4, 2.9)
    assert items[claim_id(1)].material_entity_id == items[claim_id(2)].material_entity_id
    # ...and neither takes the value item's, which states another number for the same material.
    assert items[value_id(1)].value == 2.5
    assert {items[claim_id(1)].unit, items[claim_id(2)].unit} == {"eV"}


@pytest.mark.parametrize(
    ("value", "unit"), [(2.4, None), (None, "eV"), (None, None)], ids=["value", "unit", "neither"]
)
def test_a_half_pair_claim_becomes_a_value_less_item_that_is_still_citable(
    tmp_path: Path, value: float | None, unit: str | None
) -> None:
    half = PaperSpec(
        8,
        {1: KEY_A},
        values=(ValueSpec(80, 1),),
        claims=(ClaimSpec(80, 1, value, unit, angle=0.10),),
    )
    world = build_world(tmp_path, (half,))
    result = read(world, published=frozenset({pub_id(8)}))
    item = by_id(result)[claim_id(80)]
    assert item.value is None and item.unit is None
    assert PaperEvidence.model_validate(item.model_dump()) == item
    assert result.statements[claim_id(80)] == statement_of(80)
    assert result.refused == 0


def test_the_content_hash_covers_value_and_unit(world: World) -> None:
    row = next(
        r
        for r in claims_by_property(world.graph, "band_gap", PUBLISHED)
        if r.claim_id == claim_id(1)
    )

    def hashed(candidate: graph_read.GraphClaimRow) -> str:
        result = build_paper_evidence(
            world.graph,
            value_rows=[],
            claim_rows=[(candidate, "graph")],
            candidate_formulas=CANDIDATES,
        )
        (item,) = result.items
        return item.content_hash

    base = hashed(row)
    assert base == hashed(row)
    assert hashed(dataclasses.replace(row, value=9.9)) != base
    assert hashed(dataclasses.replace(row, unit="meV")) != base
    assert hashed(dataclasses.replace(row, value=None, unit=None)) != base


def test_the_content_hash_ignores_what_changes_from_run_to_run(world: World) -> None:
    first = by_id(read(world))[claim_id(1)]
    second = by_id(
        read(
            world,
            candidates=["Ga4Nb2Se7", "Ga8Nb4Se14"],
            ingested=frozenset({pub_id(1)}),
            limit=100,
        )
    )[claim_id(1)]
    assert (first.match_class, first.ingested_this_run) != (
        second.match_class,
        second.ingested_this_run,
    )
    assert first.retrieved_via == "both" and second.retrieved_via == "both"
    assert first.content_hash == second.content_hash


# ------------------------------------------------------------------ the statement


def test_the_statement_comes_back_beside_the_items_and_is_in_no_item(
    world: World, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    result = read(world)
    claims = [item for item in result.items if item.kind == "claim"]
    assert {c.evidence_id for c in claims} == set(result.statements)
    for item in claims:
        text = result.statements[item.evidence_id]
        assert text == statement_of(int(item.evidence_id[4:], 16))
        assert item.statement_sha256 == sha(text)
        assert text not in item.model_dump_json()
        assert text not in repr(item) and "Zorblat" not in repr(item.model_dump())
    assert all("Zorblat" not in item.model_dump_json() for item in result.items)
    assert "Zorblat" not in repr(result)
    assert "statement" not in PaperEvidence.model_fields
    assert "Zorblat" not in caplog.text
    assert "Zorblat" not in repr(counters_snapshot())


def test_a_value_item_has_no_statement_and_no_entry_in_statements(world: World) -> None:
    result = read(world)
    assert value_id(1) not in result.statements
    assert by_id(result)[value_id(1)].statement_sha256 is None


# ------------------------------------------------------------------ no store log, class-agnostic


PRODUCT_MODULES = (graph_read, claims_read, provenance, paper_evidence)


def test_no_store_query_log_is_called_or_stubbed() -> None:
    for module in PRODUCT_MODULES:
        source = Path(str(module.__file__)).read_text(encoding="utf-8")
        for name in ("store_log", "ask_store_query", "store_query"):
            assert name not in source, (module.__name__, name)
    assert not (Path(str(paper_evidence.__file__)).parent / "store_log.py").exists()


def test_the_product_modules_name_no_registry_property_class_or_doi() -> None:
    registry = package_registry()
    forbidden = {
        *registry.property_ids,
        *registry.material_class_ids,
    }
    for module in PRODUCT_MODULES:
        tree = ast.parse(Path(str(module.__file__)).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                assert node.value not in forbidden, (module.__name__, node.value)
                assert not node.value.startswith("10."), (module.__name__, node.value)


def test_the_product_modules_hold_no_query_text() -> None:
    for module in PRODUCT_MODULES:
        tree = ast.parse(Path(str(module.__file__)).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                assert not node.value.lstrip().upper().startswith(("PREFIX", "ASK", "SELECT"))
