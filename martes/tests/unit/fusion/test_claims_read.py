"""The claims channel: the vocabulary query, the similarity search and the graph check.

The graph is a real Oxigraph store in a temporary directory written by the product's own
expanders, and the vector store is the product's ``VectorStore`` over a real in-memory Qdrant whose
points are written through ``upsert`` (so each point is checked against its graph node by the
product's node index). The only double is the embedding boundary: a recording stand-in for
``DaemonClient.embed`` that returns a chosen vector. Publications, materials and statements are
invented.

The fixture holds three papers. Two are in the published set; the third is committed to both
stores but left out of the set, and its claim's vector is the query vector exactly (a cosine score
of 1.0), so a search that ignored the published set would return it first.

What each group pins:

* the query text: built from registry names and the formulas of provider records only, with no
  prefix; a sentence cannot be offered as a record, and an unknown property is refused;
* the search: published papers only, best first, no embedding call when nothing is published, one
  query text and one vector;
* the graph check: a hit that resolves is kept; a hit whose node is missing, belongs to another
  node, or sits in a paper outside the set is dropped and counted on ``claim_unresolved_count``,
  and nothing is raised.
"""

from __future__ import annotations

import asyncio
import hashlib
import inspect
import math
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final

import pytest
from pydantic import ValidationError
from qdrant_client import QdrantClient

from martes.contracts.claim_set import Claim, ClaimifyTrace, ClaimSource
from martes.contracts.entity_identity import EntityIdentity
from martes.contracts.evidence import EvidenceRecord
from martes.contracts.extraction import ExtractedValue, SourceSpan
from martes.contracts.publish import Publication
from martes.contracts.vector_point import VectorPoint
from martes.contracts.vocabulary_query import (
    MAX_FORMULAS,
    MAX_NAMES,
    VocabularyQuery,
    VocabularyQueryRefused,
)
from martes.fusion import claims_read
from martes.fusion.claims_read import (
    ClaimHit,
    build_vocabulary_query,
    resolve_claim_hits,
    search_claim_hits,
)
from martes.graph.expand import expand_claims, expand_graph
from martes.graph.iri import claim_iri, publication_graph_iri
from martes.graph.store import GraphStore
from martes.llm.embeddings import EmbeddingResult
from martes.obs.counters import m4_counter
from martes.registry import package_registry
from martes.state.datadir import prepare_data_directory
from martes.vector.graph_index import OxigraphNodeIndex
from martes.vector.store import VECTOR_DIMENSION, PendingPoint, VectorStore

MARKDOWN = hashlib.sha256(b"synthetic document body").hexdigest()
EMBEDDING_DIGEST: Final = "sha256:" + "4" * 64
KEYS: Final = {1: "Ga4|Nb2|Se7", 2: "Hf3|S9|Sc2", 3: "O9|Ru3|Tm2"}


def pub_id(n: int) -> str:
    return f"pub_{n:032x}"


def claim_id(n: int) -> str:
    return f"clm_{n:032x}"


def statement_of(n: int) -> str:
    return f"Synthetic statement number {n} about a band gap."


def unit_vector(angle: float) -> tuple[float, ...]:
    """A 768-d unit vector ``angle`` radians from axis 0 (its cosine to axis 0 is cos(angle))."""
    return (math.cos(angle), math.sin(angle)) + (0.0,) * (VECTOR_DIMENSION - 2)


QUERY_VECTOR = unit_vector(0.0)

# (claim number, paper number, angle from the query vector). Paper 3 is the excluded one.
CLAIMS: Final = ((1, 1, 0.10), (2, 1, 0.50), (3, 2, 0.30), (4, 3, 0.00))
PUBLISHED: Final = frozenset({pub_id(1), pub_id(2)})


def _publication(n: int) -> Publication:
    return Publication(
        publication_id=pub_id(n),
        doi=f"10.5555/synthetic.{n}",
        inbox_job_id="inbox:run1:1",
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
        staged_at="2026-12-07T10:00:00Z",
        committed_at=None,
    )


def _identity(n: int) -> EntityIdentity:
    return EntityIdentity(
        entity_id=f"mat_{n:032x}",
        material_key=KEYS[n],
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


def _value(n: int) -> ExtractedValue:
    quote = f"Synthetic quote for the value of paper {n}."
    return ExtractedValue(
        value_id=f"val_{n:032x}",
        property_id="band_gap",
        value=2.4,
        unit="eV",
        quote=quote,
        confidence="high",
        material_mention=f"Sample {n}",
        material_key=KEYS[n],
        material_entity_id=f"mat_{n:032x}",
        source=SourceSpan(
            page=2,
            section="results",
            sentence_hash=hashlib.sha256(quote.encode()).hexdigest(),
            origin="text",
            span_id=f"spn_{n:032x}",
        ),
        disposition="asserted",
        conflict_group_id=None,
        prompt_id="extraction",
        prompt_version="1.0.0",
        model_tag="synthetic-model",
    )


def _claim(number: int, paper: int) -> Claim:
    text = statement_of(number)
    return Claim(
        claim_id=claim_id(number),
        publication_id=pub_id(paper),
        doi=f"10.5555/synthetic.{paper}",
        material_mention=f"Sample {paper}",
        material_key=KEYS[paper],
        material_entity_id=f"mat_{paper:032x}",
        property_id="band_gap",
        value=2.4,
        unit="eV",
        statement=text,
        source=ClaimSource(
            sentence_hash=hashlib.sha256(text.encode()).hexdigest(),
            span_id=f"spn_{1000 + number:032x}",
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


def _point(number: int, paper: int) -> VectorPoint:
    text = statement_of(number)
    return VectorPoint(
        kind="claim",
        graph_node_id=claim_iri(publication_graph_iri(pub_id(paper)), claim_id(number)),
        publication_id=pub_id(paper),
        doi=f"10.5555/synthetic.{paper}",
        page=3,
        origin="text",
        claim_id=claim_id(number),
        sentence_hash=hashlib.sha256(text.encode()).hexdigest(),
        span_id=f"spn_{1000 + number:032x}",
        section="results",
        claim_text_sha256=hashlib.sha256(text.encode()).hexdigest(),
        prompt_id="martes.prompt.claim_set",
        prompt_version="0.2.0",
        model_tag="glm-5.3-flash:cloud",
        embedding_tag="embeddinggemma-2:440m",
        embedding_digest=EMBEDDING_DIGEST,
        embedding_dim=VECTOR_DIMENSION,
        embedding_source="text",
    )


@dataclass
class Stores:
    graph: GraphStore
    vectors: VectorStore
    client: QdrantClient


@pytest.fixture
def stores(tmp_path: Path) -> Iterator[Stores]:
    graph = GraphStore(prepare_data_directory((tmp_path / "data").resolve()))
    for paper in (1, 2, 3):
        row = _publication(paper)
        graph_part = expand_graph(
            row,
            values=[_value(paper)],
            crops=[],
            entities=[_identity(paper)],
            markdown_sha256=MARKDOWN,
            ontology_version="1.2",
        )
        claims_part = expand_claims(
            row,
            claims=[_claim(n, p) for n, p, _ in CLAIMS if p == paper],
            markdown_sha256=MARKDOWN,
            ontology_version="1.2",
        )
        graph.publish_quads(
            publication_graph_iri(pub_id(paper)), [*graph_part.quads, *claims_part.quads]
        )
    client = QdrantClient(":memory:")
    vectors = VectorStore(client, OxigraphNodeIndex(graph))
    vectors.preflight()
    written = vectors.upsert(
        PendingPoint(_point(number, paper), unit_vector(angle)) for number, paper, angle in CLAIMS
    )
    assert written == len(CLAIMS)
    yield Stores(graph, vectors, client)


class RecordingEmbedder:
    """The embedding boundary: records what it was asked to embed and returns a fixed vector."""

    def __init__(self, vector: Sequence[float] = QUERY_VECTOR, vectors: int = 1) -> None:
        self._result = EmbeddingResult(
            vectors=tuple(tuple(vector) for _ in range(vectors)),
            dimension=VECTOR_DIMENSION,
            model_tag="embeddinggemma-2:440m",
            model_digest="4" * 64,
            input_tokens=3,
            duration_ms=1.0,
            call_id=1,
            fixture_ids=(),
        )
        self.calls: list[list[VocabularyQuery]] = []

    async def embed(self, parts: Sequence[VocabularyQuery]) -> EmbeddingResult:
        self.calls.append(list(parts))
        return self._result


def record(formula: str, *, space_group: int | None = 62) -> EvidenceRecord:
    digest = hashlib.sha256(f"{formula}|{space_group}".encode()).hexdigest()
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


def _query(formulas: Sequence[str] = ("Ga4Nb2Se7",)) -> VocabularyQuery:
    return build_vocabulary_query(["band_gap"], [record(f) for f in formulas]).query


def _unresolved() -> int:
    return m4_counter("claim_unresolved_count").total()


# ------------------------------------------------------------------ the query text


def test_the_query_is_registry_names_then_provider_formulas_and_nothing_else() -> None:
    prop = package_registry().get_property("band_gap")
    assert prop is not None
    built = build_vocabulary_query(
        ["band_gap"], [record("Ga4Nb2Se7"), record("Hf3S9Sc2"), record("Ga4Nb2Se7", space_group=12)]
    )
    names = sorted([prop.title, *prop.synonyms])
    assert built.query.composed_text() == ", ".join([*names, "Ga4Nb2Se7", "Hf3S9Sc2"])
    assert built.dropped_formulas == 0


def test_the_query_text_carries_no_query_prefix() -> None:
    text = _query().composed_text()
    assert ":" not in text and text.startswith(("band gap", "bandgap", "electronic band gap"))


def test_more_property_names_than_the_query_admits_are_cut_in_title_first_order() -> None:
    ids = [p.id for p in package_registry().properties]
    built = build_vocabulary_query(ids, [record("Ga4Nb2Se7")])
    titles = [package_registry().get_property(i).title for i in ids]  # type: ignore[union-attr]
    text = built.query.composed_text()
    assert all(title in text for title in titles[:MAX_NAMES])
    assert text.count(", ") + 1 <= MAX_NAMES + 1


def test_formulas_beyond_the_cap_are_dropped_and_counted_never_truncated() -> None:
    formulas = [f"Ga{n}Nb2Se7" for n in range(1, MAX_FORMULAS + 6)]
    built = build_vocabulary_query(["band_gap"], [record(f) for f in formulas])
    assert built.dropped_formulas == 5
    assert built.query.composed_text().count("Se7") == MAX_FORMULAS


def test_an_unknown_property_is_refused() -> None:
    for bad in ("not_a_registry_property", "", None, 3):
        with pytest.raises(VocabularyQueryRefused) as caught:
            build_vocabulary_query([bad], [record("Ga4Nb2Se7")])  # type: ignore[list-item]
        assert caught.value.reason_code == "vocabulary_property_unknown"


def test_a_question_cannot_be_offered_as_a_provider_record() -> None:
    """The formulas parameter takes records, not text: a sentence has no way in."""
    question = "What is the band gap of Ga4Nb2Se7 and how was it measured?"
    with pytest.raises((AttributeError, TypeError)):
        build_vocabulary_query(["band_gap"], [question])  # type: ignore[list-item]
    # A sentence cannot become a record either: the record's formula type refuses it.
    with pytest.raises(ValidationError):
        record(question)
    parameters = inspect.signature(build_vocabulary_query).parameters
    assert list(parameters) == ["property_ids", "records"]
    assert "EvidenceRecord" in str(parameters["records"].annotation)


def test_a_typed_target_string_is_not_a_parameter_of_any_reader() -> None:
    for function in (build_vocabulary_query, search_claim_hits, resolve_claim_hits):
        assert not any(
            "question" in name or "target" in name
            for name in inspect.signature(function).parameters
        )


# ------------------------------------------------------------------ the search


def test_the_search_embeds_one_vocabulary_query_and_returns_published_papers_only(
    stores: Stores,
) -> None:
    embedder = RecordingEmbedder()
    query = _query()
    hits = asyncio.run(search_claim_hits(embedder, stores.vectors, query, PUBLISHED))
    assert embedder.calls == [[query]]
    assert type(embedder.calls[0][0]) is VocabularyQuery
    assert [hit.claim_id for hit in hits] == [claim_id(1), claim_id(3), claim_id(2)]
    assert claim_id(4) not in {hit.claim_id for hit in hits}


def test_the_fixture_is_sound_an_unfiltered_search_returns_the_excluded_claim_first(
    stores: Stores,
) -> None:
    raw = stores.client.query_points(
        collection_name="martes_claims", query=list(QUERY_VECTOR), limit=4, with_payload=True
    ).points
    assert raw[0].payload is not None and raw[0].payload["claim_id"] == claim_id(4)
    assert raw[0].score == pytest.approx(1.0)


def test_hits_carry_the_scores_best_first_and_respect_the_limit(stores: Stores) -> None:
    hits = asyncio.run(search_claim_hits(RecordingEmbedder(), stores.vectors, _query(), PUBLISHED))
    assert [hit.score for hit in hits] == pytest.approx(
        [math.cos(0.10), math.cos(0.30), math.cos(0.50)]
    )
    one = asyncio.run(
        search_claim_hits(RecordingEmbedder(), stores.vectors, _query(), PUBLISHED, limit=1)
    )
    assert [hit.claim_id for hit in one] == [claim_id(1)]


def test_an_empty_published_set_returns_nothing_and_embeds_nothing(stores: Stores) -> None:
    embedder = RecordingEmbedder()
    assert asyncio.run(search_claim_hits(embedder, stores.vectors, _query(), frozenset())) == []
    assert embedder.calls == []


@pytest.mark.parametrize("limit", [0, -1, 101])
def test_a_limit_outside_the_store_range_is_refused_before_embedding(
    stores: Stores, limit: int
) -> None:
    embedder = RecordingEmbedder()
    with pytest.raises(ValueError):
        asyncio.run(search_claim_hits(embedder, stores.vectors, _query(), PUBLISHED, limit))
    assert embedder.calls == []


def test_more_than_one_vector_for_one_query_is_refused(stores: Stores) -> None:
    with pytest.raises(ValueError):
        asyncio.run(
            search_claim_hits(RecordingEmbedder(vectors=2), stores.vectors, _query(), PUBLISHED)
        )


# ------------------------------------------------------------------ the graph check


def _hit(number: int, paper: int, *, node: str | None = None) -> ClaimHit:
    iri = claim_iri(publication_graph_iri(pub_id(paper)), claim_id(number))
    return ClaimHit(claim_id(number), node or iri, 0.9)


def test_a_hit_that_resolves_in_a_published_graph_is_kept(stores: Stores) -> None:
    before = _unresolved()
    outcome = resolve_claim_hits(stores.graph, [_hit(1, 1), _hit(3, 2)], PUBLISHED)
    assert [row.claim_id for _, row in outcome.resolved] == [claim_id(1), claim_id(3)]
    assert outcome.unresolved == 0
    assert _unresolved() == before


def test_a_hit_whose_claim_is_not_in_the_graph_is_dropped_and_counted(stores: Stores) -> None:
    before = _unresolved()
    ghost = _hit(77, 1)
    outcome = resolve_claim_hits(stores.graph, [ghost, _hit(1, 1)], PUBLISHED)
    assert [row.claim_id for _, row in outcome.resolved] == [claim_id(1)]
    assert outcome.unresolved == 1
    assert _unresolved() == before + 1


def test_a_hit_that_names_another_node_than_the_graphs_is_dropped_and_counted(
    stores: Stores,
) -> None:
    before = _unresolved()
    stale = _hit(1, 1, node=claim_iri(publication_graph_iri(pub_id(2)), claim_id(1)))
    outcome = resolve_claim_hits(stores.graph, [stale], PUBLISHED)
    assert outcome.resolved == () and outcome.unresolved == 1
    assert _unresolved() == before + 1


def test_a_hit_in_a_paper_outside_the_published_set_is_dropped_and_counted(
    stores: Stores,
) -> None:
    before = _unresolved()
    outcome = resolve_claim_hits(stores.graph, [_hit(4, 3)], PUBLISHED)
    assert outcome.resolved == () and outcome.unresolved == 1
    assert _unresolved() == before + 1
    # The claim is in the graph: it is the published set that keeps it out.
    again = resolve_claim_hits(stores.graph, [_hit(4, 3)], PUBLISHED | {pub_id(3)})
    assert [row.claim_id for _, row in again.resolved] == [claim_id(4)]


def test_a_repeated_hit_is_resolved_and_counted_once(stores: Stores) -> None:
    before = _unresolved()
    outcome = resolve_claim_hits(stores.graph, [_hit(77, 1), _hit(77, 1)], PUBLISHED)
    assert outcome.unresolved == 1 and _unresolved() == before + 1


def test_a_drop_is_counted_without_a_label_and_never_raised(stores: Stores) -> None:
    counter = m4_counter("claim_unresolved_count")
    assert counter.label_names == ()
    resolve_claim_hits(stores.graph, [_hit(77, 1), _hit(78, 2)], PUBLISHED)  # no exception
    with pytest.raises(LookupError):
        counter.add(reason_code="stale")


def test_the_claims_channel_holds_no_store_query_log() -> None:
    source = Path(str(claims_read.__file__)).read_text(encoding="utf-8")
    for name in ("store_log", "ask_store_query", "store_query"):
        assert name not in source
    assert not (Path(str(claims_read.__file__)).parent / "store_log.py").exists()
