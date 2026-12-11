"""The graph readers: values and claims of published papers, read from a real Oxigraph store.

Every test writes synthetic papers with the product's own graph writers (``expand_graph`` and
``expand_claims`` into ``GraphStore.publish_quads``) in a temporary data directory, so the rows the
templates return are rows the product's triples produce. Publications, materials and statements
are invented; nothing here names a real paper.

The fixture holds three papers in the one store. Two are in the published set the readers are
given; the third is committed to the graph but left out of that set, and carries rows for every
property the others have. A reader that ignored its published-set parameter would return the
third paper's rows, and the first test proves the store does hold them.

What each group pins:

* the published-set restriction on values, claims and the by-id lookup, and the empty set;
* the property binding: a registry id and nothing else, refused before any query, bound as a typed
  substitution (the shipped template texts hold no literal id);
* rows are as stored: each claim's value and unit come from that claim's own node, a half pair is
  returned as it is stored, and a claim with no material key comes back with no key;
* a typed literal that cannot be read back is a store failure, not a guess.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest
from pyoxigraph import Literal, NamedNode, Quad, Variable

from martes.contracts.claim_set import Claim, ClaimifyTrace, ClaimSource
from martes.contracts.entity_identity import EntityIdentity
from martes.contracts.extraction import ExtractedValue, SourceSpan
from martes.contracts.publish import Publication
from martes.fusion.graph_read import (
    GraphReadRefused,
    claim_by_id,
    claim_node_iri,
    claims_by_property,
    values_by_property,
)
from martes.graph.errors import InvalidPublicationId
from martes.graph.expand import expand_claims, expand_graph
from martes.graph.iri import publication_graph_iri
from martes.graph.store import GraphStore
from martes.state.datadir import prepare_data_directory
from martes.state.errors import StoreUnavailable

MARKDOWN = hashlib.sha256(b"synthetic document body").hexdigest()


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


def sentence_hash(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class ValueSpec:
    n: int
    entity: int
    value: float = 2.4
    unit: str = "eV"
    property_id: str = "band_gap"


@dataclass(frozen=True)
class ClaimSpec:
    n: int
    entity: int | None
    value: float | None = 2.4
    unit: str | None = "eV"
    property_id: str = "band_gap"
    statement: str = "A synthetic statement."


@dataclass(frozen=True)
class PaperSpec:
    """One synthetic paper: its entities (number -> composition key), values and claims."""

    n: int
    entities: dict[int, str]
    values: tuple[ValueSpec, ...] = ()
    claims: tuple[ClaimSpec, ...] = ()
    document_origin: bool = False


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
        from martes.contracts.inbox_job import DocumentOrigin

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
    quote = f"synthetic quote for value {item.n}"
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
            sentence_hash=sentence_hash(quote),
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
    has_entity = item.entity is not None
    return Claim(
        claim_id=claim_id(item.n),
        publication_id=pub_id(spec.n),
        doi=None if spec.document_origin else doi_of(spec.n),
        document_id=f"doc_{spec.n:032x}" if spec.document_origin else None,
        material_mention=f"Sample {item.entity}" if has_entity else "Sample",
        material_key=spec.entities[item.entity] if item.entity is not None else None,
        material_entity_id=entity_id(item.entity) if item.entity is not None else None,
        property_id=item.property_id,
        value=item.value,
        unit=item.unit,
        statement=item.statement,
        source=ClaimSource(
            sentence_hash=sentence_hash(item.statement),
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


def write_paper(
    store: GraphStore, spec: PaperSpec, *, keep: Any = lambda quad: True
) -> tuple[Quad, ...]:
    """Write one paper through the product's expanders; ``keep`` filters its quads (default all)."""
    row = publication(spec)
    graph = publication_graph_iri(pub_id(spec.n))
    values = [extracted(spec, item) for item in spec.values]
    entities = [identity(n, key) for n, key in spec.entities.items()]
    graph_part = expand_graph(
        row,
        values=values,
        crops=[],
        entities=entities,
        markdown_sha256=MARKDOWN,
        ontology_version="1.2",
    )
    claims_part = expand_claims(
        row,
        claims=[stated(spec, item) for item in spec.claims],
        markdown_sha256=MARKDOWN,
        ontology_version="1.2",
    )
    quads = tuple(q for q in (*graph_part.quads, *claims_part.quads) if keep(q))
    store.publish_quads(graph, quads)
    return quads


KEY_A = "Ga4|Nb2|Se7"
KEY_B = "Hf3|S9|Sc2"
KEY_C = "O9|Ru3|Tm2"

PAPER_A = PaperSpec(
    1,
    {1: KEY_A},
    values=(ValueSpec(1, 1, 2.4), ValueSpec(2, 1, 1.7, property_id="refractive_index", unit="1")),
    claims=(
        ClaimSpec(
            1, 1, 2.4, statement="Sample one has a band gap of 2.4 eV in this synthetic note."
        ),
        ClaimSpec(2, 1, 2.9, statement="Sample one has a band gap of 2.9 eV in this other note."),
        ClaimSpec(3, 1, 1.7, "1", "refractive_index", "Sample one has an index of 1.7 here."),
    ),
)
PAPER_B = PaperSpec(
    2,
    {1: KEY_B},
    values=(ValueSpec(3, 1, 1.1),),
    claims=(ClaimSpec(4, 1, 1.1, statement="Sample one has a band gap of 1.1 eV in paper two."),),
)
PAPER_C = PaperSpec(
    3,
    {1: KEY_C},
    values=(ValueSpec(4, 1, 4.4),),
    claims=(ClaimSpec(5, 1, 4.4, statement="Sample one has a band gap of 4.4 eV in paper three."),),
)
PUBLISHED = frozenset({pub_id(1), pub_id(2)})
EXCLUDED = pub_id(3)


@pytest.fixture
def store(tmp_path: Path) -> Iterator[GraphStore]:
    graph = GraphStore(prepare_data_directory((tmp_path / "data").resolve()))
    for paper in (PAPER_A, PAPER_B, PAPER_C):
        write_paper(graph, paper)
    yield graph


def _ids(rows: Any, attribute: str) -> set[str]:
    return {getattr(row, attribute) for row in rows}


# ------------------------------------------------------------------ the published-set restriction


def test_the_fixture_is_sound_the_store_holds_the_excluded_papers_rows(store: GraphStore) -> None:
    rows = store.query_template(
        "m4.claims_by_property", {Variable("property_id"): Literal("band_gap")}
    )
    assert len(rows) == 4
    assert any(row["g"].value.endswith(EXCLUDED) for row in rows)


def test_values_of_a_property_come_from_published_papers_only(store: GraphStore) -> None:
    rows = values_by_property(store, "band_gap", PUBLISHED)
    assert _ids(rows, "value_id") == {value_id(1), value_id(3)}
    assert {row.publication_id for row in rows} == PUBLISHED
    assert value_id(4) not in _ids(rows, "value_id")


def test_claims_of_a_property_come_from_published_papers_only(store: GraphStore) -> None:
    rows = claims_by_property(store, "band_gap", PUBLISHED)
    assert _ids(rows, "claim_id") == {claim_id(1), claim_id(2), claim_id(4)}
    assert claim_id(5) not in _ids(rows, "claim_id")
    assert all(row.publication_id != EXCLUDED for row in rows)


def test_an_excluded_paper_is_readable_when_it_is_in_the_set(store: GraphStore) -> None:
    rows = claims_by_property(store, "band_gap", PUBLISHED | {EXCLUDED})
    assert claim_id(5) in _ids(rows, "claim_id")


def test_a_claim_by_id_is_found_in_a_published_paper_and_not_in_an_excluded_one(
    store: GraphStore,
) -> None:
    found = claim_by_id(store, claim_id(4), PUBLISHED)
    assert found is not None and found.publication_id == pub_id(2)
    assert claim_by_id(store, claim_id(5), PUBLISHED) is None
    assert claim_by_id(store, claim_id(999), PUBLISHED) is None
    assert claim_by_id(store, claim_id(5), PUBLISHED | {EXCLUDED}) is not None


def test_a_claim_row_names_the_node_its_paper_graph_builds(store: GraphStore) -> None:
    row = claim_by_id(store, claim_id(4), PUBLISHED)
    assert row is not None
    assert claim_node_iri(row) == f"{publication_graph_iri(pub_id(2))}/claim/{claim_id(4)}"


def test_an_empty_published_set_returns_nothing_and_runs_no_query(store: GraphStore) -> None:
    spy: Any = MagicMock(wraps=store)
    assert values_by_property(spy, "band_gap", frozenset()) == ()
    assert claims_by_property(spy, "band_gap", frozenset()) == ()
    assert claim_by_id(spy, claim_id(1), frozenset()) is None
    assert spy.query_template.call_count == 0


@pytest.mark.parametrize("published", ["pub_" + "1" * 32, b"x", None, 7])
def test_a_published_set_that_is_not_a_collection_of_ids_is_refused(
    store: GraphStore, published: Any
) -> None:
    with pytest.raises(GraphReadRefused) as caught:
        values_by_property(store, "band_gap", published)
    assert caught.value.reason_code == "published_set_invalid"


def test_a_member_that_is_not_a_publication_id_is_refused_before_a_query(
    store: GraphStore,
) -> None:
    spy: Any = MagicMock(wraps=store)
    with pytest.raises(InvalidPublicationId):
        claims_by_property(spy, "band_gap", {"not-a-publication"})
    assert spy.query_template.call_count == 0


# ------------------------------------------------------------------ the property binding


@pytest.mark.parametrize(
    "bad",
    [
        "",
        "band_gap ",
        "BAND_GAP",
        "not_a_registry_property",
        'band_gap" } DROP ALL #',
        "band_gap> . ?s ?p ?o",
        "band_gap\n",
        "10.5555/synthetic.1",
        None,
        3,
        ["band_gap"],
    ],
)
def test_a_property_that_is_not_a_registry_id_is_refused_before_any_query(
    store: GraphStore, bad: Any
) -> None:
    spy: Any = MagicMock(wraps=store)
    for reader in (values_by_property, claims_by_property):
        with pytest.raises(GraphReadRefused) as caught:
            reader(spy, bad, PUBLISHED)
        assert caught.value.reason_code == "property_not_in_registry"
    assert spy.query_template.call_count == 0


def test_a_property_is_refused_even_when_nothing_is_published(store: GraphStore) -> None:
    with pytest.raises(GraphReadRefused):
        values_by_property(store, "not_a_registry_property", frozenset())


@pytest.mark.parametrize("bad", ["", "clm_", "clm_" + "g" * 32, claim_id(1) + " ", None, 5])
def test_a_claim_id_that_is_not_a_claim_id_is_refused(store: GraphStore, bad: Any) -> None:
    spy: Any = MagicMock(wraps=store)
    with pytest.raises(GraphReadRefused) as caught:
        claim_by_id(spy, bad, PUBLISHED)
    assert caught.value.reason_code == "claim_id_invalid"
    assert spy.query_template.call_count == 0


def test_the_binding_is_a_substitution_and_the_readers_hold_no_query_text(
    store: GraphStore,
) -> None:
    """Both readers go through ``query_template`` with typed bindings and template ids only."""
    spy: Any = MagicMock(wraps=store)
    values_by_property(spy, "band_gap", PUBLISHED)
    claim_by_id(spy, claim_id(1), PUBLISHED)
    calls = [call.args for call in spy.query_template.call_args_list]
    assert [args[0] for args in calls] == ["m4.values_by_property", "m4.claim_by_id"]
    assert calls[0][1] == {Variable("property_id"): Literal("band_gap")}
    assert calls[1][1] == {Variable("claim_id"): Literal(claim_id(1))}


# ------------------------------------------------------------------ rows are as stored


def test_a_claims_value_and_unit_come_from_its_own_node(store: GraphStore) -> None:
    rows = {row.claim_id: row for row in claims_by_property(store, "band_gap", PUBLISHED)}
    assert (rows[claim_id(1)].value, rows[claim_id(1)].unit) == (2.4, "eV")
    assert (rows[claim_id(2)].value, rows[claim_id(2)].unit) == (2.9, "eV")
    # Same paper, same material, same property: the two claims keep their own values.
    assert rows[claim_id(1)].material_entity_id == rows[claim_id(2)].material_entity_id


def test_a_value_row_carries_the_values_own_fields_and_chain(store: GraphStore) -> None:
    (row,) = [
        r for r in values_by_property(store, "band_gap", PUBLISHED) if r.publication_id == pub_id(1)
    ]
    assert row.value_id == value_id(1)
    assert (row.value, row.unit, row.page) == (2.4, "eV", 2)
    assert row.material_entity_id == entity_id(1)
    assert row.material_key == KEY_A
    assert row.span_id == f"spn_{1:032x}"
    assert (
        row.sentence_hash == row.chain_sentence_hash == sentence_hash("synthetic quote for value 1")
    )
    assert row.doi == doi_of(1)
    assert row.markdown_sha256 == MARKDOWN


def test_another_property_reads_only_its_own_rows(store: GraphStore) -> None:
    rows = claims_by_property(store, "refractive_index", PUBLISHED)
    assert _ids(rows, "claim_id") == {claim_id(3)}
    assert (rows[0].value, rows[0].unit) == (1.7, "1")
    assert claims_by_property(store, "density", PUBLISHED) == ()


def test_a_claim_by_id_reports_the_property_its_node_carries(store: GraphStore) -> None:
    row = claim_by_id(store, claim_id(3), PUBLISHED)
    assert row is not None
    assert (row.property_id, row.value, row.unit) == ("refractive_index", 1.7, "1")
    assert row.material_key == KEY_A


@pytest.mark.parametrize(
    ("value", "unit"), [(2.4, None), (None, "eV"), (None, None)], ids=["value", "unit", "neither"]
)
def test_a_half_pair_claim_is_returned_as_stored(
    tmp_path: Path, value: float | None, unit: str | None
) -> None:
    graph = GraphStore(prepare_data_directory((tmp_path / "data").resolve()))
    paper = PaperSpec(
        1, {1: KEY_A}, claims=(ClaimSpec(1, 1, value, unit, statement="Half pair note."),)
    )
    write_paper(graph, paper)
    (row,) = claims_by_property(graph, "band_gap", {pub_id(1)})
    assert (row.value, row.unit) == (value, unit)


def test_a_claim_with_no_material_key_comes_back_with_no_key(tmp_path: Path) -> None:
    graph = GraphStore(prepare_data_directory((tmp_path / "data").resolve()))
    paper = PaperSpec(
        1,
        {1: KEY_A},
        claims=(
            ClaimSpec(1, None, statement="A claim with no resolved material."),
            ClaimSpec(2, 1, statement="A claim with a resolved material."),
        ),
    )
    write_paper(graph, paper)
    rows = {r.claim_id: r for r in claims_by_property(graph, "band_gap", {pub_id(1)})}
    assert rows[claim_id(1)].material_entity_id is None and rows[claim_id(1)].material_key is None
    # No value node names the second claim's material here, so the graph stage wrote no formula.
    assert rows[claim_id(2)].material_entity_id == entity_id(1)
    assert rows[claim_id(2)].material_key is None


def test_a_typed_literal_that_cannot_be_read_back_is_a_store_failure(tmp_path: Path) -> None:
    """A hand-written quad stands for a store its writers did not write: fail closed."""
    graph = GraphStore(prepare_data_directory((tmp_path / "data").resolve()))
    paper = PaperSpec(1, {1: KEY_A}, claims=(ClaimSpec(1, 1, statement="A note."),))
    marker = f"{publication_graph_iri(pub_id(1))}/claim/{claim_id(1)}"

    def keep(quad: Quad) -> bool:
        return not (
            isinstance(quad.subject, NamedNode)
            and quad.subject.value == marker
            and quad.predicate.value.endswith("#page")
        )

    write_paper(graph, paper, keep=keep)
    broken = Quad(
        NamedNode(marker),
        NamedNode("https://martes.invalid/ontology/1#page"),
        Literal("not a number"),
        NamedNode(publication_graph_iri(pub_id(1))),
    )
    graph.publish_quads(publication_graph_iri(pub_id(1)), [broken])
    with pytest.raises(StoreUnavailable):
        claims_by_property(graph, "band_gap", {pub_id(1)})
