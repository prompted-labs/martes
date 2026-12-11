"""Named-graph addressing and IRI construction for the template surface (plan S14; F-4; D5).

This is the design's named instrument for two objections: O-SEC3-3 (the IRI is **built**, never
accepted — no caller supplies a graph IRI to a query) and D13 (a single-graph template with no
publication id refuses at call time instead of silently reading the default graph). It also
pins the API shape: if a later change widens ``query_template`` to take a graph IRI, the
signature test fails.
"""

from __future__ import annotations

import inspect
from pathlib import Path

import pytest
from pyoxigraph import Literal, NamedNode, Quad

from martes.graph.errors import (
    GraphIriNotApplicable,
    GraphIriRequired,
    InvalidGraphIri,
    InvalidPublicationId,
)
from martes.graph.iri import publication_graph_iri, validate_graph_iri
from martes.graph.ontology import NAMESPACE
from martes.graph.store import GraphStore
from martes.state.datadir import prepare_data_directory

ZERO_ID = "pub_" + "0" * 32
OTHER_ID = "pub_" + "1" * 32
GRAPH = publication_graph_iri(ZERO_ID)
CLAIM = GRAPH + "/claim/clm_" + "2" * 32
SENTENCE = GRAPH + "/sentence/" + "3" * 64


RDF_TYPE = "http://www.w3.org/1999/02/22-rdf-syntax-ns#type"
XSD_INTEGER = "http://www.w3.org/2001/XMLSchema#integer"


def _claim_graph() -> list[Quad]:
    publication = NamedNode(GRAPH)
    graph = NamedNode(GRAPH)
    triples: list[tuple[str, str, NamedNode | Literal]] = [
        (GRAPH, RDF_TYPE, NamedNode(NAMESPACE + "Publication")),
        (GRAPH, NAMESPACE + "publicationDoi", Literal("10.1234/example")),
        (GRAPH, NAMESPACE + "markdownSha256", Literal("a" * 64)),
        (GRAPH, NAMESPACE + "ontologyVersion", Literal("1")),
        (CLAIM, RDF_TYPE, NamedNode(NAMESPACE + "Claim")),
        (CLAIM, NAMESPACE + "claimId", Literal("clm_" + "2" * 32)),
        (CLAIM, NAMESPACE + "claimText", Literal("a claim")),
        (CLAIM, NAMESPACE + "publication", publication),
        (CLAIM, NAMESPACE + "page", Literal("3", datatype=NamedNode(XSD_INTEGER))),
        (CLAIM, NAMESPACE + "sourceSentence", NamedNode(SENTENCE)),
        (SENTENCE, RDF_TYPE, NamedNode(NAMESPACE + "Sentence")),
        (SENTENCE, NAMESPACE + "sentenceHash", Literal("3" * 64)),
        (SENTENCE, NAMESPACE + "publication", publication),
    ]
    return [Quad(NamedNode(s), NamedNode(p), o, graph) for s, p, o in triples]


@pytest.fixture
def store(tmp_path: Path) -> GraphStore:
    return GraphStore(prepare_data_directory(tmp_path / "data"))


def test_iri_negative_a_tail_bearing_id_is_refused_before_any_store_call(
    store: GraphStore,
) -> None:
    with pytest.raises(InvalidPublicationId):
        store.query_template("provenance_chain", publication_id=ZERO_ID + ">")
    assert store.has_graph(GRAPH) is False


def test_iri_positive_a_well_formed_id_builds_the_exact_iri(store: GraphStore) -> None:
    assert publication_graph_iri(ZERO_ID) == ("https://martes.invalid/publication/pub_" + "0" * 32)
    # The constructor is not one that raises on everything: it is exercised through a query.
    assert store.query_template("triple_count", publication_id=ZERO_ID)[0][0].value == "0"


def test_graph_iri_validation_refuses_a_node_iri_as_a_graph(store: GraphStore) -> None:
    with pytest.raises(InvalidGraphIri):
        validate_graph_iri(GRAPH + "/crop/crp_" + "0" * 32)


def test_required_a_single_graph_template_without_an_id_refuses_at_call_time(
    store: GraphStore,
) -> None:
    with pytest.raises(GraphIriRequired):
        store.query_template("provenance_chain")


def test_a_named_graph_is_addressed_by_default_graph_and_not_by_a_bare_query(
    store: GraphStore,
) -> None:
    store.publish_quads(GRAPH, _claim_graph())
    rows = store.query_template("provenance_chain", publication_id=ZERO_ID)
    assert len(rows) == 1
    assert str(rows[0][0].value) == CLAIM
    # Another publication's id addresses another graph; the row must not appear there.
    assert store.query_template("provenance_chain", publication_id=OTHER_ID) == []


def test_cross_graph_the_graph_variable_is_projected_and_read_not_substituted(
    store: GraphStore,
) -> None:
    store.publish_quads(GRAPH, _claim_graph())
    rows = store.query_template("publication_graphs")
    assert [str(row[0].value) for row in rows] == [GRAPH]
    with pytest.raises(GraphIriNotApplicable):
        store.query_template("publication_graphs", publication_id=ZERO_ID)


def test_the_query_surface_takes_a_publication_id_and_never_a_graph_iri() -> None:
    parameters = list(inspect.signature(GraphStore.query_template).parameters)
    assert parameters == ["self", "template_id", "bindings", "publication_id"]
    assert "graph_iri" not in parameters
