"""The store: named-graph addressing, template pins and the injection fence (D5, §B.5.1–§B.5.3).

The falsifiers this file runs are the design's: a query against the wrong graph returns nothing;
a single-graph template with no publication id is refused rather than silently reading the
default graph; a caller cannot supply query text because there is no such parameter; a term
carrying ``"``, ``}``, ``;`` or ``#`` is stored as one literal and returns exactly one row; and
the one text the store builds itself — ``DROP GRAPH`` — is built from an IRI with no suffix.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

import pytest
from pyoxigraph import Literal, NamedNode, Quad, Variable

from martes.graph.errors import (
    GraphIriNotApplicable,
    GraphIriRequired,
    InvalidGraphIri,
    InvalidPublicationId,
    TemplateRefused,
)
from martes.graph.iri import publication_graph_iri
from martes.graph.ontology import NAMESPACE
from martes.graph.store import GraphStore, load_template
from martes.state.datadir import prepare_data_directory

ZERO_ID = "pub_" + "0" * 32
OTHER_ID = "pub_" + "1" * 32
GRAPH = publication_graph_iri(ZERO_ID)
CLAIM = GRAPH + "/claim/clm_" + "2" * 32
SENTENCE = GRAPH + "/sentence/" + "3" * 64
RDF_TYPE = "http://www.w3.org/1999/02/22-rdf-syntax-ns#type"


def _quad(subject: str, predicate: str, obj: NamedNode | Literal, graph: str = GRAPH) -> Quad:
    return Quad(NamedNode(subject), NamedNode(predicate), obj, NamedNode(graph))


def claim_quads(statement: str) -> list[Quad]:
    publication = NamedNode(GRAPH)
    page = Literal("3", datatype=NamedNode("http://www.w3.org/2001/XMLSchema#integer"))
    return [
        _quad(GRAPH, RDF_TYPE, NamedNode(NAMESPACE + "Publication")),
        _quad(GRAPH, NAMESPACE + "publicationDoi", Literal("10.1234/example")),
        _quad(GRAPH, NAMESPACE + "markdownSha256", Literal("a" * 64)),
        _quad(GRAPH, NAMESPACE + "ontologyVersion", Literal("1")),
        _quad(CLAIM, RDF_TYPE, NamedNode(NAMESPACE + "Claim")),
        _quad(CLAIM, NAMESPACE + "claimId", Literal("clm_" + "2" * 32)),
        _quad(CLAIM, NAMESPACE + "claimText", Literal(statement)),
        _quad(CLAIM, NAMESPACE + "publication", publication),
        _quad(CLAIM, NAMESPACE + "page", page),
        _quad(CLAIM, NAMESPACE + "sourceSentence", NamedNode(SENTENCE)),
        _quad(SENTENCE, RDF_TYPE, NamedNode(NAMESPACE + "Sentence")),
        _quad(SENTENCE, NAMESPACE + "sentenceHash", Literal("3" * 64)),
        _quad(SENTENCE, NAMESPACE + "publication", publication),
    ]


@pytest.fixture
def store(tmp_path: Path) -> GraphStore:
    return GraphStore(prepare_data_directory(tmp_path / "data"))


def test_the_graph_directory_is_private(store: GraphStore, tmp_path: Path) -> None:
    graph_dir = tmp_path / "data" / "graph"
    assert graph_dir.is_dir()
    assert os.stat(graph_dir).st_mode & 0o077 == 0
    assert store.has_graph(GRAPH) is False


def test_publish_query_drop_round_trip(store: GraphStore) -> None:
    store.publish_quads(GRAPH, claim_quads("a claim"))
    assert store.has_graph(GRAPH) is True
    rows = store.query_template("provenance_chain", publication_id=ZERO_ID)
    assert [str(row[2].value) for row in rows] == ["a claim"]
    assert store.drop_graph(GRAPH) is True
    assert store.has_graph(GRAPH) is False
    assert store.drop_graph(GRAPH) is False  # nothing to drop


def test_a_query_against_another_publication_returns_nothing(store: GraphStore) -> None:
    store.publish_quads(GRAPH, claim_quads("a claim"))
    assert store.query_template("provenance_chain", publication_id=OTHER_ID) == []


def test_a_single_graph_template_needs_its_publication_id(store: GraphStore) -> None:
    with pytest.raises(GraphIriRequired):
        store.query_template("provenance_chain")


def test_a_publication_id_on_a_cross_graph_template_is_refused(store: GraphStore) -> None:
    with pytest.raises(GraphIriNotApplicable):
        store.query_template("publication_graphs", publication_id=ZERO_ID)


def test_a_cross_graph_template_projects_the_graph_it_reads(store: GraphStore) -> None:
    store.publish_quads(GRAPH, claim_quads("a claim"))
    rows = store.query_template("publication_graphs")
    assert [str(row[0].value) for row in rows] == [GRAPH]


def test_the_graph_iri_is_validated_before_it_can_reach_drop(store: GraphStore) -> None:
    for bad in (GRAPH + "/staging", GRAPH + ">", "https://elsewhere.example/x"):
        with pytest.raises(InvalidGraphIri):
            store.drop_graph(bad)
        with pytest.raises(InvalidGraphIri):
            store.has_graph(bad)
        with pytest.raises(InvalidGraphIri):
            store.publish_quads(bad, [])


def test_a_publication_id_is_validated_before_any_store_call(store: GraphStore) -> None:
    with pytest.raises(InvalidPublicationId):
        store.query_template("provenance_chain", publication_id=ZERO_ID + ">")


def test_publish_refuses_a_quad_in_another_graph(store: GraphStore) -> None:
    foreign = _quad(
        CLAIM, NAMESPACE + "claimId", Literal("x"), graph=publication_graph_iri(OTHER_ID)
    )
    with pytest.raises(ValueError):
        store.publish_quads(GRAPH, [foreign])
    assert store.has_graph(GRAPH) is False


def test_an_injection_literal_is_one_value_and_one_row(store: GraphStore) -> None:
    hostile = 'a " b } c ; d # e'
    store.publish_quads(GRAPH, claim_quads(hostile))
    rows = store.query_template("provenance_chain", publication_id=ZERO_ID)
    assert len(rows) == 1
    assert str(rows[0][2].value) == hostile
    assert store.query_template("triple_count", publication_id=ZERO_ID)[0][0].value == "13"


def test_the_triple_count_template_counts_the_named_graph(store: GraphStore) -> None:
    assert store.query_template("triple_count", publication_id=ZERO_ID)[0][0].value == "0"
    store.publish_quads(GRAPH, claim_quads("a claim"))
    assert store.query_template("triple_count", publication_id=ZERO_ID)[0][0].value == "13"


def test_an_unknown_template_is_refused(store: GraphStore) -> None:
    with pytest.raises(TemplateRefused) as raised:
        store.query_template("no_such_template")
    assert raised.value.reason_code == "template_unknown"


def test_an_unprojected_substitution_is_refused(store: GraphStore) -> None:
    with pytest.raises(TemplateRefused) as raised:
        store.query_template(
            "provenance_chain",
            {Variable("not_projected"): Literal("x")},
            publication_id=ZERO_ID,
        )
    assert raised.value.reason_code == "template_variable_unprojected"


def _write_template(directory: Path, name: str, text: str) -> str:
    path = directory / name
    path.write_text(text, encoding="utf-8")
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _fixture_templates(tmp_path: Path, entries: dict[str, tuple[str, str, str]]) -> Path:
    directory = tmp_path / "templates"
    directory.mkdir()
    manifest: dict[str, object] = {"manifest_version": "1", "templates": {}}
    templates = manifest["templates"]
    assert isinstance(templates, dict)
    for template_id, (file_name, text, kind) in entries.items():
        digest = _write_template(directory, file_name, text)
        templates[template_id] = {"file": file_name, "sha256": digest, "kind": kind}
    (directory / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    return directory


def test_a_mutated_template_refuses_to_load(tmp_path: Path) -> None:
    directory = _fixture_templates(
        tmp_path, {"t": ("t.rq", "SELECT ?s WHERE { ?s ?p ?o }", "query")}
    )
    (directory / "t.rq").write_text("SELECT ?s WHERE { ?s ?p ?o } # edited", encoding="utf-8")
    with pytest.raises(TemplateRefused) as raised:
        load_template("t", directory=directory)
    assert raised.value.reason_code == "template_sha_mismatch"


def test_the_loader_derives_the_two_template_classes_from_the_text(tmp_path: Path) -> None:
    directory = _fixture_templates(
        tmp_path,
        {
            "single": ("single.rq", "SELECT ?s WHERE { ?s ?p ?o }", "query"),
            "cross": (
                "cross.rq",
                "SELECT ?g ?s WHERE { GRAPH ?g { ?s ?p ?o } }",
                "query",
            ),
            "mixed": (
                "mixed.rq",
                "SELECT ?g WHERE { GRAPH ?g { GRAPH <urn:g> { ?s ?p ?o } } }",
                "query",
            ),
            "unprojected": (
                "unprojected.rq",
                "SELECT ?s WHERE { GRAPH ?g { ?s ?p ?o } }",
                "query",
            ),
        },
    )
    assert load_template("single", directory=directory).single_graph is True
    assert load_template("cross", directory=directory).single_graph is False
    for refused, reason in (
        ("mixed", "template_graph_form"),
        ("unprojected", "template_graph_unprojected"),
    ):
        with pytest.raises(TemplateRefused) as raised:
            load_template(refused, directory=directory)
        assert raised.value.reason_code == reason


def test_apply_template_runs_an_update_and_refuses_the_other_shapes(tmp_path: Path) -> None:
    directory = _fixture_templates(
        tmp_path,
        {
            "purge": ("purge.rq", "DROP ALL", "update"),
            "a_query": ("a_query.rq", "SELECT ?s WHERE { ?s ?p ?o }", "query"),
            "scoped": (
                "scoped.rq",
                "INSERT DATA { <https://martes.invalid/publication/"
                + ZERO_ID
                + "> <urn:p> <urn:o> }",
                "update",
            ),
        },
    )
    store = GraphStore(prepare_data_directory(tmp_path / "data"), templates=directory)
    store.publish_quads(GRAPH, claim_quads("a claim"))
    with pytest.raises(TemplateRefused) as query_refused:
        store.apply_template("a_query")
    assert query_refused.value.reason_code == "template_not_update"
    with pytest.raises(TemplateRefused) as scoped_refused:
        store.apply_template("scoped")
    assert scoped_refused.value.reason_code == "template_publication_scoped"
    store.apply_template("purge")
    assert store.has_graph(GRAPH) is False


def test_a_template_that_is_an_update_is_refused_by_query_template(tmp_path: Path) -> None:
    directory = _fixture_templates(tmp_path, {"purge": ("purge.rq", "DROP ALL", "update")})
    store = GraphStore(prepare_data_directory(tmp_path / "data"), templates=directory)
    with pytest.raises(TemplateRefused) as raised:
        store.query_template("purge")
    assert raised.value.reason_code == "template_not_query"
