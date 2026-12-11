"""The document-origin graph surface (S66; round 2 §4.5; F31, N-4, SEC-O3).

Three properties, proved in both directions:

* a document-origin publication's node carries ``publicationOrigin "document"``, ``documentId``
  and ``documentStatement`` and **no** ``publicationDoi``; a DOI publication keeps its DOI and
  carries no document identifier;
* the expansion boundary refuses a node with neither origin or both, with the stage's named
  ``graph_expansion_refused`` — the fail-closed property SHACL loses;
* the store's own listing enumerates a **pre-change** graph (DOI, no origin) *and* a document
  graph, and the document's provenance read returns rows through ``provenance_chain_document``
  while ``provenance_chain.rq`` returns none for it (its required ``martes:publicationDoi`` is
  absent) — the zero-row silence stated here, not left implied.

The document id has exactly one derivation. This file **consumes** ``document_id_for_sha256`` and
never re-derives a ``doc_`` id or a domain-separated IRI (amendment 24 §6.5, K1).
"""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

import pytest
from pyoxigraph import Literal, NamedNode, Quad

from martes.contracts.claim_set import Claim, ClaimifyTrace, ClaimSource
from martes.contracts.inbox_job import DocumentOrigin, document_id_for_sha256
from martes.contracts.publish import Publication
from martes.graph.errors import GraphError
from martes.graph.expand import Expansion, expand_claims, expand_graph
from martes.graph.iri import publication_graph_iri, publication_id_for_document
from martes.graph.shapes import validate
from martes.graph.store import GraphStore
from martes.state.datadir import prepare_data_directory

PDF_SHA = hashlib.sha256(b"a self-authored seed").hexdigest()
# The one derivation of the document id, consumed — never re-derived.
DOCUMENT_ID = document_id_for_sha256(PDF_SHA)
PUBLICATION_ID = publication_id_for_document(DOCUMENT_ID)
GRAPH = publication_graph_iri(PUBLICATION_ID)
DOI = "10.1234/example"
DOI_PUBLICATION_ID = "pub_" + "b" * 32
DOI_GRAPH = publication_graph_iri(DOI_PUBLICATION_ID)
SENTENCE_HASH = hashlib.sha256(b"the conductivity was 3.2 S/cm").hexdigest()
MARKDOWN = hashlib.sha256(b"canonical body").hexdigest()
CLAIM_ID = "clm_" + "3" * 32
SPAN = "spn_" + "2" * 32
ONTOLOGY = "1.1"
STATEMENT = "synthetic-document-v1"


def _publication(publication_id: str, **over: object) -> Publication:
    values: dict[str, Any] = {
        "publication_id": publication_id,
        "doi": None,
        "document_origin": None,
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
    values.update(over)
    return Publication(**values)


def document_origin() -> DocumentOrigin:
    return DocumentOrigin(
        kind="synthetic",
        document_id=DOCUMENT_ID,
        statement="synthetic-document-v1",
        authored_by="operator",
    )


def document_publication() -> Publication:
    return _publication(PUBLICATION_ID, document_origin=document_origin())


def doi_publication() -> Publication:
    return _publication(DOI_PUBLICATION_ID, doi=DOI)


def claim(**over: object) -> Claim:
    values: dict[str, Any] = {
        "claim_id": CLAIM_ID,
        "publication_id": PUBLICATION_ID,
        "doi": None,
        "document_id": DOCUMENT_ID,
        "material_mention": "LiFePO4",
        "material_key": None,
        "material_entity_id": None,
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
        "prompt_version": "1.0.0",
        "model_tag": "glm-5.3-flash",
    }
    values.update(over)
    return Claim(**values)


def document_claims_expansion() -> Expansion:
    return expand_claims(
        document_publication(),
        claims=[claim()],
        markdown_sha256=MARKDOWN,
        ontology_version=ONTOLOGY,
    )


def document_graph_expansion() -> Expansion:
    return expand_graph(
        document_publication(),
        values=[],
        crops=[],
        entities=[],
        markdown_sha256=MARKDOWN,
        ontology_version=ONTOLOGY,
    )


def _node(expansion: Expansion, iri: str) -> dict[str, object]:
    graph = expansion.document["@graph"]
    assert isinstance(graph, list)
    for node in graph:
        assert isinstance(node, dict)
        if node.get("@id") == iri:
            return node
    raise AssertionError(f"no node {iri}")


@pytest.fixture
def store(tmp_path: Path) -> GraphStore:
    return GraphStore(prepare_data_directory(tmp_path / "data"))


# ---- the derivation (amendment 24, K1) ---------------------------------------------------------


def test_the_document_publication_id_consumes_the_one_document_id_derivation() -> None:
    # The document id is document_id_for_sha256's output, consumed as input here.
    assert DOCUMENT_ID == "doc_" + PDF_SHA[:32]
    expected = "pub_" + hashlib.sha256(DOCUMENT_ID.encode("utf-8")).hexdigest()[:32]
    assert PUBLICATION_ID == expected
    assert publication_id_for_document(DOCUMENT_ID) == PUBLICATION_ID


def test_a_document_id_that_is_not_the_derived_shape_is_refused() -> None:
    for bad in ("doc_" + "g" * 32, "doc_" + "0" * 31, "", "pub_" + "0" * 32):
        with pytest.raises(ValueError):
            publication_id_for_document(bad)


# ---- the node -----------------------------------------------------------------------------------


def test_a_document_publication_node_carries_the_origin_and_the_document_identifiers() -> None:
    node = _node(document_graph_expansion(), GRAPH)
    assert node["@type"] == "martes:Publication"
    assert node["martes:publicationOrigin"] == "document"
    assert node["martes:documentId"] == DOCUMENT_ID
    assert node["martes:documentStatement"] == STATEMENT
    # No fabricated DOI anywhere in a document node.
    assert "martes:publicationDoi" not in node


def test_a_doi_publication_node_carries_the_origin_and_keeps_its_doi() -> None:
    expansion = expand_graph(
        doi_publication(),
        values=[],
        crops=[],
        entities=[],
        markdown_sha256=MARKDOWN,
        ontology_version=ONTOLOGY,
    )
    node = _node(expansion, DOI_GRAPH)
    assert node["martes:publicationOrigin"] == "doi"
    assert node["martes:publicationDoi"] == DOI
    assert "martes:documentId" not in node
    assert "martes:documentStatement" not in node


# ---- the expansion-boundary refusal (SEC-O3) ----------------------------------------------------


def test_the_expansion_refuses_a_publication_with_neither_origin() -> None:
    # ``model_copy(update=...)`` bypasses the contract's exactly-one validator, planting the
    # state a caller could reach only by skipping it.
    broken = document_publication().model_copy(update={"document_origin": None})
    with pytest.raises(GraphError) as refusal:
        expand_graph(
            broken,
            values=[],
            crops=[],
            entities=[],
            markdown_sha256=MARKDOWN,
            ontology_version=ONTOLOGY,
        )
    assert refusal.value.reason_code == "graph_expansion_refused"


def test_the_expansion_refuses_a_publication_with_both_origins() -> None:
    broken = document_publication().model_copy(update={"doi": DOI})
    with pytest.raises(GraphError) as refusal:
        expand_claims(broken, claims=[], markdown_sha256=MARKDOWN, ontology_version=ONTOLOGY)
    assert refusal.value.reason_code == "graph_expansion_refused"


# ---- SHACL --------------------------------------------------------------------------------------


def test_a_document_graph_and_a_doi_graph_both_expand_to_conforming_graphs() -> None:
    document_report = validate(document_graph_expansion().quads)
    assert document_report.conforms, [r.result_path for r in document_report.results]
    doi_report = validate(
        expand_graph(
            doi_publication(),
            values=[],
            crops=[],
            entities=[],
            markdown_sha256=MARKDOWN,
            ontology_version=ONTOLOGY,
        ).quads
    )
    assert doi_report.conforms, [r.result_path for r in doi_report.results]


# ---- the store's own listing, both directions (F31, N-4) ----------------------------------------


def _pre_change_publication_quads(graph_iri: str, doi: str) -> list[Quad]:
    """A publication node as the pre-change build wrote it: a DOI, and no origin predicate."""
    graph = NamedNode(graph_iri)
    rdf_type = "http://www.w3.org/1999/02/22-rdf-syntax-ns#type"
    namespace = "https://martes.invalid/ontology/1#"
    return [
        Quad(graph, NamedNode(rdf_type), NamedNode(namespace + "Publication"), graph),
        Quad(graph, NamedNode(namespace + "publicationDoi"), Literal(doi), graph),
        Quad(graph, NamedNode(namespace + "markdownSha256"), Literal(MARKDOWN), graph),
        Quad(graph, NamedNode(namespace + "ontologyVersion"), Literal("1"), graph),
    ]


def test_the_listing_enumerates_a_pre_change_graph_and_a_document_graph(store: GraphStore) -> None:
    store.publish_quads(DOI_GRAPH, _pre_change_publication_quads(DOI_GRAPH, DOI))
    store.publish_quads(GRAPH, document_graph_expansion().quads)

    rows = {str(row[0].value): row for row in store.query_template("publication_graphs")}
    assert set(rows) == {DOI_GRAPH, GRAPH}

    # The pre-change DOI graph is still enumerated, by the one required triple alone.
    pre_change = rows[DOI_GRAPH]
    assert pre_change[2].value == DOI  # ?doi populated
    assert pre_change[3] is None  # ?documentId absent

    document = rows[GRAPH]
    assert document[1].value == "document"  # ?origin
    assert document[2] is None  # ?doi absent — no fabricated DOI
    assert document[3].value == DOCUMENT_ID  # ?documentId populated


# ---- the provenance templates, both directions --------------------------------------------------


def test_a_document_provenance_read_returns_rows_and_the_doi_template_returns_none(
    store: GraphStore,
) -> None:
    store.publish_quads(GRAPH, document_claims_expansion().quads)

    # The document's chain terminates at the document id and returns its claim.
    document_rows = store.query_template("provenance_chain_document", publication_id=PUBLICATION_ID)
    assert len(document_rows) == 1
    row = document_rows[0]
    assert row[0].value == GRAPH + "/claim/" + CLAIM_ID
    assert row["documentId"].value == DOCUMENT_ID
    assert row["markdownSha256"].value == MARKDOWN
    assert row["sentenceHash"].value == SENTENCE_HASH

    # provenance_chain.rq requires martes:publicationDoi, which a document publication does not
    # carry: its zero-row silence is asserted, not implied.
    assert store.query_template("provenance_chain", publication_id=PUBLICATION_ID) == []
