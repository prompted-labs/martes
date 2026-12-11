"""The expansion: typed records to one inline-context document to quads (D5, plan D-P1).

What this file proves, in the direction D5 measures it:

* the document carries an **inline** context (a dict, never a context URL), so no dereference
  exists;
* the asserted-fact predicate is the expander's: a disputed or duplicate value adds no node, and
  a contradicted, unverifiable or withheld claim does not either;
* every declared ontology term is emitted and no undeclared term is, so the inventory has no
  placeholder;
* the same records in a different order give the same digest, so a re-run cannot re-key the
  document.
"""

from __future__ import annotations

import hashlib
from typing import Any

import pytest
from pyoxigraph import BlankNode, Literal, NamedNode, Triple
from test_vocabulary_expansion import vocabulary_document

from martes.contracts.claim_set import Claim, ClaimifyTrace, ClaimSource
from martes.contracts.crop import Crop
from martes.contracts.entity_identity import EntityIdentity
from martes.contracts.extraction import ExtractedValue, SourceSpan
from martes.contracts.inbox_job import DocumentOrigin
from martes.contracts.publish import Publication
from martes.graph.expand import Expansion, expand_claims, expand_graph
from martes.graph.iri import publication_graph_iri
from martes.graph.ontology import (
    CLASSES,
    DATATYPE_PROPERTIES,
    NAMESPACE,
    OBJECT_PROPERTIES,
)
from martes.graph.shapes import validate

PUBLICATION_ID = "pub_" + "a" * 32
DOI = "10.1234/example"
DOCUMENT_ID = "doc_" + "d" * 32
GRAPH = publication_graph_iri(PUBLICATION_ID)
SENTENCE_HASH = hashlib.sha256(b"the conductivity was 3.2 S/cm").hexdigest()
MARKDOWN = hashlib.sha256(b"canonical body").hexdigest()
MATERIAL = "mat_" + "1" * 32
VALUE_ID = "val_" + "0" * 32
CLAIM_ID = "clm_" + "3" * 32
CROP_ID = "crp_" + "4" * 32
CHILD_ID = "crp_" + "5" * 32
SPAN = "spn_" + "2" * 32
PROMPT_VERSION = "1.0.0"


def _text(term: NamedNode | BlankNode | Literal | Triple) -> str:
    """The lexical form of a term this expander built; it never emits an RDF-star triple."""
    if isinstance(term, NamedNode | BlankNode | Literal):
        return term.value
    raise AssertionError("the expander emits no RDF-star triples")


def _datatype(term: NamedNode | BlankNode | Literal | Triple) -> str:
    if isinstance(term, Literal) and term.datatype is not None:
        return term.datatype.value
    raise AssertionError("the term is not a typed literal")


def publication(**over: object) -> Publication:
    values: dict[str, Any] = {
        "publication_id": PUBLICATION_ID,
        "doi": DOI,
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


def panel_child() -> Crop:
    return crop(
        crop_id=CHILD_ID,
        kind="panel_child",
        parent_crop_id=CROP_ID,
        graph_node_id=GRAPH + "/crop/" + CHILD_ID,
    )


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


def graph_expansion() -> Expansion:
    return expand_graph(
        publication(),
        values=[value()],
        crops=[crop(), panel_child()],
        entities=[entity()],
        markdown_sha256=MARKDOWN,
        ontology_version="1",
        vocabulary=vocabulary_document(),
    )


def claims_expansion() -> Expansion:
    return expand_claims(
        publication(),
        claims=[claim()],
        markdown_sha256=MARKDOWN,
        ontology_version="1",
        vocabulary=vocabulary_document(),
    )


def document_publication() -> Publication:
    """A document-origin row: no DOI, a ``DocumentOrigin`` carrying the code-owned document id."""
    return publication(
        doi=None,
        document_origin=DocumentOrigin(
            kind="synthetic",
            document_id=DOCUMENT_ID,
            statement="synthetic-document-v1",
            authored_by="operator",
        ),
    )


def document_expansion() -> Expansion:
    return expand_graph(
        document_publication(),
        values=[],
        crops=[],
        entities=[],
        markdown_sha256=MARKDOWN,
        ontology_version="1.1",
    )


def test_the_document_carries_an_inline_context_and_its_own_graph_id() -> None:
    document = graph_expansion().document
    assert document["@id"] == GRAPH
    assert isinstance(document["@context"], dict)
    assert document["@context"]["martes"] == NAMESPACE
    assert "@graph" in document
    # No context is a URL (the only shape that would trigger a dereference in a JSON-LD reader).
    assert not isinstance(document["@context"], str)


def test_a_value_node_carries_its_provenance_fields() -> None:
    quads = graph_expansion().quads
    iris = {_text(quad.subject) for quad in quads}
    assert GRAPH + "/value/" + VALUE_ID in iris
    by_predicate = {
        _text(quad.predicate).split("#")[-1]: quad.object
        for quad in quads
        if _text(quad.subject) == GRAPH + "/value/" + VALUE_ID
    }
    assert _text(by_predicate["valueId"]) == VALUE_ID
    # A literal's ``value`` is its lexical form (pyoxigraph keeps the datatype beside it).
    assert _text(by_predicate["page"]) == "3"
    assert _datatype(by_predicate["page"]).endswith("#integer")
    assert _text(by_predicate["section"]) == "results"
    assert _text(by_predicate["origin"]) == "text"
    assert _text(by_predicate["spanId"]) == SPAN
    assert _text(by_predicate["sentenceHash"]) == SENTENCE_HASH
    assert _text(by_predicate["confidence"]) == "high"
    assert _text(by_predicate["material"]) == GRAPH + "/material/" + MATERIAL
    assert _text(by_predicate["sourceSentence"]) == GRAPH + "/sentence/" + SENTENCE_HASH


def test_a_disputed_or_duplicate_value_adds_no_node() -> None:
    disputed = value(disposition="disputed", conflict_group_id="cfg_" + "6" * 32)
    duplicate = value(value_id="val_" + "7" * 32, disposition="duplicate")
    expansion = expand_graph(
        publication(),
        values=[disputed, duplicate],
        crops=[],
        entities=[],
        markdown_sha256=MARKDOWN,
        ontology_version="1",
    )
    iris = {_text(quad.subject) for quad in expansion.quads}
    assert not any("/value/" in iri for iri in iris)
    assert not any("ExtractionValue" in _text(quad.object) for quad in expansion.quads)


def test_a_withheld_contradicted_or_unverifiable_claim_adds_no_node() -> None:
    contradicted = claim(claim_id="clm_" + "8" * 32, verification="contradicted")
    unverifiable = claim(claim_id="clm_" + "9" * 32, verification="unverifiable")
    expansion = expand_claims(
        publication(),
        claims=[contradicted, unverifiable],
        markdown_sha256=MARKDOWN,
        ontology_version="1",
    )
    assert not any("/claim/" in _text(quad.subject) for quad in expansion.quads)


def test_a_claim_that_names_another_graph_node_is_refused() -> None:
    with pytest.raises(ValueError):
        expand_claims(
            publication(),
            claims=[claim(graph_node_id=GRAPH + "/claim/clm_" + "0" * 32)],
            markdown_sha256=MARKDOWN,
            ontology_version="1",
        )


def test_a_crop_that_names_another_graph_node_is_refused() -> None:
    with pytest.raises(ValueError):
        expand_graph(
            publication(),
            values=[],
            crops=[crop(graph_node_id=GRAPH + "/crop/crp_" + "0" * 32)],
            entities=[],
            markdown_sha256=MARKDOWN,
            ontology_version="1",
        )


def test_the_same_records_in_another_order_give_the_same_digest() -> None:
    first = expand_graph(
        publication(),
        values=[value(), value(value_id="val_" + "b" * 32)],
        crops=[crop(), panel_child()],
        entities=[entity()],
        markdown_sha256=MARKDOWN,
        ontology_version="1",
    )
    second = expand_graph(
        publication(),
        values=[value(value_id="val_" + "b" * 32), value()],
        crops=[panel_child(), crop()],
        entities=[entity()],
        markdown_sha256=MARKDOWN,
        ontology_version="1",
    )
    assert first.document_sha256 == second.document_sha256
    assert len(first.document_sha256) == 64


def test_every_declared_term_is_emitted_and_no_undeclared_term_is() -> None:
    # A document-origin expansion is included so the document-only terms (documentId,
    # documentStatement) are emitted too: no declared term is left empty for an origin.
    quads = [
        *graph_expansion().quads,
        *claims_expansion().quads,
        *document_expansion().quads,
    ]
    used_datatype = {
        _text(quad.predicate)[len(NAMESPACE) :]
        for quad in quads
        if _text(quad.predicate).startswith(NAMESPACE)
    }
    object_names = set(OBJECT_PROPERTIES)
    assert object_names <= used_datatype
    assert set(DATATYPE_PROPERTIES) == used_datatype - object_names
    used_classes = {
        _text(quad.object)[len(NAMESPACE) :]
        for quad in quads
        if _text(quad.predicate).endswith("/22-rdf-syntax-ns#type")
        and _text(quad.object).startswith(NAMESPACE)
    }
    # V8 emits the two open-vocabulary anchors: a generated term node is a ``VocabularyTerm``,
    # and a ``condition`` term also carries ``Condition``.
    assert used_classes == set(CLASSES)


def test_the_expansion_passes_its_own_shacl_gate() -> None:
    graph_report = validate(graph_expansion().quads)
    assert graph_report.conforms, [r.result_path for r in graph_report.results]
    claims_report = validate(claims_expansion().quads)
    assert claims_report.conforms, [r.result_path for r in claims_report.results]


def test_a_claim_statement_can_carry_injection_characters_as_one_literal() -> None:
    hostile = 'a " b } c ; d # e'
    expansion = expand_claims(
        publication(),
        claims=[claim(statement=hostile)],
        markdown_sha256=MARKDOWN,
        ontology_version="1",
    )
    texts = [
        quad.object
        for quad in expansion.quads
        if quad.predicate == NamedNode(NAMESPACE + "claimText")
    ]
    assert [_text(text) for text in texts] == [hostile]
