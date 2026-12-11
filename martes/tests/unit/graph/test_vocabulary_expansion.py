"""The generated-vocabulary layer of the expander (V8; design §2, T25/N2).

The spine expansion is unchanged (``test_expand.py``). This file proves the additive half:

* ``graph`` expands the **vocabulary** document's non-claim assertions and emits one typed term
  node per term, so ``?s a <term-IRI>`` and predicate/relation triples reach the graph for the
  ``value``, ``publication`` and ``crop`` subject kinds;
* ``graph_claims`` expands the **claim** document, so the ``claim`` subject kind is covered;
* every generated IRI is built under the publication graph and the only core-namespace triples on
  a term node are the two anchor class types (no generated term is a core term);
* a term asserted twice on one subject merges into one node rather than dropping a triple.
"""

from __future__ import annotations

import hashlib
from typing import Any

from pyoxigraph import Literal, NamedNode, Quad

from martes.contracts.claim_set import Claim, ClaimifyTrace, ClaimSource
from martes.contracts.crop import Crop
from martes.contracts.extraction import ExtractedValue, SourceSpan
from martes.contracts.paper_vocabulary import (
    Assertion,
    AssertionSubject,
    DocumentKind,
    Grounding,
    LiteralObject,
    PaperVocabulary,
    PaperVocabularyCounts,
    SpineAnchor,
    TermObject,
    VocabularyCoverage,
    VocabularyProvenance,
    VocabularyTerm,
    term_id_for,
)
from martes.contracts.publish import Publication
from martes.graph.expand import expand_claims, expand_graph
from martes.graph.generated_shapes import generated_shapes
from martes.graph.iri import claim_iri, crop_iri, publication_graph_iri, term_iri, value_iri
from martes.graph.ontology import NAMESPACE
from martes.graph.shapes import validate

PUBLICATION_ID = "pub_" + "a" * 32
DOI = "10.1234/example"
GRAPH = publication_graph_iri(PUBLICATION_ID)
SENTENCE_HASH = hashlib.sha256(b"the conductivity was 3.2 S/cm").hexdigest()
MARKDOWN = hashlib.sha256(b"canonical body").hexdigest()
MATERIAL = "mat_" + "1" * 32
VALUE_ID = "val_" + "0" * 32
CLAIM_ID = "clm_" + "3" * 32
CROP_ID = "crp_" + "4" * 32
SPAN = "spn_" + "2" * 32
PROMPT_VERSION = "1.0.0"
RDF_TYPE = "http://www.w3.org/1999/02/22-rdf-syntax-ns#type"

CLASS_ID = term_id_for("class", "conductivity", ["conductivity"])
CROP_CLASS_ID = term_id_for("class", "figure", ["figure"])
FIGURE_PRED_ID = term_id_for("predicate", "depicts", ["depicts"])
PRED_ID = term_id_for("predicate", "reported conductivity", ["reported conductivity"])
REL_ID = term_id_for("relation", "measured on", ["measured on"])
UNIT_ID = term_id_for("unit", "S/cm", ["S/cm"])
COND_ID = term_id_for("condition", "annealed at", ["annealed at"])
CLAIM_PRED_ID = term_id_for("predicate", "claims conductivity", ["claims conductivity"])
CLAIM_REL_ID = term_id_for("relation", "derived from", ["derived from"])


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


def _grounding() -> Grounding:
    return Grounding(sentence_hash=SENTENCE_HASH, span_id=SPAN, page=3, origin="text")


def _assertion_id(token: str) -> str:
    return "ast_" + hashlib.sha256(token.encode()).hexdigest()[:32]


def _term(kind: str, label: str, applies_to: str, **over: object) -> VocabularyTerm:
    values: dict[str, Any] = {
        "term_id": term_id_for(kind, label, [label]),
        "kind": kind,
        "applies_to": applies_to,
        "canonical_label": label,
        "canonical_surface_forms": [label],
        "definition": None,
        "grounding": _grounding(),
        "domain_class_term_id": None,
        "spine_anchor": None,
    }
    values.update(over)
    return VocabularyTerm(**values)


def _terms() -> list[VocabularyTerm]:
    return [
        _term("class", "conductivity", "value"),
        _term("class", "figure", "value"),
        _term("predicate", "reported conductivity", "value"),
        _term("relation", "measured on", "value"),
        _term("unit", "S/cm", "value"),
        _term(
            "condition",
            "annealed at",
            "value",
            spine_anchor=SpineAnchor(value_id=VALUE_ID, condition_index=0),
        ),
        _term("predicate", "claims conductivity", "claim"),
        _term("relation", "derived from", "claim"),
    ]


def _counts(
    terms: list[VocabularyTerm], assertions: list[Assertion]
) -> tuple[PaperVocabularyCounts, VocabularyCoverage]:
    counts = PaperVocabularyCounts(
        classes=sum(1 for term in terms if term.kind == "class"),
        predicates=sum(1 for term in terms if term.kind == "predicate"),
        relations=sum(1 for term in terms if term.kind == "relation"),
        units=sum(1 for term in terms if term.kind == "unit"),
        conditions=sum(1 for term in terms if term.kind == "condition"),
        refused=0,
    )
    coverage = VocabularyCoverage(
        value=sum(1 for term in terms if term.applies_to == "value"),
        claim=sum(1 for term in terms if term.applies_to == "claim"),
        both=sum(1 for term in terms if term.applies_to == "both"),
        assertions=len(assertions),
    )
    return counts, coverage


def _record(
    document_kind: DocumentKind,
    assertions: list[Assertion],
    terms: list[VocabularyTerm] | None = None,
) -> PaperVocabulary:
    terms = _terms() if terms is None else terms
    counts, coverage = _counts(terms, assertions)
    return PaperVocabulary(
        document_kind=document_kind,
        publication_id=PUBLICATION_ID,
        vocabulary_version="1.0.0",
        base_content_digest=None
        if document_kind == "vocabulary"
        else hashlib.sha256(b"base").hexdigest(),
        terms=terms,
        assertions=assertions,
        counts=counts,
        coverage=coverage,
        refused_by_reason={},
        provenance=VocabularyProvenance(
            prompt_id="martes.prompt.ontology",
            prompt_version="0.1.0",
            prompt_sha256="e" * 64,
            model_tag="glm-5.3-flash:cloud",
            model_digest="f" * 64,
        ),
        content_digest=hashlib.sha256(b"content").hexdigest(),
    )


def vocabulary_document() -> PaperVocabulary:
    """The vocabulary document: non-claim assertions for value, publication and crop subjects."""
    evidence = _grounding()
    assertions = [
        Assertion(
            assertion_id=_assertion_id("type-value"),
            triple="type",
            subject=AssertionSubject(kind="value", id=VALUE_ID),
            term_id=CLASS_ID,
            object=None,
            evidence=evidence,
        ),
        Assertion(
            assertion_id=_assertion_id("type-crop"),
            triple="type",
            subject=AssertionSubject(kind="crop", id=CROP_ID),
            term_id=CROP_CLASS_ID,
            object=None,
            evidence=evidence,
        ),
        Assertion(
            assertion_id=_assertion_id("predicate-value"),
            triple="predicate",
            subject=AssertionSubject(kind="value", id=VALUE_ID),
            term_id=PRED_ID,
            object=LiteralObject(type="literal", text="3.2", datatype="xsd:string"),
            evidence=evidence,
        ),
        Assertion(
            assertion_id=_assertion_id("relation-publication"),
            triple="relation",
            subject=AssertionSubject(kind="publication", id=PUBLICATION_ID),
            term_id=REL_ID,
            object=TermObject(type="term", term_id=CLASS_ID),
            evidence=evidence,
        ),
        # The unit and condition terms are grounded so the real-pipeline coverage rule holds.
        Assertion(
            assertion_id=_assertion_id("predicate-unit"),
            triple="predicate",
            subject=AssertionSubject(kind="publication", id=PUBLICATION_ID),
            term_id=UNIT_ID,
            object=LiteralObject(type="literal", text="S/cm", datatype="xsd:string"),
            evidence=evidence,
        ),
        Assertion(
            assertion_id=_assertion_id("predicate-condition"),
            triple="predicate",
            subject=AssertionSubject(kind="publication", id=PUBLICATION_ID),
            term_id=COND_ID,
            object=LiteralObject(type="literal", text="annealed at", datatype="xsd:string"),
            evidence=evidence,
        ),
    ]
    return _record("vocabulary", assertions)


def claim_document() -> PaperVocabulary:
    """The claim document: claim-subject predicate and relation assertions."""
    evidence = _grounding()
    assertions = [
        Assertion(
            assertion_id=_assertion_id("predicate-claim"),
            triple="predicate",
            subject=AssertionSubject(kind="claim", id=CLAIM_ID),
            term_id=CLAIM_PRED_ID,
            object=LiteralObject(type="literal", text="3.2 S/cm", datatype="xsd:string"),
            evidence=evidence,
        ),
        Assertion(
            assertion_id=_assertion_id("relation-claim"),
            triple="relation",
            subject=AssertionSubject(kind="claim", id=CLAIM_ID),
            term_id=CLAIM_REL_ID,
            object=TermObject(type="term", term_id=CLASS_ID),
            evidence=evidence,
        ),
    ]
    return _record("claim_assertions", assertions)


def _end_to_end_vocabulary() -> PaperVocabulary:
    """The vocabulary document plus a crop-class predicate for the end-to-end shape seam.

    ``generated_shapes`` refuses a class whose instance carries nothing but the spine, so the
    ``figure`` crop class is **given a generated predicate** (``depicts``) rather than dropped:
    the crop subject kind stays covered end to end (T25; V9's fixture constraint, recorded).
    """
    assertion = Assertion(
        assertion_id=_assertion_id("predicate-crop"),
        triple="predicate",
        subject=AssertionSubject(kind="crop", id=CROP_ID),
        term_id=FIGURE_PRED_ID,
        object=LiteralObject(type="literal", text="figure 1", datatype="xsd:string"),
        evidence=_grounding(),
    )
    return _record(
        "vocabulary",
        [*vocabulary_document().assertions, assertion],
        terms=[*_terms(), _term("predicate", "depicts", "value")],
    )


def _text(term: object) -> str:
    if isinstance(term, NamedNode | Literal):
        return term.value
    raise AssertionError("the expander emits no blank nodes for generated terms")


def _triples(quads: list[Quad] | tuple[Quad, ...]) -> set[tuple[str, str, str]]:
    return {(_text(quad.subject), _text(quad.predicate), _text(quad.object)) for quad in quads}


def _graph_quads() -> tuple[Quad, ...]:
    return expand_graph(
        publication(),
        values=[value()],
        crops=[crop()],
        entities=[],
        markdown_sha256=MARKDOWN,
        ontology_version="1.2",
        vocabulary=vocabulary_document(),
    ).quads


def _claims_quads() -> tuple[Quad, ...]:
    return expand_claims(
        publication(),
        claims=[claim()],
        markdown_sha256=MARKDOWN,
        ontology_version="1.2",
        claim_assertions=claim_document(),
    ).quads


def test_the_graph_expander_emits_one_generated_triple_per_subject_kind() -> None:
    triples = _triples(_graph_quads())
    # value: a type assertion; publication: a relation assertion; crop: a type assertion. The
    # claim kind is covered by ``graph_claims`` and asserted in its own test below.
    assert (value_iri(GRAPH, VALUE_ID), RDF_TYPE, term_iri(GRAPH, CLASS_ID)) in triples
    assert (crop_iri(GRAPH, CROP_ID), RDF_TYPE, term_iri(GRAPH, CROP_CLASS_ID)) in triples
    assert (GRAPH, term_iri(GRAPH, REL_ID), term_iri(GRAPH, CLASS_ID)) in triples


def test_the_graph_expander_emits_predicate_and_relation_triples() -> None:
    triples = _triples(_graph_quads())
    assert (value_iri(GRAPH, VALUE_ID), term_iri(GRAPH, PRED_ID), "3.2") in triples
    assert (GRAPH, term_iri(GRAPH, REL_ID), term_iri(GRAPH, CLASS_ID)) in triples


def test_every_term_is_a_typed_term_node_and_conditions_carry_both_anchors() -> None:
    triples = _triples(_graph_quads())
    for term in vocabulary_document().terms:
        assert (term_iri(GRAPH, term.term_id), RDF_TYPE, NAMESPACE + "VocabularyTerm") in triples
    assert (
        term_iri(GRAPH, COND_ID),
        RDF_TYPE,
        NAMESPACE + "Condition",
    ) in triples
    assert (
        term_iri(GRAPH, CLASS_ID),
        RDF_TYPE,
        NAMESPACE + "Condition",
    ) not in triples


def test_generated_iris_are_under_the_publication_and_never_the_core_namespace() -> None:
    declared = {term_iri(GRAPH, term.term_id) for term in vocabulary_document().terms}
    quads = _graph_quads()
    generated_predicates = {
        _text(quad.predicate)
        for quad in quads
        if _text(quad.predicate).startswith(GRAPH + "/term/")
    }
    assert generated_predicates  # at least one predicate/relation triple is generated
    assert generated_predicates <= declared
    # A generated term node carries only the two core anchor types and no core predicate.
    for quad in quads:
        if not _text(quad.subject).startswith(GRAPH + "/term/"):
            continue
        if _text(quad.predicate) == RDF_TYPE:
            assert _text(quad.object) in {
                NAMESPACE + "VocabularyTerm",
                NAMESPACE + "Condition",
            }
        else:
            assert not _text(quad.predicate).startswith(NAMESPACE), _text(quad.predicate)


def test_the_claims_expander_emits_the_claim_subject_kind() -> None:
    triples = _triples(_claims_quads())
    subject = claim_iri(GRAPH, CLAIM_ID)
    assert (subject, term_iri(GRAPH, CLAIM_PRED_ID), "3.2 S/cm") in triples
    assert (subject, term_iri(GRAPH, CLAIM_REL_ID), term_iri(GRAPH, CLASS_ID)) in triples


def test_the_claims_expander_does_not_expand_the_vocabulary_documents_assertions() -> None:
    triples = _triples(_claims_quads())
    # A claim-subject node must not receive a value/crop/publication assertion.
    assert (value_iri(GRAPH, VALUE_ID), RDF_TYPE, term_iri(GRAPH, CLASS_ID)) not in triples
    assert (claim_iri(GRAPH, CLAIM_ID), term_iri(GRAPH, PRED_ID), "3.2") not in triples


def test_a_claim_that_is_not_published_is_not_expanded() -> None:
    withheld = claim(withheld_reason="source_disputed")
    quads = expand_claims(
        publication(),
        claims=[withheld],
        markdown_sha256=MARKDOWN,
        ontology_version="1.2",
        claim_assertions=claim_document(),
    ).quads
    assert claim_iri(GRAPH, CLAIM_ID) not in {
        _text(quad.subject) for quad in quads if quad.predicate == NamedNode(RDF_TYPE)
    }


def test_two_values_of_one_generated_predicate_merge_into_one_node() -> None:
    evidence = _grounding()
    record = _record(
        "vocabulary",
        [
            # The base record's assertions keep the class terms typed (the contract's rule).
            *vocabulary_document().assertions,
            Assertion(
                assertion_id=_assertion_id("predicate-b"),
                triple="predicate",
                subject=AssertionSubject(kind="value", id=VALUE_ID),
                term_id=PRED_ID,
                object=LiteralObject(type="literal", text="3.4", datatype="xsd:string"),
                evidence=evidence,
            ),
        ],
    )
    quads = expand_graph(
        publication(),
        values=[value()],
        crops=[],
        entities=[],
        markdown_sha256=MARKDOWN,
        ontology_version="1.2",
        vocabulary=record,
    ).quads
    objects = {
        _text(quad.object)
        for quad in quads
        if quad.predicate == NamedNode(term_iri(GRAPH, PRED_ID))
    }
    assert objects == {"3.2", "3.4"}


def test_the_expansion_is_deterministic() -> None:
    first = expand_graph(
        publication(),
        values=[value()],
        crops=[crop()],
        entities=[],
        markdown_sha256=MARKDOWN,
        ontology_version="1.2",
        vocabulary=vocabulary_document(),
    )
    second = expand_graph(
        publication(),
        values=[value()],
        crops=[crop()],
        entities=[],
        markdown_sha256=MARKDOWN,
        ontology_version="1.2",
        vocabulary=vocabulary_document(),
    )
    assert first.document_sha256 == second.document_sha256


def test_the_generated_shapes_validate_the_real_expansion_end_to_end() -> None:
    """The V9 seam on a real expansion: the generated shapes over ``expand_graph``'s quads conform.

    The crop class carries a generated predicate so its shape is not vacuous; the value class is
    constrained by the predicate its instance carries.
    """
    vocabulary = _end_to_end_vocabulary()
    quads = expand_graph(
        publication(),
        values=[value()],
        crops=[crop()],
        entities=[],
        markdown_sha256=MARKDOWN,
        ontology_version="1.2",
        vocabulary=vocabulary,
    ).quads

    shapes = generated_shapes(vocabulary, quads)

    assert shapes.shape_count == 2  # one value class, one crop class
    report = validate(quads, extra_shapes=shapes.quads)
    assert report.conforms is True, report.results
    # Both subject kinds are shaped end to end.
    shaped = {
        _text(quad.object) for quad in shapes.quads if quad.predicate.value.endswith("#targetClass")
    }
    assert shaped == {term_iri(GRAPH, CLASS_ID), term_iri(GRAPH, CROP_CLASS_ID)}


def test_removing_the_graph_expanders_vocabulary_binding_drops_every_generated_triple() -> None:
    """T25 red-on-remove, ``graph`` expander: no vocabulary document, no generated triple."""
    assert (value_iri(GRAPH, VALUE_ID), RDF_TYPE, term_iri(GRAPH, CLASS_ID)) in _triples(
        _graph_quads()
    )

    without = expand_graph(
        publication(),
        values=[value()],
        crops=[crop()],
        entities=[],
        markdown_sha256=MARKDOWN,
        ontology_version="1.2",
        vocabulary=None,
    ).quads

    assert not any(_text(quad.predicate).startswith(GRAPH + "/term/") for quad in without)
    assert (value_iri(GRAPH, VALUE_ID), RDF_TYPE, term_iri(GRAPH, CLASS_ID)) not in _triples(
        without
    )


def test_removing_the_claims_expanders_claim_document_drops_the_claim_kind() -> None:
    """T25 red-on-remove, ``graph_claims`` expander: no claim document, no claim assertion."""
    subject = claim_iri(GRAPH, CLAIM_ID)
    assert (subject, term_iri(GRAPH, CLAIM_PRED_ID), "3.2 S/cm") in _triples(_claims_quads())

    without = expand_claims(
        publication(),
        claims=[claim()],
        markdown_sha256=MARKDOWN,
        ontology_version="1.2",
        claim_assertions=None,
    ).quads

    assert (subject, term_iri(GRAPH, CLAIM_PRED_ID), "3.2 S/cm") not in _triples(without)
    assert not any(
        _text(quad.subject) == subject and _text(quad.predicate).startswith(GRAPH + "/term/")
        for quad in without
    )
