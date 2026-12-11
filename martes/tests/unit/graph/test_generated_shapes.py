"""Generated SHACL shapes, the meta-shape scan and the ``extra_shapes`` gate (V9; design §6.2).

Every assertion here is synthetic: the shape builder is a pure function of a vocabulary record
and a quad set, so the tests construct both instead of running a paper. The end-to-end seam
(shapes on a real expansion) is proven in V12/V13, as the plan states.

The file proves the falsifiable half of the design:

* one shape per class term, deterministic bytes and digest for the same inputs (T9/T14);
* usage counts become constraints — ``minCount 1`` for a predicate every instance carries,
  ``maxCount 1`` for a single-valued one, ``nodeKind`` by term kind;
* a class with no instance and a vacuous (spine-only) shape each refuse the paper (T10/T11/T26);
* the static meta-shape scan runs **before** pyshacl and refuses ``sh:target`` and
  ``sh:deactivated true`` with pyshacl never reached (T35); a target outside the paper's term
  prefix is refused too (T23);
* the shape set is persisted as a ``shacl`` CAS object;
* the generated constraint is load-bearing: a graph missing a predicate the shape requires is
  non-conforming **only** when the generated shapes are passed (red-on-remove).
"""

from __future__ import annotations

import hashlib
from collections.abc import Sequence
from typing import Any

import pytest
from pyoxigraph import Literal, NamedNode, Quad

from martes.contracts.paper_vocabulary import (
    Assertion,
    AssertionSubject,
    Grounding,
    PaperVocabulary,
    PaperVocabularyCounts,
    VocabularyCoverage,
    VocabularyProvenance,
    VocabularyTerm,
    term_id_for,
)
from martes.graph.errors import GraphStageRefused
from martes.graph.expand import Expansion
from martes.graph.generated_shapes import GeneratedShapes, generated_shapes
from martes.graph.iri import publication_graph_iri, term_iri
from martes.graph.ontology import NAMESPACE
from martes.graph.shapes import META_SHAPE, validate
from martes.graph.stage import _write_expansion

PUBLICATION_ID = "pub_" + "a" * 32
FOREIGN_PUBLICATION_ID = "pub_" + "b" * 32
GRAPH = publication_graph_iri(PUBLICATION_ID)
FOREIGN_GRAPH = publication_graph_iri(FOREIGN_PUBLICATION_ID)
SENTENCE_HASH = "4" * 64
SPAN = "spn_" + "2" * 32
VALUE_1 = GRAPH + "/value/val_" + "0" * 32
VALUE_2 = GRAPH + "/value/val_" + "1" * 32
VALUE_3 = GRAPH + "/value/val_" + "2" * 32
RDF_TYPE = "http://www.w3.org/1999/02/22-rdf-syntax-ns#type"
SH = "http://www.w3.org/ns/shacl#"
XSD_BOOLEAN = "http://www.w3.org/2001/XMLSchema#boolean"
SPINE = ("sourceSentence", "sentenceHash", "spanId", "page", "origin")

CLASS_A = term_id_for("class", "conductivity", ["conductivity"])
CLASS_B = term_id_for("class", "electrolyte", ["electrolyte"])
PRED = term_id_for("predicate", "reported conductivity", ["reported conductivity"])
PRED_ONE = term_id_for("predicate", "reported once", ["reported once"])
REL = term_id_for("relation", "measured on", ["measured on"])


def _grounding() -> Grounding:
    return Grounding(sentence_hash=SENTENCE_HASH, span_id=SPAN, page=3, origin="text")


def _term(kind: str, label: str, applies_to: str = "value", **over: object) -> VocabularyTerm:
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


def _type_assertion(token: str, subject_id: str, term_id: str) -> Assertion:
    return Assertion(
        assertion_id="ast_" + hashlib.sha256(token.encode()).hexdigest()[:32],
        triple="type",
        subject=AssertionSubject(kind="value", id=subject_id),
        term_id=term_id,
        object=None,
        evidence=_grounding(),
    )


def _record(terms: list[VocabularyTerm], assertions: list[Assertion]) -> PaperVocabulary:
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
    return PaperVocabulary(
        document_kind="vocabulary",
        publication_id=PUBLICATION_ID,
        vocabulary_version="1.0.0",
        base_content_digest=None,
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


def _vocabulary(*, extra_classes: bool = False) -> PaperVocabulary:
    terms = [
        _term("class", "conductivity"),
        _term("predicate", "reported conductivity"),
        _term("predicate", "reported once"),
        _term("relation", "measured on"),
    ]
    assertions = [_type_assertion("type-a", "val_" + "0" * 32, CLASS_A)]
    if extra_classes:
        terms.append(_term("class", "electrolyte"))
        # The record types the class; the quads below do not carry the node, so it has no
        # instance at shape-build time.
        assertions.append(_type_assertion("type-b", "val_" + "9" * 32, CLASS_B))
    return _record(terms, assertions)


def _term_quad(subject: str, predicate: str, obj: object) -> Quad:
    return Quad(NamedNode(subject), NamedNode(predicate), _object(obj), NamedNode(GRAPH))


def _object(value: object) -> NamedNode | Literal:
    if isinstance(value, tuple):
        return NamedNode(value[1])
    if isinstance(value, int):
        return Literal(str(value), datatype=NamedNode("http://www.w3.org/2001/XMLSchema#integer"))
    return Literal(str(value))


def _spine_quads(subject: str) -> list[Quad]:
    return [
        _term_quad(
            subject, NAMESPACE + "sourceSentence", ("iri", GRAPH + "/sentence/" + SENTENCE_HASH)
        ),
        _term_quad(subject, NAMESPACE + "sentenceHash", SENTENCE_HASH),
        _term_quad(subject, NAMESPACE + "spanId", SPAN),
        _term_quad(subject, NAMESPACE + "page", 3),
        _term_quad(subject, NAMESPACE + "origin", "text"),
    ]


def _class_a_quads() -> list[Quad]:
    """Two class-A instances, both carrying the predicate/relation; one carries PRED_ONE."""
    quads = [
        _term_quad(VALUE_1, RDF_TYPE, ("iri", term_iri(GRAPH, CLASS_A))),
        _term_quad(VALUE_2, RDF_TYPE, ("iri", term_iri(GRAPH, CLASS_A))),
        _term_quad(VALUE_1, term_iri(GRAPH, PRED), "3.2"),
        _term_quad(VALUE_2, term_iri(GRAPH, PRED), "3.4"),
        _term_quad(VALUE_1, term_iri(GRAPH, REL), ("iri", VALUE_2)),
        _term_quad(VALUE_2, term_iri(GRAPH, REL), ("iri", VALUE_1)),
        _term_quad(VALUE_1, term_iri(GRAPH, PRED_ONE), "once"),
    ]
    quads.extend(_spine_quads(VALUE_1))
    quads.extend(_spine_quads(VALUE_2))
    return quads


def _triples(shapes: GeneratedShapes) -> set[tuple[str, str, str]]:
    return {
        (
            getattr(quad.subject, "value", ""),
            quad.predicate.value,
            str(getattr(quad.object, "value", "")),
        )
        for quad in shapes.quads
    }


def _shape_iri() -> str:
    return f"{GRAPH}/shape/{CLASS_A}"


def test_one_deterministic_shape_per_class_from_the_usage_counts() -> None:
    vocabulary = _vocabulary()
    quads = _class_a_quads()

    shapes = generated_shapes(vocabulary, quads)
    again = generated_shapes(vocabulary, quads)

    assert shapes.shape_count == 1
    assert shapes.document_bytes == again.document_bytes
    assert shapes.digest == again.digest

    triples = _triples(shapes)
    assert (_shape_iri(), RDF_TYPE, SH + "NodeShape") in triples
    assert (
        _shape_iri(),
        SH + "targetClass",
        term_iri(GRAPH, CLASS_A),
    ) in triples

    # A predicate every instance carries: minCount 1; single-valued: maxCount 1; literal-valued.
    pred_property = _property_shape_for(triples, term_iri(GRAPH, PRED))
    assert (pred_property, SH + "minCount", "1") in triples
    assert (pred_property, SH + "maxCount", "1") in triples
    assert (pred_property, SH + "nodeKind", SH + "Literal") in triples
    # A relation every instance carries: minCount 1, IRI nodeKind.
    rel_property = _property_shape_for(triples, term_iri(GRAPH, REL))
    assert (rel_property, SH + "minCount", "1") in triples
    assert (rel_property, SH + "nodeKind", SH + "IRI") in triples
    # A predicate only one of two instances carries: no minCount, still single-valued.
    one_property = _property_shape_for(triples, term_iri(GRAPH, PRED_ONE))
    assert (one_property, SH + "minCount", "1") not in triples
    assert (one_property, SH + "maxCount", "1") in triples


def _property_shape_for(triples: set[tuple[str, str, str]], path: str) -> str:
    for subject, predicate, value in triples:
        if predicate == SH + "path" and value == path:
            return subject
    raise AssertionError(f"no property shape for {path}")


def test_core_generated_and_meta_validation_runs() -> None:
    shapes = generated_shapes(_vocabulary(), _class_a_quads())

    report = validate(_class_a_quads(), extra_shapes=shapes.quads)

    assert report.conforms is True
    assert report.results == []


def test_a_class_with_no_instance_refuses_the_paper() -> None:
    vocabulary = _vocabulary(extra_classes=True)

    with pytest.raises(GraphStageRefused) as raised:
        generated_shapes(vocabulary, _class_a_quads())

    assert raised.value.reason_code == "generated_shape_refused"


def test_a_vacuous_spine_only_shape_refuses_the_paper() -> None:
    vocabulary = _vocabulary()
    quads = [
        _term_quad(VALUE_1, RDF_TYPE, ("iri", term_iri(GRAPH, CLASS_A))),
        *_spine_quads(VALUE_1),
    ]

    with pytest.raises(GraphStageRefused) as raised:
        generated_shapes(vocabulary, quads)

    assert raised.value.reason_code == "generated_shape_refused"


def _synthetic_shape(*extra: Quad) -> list[Quad]:
    """A well-formed generated shape (one non-spine constraint) plus the planted defect(s).

    Its property constraint is non-spine, so the shape is not vacuous and the planted defect is
    the only issue the scan reports.
    """
    property_shape = _shape_iri() + "/p0"
    base = [
        Quad(
            NamedNode(_shape_iri()),
            NamedNode(RDF_TYPE),
            NamedNode(SH + "NodeShape"),
            NamedNode(GRAPH),
        ),
        Quad(
            NamedNode(_shape_iri()),
            NamedNode(SH + "targetClass"),
            NamedNode(term_iri(GRAPH, CLASS_A)),
            NamedNode(GRAPH),
        ),
        Quad(
            NamedNode(_shape_iri()),
            NamedNode(SH + "property"),
            NamedNode(property_shape),
            NamedNode(GRAPH),
        ),
        Quad(
            NamedNode(property_shape),
            NamedNode(SH + "path"),
            NamedNode(term_iri(GRAPH, PRED)),
            NamedNode(GRAPH),
        ),
        Quad(
            NamedNode(property_shape),
            NamedNode(SH + "nodeKind"),
            NamedNode(SH + "Literal"),
            NamedNode(GRAPH),
        ),
    ]
    return base + list(extra)


def _sparql_target() -> Quad:
    return Quad(
        NamedNode(_shape_iri()),
        NamedNode(SH + "target"),
        NamedNode("http://example.invalid/sparql"),
        NamedNode(GRAPH),
    )


def test_the_meta_scan_refuses_a_sparql_target_before_pyshacl(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """T35: the scan refuses ``sh:target`` and pyshacl is never reached (red-on-remove)."""
    import pyshacl

    def _reached(*_args: object, **_kwargs: object) -> object:
        raise AssertionError("pyshacl.validate was reached before the meta-shape scan")

    monkeypatch.setattr(pyshacl, "validate", _reached)

    report = validate(_class_a_quads(), extra_shapes=_synthetic_shape(_sparql_target()))

    assert report.conforms is False
    assert [(row.focus_node, row.result_path, row.source_shape) for row in report.results] == [
        (_shape_iri(), SH + "target", META_SHAPE)
    ]


def test_the_meta_scan_refuses_a_deactivated_shape() -> None:
    deactivated = Quad(
        NamedNode(_shape_iri()),
        NamedNode(SH + "deactivated"),
        Literal("true", datatype=NamedNode(XSD_BOOLEAN)),
        NamedNode(GRAPH),
    )

    report = validate(_class_a_quads(), extra_shapes=_synthetic_shape(deactivated))

    assert report.conforms is False
    assert [row.result_path for row in report.results] == [SH + "deactivated"]
    assert report.results[0].source_shape == META_SHAPE


@pytest.mark.parametrize(
    "deactivated_literal",
    [
        Literal("true", datatype=NamedNode(XSD_BOOLEAN)),
        Literal("TRUE", datatype=NamedNode(XSD_BOOLEAN)),
        Literal("1", datatype=NamedNode(XSD_BOOLEAN)),
        Literal(1),  # xsd:integer 1, which pyshacl also honours as true
    ],
)
def test_the_meta_scan_refuses_every_truthy_deactivated_spelling(
    deactivated_literal: Literal,
) -> None:
    """F2 red-on-remove: fail closed unless ``sh:deactivated`` is explicitly false.

    The old lexical ``true``/``TRUE`` check let ``"1"^^xsd:boolean`` and integer ``1`` through
    although pyshacl honours both as true. Remove the fail-closed branch and the ``"1"``/``1``
    rows report ``conforms=False`` only from pyshacl, not from the meta-shape scan.
    """
    deactivated = Quad(
        NamedNode(_shape_iri()),
        NamedNode(SH + "deactivated"),
        deactivated_literal,
        NamedNode(GRAPH),
    )

    report = validate(_class_a_quads(), extra_shapes=_synthetic_shape(deactivated))

    assert report.conforms is False
    assert SH + "deactivated" in [row.result_path for row in report.results]
    assert all(row.source_shape == META_SHAPE for row in report.results)


@pytest.mark.parametrize(
    "deactivated_literal",
    [
        Literal("false", datatype=NamedNode(XSD_BOOLEAN)),
        Literal("0", datatype=NamedNode(XSD_BOOLEAN)),
        Literal(0),  # xsd:integer 0
    ],
)
def test_the_meta_scan_accepts_an_explicitly_false_deactivated_shape(
    deactivated_literal: Literal,
) -> None:
    deactivated = Quad(
        NamedNode(_shape_iri()),
        NamedNode(SH + "deactivated"),
        deactivated_literal,
        NamedNode(GRAPH),
    )

    report = validate(_class_a_quads(), extra_shapes=_synthetic_shape(deactivated))

    assert all(row.result_path != SH + "deactivated" for row in report.results)


def test_the_meta_scan_refuses_a_target_outside_the_paper_prefix() -> None:
    foreign = Quad(
        NamedNode(_shape_iri()),
        NamedNode(SH + "targetNode"),
        NamedNode(term_iri(FOREIGN_GRAPH, CLASS_A)),
        NamedNode(GRAPH),
    )

    report = validate(_class_a_quads(), extra_shapes=_synthetic_shape(foreign))

    assert report.conforms is False
    assert [row.result_path for row in report.results] == [SH + "targetNode"]


def test_the_shape_set_is_persisted_as_a_shacl_cas_object() -> None:
    class _Store:
        def __init__(self) -> None:
            self.puts: list[tuple[str, bytes]] = []

        def put(self, data: bytes, *, kind: str, tainted: bool = False) -> str:
            self.puts.append((kind, data))
            return hashlib.sha256(data).hexdigest()

    class _GraphStore:
        def __init__(self) -> None:
            self.published: list[tuple[str, tuple[Quad, ...]]] = []

        def publish_quads(self, graph_iri: str, quads: Sequence[Quad]) -> None:
            self.published.append((graph_iri, tuple(quads)))

    quads = tuple(_class_a_quads())
    shapes = generated_shapes(_vocabulary(), quads)
    store = _Store()
    graph_store = _GraphStore()

    _write_expansion(
        store,  # type: ignore[arg-type]
        graph_store,  # type: ignore[arg-type]
        GRAPH,
        Expansion(document={}, quads=quads),
        quads,
        shapes=shapes,
    )

    assert ("shacl", shapes.document_bytes) in store.puts
    assert graph_store.published == [(GRAPH, quads)]


def test_a_missing_universally_carried_predicate_fails_only_with_generated_shapes() -> None:
    """Red-on-remove: dropping the generated minCount makes the defective graph conform."""
    vocabulary = _vocabulary()
    shapes = generated_shapes(vocabulary, _class_a_quads())
    defective = [
        quad
        for quad in _class_a_quads()
        if not (
            getattr(quad.subject, "value", "") == VALUE_2
            and quad.predicate.value == term_iri(GRAPH, PRED)
        )
    ]

    assert validate(defective).conforms is True  # the core spine alone sees nothing wrong
    generated = validate(defective, extra_shapes=shapes.quads)
    assert generated.conforms is False
    assert any(
        row.result_path == term_iri(GRAPH, PRED) and row.focus_node == VALUE_2
        for row in generated.results
    )
