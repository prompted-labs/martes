"""The SHACL gate: node-local shapes that reject a real defect, and a named blocking error (D5).

Every shape is proven in **both directions**: a valid node conforms, and a node with one planted
defect produces exactly one result naming that shape and that path. A shape that rejected nothing
would be exactly the "check that cannot fail" this run keeps finding, so each of the seven shapes
has a negative case here, and two of them are value constraints (``sh:in``) rather than presence.
The publication shape's three identifier caps (``publicationDoi``, ``documentId``,
``documentStatement``) are each ``maxCount 1`` and each has its own planted double-value case, so
dropping any one of those constraints reddens a test (S66a F1).
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import pytest
from pyoxigraph import Literal, NamedNode, Quad

from martes.graph.errors import ShaclViolation
from martes.graph.ontology import NAMESPACE
from martes.graph.shapes import SHAPES_NAMESPACE, SHAPES_VERSION, require_conforms, validate
from martes.obs import counters_snapshot

GRAPH = "https://martes.invalid/publication/pub_" + "a" * 32
PUBLICATION = GRAPH
VALUE = GRAPH + "/value/val_" + "0" * 32
CLAIM = GRAPH + "/claim/clm_" + "1" * 32
CROP = GRAPH + "/crop/crp_" + "2" * 32
MATERIAL = GRAPH + "/material/mat_" + "3" * 32
SENTENCE = GRAPH + "/sentence/" + "4" * 64
UNIT = GRAPH + "/unit/" + "5" * 32
PROPERTY = GRAPH + "/property/conductivity"
RDF_TYPE = "http://www.w3.org/1999/02/22-rdf-syntax-ns#type"


def _term(value: Any) -> NamedNode | Literal:
    if isinstance(value, tuple):
        return NamedNode(value[1])
    if isinstance(value, int):
        return Literal(str(value), datatype=NamedNode("http://www.w3.org/2001/XMLSchema#integer"))
    if isinstance(value, float):
        return Literal(repr(value), datatype=NamedNode("http://www.w3.org/2001/XMLSchema#double"))
    return Literal(str(value))


def _quads(nodes: dict[str, tuple[str, dict[str, Any]]]) -> list[Quad]:
    graph = NamedNode(GRAPH)
    out: list[Quad] = []
    for iri, (class_name, properties) in nodes.items():
        subject = NamedNode(iri)
        out.append(Quad(subject, NamedNode(RDF_TYPE), NamedNode(NAMESPACE + class_name), graph))
        for name, value in properties.items():
            predicate = NamedNode(NAMESPACE + name)
            raw = [_term(item) for item in value] if isinstance(value, list) else [_term(value)]
            for term in raw:
                out.append(Quad(subject, predicate, term, graph))
    return out


def _publication() -> tuple[str, dict[str, Any]]:
    return (
        "Publication",
        {
            "publicationDoi": "10.1234/example",
            "publicationOrigin": "doi",
            "markdownSha256": "a" * 64,
            "ontologyVersion": "1",
        },
    )


def _value() -> tuple[str, dict[str, Any]]:
    return (
        "ExtractionValue",
        {
            "valueId": "val_" + "0" * 32,
            "publication": ("iri", PUBLICATION),
            "property": ("iri", PROPERTY),
            "unit": ("iri", UNIT),
            "material": ("iri", MATERIAL),
            "value": 3.2,
            "confidence": "high",
            "sourceSentence": ("iri", SENTENCE),
            "sentenceHash": "4" * 64,
            "spanId": "spn_" + "6" * 32,
            "page": 3,
            "section": "results",
            "origin": "text",
        },
    )


def _claim() -> tuple[str, dict[str, Any]]:
    return (
        "Claim",
        {
            "claimId": "clm_" + "1" * 32,
            "claimText": "LiFePO4 has a conductivity of 3.2 S/cm",
            "publication": ("iri", PUBLICATION),
            "property": ("iri", PROPERTY),
            "unit": ("iri", UNIT),
            "material": ("iri", MATERIAL),
            "value": 3.2,
            "sourceSentence": ("iri", SENTENCE),
            "sentenceHash": "4" * 64,
            "spanId": "spn_" + "6" * 32,
            "page": 3,
            "section": "results",
            "origin": "text",
            "verificationOutcome": "verified",
        },
    )


def _crop() -> tuple[str, dict[str, Any]]:
    return (
        "Crop",
        {
            "publication": ("iri", PUBLICATION),
            "cropKind": "figure_parent",
            "cropImageSha256": "b" * 64,
            "captionSha256": "c" * 64,
            "page": 2,
        },
    )


def valid_nodes() -> dict[str, tuple[str, dict[str, Any]]]:
    return {
        PUBLICATION: _publication(),
        VALUE: _value(),
        CLAIM: _claim(),
        CROP: _crop(),
        MATERIAL: ("Material", {"materialFormula": "Li1|Fe1|P1|O4"}),
        SENTENCE: ("Sentence", {"sentenceHash": "4" * 64, "publication": ("iri", PUBLICATION)}),
        UNIT: ("Unit", {"unitText": "S/cm"}),
        PROPERTY: ("Property", {}),
    }


def test_a_valid_publication_conforms_and_reports_its_shapes_version() -> None:
    report = validate(_quads(valid_nodes()))
    assert report.conforms
    assert report.results == []
    assert report.shapes_version == SHAPES_VERSION == "2"


def _one_violation(
    mutate: Callable[[dict[str, tuple[str, dict[str, Any]]]], None],
) -> list[tuple[str, str, str]]:
    nodes = valid_nodes()
    mutate(nodes)
    report = validate(_quads(nodes))
    assert not report.conforms
    return [(r.focus_node, r.result_path, r.source_shape) for r in report.results]


def test_the_publication_shape_requires_its_version() -> None:
    def mutate(nodes: dict[str, tuple[str, dict[str, Any]]]) -> None:
        del nodes[PUBLICATION][1]["ontologyVersion"]

    [(focus, path, shape)] = _one_violation(mutate)
    assert (focus, path, shape) == (
        PUBLICATION,
        NAMESPACE + "ontologyVersion",
        SHAPES_NAMESPACE + "PublicationShape",
    )


def test_the_publication_shape_requires_its_origin_and_a_closed_vocabulary() -> None:
    """The origin predicate every publication node now carries; a missing or stray value reddens."""

    def missing(nodes: dict[str, tuple[str, dict[str, Any]]]) -> None:
        del nodes[PUBLICATION][1]["publicationOrigin"]

    [(focus, path, shape)] = _one_violation(missing)
    assert (focus, path, shape) == (
        PUBLICATION,
        NAMESPACE + "publicationOrigin",
        SHAPES_NAMESPACE + "PublicationShape",
    )

    def stray(nodes: dict[str, tuple[str, dict[str, Any]]]) -> None:
        nodes[PUBLICATION][1]["publicationOrigin"] = "preprint"

    [(focus, path, shape)] = _one_violation(stray)
    assert (focus, path, shape) == (
        PUBLICATION,
        NAMESPACE + "publicationOrigin",
        SHAPES_NAMESPACE + "PublicationShape",
    )


@pytest.mark.parametrize(
    ("property_name", "first", "second"),
    [
        ("publicationDoi", "10.1234/example", "10.1234/other"),
        ("documentId", "doc_" + "1" * 32, "doc_" + "2" * 32),
        ("documentStatement", "synthetic-document-v1", "synthetic-document-v2"),
    ],
)
def test_the_publication_shape_caps_each_identifier_at_one(
    property_name: str, first: str, second: str
) -> None:
    """Each identifier is ``maxCount 1``; two values of one must produce exactly one result.

    Dropping any of the three ``maxCount 1`` constraints in ``shapes.ttl`` leaves this node
    conforming, so this test reddens when that constraint is removed (S66a F1).
    """

    def mutate(nodes: dict[str, tuple[str, dict[str, Any]]]) -> None:
        nodes[PUBLICATION][1][property_name] = [first, second]

    [(focus, path, shape)] = _one_violation(mutate)
    assert (focus, path, shape) == (
        PUBLICATION,
        NAMESPACE + property_name,
        SHAPES_NAMESPACE + "PublicationShape",
    )


def test_the_value_shape_requires_its_confidence_and_a_closed_vocabulary() -> None:
    def mutate(nodes: dict[str, tuple[str, dict[str, Any]]]) -> None:
        nodes[VALUE][1]["confidence"] = "medium"

    [(focus, path, shape)] = _one_violation(mutate)
    assert (focus, path, shape) == (
        VALUE,
        NAMESPACE + "confidence",
        SHAPES_NAMESPACE + "ExtractionValueShape",
    )


def test_the_claim_shape_requires_its_statement() -> None:
    def mutate(nodes: dict[str, tuple[str, dict[str, Any]]]) -> None:
        del nodes[CLAIM][1]["claimText"]

    [(focus, path, shape)] = _one_violation(mutate)
    assert (focus, path, shape) == (
        CLAIM,
        NAMESPACE + "claimText",
        SHAPES_NAMESPACE + "ClaimShape",
    )


def test_the_claim_shape_refuses_a_non_verified_claim_in_the_graph() -> None:
    def mutate(nodes: dict[str, tuple[str, dict[str, Any]]]) -> None:
        nodes[CLAIM][1]["verificationOutcome"] = "contradicted"

    [(focus, path, shape)] = _one_violation(mutate)
    assert (focus, path) == (CLAIM, NAMESPACE + "verificationOutcome")
    assert shape == SHAPES_NAMESPACE + "ClaimShape"


def test_the_crop_shape_requires_its_image_hash() -> None:
    def mutate(nodes: dict[str, tuple[str, dict[str, Any]]]) -> None:
        del nodes[CROP][1]["cropImageSha256"]

    [(focus, path, shape)] = _one_violation(mutate)
    assert (focus, path, shape) == (
        CROP,
        NAMESPACE + "cropImageSha256",
        SHAPES_NAMESPACE + "CropShape",
    )


def test_the_material_shape_admits_one_formula() -> None:
    def mutate(nodes: dict[str, tuple[str, dict[str, Any]]]) -> None:
        nodes[MATERIAL][1]["materialFormula"] = ["LiFePO4", "Li1|Fe1|P1|O4"]

    [(focus, path, shape)] = _one_violation(mutate)
    assert (focus, path, shape) == (
        MATERIAL,
        NAMESPACE + "materialFormula",
        SHAPES_NAMESPACE + "MaterialShape",
    )


def test_the_sentence_shape_requires_its_hash() -> None:
    def mutate(nodes: dict[str, tuple[str, dict[str, Any]]]) -> None:
        del nodes[SENTENCE][1]["sentenceHash"]

    [(focus, path, shape)] = _one_violation(mutate)
    assert (focus, path, shape) == (
        SENTENCE,
        NAMESPACE + "sentenceHash",
        SHAPES_NAMESPACE + "SentenceShape",
    )


def test_the_unit_shape_requires_its_text() -> None:
    def mutate(nodes: dict[str, tuple[str, dict[str, Any]]]) -> None:
        del nodes[UNIT][1]["unitText"]

    [(focus, path, shape)] = _one_violation(mutate)
    assert (focus, path, shape) == (
        UNIT,
        NAMESPACE + "unitText",
        SHAPES_NAMESPACE + "UnitShape",
    )


def test_a_violation_blocks_with_the_named_error_and_counts() -> None:
    before = counters_snapshot().get("shacl_failure_count", {}).get((), 0)
    bad = _quads(valid_nodes())
    bad = [quad for quad in bad if quad.predicate.value != NAMESPACE + "claimText"]
    with pytest.raises(ShaclViolation) as raised:
        require_conforms(bad)
    assert raised.value.reason_code == "shacl_violation"
    assert raised.value.report.conforms is False
    assert [r.result_path for r in raised.value.report.results] == [NAMESPACE + "claimText"]
    after = counters_snapshot().get("shacl_failure_count", {}).get((), 0)
    assert after == before + 1


def test_a_missing_shacl_dependency_is_a_named_dependency_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """D9's pyshacl-down limb is a *different* failure from a violation: exit 3, not 70."""
    import builtins

    from martes.state.errors import StoreUnavailable

    real_import = builtins.__import__

    def refuse_pyshacl(
        name: str,
        module_globals: Any = None,
        module_locals: Any = None,
        fromlist: Any = (),
        level: Any = 0,
    ) -> Any:
        if name == "pyshacl":
            raise ImportError("absent for the test")
        return real_import(name, module_globals, module_locals, fromlist, level)

    monkeypatch.setattr(builtins, "__import__", refuse_pyshacl)
    with pytest.raises(StoreUnavailable) as raised:
        validate([])
    assert raised.value.store == "pyshacl"
