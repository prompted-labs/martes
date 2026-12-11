"""The SHACL gate: validate one stage's expansion in memory before any write (D5, §B.6.1).

pyshacl validates a graph built from the expansion's quads against the shipped, node-local
shapes (``shapes.ttl``). Two properties matter and both are tested rather than asserted:

* the report is the **closed** ``martes.shacl_report/1`` record — focus node IRI, result path and
  shape id only. pyshacl's own report text and messages are dropped at the boundary, because a
  message can quote a data value and this record is a metadata sink;
* a non-conforming pass raises :class:`martes.graph.errors.ShaclViolation` and increments
  ``shacl_failure_count`` (M3-F-7). Nothing is written before the check passes, so a failure
  leaves no graph behind — the stage writes only after ``require_conforms`` returns.

**The dependency is imported lazily, on purpose.** A missing ``pyshacl`` or ``rdflib`` raises the
named :class:`martes.state.errors.StoreUnavailable` (exit 3, ``dependency_unavailable``) rather
than an ``ImportError`` at package import time. That is a different failure from a SHACL
*violation* (exit 70, ``shacl_violation``), and D9 measures the two separately.
"""

from __future__ import annotations

import functools
import re
from collections.abc import Iterable, Sequence
from importlib.resources import files
from typing import Any, Final

from pyoxigraph import BlankNode, Literal, NamedNode, Quad, Triple

from martes.contracts.shacl_report import ShaclReport, ShaclResult
from martes.graph.errors import ShaclViolation
from martes.graph.ontology import NAMESPACE
from martes.obs import counter
from martes.state.errors import StoreUnavailable

__all__ = [
    "META_SHAPE",
    "SHAPES_NAMESPACE",
    "SHAPES_VERSION",
    "SPINE_PROPERTY_NAMES",
    "require_conforms",
    "validate",
]

SHAPES_VERSION = "2"
SHAPES_NAMESPACE = "https://martes.invalid/shapes/1#"
_SHACL = "http://www.w3.org/ns/shacl#"
_RDF_TYPE = "http://www.w3.org/1999/02/22-rdf-syntax-ns#type"
_XSD_BOOLEAN = "http://www.w3.org/2001/XMLSchema#boolean"
_XSD_INTEGER = "http://www.w3.org/2001/XMLSchema#integer"

_SHAPES_ENTRY = "shapes.ttl"

# The meta-shape the static scan reports as the source of a refused generated shape (design
# §6.2). It is not a shipped ``shapes.ttl`` shape: a SPARQL-based ``sh:target`` is inert under
# ``advanced=False``, so the refusal must be a code scan that runs **before** pyshacl.
META_SHAPE = SHAPES_NAMESPACE + "GeneratedShapeMetaShape"

# The five citation-provenance properties every value and claim node carries (round 1 §3). A
# generated shape that constrains nothing beyond these is *vacuous* and is refused: it re-states
# the core spine and adds no generated meaning.
SPINE_PROPERTY_NAMES: Final = ("sourceSentence", "sentenceHash", "spanId", "page", "origin")
_SPINE_PROPERTY_IRIS: Final = frozenset(NAMESPACE + name for name in SPINE_PROPERTY_NAMES)

_TARGET_PREDICATES: Final = frozenset(
    _SHACL + name for name in ("targetClass", "targetNode", "targetSubjectsOf", "targetObjectsOf")
)
_CONSTRAINT_PREDICATES: Final = frozenset(
    _SHACL + name
    for name in (
        "minCount",
        "maxCount",
        "nodeKind",
        "datatype",
        "class",
        "in",
        "pattern",
        "minLength",
        "maxLength",
        "hasValue",
    )
)
_TERM_LOCAL: Final = re.compile(r"trm_[0-9a-f]{32}", re.ASCII)


@functools.cache
def _shapes_text() -> str:
    return (files("martes.graph") / _SHAPES_ENTRY).read_text(encoding="utf-8")


def _imports() -> tuple[Any, Any, Any]:
    """Import rdflib and pyshacl at first use; a missing one is a named dependency failure.

    The two libraries are typed as ``Any`` deliberately: they are imported past a lazy boundary
    that raises a named error, so their types are not available to the checker at module scope.
    Everything this module returns across that boundary is re-typed explicitly below.
    """
    try:
        import rdflib
    except ImportError:
        raise StoreUnavailable("rdflib") from None
    try:
        import pyshacl
    except ImportError:
        raise StoreUnavailable("pyshacl") from None
    return rdflib, pyshacl, rdflib.Namespace(_SHACL)


def _term(value: object, rdflib: Any) -> Any:
    if isinstance(value, NamedNode):
        return rdflib.URIRef(value.value)
    if isinstance(value, BlankNode):
        return rdflib.BNode(value.value)
    if isinstance(value, Literal):
        # RDF 1.1 makes a simple literal an xsd:string; rdflib compares the two spellings as
        # unequal, so a plain string is added with no explicit datatype. Any other datatype
        # (integer, double, boolean) is carried as it is.
        datatype = value.datatype.value if value.datatype is not None else None
        if datatype == "http://www.w3.org/2001/XMLSchema#string" and value.language is None:
            return rdflib.Literal(value.value)
        return rdflib.Literal(
            value.value,
            datatype=rdflib.URIRef(datatype) if datatype is not None else None,
            lang=value.language,
        )
    if isinstance(value, Triple):
        return rdflib.URIRef(str(value))
    raise ValueError("a quad term is outside the terms this bridge carries")


def _data_graph(quads: Iterable[Quad]) -> Any:
    rdflib, _pyshacl, _sh = _imports()
    graph = rdflib.Graph()
    for quad in quads:
        graph.add(
            (
                _term(quad.subject, rdflib),
                _term(quad.predicate, rdflib),
                _term(quad.object, rdflib),
            )
        )
    return graph


def _shapes_graph(extra_shapes: Sequence[Quad] = ()) -> Any:
    """The shipped shapes merged with this run's generated shapes (V9; design §6.2).

    The generated shapes are the same quads the meta-scan read, so the document validated and
    the document scanned cannot disagree. They are added as triples: a SHACL shapes graph is
    graph-independent, and pyshacl sees one merged shape graph either way.
    """
    rdflib, _pyshacl, _sh = _imports()
    graph = rdflib.Graph()
    graph.parse(data=_shapes_text(), format="turtle")
    for quad in extra_shapes:
        graph.add(
            (
                _term(quad.subject, rdflib),
                _term(quad.predicate, rdflib),
                _term(quad.object, rdflib),
            )
        )
    return graph


def _confined(graph_iri: str | None, value: object) -> bool:
    """Whether a target/path value is a spine IRI or a term IRI under this paper's graph.

    ``graph_iri`` is read from the generated quads' own named graph, so a shape that names
    another publication's term is refused rather than accepted as "some publication's term"
    (round 2 C3 / S-O5).
    """
    if not isinstance(value, NamedNode):
        return False
    iri = value.value
    if iri.startswith(NAMESPACE):
        return True
    if graph_iri is None:
        return False
    prefix = graph_iri + "/term/"
    return iri.startswith(prefix) and _TERM_LOCAL.fullmatch(iri[len(prefix) :]) is not None


def _explicitly_false(obj: object) -> bool:
    """Whether a ``sh:deactivated`` object is an explicit RDF false (and nothing else).

    ``"false"``/``"0"`` typed ``xsd:boolean`` and integer ``0`` are false; every other value —
    ``true``, ``TRUE``, ``"1"^^xsd:boolean``, integer ``1``, a plain string, a node — is refused.
    A plain string ``"0"`` is not accepted: pyshacl's boolean coercion treats a non-empty string as
    truthy, so accepting it would re-open the hole this predicate closes.
    """
    datatype = getattr(getattr(obj, "datatype", None), "value", None)
    value = getattr(obj, "value", None)
    if not isinstance(value, str):
        return False
    lexical = value.strip()
    if datatype == _XSD_BOOLEAN:
        return lexical in {"false", "0"}
    if datatype == _XSD_INTEGER:
        return lexical == "0"
    return False


def _meta_shape_issues(extra_shapes: Sequence[Quad]) -> list[ShaclResult]:
    """Static refusals that must run **before** ``pyshacl.validate`` (design §6.2, T35).

    ``pyshacl.validate(..., advanced=False)`` makes a SPARQL ``sh:target`` *inert, not refused*,
    so a generated shape could switch or redirect itself silently. The scan refuses it outright,
    refuses ``sh:deactivated true``, confines every static target/path to this paper's term IRIs
    or the core spine, refuses an ill-formed property shape, and refuses a vacuous shape whose
    only constraints are the five spine properties. Findings are emitted as the closed
    ``martes.shacl_report/1`` record naming :data:`META_SHAPE`.
    """
    by_subject: dict[str, list[tuple[str, Any]]] = {}
    node_shapes: set[str] = set()
    graphs: set[str] = set()
    for quad in extra_shapes:
        subject_term = quad.subject
        if not isinstance(subject_term, NamedNode):
            continue
        if isinstance(quad.graph_name, NamedNode):
            graphs.add(quad.graph_name.value)
        predicate = quad.predicate.value
        by_subject.setdefault(subject_term.value, []).append((predicate, quad.object))
        if predicate == _RDF_TYPE and getattr(quad.object, "value", None) == _SHACL + "NodeShape":
            node_shapes.add(subject_term.value)
    graph_iri = graphs.pop() if len(graphs) == 1 else None

    found: list[tuple[str, str]] = []

    def _flag(focus: str, path: str) -> None:
        if (focus, path) not in found:
            found.append((focus, path))

    for subject in sorted(by_subject):
        for predicate, obj in by_subject[subject]:
            if predicate == _SHACL + "target":
                # A SPARQL target cannot be statically confined; refuse it, never rely on the
                # ``advanced=False`` inertness (C2).
                _flag(subject, predicate)
            elif predicate == _SHACL + "deactivated":
                # Fail closed: a generated shape may not deactivate itself. pyshacl honours
                # ``"1"^^xsd:boolean`` and integer ``1`` as true, so a bare lexical check on
                # ``true``/``TRUE`` lets a deactivated shape through. Refuse the predicate unless
                # it is explicitly false: ``false``/``"0"^^xsd:boolean`` or integer ``0``.
                if not _explicitly_false(obj):
                    _flag(subject, predicate)
            elif predicate in _TARGET_PREDICATES and not _confined(graph_iri, obj):
                _flag(subject, predicate)

    for shape in sorted(node_shapes):
        rows = by_subject.get(shape, [])
        properties = [obj.value for predicate, obj in rows if predicate == _SHACL + "property"]
        if not properties:
            # No property constraint at all: the shape cannot fail, so it is ill-formed.
            _flag(shape, _SHACL + "property")
            continue
        paths: list[str] = []
        for property_shape in sorted(properties):
            property_rows = by_subject.get(property_shape, [])
            path_values = [obj for predicate, obj in property_rows if predicate == _SHACL + "path"]
            if len(path_values) != 1 or not isinstance(path_values[0], NamedNode):
                _flag(shape, _SHACL + "path")
                continue
            path_value = path_values[0]
            if not _confined(graph_iri, path_value):
                _flag(shape, _SHACL + "path")
                continue
            paths.append(path_value.value)
            if not any(predicate in _CONSTRAINT_PREDICATES for predicate, _obj in property_rows):
                _flag(property_shape, _SHACL + "property")
        if paths and all(path in _SPINE_PROPERTY_IRIS for path in paths):
            # Vacuous: nothing beyond the spine (round 1 §3).
            _flag(shape, _SHACL + "property")

    return [
        ShaclResult(focus_node=focus, result_path=path, source_shape=META_SHAPE)
        for focus, path in found
    ]


def _shape_names(shapes_graph: Any, rdflib: Any, sh: Any) -> dict[Any, Any]:
    """Map every property shape to the named node shape that owns it.

    pyshacl reports the *most specific* shape that failed, which for a property constraint is
    the blank-node property shape. The closed ``martes.shacl_report/1`` record carries a shape
    IRI, so the owner is what the report names. The shapes are flat (a named node shape owns its
    property shapes directly); a violation from a shape this map cannot attribute raises in
    ``_results`` rather than disappearing.
    """
    mapping: dict[Any, Any] = {}
    for root in shapes_graph.subjects(rdflib.RDF.type, sh.NodeShape):
        mapping[root] = root
        for child in shapes_graph.objects(root, sh.property):
            mapping.setdefault(child, root)
    return mapping


def _results(
    report_graph: Any,
    shapes_graph: Any,
    rdflib: Any,
    sh: Any,
) -> list[ShaclResult]:
    names = _shape_names(shapes_graph, rdflib, sh)
    results: list[ShaclResult] = []
    for node in report_graph.subjects(rdflib.RDF.type, sh.ValidationResult):
        focus = report_graph.value(node, sh.focusNode)
        path = report_graph.value(node, sh.resultPath)
        shape = report_graph.value(node, sh.sourceShape)
        if not (isinstance(focus, rdflib.URIRef) and isinstance(path, rdflib.URIRef)):
            raise ValueError("a SHACL result is not representable in the closed report")
        owner = names.get(shape, shape)
        if not isinstance(owner, rdflib.URIRef):
            raise ValueError("a SHACL shape is not owned by a named node shape")
        results.append(
            ShaclResult(focus_node=str(focus), result_path=str(path), source_shape=str(owner))
        )
    return results


def validate(quads: Iterable[Quad], *, extra_shapes: Iterable[Quad] | None = None) -> ShaclReport:
    """Validate one expansion's quads against the shipped and generated shapes.

    The static meta-shape scan runs **first**: a generated shape that names a SPARQL target,
    deactivates itself, escapes this paper's term prefix or constrains nothing beyond the spine
    is refused before ``pyshacl.validate`` is reached (design §6.2, T35).
    """
    rdflib, pyshacl, sh = _imports()
    generated = tuple(extra_shapes or ())
    issues = _meta_shape_issues(generated)
    if issues:
        return ShaclReport(conforms=False, shapes_version=SHAPES_VERSION, results=issues)
    shapes = _shapes_graph(generated)
    conforms, report_graph, _text = pyshacl.validate(
        _data_graph(quads),
        shacl_graph=shapes,
        inference="rdfs",
        advanced=False,
    )
    return ShaclReport(
        conforms=bool(conforms),
        shapes_version=SHAPES_VERSION,
        results=_results(report_graph, shapes, rdflib, sh),
    )


def require_conforms(
    quads: Iterable[Quad], *, extra_shapes: Iterable[Quad] | None = None
) -> ShaclReport:
    """As :func:`validate`, but a non-conforming pass blocks publication with the named error."""
    report = validate(quads, extra_shapes=extra_shapes)
    if not report.conforms:
        counter("shacl_failure_count").add()
        raise ShaclViolation(report)
    return report
