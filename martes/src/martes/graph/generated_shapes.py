"""Deterministic SHACL shapes generated from one paper's vocabulary (V9; design §6.2).

The core spine is validated by the shipped ``shapes.ttl``. This module adds the **generated**
half: one ``sh:NodeShape`` per paper class term, derived from the vocabulary record plus the
graph's own usage counts. The shape is a pure function of ``(vocabulary, quads)``, so two runs on
the same records produce byte-identical shape documents and therefore one CAS address.

For each class term the shape targets the term IRI with the only statically confinable target
form (``sh:targetClass``) and constrains what the graph actually shows:

* the five citation-provenance spine properties with ``sh:minCount 1`` — included only when
  **every** instance carries them, so a shape never fails on the data it was derived from;
* a generated predicate/relation present on **every** instance gets ``sh:minCount 1``;
* a predicate/relation every instance carries at most once gets ``sh:maxCount 1``;
* ``sh:nodeKind`` by term kind — ``predicate`` is a literal-valued object, ``relation`` an IRI.

**Refusal is part of the build.** A class term with no instance refuses the paper (a used class
with no groundable shape cannot be shaped), and a shape that constrains nothing beyond the spine
is *vacuous* and is refused rather than persisted. Both failures raise the stage's named
``generated_shape_refused``, so the graph stage returns a failed row and writes no graph.

**Disclosed consequence — stated where it is built.** A shape derived from the data it validates
cannot fail on that data. Its value is reproducibility and cross-run enforcement (a re-run or a
re-derived graph is checked against the persisted shape set), not this-run detection; this-run
detection is carried by the core spine shapes, the meta-shape and the coverage rules.

The shape set is serialised as canonical N-Triples (sorted lines, no free text), persisted under
the shipped ``shacl`` CAS kind, and handed to :func:`martes.graph.shapes.require_conforms` as
``extra_shapes``. The static meta-shape scan refuses a bad shape **before** pyshacl runs.
"""

from __future__ import annotations

import hashlib
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Final

from pyoxigraph import Literal, NamedNode, Quad

from martes.contracts.paper_vocabulary import PaperVocabulary
from martes.graph.errors import GraphStageRefused
from martes.graph.iri import publication_graph_iri, term_iri
from martes.graph.ontology import NAMESPACE
from martes.graph.shapes import SPINE_PROPERTY_NAMES

__all__ = ["GeneratedShapes", "generated_shapes"]

_RDF_TYPE: Final = "http://www.w3.org/1999/02/22-rdf-syntax-ns#type"
_SHACL: Final = "http://www.w3.org/ns/shacl#"
_XSD_INTEGER: Final = "http://www.w3.org/2001/XMLSchema#integer"

_SPINE_IRIS: Final = tuple(NAMESPACE + name for name in SPINE_PROPERTY_NAMES)

ShapeTerm = NamedNode | Literal


@dataclass(frozen=True)
class GeneratedShapes:
    """One paper's generated shape set: its quads, canonical bytes and CAS digest."""

    graph_iri: str
    quads: tuple[Quad, ...]
    document_bytes: bytes
    digest: str
    shape_count: int


def _rows(quads: Sequence[Quad]) -> dict[str, list[tuple[str, object]]]:
    """Index the data by subject IRI; only named subjects can be shape focus nodes."""
    indexed: dict[str, list[tuple[str, object]]] = {}
    for quad in quads:
        subject = quad.subject
        if isinstance(subject, NamedNode):
            indexed.setdefault(subject.value, []).append((quad.predicate.value, quad.object))
    return indexed


def _instances(quads: Sequence[Quad], class_iri: str) -> list[str]:
    """The named subjects this graph types as the class, sorted for determinism."""
    return sorted(
        {
            quad.subject.value
            for quad in quads
            if isinstance(quad.subject, NamedNode)
            and quad.predicate.value == _RDF_TYPE
            and isinstance(quad.object, NamedNode)
            and quad.object.value == class_iri
        }
    )


def _object_kinds(objects: Sequence[object]) -> tuple[bool, bool]:
    """Whether every object is a literal and whether every object is an IRI."""
    literal = all(isinstance(obj, Literal) for obj in objects)
    iri = all(isinstance(obj, NamedNode) for obj in objects)
    return literal, iri


def generated_shapes(vocabulary: PaperVocabulary, quads: Sequence[Quad]) -> GeneratedShapes:
    """Build one deterministic shape per used class term, or refuse the paper.

    ``vocabulary`` is the paper's ``paper_vocabulary/1`` vocabulary document; ``quads`` is the
    expansion the shapes validate. A class term with no instance, a generated predicate whose
    objects contradict its term kind, and a vacuous shape each raise
    ``GraphStageRefused("generated_shape_refused")`` before anything is written.
    """
    graph = publication_graph_iri(vocabulary.publication_id)
    graph_node = NamedNode(graph)
    rows = _rows(quads)
    terms = sorted(vocabulary.terms, key=lambda term: term.term_id)
    generated_terms = [
        (term.term_id, term.kind) for term in terms if term.kind in ("predicate", "relation")
    ]

    triples: list[tuple[NamedNode, NamedNode, ShapeTerm]] = []
    shape_count = 0

    for class_term in (term for term in terms if term.kind == "class"):
        class_iri = term_iri(graph, class_term.term_id)
        instances = _instances(quads, class_iri)
        if not instances:
            # A class with no instance is refused, not shaped (round 1 §3, T11/T26).
            raise GraphStageRefused("generated_shape_refused")

        constraints: list[tuple[str, int, int, str | None]] = []
        for term_id, kind in generated_terms:
            path = term_iri(graph, term_id)
            carriers = 0
            widest = 0
            objects: list[object] = []
            for instance in instances:
                values = [obj for predicate, obj in rows.get(instance, ()) if predicate == path]
                if not values:
                    continue
                carriers += 1
                widest = max(widest, len(values))
                objects.extend(values)
            if not objects:
                continue
            literal, iri = _object_kinds(objects)
            if kind == "predicate" and not literal:
                raise GraphStageRefused("generated_shape_refused")
            if kind == "relation" and not iri:
                raise GraphStageRefused("generated_shape_refused")
            object_kind = _SHACL + ("Literal" if kind == "predicate" else "IRI")
            constraints.append(
                (
                    path,
                    1 if carriers == len(instances) else 0,
                    1 if widest <= 1 else 0,
                    object_kind,
                )
            )

        if not any(kind is not None for _path, _min, _max, kind in constraints):
            # Nothing beyond the spine: a shape that cannot fail is vacuous (round 1 §3, T10).
            raise GraphStageRefused("generated_shape_refused")

        spine: list[tuple[str, int, int, str | None]] = [
            (iri, 1, 0, None)
            for iri in _SPINE_IRIS
            if all(
                any(predicate == iri for predicate, _obj in rows.get(item, ()))
                for item in instances
            )
        ]

        shape_iri = NamedNode(f"{graph}/shape/{class_term.term_id}")
        triples.append((shape_iri, NamedNode(_RDF_TYPE), NamedNode(_SHACL + "NodeShape")))
        triples.append((shape_iri, NamedNode(_SHACL + "targetClass"), NamedNode(class_iri)))
        for index, (path, min_count, max_count, node_kind) in enumerate(spine + constraints):
            property_shape = NamedNode(f"{shape_iri.value}/p{index}")
            triples.append((shape_iri, NamedNode(_SHACL + "property"), property_shape))
            triples.append((property_shape, NamedNode(_SHACL + "path"), NamedNode(path)))
            if min_count:
                triples.append(
                    (property_shape, NamedNode(_SHACL + "minCount"), _integer(min_count))
                )
            if max_count:
                triples.append(
                    (property_shape, NamedNode(_SHACL + "maxCount"), _integer(max_count))
                )
            if node_kind is not None:
                triples.append(
                    (property_shape, NamedNode(_SHACL + "nodeKind"), NamedNode(node_kind))
                )
        shape_count += 1

    document = _canonical_ntriples(triples)
    shape_quads = tuple(
        Quad(subject, predicate, obj, graph_node) for subject, predicate, obj in triples
    )
    return GeneratedShapes(
        graph_iri=graph,
        quads=shape_quads,
        document_bytes=document,
        digest=hashlib.sha256(document).hexdigest(),
        shape_count=shape_count,
    )


def _integer(value: int) -> Literal:
    return Literal(str(value), datatype=NamedNode(_XSD_INTEGER))


def _canonical_ntriples(triples: Sequence[tuple[NamedNode, NamedNode, ShapeTerm]]) -> bytes:
    """The shape set as sorted N-Triples: one line per triple, no free text, no blank nodes."""
    lines = sorted(
        f"<{subject.value}> <{predicate.value}> {_object(object_value)} ."
        for subject, predicate, object_value in triples
    )
    return ("\n".join(lines) + "\n").encode("utf-8")


def _object(value: ShapeTerm) -> str:
    if isinstance(value, Literal):
        datatype = value.datatype
        suffix = f"^^<{datatype.value}>" if datatype is not None else ""
        return f'"{value.value}"{suffix}'
    return f"<{value.value}>"
