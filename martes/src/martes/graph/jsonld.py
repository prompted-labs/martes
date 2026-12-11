"""Inline-context JSON-LD to RDF: the expander between the typed records and the store (D5).

Design §2.1 correction (round 1 §6.1) is why this is product code and not a library call: a
JSON-LD library *can* fetch a remote ``@context`` (rdflib's can; pyoxigraph's refuses one), so
the design uses **no** JSON-LD parser at all. This expander reads only the terms an inline
``@context`` mapping declares, and it refuses a context it cannot resolve locally. No fetch is
possible not because a library was configured not to fetch, but because no dereference exists.

The document shape is deliberately the small subset this pipeline emits:

* ``{"@context": {"martes": "https://martes.invalid/ontology/1#"}, "@id": <graph>,``
  ``"@graph": [...]}`` — a context mapping prefixes to IRIs, an ``@id`` naming the publication
  graph, and node objects;
* a node object carries ``@id`` (absolute or compact IRI), ``@type`` (closed class names) and
  datatype properties whose values are scalars or ``{"@id": ...}`` references;
* a scalar becomes a typed literal: ``str`` → ``xsd:string``, ``int`` → ``xsd:integer``,
  ``float`` → ``xsd:double``, ``bool`` → ``xsd:boolean``.

The expander is the D5 write path's first half: the same document is the ``jsonld`` CAS object
and the source of the quads, so the two cannot diverge.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Final

from pyoxigraph import Literal, NamedNode, Quad, Triple

from martes.graph.errors import JsonLdRefused
from martes.graph.iri import validate_graph_iri

__all__ = ["CONTEXT", "expand", "jsonld_document"]

RDF_TYPE: Final = "http://www.w3.org/1999/02/22-rdf-syntax-ns#type"
XSD_BOOLEAN: Final = "http://www.w3.org/2001/XMLSchema#boolean"
XSD_DOUBLE: Final = "http://www.w3.org/2001/XMLSchema#double"
XSD_INTEGER: Final = "http://www.w3.org/2001/XMLSchema#integer"
XSD_STRING: Final = "http://www.w3.org/2001/XMLSchema#string"

# The one inline context every document carries. It maps a prefix and nothing else; a document
# that replaces it with a remote-context URL is refused below, before any term is resolved.
CONTEXT: Final[Mapping[str, str]] = {
    "martes": "https://martes.invalid/ontology/1#",
    "rdf": "http://www.w3.org/1999/02/22-rdf-syntax-ns#",
}


def jsonld_document(graph_iri: str, nodes: Iterable[Mapping[str, object]]) -> dict[str, object]:
    """Assemble a document with the inline context, the graph id and the nodes in order."""
    validate_graph_iri(graph_iri)
    return {"@context": dict(CONTEXT), "@id": graph_iri, "@graph": [dict(node) for node in nodes]}


def _prefixes(document: Mapping[str, object]) -> dict[str, str]:
    context = document.get("@context")
    if not isinstance(context, dict):
        raise JsonLdRefused("context_missing")
    prefixes: dict[str, str] = {}
    for name, value in context.items():
        if not isinstance(name, str) or not name or ":" in name:
            raise JsonLdRefused("context_term")
        if isinstance(value, str):
            if not value.endswith(("/", "#")):
                raise JsonLdRefused("context_term")
            prefixes[name] = value
        elif isinstance(value, dict):
            # A term definition with an ``@id`` is allowed; anything else is a shape this
            # expander does not implement, and guessing would be the silent divergence D5
            # cannot tolerate.
            target = value.get("@id")
            if not isinstance(target, str):
                raise JsonLdRefused("context_term")
            prefixes[name] = target
        else:
            raise JsonLdRefused("context_term")
    if not prefixes:
        raise JsonLdRefused("context_missing")
    return prefixes


def _iri(value: object, prefixes: Mapping[str, str]) -> str:
    if not isinstance(value, str) or not value:
        raise JsonLdRefused("id_missing")
    if value.startswith(("https://", "http://")):
        # An absolute IRI is already resolved; the expander never dereferences it.
        return value
    if ":" in value:
        prefix, _, local = value.partition(":")
        if prefix not in prefixes or not local:
            raise JsonLdRefused("term_unknown")
        return f"{prefixes[prefix]}{local}"
    raise JsonLdRefused("term_unknown")


def _literal(value: object) -> Literal:
    # pyoxigraph builds a literal from its lexical form plus a datatype, so each JSON scalar is
    # rendered in the XSD lexical space (``true``/``false`` for a boolean, not Python's ``True``).
    if isinstance(value, bool):  # before int: bool is an int subclass
        return Literal("true" if value else "false", datatype=NamedNode(XSD_BOOLEAN))
    if isinstance(value, int):
        return Literal(str(value), datatype=NamedNode(XSD_INTEGER))
    if isinstance(value, float):
        return Literal(repr(value), datatype=NamedNode(XSD_DOUBLE))
    if isinstance(value, str):
        return Literal(value, datatype=NamedNode(XSD_STRING))
    raise JsonLdRefused("literal_invalid")


def _node_triples(node: object, prefixes: Mapping[str, str]) -> list[Triple]:
    if not isinstance(node, dict):
        raise JsonLdRefused("value_invalid")
    subject_iri = node.get("@id")
    if subject_iri is None:
        raise JsonLdRefused("id_missing")
    subject = NamedNode(_iri(subject_iri, prefixes))
    out: list[Triple] = []
    for key, value in node.items():
        if key in {"@id", "@context"}:
            continue
        if key == "@type":
            types = value if isinstance(value, list) else [value]
            for class_name in types:
                out.append(
                    Triple(subject, NamedNode(RDF_TYPE), NamedNode(_iri(class_name, prefixes)))
                )
            continue
        predicate = NamedNode(_iri(key, prefixes))
        values = value if isinstance(value, list) else [value]
        for item in values:
            if isinstance(item, dict):
                if set(item) == {"@id"}:
                    out.append(Triple(subject, predicate, NamedNode(_iri(item["@id"], prefixes))))
                elif "@value" in item:
                    out.append(Triple(subject, predicate, _literal(item["@value"])))
                else:
                    raise JsonLdRefused("value_invalid")
            else:
                out.append(Triple(subject, predicate, _literal(item)))
    return out


def expand(document: Mapping[str, object]) -> list[Quad]:
    """Expand one inline-context document into quads in its own named graph.

    The graph id is validated as a publication graph IRI, so a document can never write outside
    the scheme; and every term is resolved from the inline context, so no fetch exists.
    """
    graph_iri = document.get("@id")
    graph = NamedNode(validate_graph_iri(graph_iri))
    prefixes = _prefixes(document)
    graph_body = document.get("@graph")
    if graph_body is None:
        raise JsonLdRefused("graph_missing")
    nodes = graph_body if isinstance(graph_body, list) else [graph_body]
    quads: list[Quad] = []
    for node in nodes:
        for triple in _node_triples(node, prefixes):
            quads.append(Quad(triple.subject, triple.predicate, triple.object, graph))
    return quads
