"""Derived IRIs: the publication graph, and every node beneath it (design §2.1, §B.5.1).

One publication, one named graph, and no suffix (round-4 O-SEC3-3). The graph IRI is
``https://martes.invalid/publication/<publication_id>`` and every node is a path beneath it, so
a node IRI can never name anything outside its publication. ``.invalid`` is reserved (RFC 2606),
so no dereference can succeed even by accident.

**The IRI is built, never accepted.** ``query_template`` takes a ``publication_id`` and this
module builds the graph IRI from it; no caller supplies a graph IRI to a query. ``publish_quads``
and ``drop_graph`` do take a graph IRI, because the frozen surface fixes that name, and they
validate it against the same no-suffix pattern before the value can reach ``DROP GRAPH`` — the
injection the round-3 regex tail ``(/.*)?`` left open (O-SEC3-3: the tail admits ``>``, a space,
``;``, ``#``, ``{`` and ``}``).

``publication_id`` is derived from the DOI (design §2.1): ``"pub_" + sha256(doi)[:32]``. A raw
DOI cannot be the id because ``/`` is outside ``RecordId``'s alphabet.

A **document-origin** publication derives its id the same way from its document id
(:func:`publication_id_for_document`). The document id has exactly one derivation —
:func:`martes.contracts.inbox_job.document_id_for_sha256` — which this module consumes and never
re-derives, and the two derivations cannot collide because a DOI's lexical form and a ``doc_`` id
are disjoint.
"""

from __future__ import annotations

import hashlib
import re
from typing import Final

from martes.graph.errors import InvalidGraphIri, InvalidPublicationId

__all__ = [
    "GRAPH_IRI_FOR",
    "GRAPH_IRI_PATTERN",
    "PUBLICATION_ID_PATTERN",
    "claim_iri",
    "crop_iri",
    "material_iri",
    "property_iri",
    "publication_graph_iri",
    "publication_id_for_doi",
    "publication_id_for_document",
    "sentence_iri",
    "term_iri",
    "unit_iri",
    "validate_graph_iri",
    "value_iri",
]

# ``re.ASCII`` keeps ``[0-9a-f]`` from matching non-ASCII digits under a future Unicode flag.
PUBLICATION_ID_PATTERN: Final = re.compile(r"pub_[0-9a-f]{32}", re.ASCII)
# A document id, exactly as ``document_id_for_sha256`` derives it — ``doc_`` plus 32 hex.
DOCUMENT_ID_PATTERN: Final = re.compile(r"doc_[0-9a-f]{32}", re.ASCII)
GRAPH_IRI_FOR: Final = "https://martes.invalid/publication/{publication_id}"
# The graph IRI, exactly: no tail, because a tail is where a caller could smuggle a ``>``.
GRAPH_IRI_PATTERN: Final = re.compile(
    r"https://martes\.invalid/publication/pub_[0-9a-f]{32}", re.ASCII
)

_NODE_LOCAL: Final = {
    "claim": re.compile(r"clm_[0-9a-f]{32}", re.ASCII),
    "crop": re.compile(r"crp_[0-9a-f]{32}", re.ASCII),
    "material": re.compile(r"mat_[0-9a-f]{32}", re.ASCII),
    "value": re.compile(r"val_[0-9a-f]{32}", re.ASCII),
    "property": re.compile(r"[a-z][a-z0-9_]{0,63}", re.ASCII),
    "sentence": re.compile(r"[0-9a-f]{64}", re.ASCII),
    "term": re.compile(r"trm_[0-9a-f]{32}", re.ASCII),
}


def validate_publication_id(value: object) -> str:
    """Return ``value`` if it is a publication id; raise before any IRI is formed."""
    if type(value) is not str or PUBLICATION_ID_PATTERN.fullmatch(value) is None:
        raise InvalidPublicationId()
    return value


def publication_graph_iri(publication_id: object) -> str:
    """Build (never accept) the named-graph IRI of one publication."""
    return GRAPH_IRI_FOR.format(publication_id=validate_publication_id(publication_id))


def validate_graph_iri(value: object) -> str:
    """Return ``value`` if it is a publication graph IRI; raise otherwise.

    The pattern has no optional tail: a suffix is exactly what let a caller reach the ``DROP
    GRAPH`` interpolation in round 3 (O-SEC3-3). A sub-graph, if a later milestone needs one,
    gets a second constructor rather than a widened regex.
    """
    if type(value) is not str or GRAPH_IRI_PATTERN.fullmatch(value) is None:
        raise InvalidGraphIri()
    return value


def publication_id_for_doi(doi: str) -> str:
    """The stable publication id of a DOI: ``pub_`` plus the first 32 hex of its sha256.

    Normalised exactly as the DOI identity rule states: ``lower().strip()``. Two DOIs that
    differ only in case or surrounding whitespace are one publication; two different DOIs
    cannot collide short of a sha256 prefix collision.
    """
    digest = hashlib.sha256(doi.lower().strip().encode("utf-8")).hexdigest()
    return validate_publication_id("pub_" + digest[:32])


def publication_id_for_document(document_id: str) -> str:
    """The stable publication id of a document: ``pub_`` plus the first 32 hex of its sha256.

    The document id has **exactly one derivation** — :func:`martes.contracts.inbox_job.
    document_id_for_sha256`, ``"doc_" + sha256[:32]`` — and this constructor consumes its
    output rather than deriving a ``doc_`` id of its own; there is no domain separator here,
    mirroring :func:`publication_id_for_doi`'s shape. A document id and a DOI cannot share a
    lexical form (a DOI begins ``10.``, a document id ``doc_``), so the two derivations cannot
    collide short of a sha256 prefix collision. A value that is not ``doc_`` plus 32 lowercase
    hex characters is refused before any publication id is formed.
    """
    if type(document_id) is not str or DOCUMENT_ID_PATTERN.fullmatch(document_id) is None:
        raise ValueError("a document id must be doc_ followed by 32 lowercase hex characters")
    digest = hashlib.sha256(document_id.encode("utf-8")).hexdigest()
    return validate_publication_id("pub_" + digest[:32])


def _node(graph_iri: str, kind: str, local: str) -> str:
    validate_graph_iri(graph_iri)
    if _NODE_LOCAL[kind].fullmatch(local) is None:
        raise ValueError("a node local name does not match its kind")
    return f"{graph_iri}/{kind}/{local}"


def claim_iri(graph_iri: str, claim_id: str) -> str:
    """``<graph>/claim/clm_<32>`` — the shape ``martes.claim_set/1`` and vector_point/1 pin."""
    return _node(graph_iri, "claim", claim_id)


def crop_iri(graph_iri: str, crop_id: str) -> str:
    """``<graph>/crop/crp_<32>`` — the shape ``martes.crop/1`` fixes as ``graph_node_id``."""
    return _node(graph_iri, "crop", crop_id)


def value_iri(graph_iri: str, value_id: str) -> str:
    """``<graph>/value/val_<32>`` — one asserted extraction value."""
    return _node(graph_iri, "value", value_id)


def material_iri(graph_iri: str, entity_id: str) -> str:
    """``<graph>/material/mat_<32>`` — one resolved material identity."""
    return _node(graph_iri, "material", entity_id)


def property_iri(graph_iri: str, property_id: str) -> str:
    """``<graph>/property/<property_id>`` — the property a value or claim states."""
    return _node(graph_iri, "property", property_id)


def sentence_iri(graph_iri: str, sentence_hash: str) -> str:
    """``<graph>/sentence/<sha256>`` — the sentence a value or claim states, by its hash."""
    return _node(graph_iri, "sentence", sentence_hash)


def term_iri(graph_iri: str, term_id: str) -> str:
    """``<graph>/term/trm_<32>`` — one generated term, namespaced to its publication.

    The stored identity is the global, publication-independent ``term_id``; the IRI is built from
    it under this publication's graph, so the same term in two papers gets two distinct IRIs (the
    ``unit_iri`` precedent). The local name is validated as ``trm_<32 hex>`` by ``_node``, so a
    doubled ``trm_trm_…`` or a missing prefix is refused rather than concatenated.
    """
    return _node(graph_iri, "term", term_id)


def unit_iri(graph_iri: str, unit: str) -> str:
    """``<graph>/unit/<sha256(unit)[:32]>`` — a unit node, keyed by the unit's text.

    A unit such as ``W/(m*K)`` is not IRI-safe (parentheses are outside ``MartesIri``), so the
    node is keyed by a digest and carries its text as ``martes:unitText``. The key is stable for
    one publication graph; the same unit in another publication gets that graph's node.
    """
    validate_graph_iri(graph_iri)
    if not unit:
        raise ValueError("a unit is not empty")
    digest = hashlib.sha256(unit.encode("utf-8")).hexdigest()
    return f"{graph_iri}/unit/{digest[:32]}"
