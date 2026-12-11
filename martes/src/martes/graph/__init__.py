"""The M3 graph foundation: ontology, IRIs, expander, store and templates (plan S14; D5).

``ontology`` is the versioned term inventory the graph is written under; ``iri`` builds every
derived IRI and validates the publication graph; ``jsonld`` expands an inline-context document
(no remote fetch by construction); ``expand`` turns typed records into the document and quads
and decides what is an asserted fact; ``store`` is the one writer of the embedded Oxigraph store
and its template-only SPARQL surface.

``martes.graph.shapes`` is imported explicitly, not here: it imports ``rdflib`` and ``pyshacl``
lazily so a missing dependency is a named error at the validation call rather than an
``ImportError`` when the package is imported (the same discipline ``martes.obs.telemetry`` uses).
"""

from __future__ import annotations

from martes.graph.errors import (
    GraphError,
    GraphIriNotApplicable,
    GraphIriRequired,
    InvalidGraphIri,
    InvalidPublicationId,
    ShaclViolation,
    TemplateRefused,
)
from martes.graph.expand import (
    Expansion,
    claims_document,
    expand_claims,
    expand_graph,
    graph_document,
)
from martes.graph.iri import (
    publication_graph_iri,
    publication_id_for_doi,
    validate_graph_iri,
)
from martes.graph.ontology import M3_ONTOLOGY, ONTOLOGY_VERSION
from martes.graph.store import GraphStore

__all__ = [
    "M3_ONTOLOGY",
    "ONTOLOGY_VERSION",
    "Expansion",
    "GraphError",
    "GraphIriNotApplicable",
    "GraphIriRequired",
    "GraphStore",
    "InvalidGraphIri",
    "InvalidPublicationId",
    "ShaclViolation",
    "TemplateRefused",
    "claims_document",
    "expand_claims",
    "expand_graph",
    "graph_document",
    "publication_graph_iri",
    "publication_id_for_doi",
    "validate_graph_iri",
]
