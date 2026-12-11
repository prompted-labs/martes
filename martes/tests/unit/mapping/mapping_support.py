"""World builder for the mapping-layer tests (V10). Offline: no model call, no network.

A non-``conftest`` module so the test imports it by bare name (pytest's rootdir-less layout) and
mypy resolves it from ``tests/unit/mapping`` (the ``mypy_path`` entry).
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from pyoxigraph import Literal, NamedNode, Quad

from martes.audit import AuditKey, AuditWriter
from martes.contracts.paper_vocabulary import VocabularyTerm, term_id_for
from martes.contracts.publish import Publication
from martes.evidence.cas import ContentStore
from martes.graph.store import GraphStore
from martes.state.database import Database
from martes.state.datadir import DataDirectory, prepare_data_directory
from martes.state.publication_schema import ensure_publication_schema, write_publication
from martes.state.term_mapping_schema import ensure_term_mapping_schema
from martes.state.term_occurrence_schema import ensure_term_occurrence_schema

PUBLICATION_ID = "pub_" + "a" * 32
OTHER_PUBLICATION_ID = "pub_" + "b" * 32
STAGED_AT = "2026-12-10T00:00:00Z"
AUDIT_KEY_TEXT = "mapping-layer-unit-tests-0123456789"
SENTENCE_HASH = "a" * 64
SPAN_ID = "spn_" + "b" * 32


@dataclass(frozen=True)
class World:
    directory: DataDirectory
    database: Database
    cas: ContentStore
    graph: GraphStore
    audit: AuditWriter

    @property
    def key(self) -> AuditKey:
        return AuditKey(AUDIT_KEY_TEXT)


def _publication(publication_id: str) -> Publication:
    return Publication(
        publication_id=publication_id,
        doi="10.1234/example",
        inbox_job_id="inbox:run1:1",
        pdf_sha256=None,
        parse_sha256=None,
        markdown_sha256=None,
        jsonld_sha256=None,
        ontology_version=None,
        graph_iri=None,
        value_count=0,
        crop_count=0,
        claim_count=0,
        point_count=0,
        state="staged",
        failed_stage=None,
        reason_code=None,
        staged_at=STAGED_AT,
        committed_at=None,
    )


def make_world(root: Path) -> World:
    directory = prepare_data_directory(root / "data")
    database = Database.open(directory)
    ensure_publication_schema(database)
    ensure_term_mapping_schema(database)
    ensure_term_occurrence_schema(database)
    write_publication(database, _publication(PUBLICATION_ID))
    write_publication(database, _publication(OTHER_PUBLICATION_ID))
    return World(
        directory=directory,
        database=database,
        cas=ContentStore(directory),
        graph=GraphStore(directory),
        audit=AuditWriter(database, AuditKey(AUDIT_KEY_TEXT)),
    )


def term(
    kind: str,
    label: str,
    *,
    surfaces: Sequence[str] | None = None,
    applies_to: str = "value",
) -> VocabularyTerm:
    """One generated term whose id is the shared derivation (the structural invariant)."""
    forms = sorted(set(surfaces if surfaces is not None else (label,)))
    return VocabularyTerm.model_validate(
        {
            "term_id": term_id_for(kind, label, forms),
            "kind": kind,
            "applies_to": applies_to,
            "canonical_label": label,
            "canonical_surface_forms": forms,
            "definition": None,
            "grounding": {
                "sentence_hash": SENTENCE_HASH,
                "span_id": SPAN_ID,
                "page": 1,
                "origin": "text",
            },
            "domain_class_term_id": None,
            "spine_anchor": None,
        }
    )


def term_node_quad(graph_iri: str, term_iri: str, *, condition: bool = False) -> list[Quad]:
    """The ``a martes:VocabularyTerm`` declaration (and optional ``a martes:Condition``)."""
    rdf_type = NamedNode("http://www.w3.org/1999/02/22-rdf-syntax-ns#type")
    declaration = NamedNode("https://martes.invalid/ontology/1#VocabularyTerm")
    quads = [
        Quad(
            NamedNode(term_iri),
            rdf_type,
            declaration,
            NamedNode(graph_iri),
        )
    ]
    if condition:
        quads.append(
            Quad(
                NamedNode(term_iri),
                rdf_type,
                NamedNode("https://martes.invalid/ontology/1#Condition"),
                NamedNode(graph_iri),
            )
        )
    return quads


def triple_quad(
    graph_iri: str, subject: str, predicate: str, obj: str, *, literal: bool = False
) -> Quad:
    return Quad(
        NamedNode(subject),
        NamedNode(predicate),
        Literal(obj) if literal else NamedNode(obj),
        NamedNode(graph_iri),
    )
