"""The query path: a paper's vocabulary, a term's triples, and the cross-paper answer (V10).

Two shipped templates, both single-graph and bound one term per variable (Ruling 5: no query
string is assembled and no VALUES list is attempted):

* ``paper_vocabulary_of_publication`` — the term nodes one publication graph carries;
* ``paper_term_triples`` — every triple of one publication graph in which a term node appears.

The cross-paper path is **code**. An asked term's effective mapping gives a core target; the other
terms active for that target are collected from the log; each term's publications come from
``term_occurrences``; the fixed template runs once per (publication, term) with a typed IRI
substitution and the rows are unioned in code. A term with no active mapping — or a conflicted
fold — is returned in a **separate** ``unmapped`` bucket and is never unioned into an answer. The
term IRI is always built under its own publication's graph, so no paper can name another paper's
node (no paper→paper edge).
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Sequence
from typing import Final

from pyoxigraph import NamedNode, Variable

from martes.contracts.paper_vocabulary import VocabularyTerm
from martes.graph.iri import publication_graph_iri, term_iri
from martes.graph.store import GraphStore
from martes.mapping.activation import effective_views
from martes.mapping.results import CrossPaperAnswer, MappedTerm, TermTriple, UnmappedTerm
from martes.state.database import Database
from martes.state.term_mapping_schema import TermMappingRow, read_term_mappings
from martes.state.term_occurrence_schema import read_publications_for_term

__all__ = [
    "cross_paper_answer",
    "paper_term_triples",
    "paper_vocabulary_of_publication",
]

_TERM_LOCAL: Final = re.compile(r"/term/(trm_[0-9a-f]{32})$")


def paper_vocabulary_of_publication(store: GraphStore, publication_id: str) -> tuple[str, ...]:
    """The global ``term_id`` of every term node in one publication graph, sorted."""
    rows = store.query_template("paper_vocabulary_of_publication", publication_id=publication_id)
    term_ids: list[str] = []
    for row in rows:
        match = _TERM_LOCAL.search(str(row[0].value))
        if match is None:
            raise ValueError("a vocabulary node IRI does not carry a term id")
        term_ids.append(match.group(1))
    return tuple(sorted(set(term_ids)))


def paper_term_triples(
    store: GraphStore, publication_id: str, term_id: str
) -> tuple[TermTriple, ...]:
    """Every triple in ``publication_id``'s graph that names ``term_id``'s node, in any position."""
    iri = term_iri(publication_graph_iri(publication_id), term_id)
    rows = store.query_template(
        "paper_term_triples",
        {Variable("term"): NamedNode(iri)},
        publication_id=publication_id,
    )
    return tuple(
        TermTriple(
            publication_id=publication_id,
            term_id=term_id,
            subject=str(row[1].value),
            predicate=str(row[2].value),
            object=str(row[3].value),
        )
        for row in rows
    )


def _target_triples(
    database: Database,
    store: GraphStore,
    class_term_ids: Sequence[str],
    publication_id: str,
) -> tuple[TermTriple, ...]:
    seen: set[tuple[str, str, str, str, str]] = set()
    unioned: list[TermTriple] = []
    for term_id in class_term_ids:
        for occurrence_publication in read_publications_for_term(database, term_id):
            for triple in paper_term_triples(store, occurrence_publication, term_id):
                key = (
                    triple.publication_id,
                    triple.term_id,
                    triple.subject,
                    triple.predicate,
                    triple.object,
                )
                if key in seen:
                    continue
                seen.add(key)
                unioned.append(triple)
    return tuple(
        sorted(
            unioned,
            key=lambda item: (
                item.publication_id,
                item.term_id,
                item.subject,
                item.predicate,
                item.object,
            ),
        )
    )


def cross_paper_answer(
    database: Database,
    store: GraphStore,
    *,
    publication_id: str,
    terms: Iterable[VocabularyTerm],
    rows: Iterable[TermMappingRow] | None = None,
) -> CrossPaperAnswer:
    """Resolve the asked terms through the mapping; mapped and unmapped are a partition."""
    entries = tuple(rows) if rows is not None else tuple(read_term_mappings(database))
    views = effective_views(entries, publication_id)

    mapped_targets: dict[str, list[str]] = {}
    unmapped: list[UnmappedTerm] = []
    for term in terms:
        view = views.get(term.term_id)
        if view is not None and view.conflicted:
            unmapped.append(
                UnmappedTerm(
                    publication_id=publication_id,
                    term_id=term.term_id,
                    canonical_label=term.canonical_label,
                    kind=term.kind,
                    reason="conflicted",
                )
            )
            continue
        target = None if view is None else view.active_target
        if target is None:
            unmapped.append(
                UnmappedTerm(
                    publication_id=publication_id,
                    term_id=term.term_id,
                    canonical_label=term.canonical_label,
                    kind=term.kind,
                    reason="no_active_mapping",
                )
            )
            continue
        mapped_targets.setdefault(target, []).append(term.term_id)

    mapped: list[MappedTerm] = []
    for target in sorted(mapped_targets):
        class_term_ids = tuple(
            sorted(
                source
                for source, view in views.items()
                if view.active_target == target and not view.conflicted
            )
        )
        mapped.append(
            MappedTerm(
                target_ref=target,
                term_ids=tuple(sorted(set(mapped_targets[target]))),
                triples=_target_triples(database, store, class_term_ids, publication_id),
            )
        )
    return CrossPaperAnswer(mapped=tuple(mapped), unmapped=tuple(unmapped))
