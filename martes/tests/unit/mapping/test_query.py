"""The cross-paper query path: fixed templates, typed substitutions, a separate unmapped bucket."""

from __future__ import annotations

from collections.abc import Iterable, Iterator, Sequence
from pathlib import Path

import pytest
from mapping_support import (
    OTHER_PUBLICATION_ID,
    PUBLICATION_ID,
    World,
    make_world,
    term,
    term_node_quad,
    triple_quad,
)

from martes.contracts.paper_vocabulary import VocabularyTerm
from martes.contracts.term_mapping import TermMapping
from martes.graph.iri import publication_graph_iri, term_iri, value_iri
from martes.mapping.core import target_ref_for, unit_local
from martes.mapping.log import append_mapping
from martes.mapping.mapping_pass import MappingPassResult, run_mapping_pass
from martes.mapping.query import (
    cross_paper_answer,
    paper_term_triples,
    paper_vocabulary_of_publication,
)
from martes.obs import run_scope
from martes.state.term_mapping_schema import TermMappingRow, append_term_mapping
from martes.state.term_occurrence_schema import write_term_occurrences

RUN_ID = "mapping1"
RDF_TYPE = "http://www.w3.org/1999/02/22-rdf-syntax-ns#type"
VALUE_ID = "val_" + "c" * 32


@pytest.fixture
def world(tmp_path: Path) -> Iterator[World]:
    built = make_world(tmp_path)
    try:
        yield built
    finally:
        built.database.close()


def _publish_paper(
    world: World, publication_id: str, term_id: str, value_id: str, text: str
) -> None:
    graph = publication_graph_iri(publication_id)
    term_node = term_iri(graph, term_id)
    value_node = value_iri(graph, value_id)
    quads = term_node_quad(graph, term_node)
    quads.append(triple_quad(graph, value_node, term_node, text, literal=True))
    world.graph.publish_quads(graph, quads)


def _map(
    world: World,
    terms: Sequence[VocabularyTerm],
    proposals: Iterable[TermMapping] = (),
) -> MappingPassResult:
    with run_scope(RUN_ID):
        return run_mapping_pass(
            world.database,
            world.audit,
            publication_id=PUBLICATION_ID,
            terms=terms,
            proposals=proposals,
        )


def test_paper_vocabulary_of_publication_lists_the_graphs_term_nodes(world: World) -> None:
    unit = term("unit", "eV")
    klass = term("class", "material")
    graph = publication_graph_iri(PUBLICATION_ID)
    value_node = value_iri(graph, VALUE_ID)
    quads = term_node_quad(graph, term_iri(graph, unit.term_id))
    quads += term_node_quad(graph, term_iri(graph, klass.term_id))
    quads.append(triple_quad(graph, value_node, RDF_TYPE, term_iri(graph, klass.term_id)))
    world.graph.publish_quads(graph, quads)

    assert paper_vocabulary_of_publication(world.graph, PUBLICATION_ID) == tuple(
        sorted({unit.term_id, klass.term_id})
    )


def test_paper_term_triples_returns_every_position_a_term_appears_in(world: World) -> None:
    unit = term("unit", "eV")
    klass = term("class", "material")
    graph = publication_graph_iri(PUBLICATION_ID)
    unit_node = term_iri(graph, unit.term_id)
    class_node = term_iri(graph, klass.term_id)
    value_node = value_iri(graph, VALUE_ID)
    quads = term_node_quad(graph, unit_node) + term_node_quad(graph, class_node)
    quads.append(triple_quad(graph, value_node, unit_node, "150", literal=True))
    quads.append(triple_quad(graph, value_node, RDF_TYPE, class_node))
    world.graph.publish_quads(graph, quads)

    unit_triples = paper_term_triples(world.graph, PUBLICATION_ID, unit.term_id)
    assert (value_node, unit_node, "150") in {
        (item.subject, item.predicate, item.object) for item in unit_triples
    }
    class_triples = paper_term_triples(world.graph, PUBLICATION_ID, klass.term_id)
    assert (value_node, RDF_TYPE, class_node) in {
        (item.subject, item.predicate, item.object) for item in class_triples
    }


def test_the_cross_paper_answer_unions_one_query_per_mapped_term(world: World) -> None:
    unit = term("unit", "eV")
    _publish_paper(world, PUBLICATION_ID, unit.term_id, VALUE_ID, "150")
    _publish_paper(world, OTHER_PUBLICATION_ID, unit.term_id, "val_" + "d" * 32, "200")
    write_term_occurrences(world.database, PUBLICATION_ID, (unit.term_id,))
    write_term_occurrences(world.database, OTHER_PUBLICATION_ID, (unit.term_id,))
    _map(world, [unit])

    answer = cross_paper_answer(
        world.database, world.graph, publication_id=PUBLICATION_ID, terms=[unit]
    )
    (mapped,) = answer.mapped
    assert mapped.target_ref == target_ref_for("unit", unit_local("eV"))
    assert {item.publication_id for item in mapped.triples} == {
        PUBLICATION_ID,
        OTHER_PUBLICATION_ID,
    }
    assert {item.object for item in mapped.triples if item.predicate.endswith(unit.term_id)} == {
        "150",
        "200",
    }
    assert answer.unmapped == ()


def test_unmapped_terms_are_a_separate_bucket_never_unioned(world: World) -> None:
    mapped_term = term("unit", "eV")
    unmapped_term = term("predicate", "fancy metric")
    _publish_paper(world, PUBLICATION_ID, mapped_term.term_id, VALUE_ID, "150")
    _publish_paper(world, PUBLICATION_ID, unmapped_term.term_id, "val_" + "e" * 32, "9")
    write_term_occurrences(
        world.database, PUBLICATION_ID, (mapped_term.term_id, unmapped_term.term_id)
    )
    _map(world, [mapped_term])

    answer = cross_paper_answer(
        world.database,
        world.graph,
        publication_id=PUBLICATION_ID,
        terms=[mapped_term, unmapped_term],
    )
    (mapped,) = answer.mapped
    assert mapped.term_ids == (mapped_term.term_id,)
    assert all(item.term_id == mapped_term.term_id for item in mapped.triples)
    assert [entry.term_id for entry in answer.unmapped] == [unmapped_term.term_id]
    # The partition: every asked term is in exactly one bucket.
    assert sum(len(item.term_ids) for item in answer.mapped) + len(answer.unmapped) == 2


def test_a_review_is_inert_for_a_publication_it_does_not_confirm(world: World) -> None:
    target_ref = target_ref_for("unit", unit_local("eV"))
    unit = term("unit", "eV")
    append_term_mapping(
        world.database,
        TermMappingRow(
            source_term_id=unit.term_id,
            target_kind="unit",
            target_ref=target_ref,
            relation="exact",
            status="review_confirmed",
            evidence_kind="review",
            created_at="2026-12-10T00:00:00Z",
            origin_publication=PUBLICATION_ID,
            confirmed_for=(PUBLICATION_ID,),
        ),
    )
    from_other = cross_paper_answer(
        world.database, world.graph, publication_id=OTHER_PUBLICATION_ID, terms=[unit]
    )
    assert from_other.mapped == ()
    assert [entry.reason for entry in from_other.unmapped] == ["no_active_mapping"]
    from_confirmed = cross_paper_answer(
        world.database, world.graph, publication_id=PUBLICATION_ID, terms=[unit]
    )
    assert [item.target_ref for item in from_confirmed.mapped] == [target_ref]


def test_a_reviewed_mapping_appends_a_keyed_audit_row(world: World) -> None:
    unit = term("unit", "eV")
    entry = TermMapping.model_validate(
        {
            "source_term_id": unit.term_id,
            "target_kind": "unit",
            "target_ref": target_ref_for("unit", unit_local("eV")),
            "relation": "exact",
            "status": "review_confirmed",
            "evidence_kind": "review",
            "origin_publication": PUBLICATION_ID,
            "scope": "global",
            "confirmed_for": [PUBLICATION_ID],
        }
    )
    with run_scope(RUN_ID):
        appended = append_mapping(world.database, world.audit, entry)
    assert appended.row.status == "review_confirmed"
    assert appended.mapping_digest
