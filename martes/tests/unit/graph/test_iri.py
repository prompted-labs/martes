"""The IRI scheme: derived ids, the built graph IRI, and the no-suffix validation (D5, O-SEC3-3).

Two-sided throughout: the round-5 A5 correction is that a negative alone cannot distinguish a
correct constructor from one that raises on everything, so each constructor has a positive that
returns the exact expected IRI as well as a negative that refuses a malformed one.
"""

from __future__ import annotations

import hashlib

import pytest

from martes.graph.errors import InvalidGraphIri, InvalidPublicationId
from martes.graph.iri import (
    GRAPH_IRI_FOR,
    claim_iri,
    crop_iri,
    material_iri,
    property_iri,
    publication_graph_iri,
    publication_id_for_doi,
    sentence_iri,
    term_iri,
    unit_iri,
    validate_graph_iri,
    value_iri,
)

ZERO_ID = "pub_" + "0" * 32
GRAPH = GRAPH_IRI_FOR.format(publication_id=ZERO_ID)


def test_publication_id_is_derived_from_the_doi_and_deterministic() -> None:
    digest = hashlib.sha256(b"10.1234/example").hexdigest()
    assert publication_id_for_doi("10.1234/example") == "pub_" + digest[:32]
    assert publication_id_for_doi("  10.1234/EXAMPLE \n") == publication_id_for_doi(
        "10.1234/example"
    )


def test_two_different_dois_get_different_publication_ids() -> None:
    assert publication_id_for_doi("10.1234/a") != publication_id_for_doi("10.1234/b")


def test_term_iri_is_namespaced_per_publication() -> None:
    term_id = "trm_" + "a" * 32
    other_graph = publication_graph_iri("pub_" + "1" * 32)
    assert term_iri(GRAPH, term_id) == f"{GRAPH}/term/{term_id}"
    # One global term id, two publications: distinct IRIs (the unit_iri precedent).
    assert term_iri(other_graph, term_id) != term_iri(GRAPH, term_id)


@pytest.mark.parametrize("bad", ["trm_trm_" + "a" * 32, "a" * 32, "trm_" + "A" * 32])
def test_term_iri_refuses_a_malformed_term_id(bad: str) -> None:
    with pytest.raises(ValueError):
        term_iri(GRAPH, bad)


def test_graph_iri_is_built_from_the_id_exactly() -> None:
    assert publication_graph_iri(ZERO_ID) == ("https://martes.invalid/publication/pub_" + "0" * 32)


@pytest.mark.parametrize(
    "bad",
    [
        "pub_" + "0" * 32 + ">",
        "pub_" + "0" * 31,
        "pub_" + "G" * 32,
        "pub_" + "0" * 32 + "/staging",
        "",
    ],
)
def test_graph_iri_refuses_anything_outside_the_publication_pattern(bad: str) -> None:
    with pytest.raises(InvalidPublicationId):
        publication_graph_iri(bad)


def test_validate_graph_iri_accepts_the_one_graph_and_refuses_a_tail() -> None:
    assert validate_graph_iri(GRAPH) == GRAPH
    # A node IRI is beneath the graph, but it is not a graph: no suffix is a graph name.
    with pytest.raises(InvalidGraphIri):
        validate_graph_iri(GRAPH + "/crop/crp_" + "0" * 32)
    with pytest.raises(InvalidGraphIri):
        validate_graph_iri(GRAPH + ">")


def test_validate_graph_iri_refuses_a_non_string() -> None:
    with pytest.raises(InvalidGraphIri):
        validate_graph_iri(123)
    with pytest.raises(InvalidGraphIri):
        validate_graph_iri(None)


def test_every_node_iri_is_beneath_its_publication_graph() -> None:
    assert value_iri(GRAPH, "val_" + "1" * 32) == GRAPH + "/value/val_" + "1" * 32
    assert claim_iri(GRAPH, "clm_" + "2" * 32) == GRAPH + "/claim/clm_" + "2" * 32
    assert crop_iri(GRAPH, "crp_" + "3" * 32) == GRAPH + "/crop/crp_" + "3" * 32
    assert material_iri(GRAPH, "mat_" + "4" * 32) == GRAPH + "/material/mat_" + "4" * 32
    assert property_iri(GRAPH, "conductivity") == GRAPH + "/property/conductivity"
    digest = hashlib.sha256(b"x").hexdigest()
    assert sentence_iri(GRAPH, digest) == GRAPH + "/sentence/" + digest


def test_unit_iri_is_keyed_by_the_unit_text_so_any_unit_is_iri_safe() -> None:
    iri = unit_iri(GRAPH, "W/(m*K)")
    assert iri == GRAPH + "/unit/" + hashlib.sha256(b"W/(m*K)").hexdigest()[:32]
    assert iri == unit_iri(GRAPH, "W/(m*K)")
    assert iri != unit_iri(GRAPH, "S/cm")


def test_a_node_constructor_refuses_a_local_name_that_is_not_its_kind() -> None:
    with pytest.raises(ValueError):
        claim_iri(GRAPH, "nope")
    with pytest.raises(ValueError):
        property_iri(GRAPH, "Not-An-Identifier")
    with pytest.raises(InvalidGraphIri):
        value_iri("https://elsewhere.example/x", "val_" + "0" * 32)
