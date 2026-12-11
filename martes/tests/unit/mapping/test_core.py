"""The shipped core identities and the deterministic label fold (V10; round 1 §5; S-O4)."""

from __future__ import annotations

from collections import Counter

from martes.mapping.core import (
    canonical_label,
    core_identities,
    exact_label_target,
    is_core_target,
    target_kind_for,
    target_ref_for,
    unit_local,
)


def test_the_shipped_target_set_is_the_registry_and_the_core_spine() -> None:
    counts = Counter(identity.target_kind for identity in core_identities())
    assert counts == {"property": 19, "unit": 11, "condition": 8, "class": 8}
    assert len({identity.ref for identity in core_identities()}) == len(core_identities())


def test_exact_label_is_the_same_kind_and_the_canonical_fold() -> None:
    assert exact_label_target("class", "Material") == "class:Material"
    assert exact_label_target("class", "material") == "class:Material"
    assert exact_label_target("unit", "eV") == target_ref_for("unit", unit_local("eV"))
    assert exact_label_target("condition", "Temperature") == "condition:temperature"


def test_a_predicate_or_relation_never_folds_to_a_property_by_label() -> None:
    # S-O4: the deterministic fold is refused; a property target needs mapped_core + review.
    assert exact_label_target("predicate", "band gap") is None
    assert exact_label_target("relation", "band gap") is None


def test_an_unknown_label_does_not_guess() -> None:
    assert exact_label_target("class", "made up class") is None
    assert exact_label_target("condition", "pressure") is None


def test_the_term_kind_maps_to_its_core_kind() -> None:
    assert target_kind_for("class") == "class"
    assert target_kind_for("unit") == "unit"
    assert target_kind_for("condition") == "condition"
    assert target_kind_for("predicate") == "property"
    assert target_kind_for("relation") == "property"


def test_a_unit_target_local_is_the_graph_node_digest_key() -> None:
    # The audit row refuses ``/``; a unit spelling such as ``mAh/g`` is carried as its digest.
    assert unit_local("mAh/g") == unit_local("mAh/g")
    assert "/" not in unit_local("mAh/g")
    assert len(unit_local("mAh/g")) == 32


def test_a_term_id_or_a_paper_iri_is_not_a_core_target() -> None:
    assert is_core_target("property", "property:band_gap") is True
    assert is_core_target("property", "trm_" + "a" * 32) is False
    assert is_core_target("property", "https://martes.invalid/publication/pub_" + "a" * 32) is False
    assert is_core_target("unit", "property:band_gap") is False


def test_canonical_label_is_nfc_casefold_and_whitespace_collapsed() -> None:
    assert canonical_label("  Band   GAP ") == "band gap"
    assert canonical_label("Å") == "å"
