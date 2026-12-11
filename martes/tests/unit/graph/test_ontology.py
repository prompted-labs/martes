"""The versioned ontology document: the terms the graph is written under (D5, design §2.1).

The record is the contract's own shape; what this file adds is the two properties a reviewer
needs. First, the inventory is **closed and versioned**: the version the publish row carries is
the version the graph asserts, and an undeclared name cannot be minted. Second, every declared
object property is constrained by the shapes, so the inventory and the validation cannot drift.
"""

from __future__ import annotations

from importlib.resources import files

import pytest

from martes.contracts.ontology import NAMESPACE, REQUIRED_CLASSES
from martes.graph.ontology import (
    CLASSES,
    M3_ONTOLOGY,
    OBJECT_PROPERTIES,
    ONTOLOGY_VERSION,
    term,
)


def test_the_ontology_namespace_is_non_resolving_and_versioned() -> None:
    assert NAMESPACE == "https://martes.invalid/ontology/1#"
    assert NAMESPACE.endswith("/1#")  # the version lives in the namespace, not a comment
    assert M3_ONTOLOGY.namespace == NAMESPACE
    assert M3_ONTOLOGY.version == ONTOLOGY_VERSION == "1.2"


def test_every_contract_required_class_is_present() -> None:
    assert REQUIRED_CLASSES <= set(M3_ONTOLOGY.classes)
    assert "Crop" in M3_ONTOLOGY.classes  # round 2 §B.2
    assert "Sentence" in M3_ONTOLOGY.classes  # the range §2.1 leaves for sourceSentence


def test_the_term_inventory_is_unique_and_has_one_role_per_name() -> None:
    classes = set(M3_ONTOLOGY.classes)
    objects = set(M3_ONTOLOGY.object_properties)
    datatypes = set(M3_ONTOLOGY.datatype_properties)
    assert len(classes) == len(M3_ONTOLOGY.classes)
    assert len(objects) == len(M3_ONTOLOGY.object_properties)
    assert len(datatypes) == len(M3_ONTOLOGY.datatype_properties)
    assert not (classes & objects) and not (classes & datatypes)
    assert not (objects & datatypes)


def test_a_term_resolves_and_an_undeclared_name_is_refused() -> None:
    assert term("Claim") == NAMESPACE + "Claim"
    assert term("claimText") == NAMESPACE + "claimText"
    with pytest.raises(ValueError):
        term("NotATerm")


def test_every_object_property_is_constrained_by_the_shipped_shapes() -> None:
    shapes = (files("martes.graph") / "shapes.ttl").read_text(encoding="utf-8")
    for name in OBJECT_PROPERTIES:
        assert f"martes:{name}" in shapes, name


def test_every_class_but_property_is_the_target_of_a_shape() -> None:
    """``Property`` nodes are typed references with no property of their own to constrain.

    ``VocabularyTerm`` and ``Condition`` are the open-vocabulary anchors: their nodes carry their
    meaning in the record, not in new core predicates (round 1 §2), so a core shape for them would
    be vacuous — the meta-shape refuses that. Their shapes are derived per paper at V9. V8 emits
    the nodes themselves (a generated term node types as both anchors); that emission is proven in
    ``test_vocabulary_expansion.py``, not by a core shape here.
    """
    shapes = (files("martes.graph") / "shapes.ttl").read_text(encoding="utf-8")
    for name in CLASSES:
        if name in ("Property", "VocabularyTerm", "Condition"):
            continue
        assert f"sh:targetClass martes:{name}" in shapes, name
