"""The model-assisted merge path (design §2.5; plan S12).

A merge runs only on a deterministic failure, is anchored to the one exact key among its sources,
records its rule/prompt/model provenance, and starts pending. Two different deterministic keys
refuse the merge outright (D4's negative control); two names with no formula refuse it because no
key is recomputable; a review changes the status and nothing else.
"""

from __future__ import annotations

import pytest

from martes.contracts._types import EntityId
from martes.contracts.entity_identity import EntityIdentity
from martes.entity import (
    MergeOutcome,
    MergeRefusal,
    ResolvedMaterial,
    material_entity_id,
    material_key,
    merge_entity_id,
    propose_merge,
    resolve_mention,
    with_review_status,
)

CREATED_AT = "2026-12-07T10:00:00Z"
EVIDENCE = "val_" + "a" * 32


def _propose(mentions: list[str]) -> MergeOutcome:
    return propose_merge(
        mentions,
        rule_id="alias_to_formula",
        rule_version="1.0.0",
        prompt_id="entity.disambiguate",
        prompt_version="1.0.0",
        model_tag="qwen3:4b",
        evidence_ids=[EVIDENCE],
        created_at=CREATED_AT,
    )


def _formula_entity(mention: str) -> EntityId:
    resolution = resolve_mention(mention)
    assert isinstance(resolution, ResolvedMaterial)
    return resolution.entity_id


def test_a_name_and_a_formula_merge_on_the_formulas_exact_key() -> None:
    outcome = _propose(["anatase", "TiO2"])
    assert isinstance(outcome, EntityIdentity)
    formula_id = _formula_entity("TiO2")
    assert outcome.model_assisted is True
    assert outcome.material_key == material_key("TiO2") == "O2|Ti1"
    assert outcome.source_entity_ids == [formula_id]
    assert outcome.evidence_ids == [EVIDENCE]
    assert outcome.review_status == "pending"
    assert outcome.rule_id == "alias_to_formula" and outcome.model_tag == "qwen3:4b"
    assert outcome.entity_id == merge_entity_id(
        rule_id="alias_to_formula", material_key="O2|Ti1", source_entity_ids=[formula_id]
    )
    assert outcome.entity_id != formula_id


def test_two_different_compositions_are_refused_and_stay_distinct() -> None:
    outcome = _propose(["Fe2O3", "Fe3O4"])
    assert isinstance(outcome, MergeRefusal)
    assert outcome.reason_code == "merge_conflicting_deterministic_key"
    assert len(set(outcome.source_entity_ids)) == 2
    assert _formula_entity("Fe2O3") != _formula_entity("Fe3O4")


def test_two_names_without_a_formula_are_refused() -> None:
    outcome = _propose(["anatase", "rutile"])
    assert isinstance(outcome, MergeRefusal)
    assert outcome.reason_code == "merge_without_recomputable_key"
    assert outcome.source_entity_ids == ()


def test_a_merge_requires_a_deterministic_failure() -> None:
    outcome = _propose(["TiO2", "O2Ti1"])
    assert isinstance(outcome, MergeRefusal)
    assert outcome.reason_code == "merge_not_needed"


def test_a_merge_needs_two_distinct_sources() -> None:
    outcome = _propose(["anatase"])
    assert isinstance(outcome, MergeRefusal)
    assert outcome.reason_code == "merge_sources_insufficient"


def test_the_merged_key_is_recomputable_from_its_sources() -> None:
    outcome = _propose(["anatase", "TiO2"])
    assert isinstance(outcome, EntityIdentity)
    assert outcome.material_key is not None
    assert material_entity_id(outcome.material_key) in outcome.source_entity_ids


def test_the_merge_is_deterministic() -> None:
    assert _propose(["anatase", "TiO2"]) == _propose(["anatase", "TiO2"])


def test_review_moves_the_status_and_not_the_identity() -> None:
    outcome = _propose(["anatase", "TiO2"])
    assert isinstance(outcome, EntityIdentity)
    confirmed = with_review_status(outcome, "confirmed")
    assert confirmed.review_status == "confirmed"
    assert confirmed.entity_id == outcome.entity_id
    assert confirmed.material_key == outcome.material_key
    assert confirmed.source_entity_ids == outcome.source_entity_ids
    assert confirmed.created_at == outcome.created_at


def test_a_deterministic_identity_has_no_review_transition() -> None:
    deterministic = EntityIdentity(
        entity_id=material_entity_id("O2|Ti1"),
        material_key="O2|Ti1",
        model_assisted=False,
        source_entity_ids=[],
        rule_id=None,
        rule_version=None,
        evidence_ids=[],
        review_status="confirmed",
        prompt_id=None,
        prompt_version=None,
        model_tag=None,
        created_at=CREATED_AT,
    )
    with pytest.raises(ValueError):
        with_review_status(deterministic, "pending")
