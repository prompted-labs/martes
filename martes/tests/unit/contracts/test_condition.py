"""The typed measurement condition and its canonical identity (Ruling 2).

The condition is one closed shape shared by ``ExtractedValue`` and ``Claim``: a numeric kind with
an amount and unit, and/or one of four labels. Its reading is code's, not the model's — a rate
written ``0.2°C`` is the C-rate ``0.2 C``, never a temperature — and no unknown kind, label or
empty condition can widen the vocabulary.
"""

from __future__ import annotations

from typing import Any

import pytest
from pydantic import ValidationError

from martes.contracts._types import Condition, condition_identity
from martes.contracts.claim_set import Claim, ClaimifyTrace, ClaimSet, ClaimSource
from martes.contracts.extraction import ExtractedValue, Extraction, SourceSpan

PUB = "pub_" + "a" * 32
HASH = "a" * 64


def test_a_rate_written_with_a_degree_sign_reads_as_a_c_rate() -> None:
    """``0.2°C`` is the C-rate ``0.2 C``, not a temperature: the kind stays ``rate``."""
    condition = Condition(kind="rate", amount=0.2, unit="°C")
    assert condition.kind == "rate"
    assert condition.unit == "C"
    assert condition_identity([condition]) == condition_identity(
        [Condition(kind="rate", amount=0.2, unit="C")]
    )


def test_a_temperature_keeps_its_spelling() -> None:
    """The rewrite is scoped to ``rate``; a real temperature is not a C-rate."""
    assert Condition(kind="temperature", amount=25.0, unit="°C").unit == "°C"


def test_an_unknown_kind_fails_closed() -> None:
    with pytest.raises(ValidationError):
        Condition(kind="pressure", amount=1.0, unit="bar")


def test_an_unknown_label_fails_closed() -> None:
    with pytest.raises(ValidationError):
        Condition(qualifier="after_rest")


def test_an_empty_condition_fails_closed() -> None:
    with pytest.raises(ValidationError):
        Condition()


def test_a_numeric_condition_needs_an_amount_and_a_unit() -> None:
    with pytest.raises(ValidationError):
        Condition(kind="rate")
    with pytest.raises(ValidationError):
        Condition(kind="voltage", amount=3.2)


def test_a_label_only_condition_is_accepted() -> None:
    assert Condition(qualifier="initial").qualifier == "initial"


def test_a_numeric_condition_may_also_carry_one_label() -> None:
    condition = Condition(kind="rate", amount=0.2, unit="C", qualifier="discharge")
    assert (condition.kind, condition.qualifier) == ("rate", "discharge")


def test_identity_ignores_order_and_is_empty_when_unstated() -> None:
    rate = Condition(kind="rate", amount=0.2, unit="C")
    cycles = Condition(kind="cycle_count", amount=500.0, unit="cycles")
    assert condition_identity([]) == ""
    assert condition_identity([rate, cycles]) == condition_identity([cycles, rate])
    assert condition_identity([rate]) != condition_identity([cycles])
    # The unstated bucket is a real value, never a wildcard over every condition.
    assert condition_identity([]) != condition_identity([rate])


def _extracted(**over: Any) -> dict[str, Any]:
    values: dict[str, Any] = {
        "value_id": "val_" + "a" * 32,
        "property_id": "specific_capacity",
        "value": 150.0,
        "unit": "mAh/g",
        "quote": "The specific capacity is 150 mAh/g.",
        "confidence": "high",
        "material_mention": None,
        "material_key": None,
        "material_entity_id": None,
        "source": SourceSpan(
            page=1,
            section="results",
            sentence_hash=HASH,
            origin="text",
            span_id="spn_" + "a" * 32,
        ),
        "disposition": "asserted",
        "conflict_group_id": None,
        "prompt_id": "martes.prompt.extraction",
        "prompt_version": "0.3.0",
        "model_tag": "glm-5.3-flash:cloud",
    }
    values.update(over)
    return values


def _claim(**over: Any) -> dict[str, Any]:
    values: dict[str, Any] = {
        "claim_id": "clm_" + "a" * 32,
        "publication_id": PUB,
        "doi": "10.1234/example",
        "material_mention": "LiFePO4",
        "material_key": None,
        "material_entity_id": None,
        "property_id": "specific_capacity",
        "value": 150.0,
        "unit": "mAh/g",
        "statement": "LiFePO4 has a specific capacity of 150 mAh/g.",
        "source": ClaimSource(
            sentence_hash=HASH,
            span_id="spn_" + "a" * 32,
            page=1,
            section="results",
            origin="text",
        ),
        "decomposition_index": 0,
        "claimify": ClaimifyTrace(
            selection="selected",
            disambiguation="resolved",
            stage_prompt_ids=["martes.prompt.claimify_select"],
        ),
        "verification": "verified",
        "withheld_reason": None,
        "graph_node_id": None,
        "qdrant_point_id": None,
        "prompt_id": "martes.prompt.claim_set",
        "prompt_version": "0.2.0",
        "model_tag": "glm-5.3-flash:cloud",
    }
    values.update(over)
    return values


_FIVE = [{"kind": "rate", "amount": 0.2, "unit": "C"}] * 5


def test_a_value_carries_at_most_four_conditions() -> None:
    assert ExtractedValue.model_validate(_extracted(conditions=_FIVE[:4])).conditions
    with pytest.raises(ValidationError):
        ExtractedValue.model_validate(_extracted(conditions=_FIVE))


def test_a_claim_carries_at_most_four_conditions() -> None:
    assert Claim.model_validate(_claim(conditions=_FIVE[:4])).conditions
    with pytest.raises(ValidationError):
        Claim.model_validate(_claim(conditions=_FIVE))


def test_the_widened_contracts_are_version_two() -> None:
    assert Extraction.contract_id == "martes.extraction/2"
    assert ClaimSet.contract_id == "martes.claim_set/2"
