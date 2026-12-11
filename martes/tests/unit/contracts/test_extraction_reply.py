"""``martes.extraction_reply/1``: content only, capped, and closed to every code-owned field.

The reply is what the model may emit (V14j D1); the stage maps it into the unchanged
``martes.extraction/2`` record. These tests pin the fail-closed shape: no code-owned field may be
supplied, the item list is capped, the input-format echo is the ``/1`` document id, and the model
names exactly the content fields.
"""

from __future__ import annotations

from typing import Any

import pytest
from pydantic import ValidationError

from martes.contracts import CONTRACTS
from martes.contracts.extraction_reply import ExtractionReply, ReplyItem
from martes.extraction.passages import INPUT_FORMAT

INPUT = "martes.prompt_input.extraction/1"
PUB = "pub_" + "a" * 32
PROFILE = "profile.m3.1"

# Every field code owns under D1: a reply that carries one is refused, never repaired.
CODE_OWNED = (
    "value_id",
    "span_id",
    "quote",
    "source",
    "material_key",
    "material_entity_id",
    "disposition",
    "conflict_group_id",
    "prompt_id",
    "prompt_version",
    "model_tag",
)


def _item(**overrides: Any) -> dict[str, Any]:
    item: dict[str, Any] = {
        "sentence_id": "s1",
        "property_id": "specific_capacity",
        "value": 150.0,
        "unit": "mAh/g",
        "conditions": [{"kind": "rate", "amount": 0.2, "unit": "C"}],
        "confidence": "high",
        "material_mention": "LiFePO4",
    }
    item.update(overrides)
    return item


def _reply(**overrides: Any) -> dict[str, Any]:
    document: dict[str, Any] = {
        "input": INPUT,
        "profile_id": PROFILE,
        "publication_id": PUB,
        "items": [_item()],
    }
    document.update(overrides)
    return document


def test_the_reply_is_the_registered_llm_contract() -> None:
    assert CONTRACTS["martes.extraction_reply/1"] is ExtractionReply
    assert ExtractionReply.contract_id == "martes.extraction_reply/1"


def test_a_content_only_reply_validates_without_any_code_owned_field() -> None:
    reply = ExtractionReply.model_validate(_reply())
    item = reply.items[0]
    assert (item.sentence_id, item.property_id, item.value, item.unit) == (
        "s1",
        "specific_capacity",
        150.0,
        "mAh/g",
    )
    assert (item.confidence, item.material_mention) == ("high", "LiFePO4")


def test_the_reply_names_exactly_the_content_fields() -> None:
    assert set(ExtractionReply.model_fields) == {
        "input",
        "profile_id",
        "publication_id",
        "items",
    }
    assert set(ReplyItem.model_fields) == {
        "sentence_id",
        "property_id",
        "value",
        "unit",
        "conditions",
        "confidence",
        "material_mention",
    }


@pytest.mark.parametrize("field", CODE_OWNED)
def test_a_reply_item_carrying_a_code_owned_field_is_refused(field: str) -> None:
    document = _reply(items=[_item(**{field: "code-owned"})])
    with pytest.raises(ValidationError) as caught:
        ExtractionReply.model_validate(document)
    assert [error["type"] for error in caught.value.errors()] == ["extra_forbidden"]


def test_a_top_level_code_owned_field_is_refused() -> None:
    document = _reply(prompt_id="martes.prompt.extraction")
    with pytest.raises(ValidationError) as caught:
        ExtractionReply.model_validate(document)
    assert [error["type"] for error in caught.value.errors()] == ["extra_forbidden"]


def test_a_supplied_full_extraction_value_is_refused_as_an_unknown_field() -> None:
    # The superseded reply shape: the model returned the `martes.extraction/2` item itself.
    full = _item(
        value_id="val_" + "a" * 32,
        quote="The specific capacity is 150 mAh/g.",
        source={
            "page": 1,
            "section": "results",
            "sentence_hash": "b" * 64,
            "origin": "text",
            "span_id": "spn_" + "c" * 32,
        },
    )
    with pytest.raises(ValidationError) as caught:
        ExtractionReply.model_validate(_reply(items=[full]))
    assert {error["type"] for error in caught.value.errors()} == {"extra_forbidden"}


def test_the_superseded_input_format_echo_is_refused() -> None:
    with pytest.raises(ValidationError) as caught:
        ExtractionReply.model_validate(_reply(input="martes.prompt_input.extraction/0"))
    assert [error["type"] for error in caught.value.errors()] == ["literal_error"]


def test_the_reply_echoes_the_extraction_document_format_id() -> None:
    assert INPUT_FORMAT == INPUT
    assert ExtractionReply.model_validate(_reply(input=INPUT_FORMAT)).input == INPUT_FORMAT


def test_five_hundred_items_validate_and_a_longer_reply_is_refused() -> None:
    capped = ExtractionReply.model_validate(_reply(items=[_item() for _ in range(500)]))
    assert len(capped.items) == 500
    with pytest.raises(ValidationError) as caught:
        ExtractionReply.model_validate(_reply(items=[_item() for _ in range(501)]))
    assert [error["type"] for error in caught.value.errors()] == ["too_long"]


def test_an_empty_reply_validates() -> None:
    assert ExtractionReply.model_validate(_reply(items=[])).items == []


def test_a_sentence_may_state_two_values_so_the_short_id_repeats() -> None:
    reply = ExtractionReply.model_validate(
        _reply(items=[_item(), _item(property_id="average_voltage", unit="V", value=3.45)])
    )
    assert [item.sentence_id for item in reply.items] == ["s1", "s1"]
