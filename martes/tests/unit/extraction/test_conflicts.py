"""``disputed`` and ``duplicate``: one publication's conflicts, and the graph's duplicate reading.

The negative direction is the point of half these tests: equal values must not be disputed, and
two different materials reporting different values must not conflict at all — only the same
material, property and canonical unit, inside one publication, is a conflict.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

from martes.contracts._types import Condition, condition_identity
from martes.contracts.extraction import ExtractedValue, SourceSpan
from martes.extraction.conflicts import resolve_conflicts
from martes.extraction.normalise import normalise
from martes.extraction.profile import M3Profile

PUBLICATION = "pub_" + "a" * 32
PROFILE = M3Profile.from_package()
RATE = [Condition(kind="rate", amount=0.2, unit="C")]


def _item(**over: Any) -> ExtractedValue:
    index = over.pop("index", 0)
    values: dict[str, Any] = {
        "value_id": "val_" + f"{index:032x}",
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
            sentence_hash=f"{index:064x}",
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
    return ExtractedValue(**values)


def _resolve(items: list[ExtractedValue]) -> Any:
    return resolve_conflicts(items, publication_id=PUBLICATION, profile=PROFILE)


def test_equal_values_leave_one_asserted_and_the_rest_duplicate() -> None:
    outcome = _resolve([_item(value=150.0, index=0), _item(value=150.0, index=1)])
    assert [item.disposition for item in outcome.items] == ["asserted", "duplicate"]
    assert all(item.conflict_group_id is None for item in outcome.items)
    assert outcome.review_rows == ()


def test_values_equal_to_six_significant_digits_are_duplicates() -> None:
    outcome = _resolve([_item(value=150.0, index=0), _item(value=150.0000001, index=1)])
    assert [item.disposition for item in outcome.items] == ["asserted", "duplicate"]


def test_differing_values_are_all_disputed_under_one_group() -> None:
    outcome = _resolve([_item(value=150.0, index=0), _item(value=175.0, index=1)])
    assert [item.disposition for item in outcome.items] == ["disputed", "disputed"]
    groups = {item.conflict_group_id for item in outcome.items}
    assert len(groups) == 1
    group = groups.pop()
    assert group is not None and group.startswith("cfg_")
    assert len(outcome.review_rows) == 1
    row = outcome.review_rows[0]
    assert row.reason_code == "conflicting_values"
    assert row.member_count == 2
    assert row.conflict_group_id == group
    assert row.property_id == "specific_capacity"


def test_more_than_two_members_are_all_disputed_in_one_group() -> None:
    items = [_item(value=v, index=index) for index, v in enumerate((150.0, 175.0, 160.0))]
    outcome = _resolve(items)
    assert [item.disposition for item in outcome.items] == ["disputed"] * 3
    assert len({item.conflict_group_id for item in outcome.items}) == 1
    assert outcome.review_rows[0].member_count == 3


def test_two_materials_reporting_different_values_do_not_conflict() -> None:
    outcome = _resolve(
        [
            _item(value=150.0, index=0, material_mention="LiFePO4"),
            _item(value=175.0, index=1, material_mention="Li4Ti5O12"),
        ]
    )
    assert [item.disposition for item in outcome.items] == ["asserted", "asserted"]
    assert outcome.review_rows == ()


def test_two_unit_spellings_of_one_canonical_unit_are_one_group() -> None:
    outcome = _resolve(
        [
            _item(property_id="density", unit="g/cm^3", value=2.0, index=0),
            _item(property_id="density", unit="g/cm3", value=2.5, index=1),
        ]
    )
    assert [item.disposition for item in outcome.items] == ["disputed", "disputed"]


def test_two_null_values_are_a_duplicate_not_a_dispute() -> None:
    outcome = _resolve([_item(value=None, index=0), _item(value=None, index=1)])
    assert [item.disposition for item in outcome.items] == ["asserted", "duplicate"]
    assert outcome.review_rows == ()


def test_the_asserted_member_is_the_first_in_sentence_order_not_the_models_order() -> None:
    late = _item(value=150.0, index=0, source=_source("b" * 64))
    early = _item(value=150.0, index=1, source=_source("a" * 64))
    outcome = _resolve([late, early])
    by_id = {item.value_id: item.disposition for item in outcome.items}
    assert by_id[early.value_id] == "asserted"
    assert by_id[late.value_id] == "duplicate"


def test_different_conditions_do_not_conflict() -> None:
    """The defect the condition key fixes: one value at 0.2 C and one at 1 C are not a dispute."""
    outcome = _resolve(
        [
            _item(value=150.0, index=0, conditions=RATE),
            _item(
                value=100.0,
                index=1,
                conditions=[Condition(kind="rate", amount=1.0, unit="C")],
            ),
        ]
    )
    assert [item.disposition for item in outcome.items] == ["asserted", "asserted"]
    assert outcome.review_rows == ()
    assert all(item.conflict_group_id is None for item in outcome.items)


def test_the_same_condition_still_disputes_different_values() -> None:
    """A genuinely different value under one condition is a real conflict, not two assertions."""
    outcome = _resolve(
        [
            _item(value=150.0, index=0, conditions=RATE),
            _item(value=175.0, index=1, conditions=RATE),
        ]
    )
    assert [item.disposition for item in outcome.items] == ["disputed", "disputed"]
    assert len({item.conflict_group_id for item in outcome.items}) == 1
    assert outcome.review_rows[0].member_count == 2


def test_an_unstated_condition_never_merges_with_a_conditioned_group() -> None:
    """``""`` is its own bucket: an unconditioned value does not join a conditioned one."""
    outcome = _resolve(
        [
            _item(value=150.0, index=0),
            _item(value=175.0, index=1, conditions=RATE),
        ]
    )
    assert [item.disposition for item in outcome.items] == ["asserted", "asserted"]
    assert outcome.review_rows == ()


def test_equal_values_under_different_conditions_are_not_duplicates() -> None:
    """Same number, different condition: two distinct groups, so neither is a duplicate."""
    outcome = _resolve(
        [
            _item(value=150.0, index=0),
            _item(value=150.0, index=1, conditions=RATE),
        ]
    )
    assert [item.disposition for item in outcome.items] == ["asserted", "asserted"]


def test_the_group_id_payload_carries_the_condition_identity() -> None:
    """The conflict group id is a hash of the payload, and the payload carries the identity."""
    outcome = _resolve(
        [
            _item(value=150.0, index=0, conditions=RATE),
            _item(value=175.0, index=1, conditions=RATE),
        ]
    )
    group = next(item.conflict_group_id for item in outcome.items if item.conflict_group_id)
    payload = json.dumps(
        {
            "publication_id": PUBLICATION,
            "property_id": "specific_capacity",
            "unit": normalise(PROFILE.canonical_unit("mAh/g")),
            "material": "",
            "condition_identity": condition_identity(RATE),
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    expected = "cfg_" + hashlib.sha256(payload.encode("utf-8")).hexdigest()[:32]
    assert group == expected


def _source(digest: str) -> SourceSpan:
    return SourceSpan(
        page=1,
        section="results",
        sentence_hash=digest,
        origin="text",
        span_id="spn_" + "a" * 32,
    )
