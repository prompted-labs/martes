"""V3 prompt eval: the extraction prompt's bounded typed conditions (Ruling 2).

The S-08 fixture check proves the structural contract for a template: every field and every
closed-enum value of its contract is named, the required sections are present, and the index
sha256 equals the template bytes. This file adds the behavioural half V3's step cell asks for --
a **scripted reply** (no model call, no network) that proves the prompt-to-contract seam:

* a reply carrying a **supported** condition parses into ``martes.extraction_reply/1`` and keeps
  the condition it stated (the emission path, for every closed kind and every closed label);
* a reply carrying an **unsupported** kind or label is refused by the contract (the rejection
  path -- the closed sets admit nothing else, ``other`` included);
* an **empty** condition, and a numeric kind missing its amount or unit, are refused: a condition
  is present or it is not emitted, so an absent condition can never become a wildcard;
* a condition the source sentence does **not** state is rejected by the presence check
  ``martes.extraction.normalise.conditions_stated`` -- the one seam both the claim gate and the
  extraction stage import. The condition lives on the record only when the sentence states it.

The last test is the red-on-revert witness for the prompt edit itself: dropping the condition
paragraph from ``extraction.md`` removes every name the structure check requires, so the
assertion is not vacuous.

``claim_set.md`` is updated in the same batch (V1 widened both contracts); its entry is pinned
here too so the two changed templates and their index entries move together.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any, get_args

import pytest
from prompt_fixture_checks import PKG
from pydantic import ValidationError

from martes.contracts._types import Condition, ConditionKind, ConditionQualifier
from martes.contracts.extraction_reply import ExtractionReply
from martes.extraction.normalise import conditions_stated
from martes.extraction.profile import M3Profile

PROMPTS = PKG / "prompts"
PUB = "pub_" + "a" * 32

KINDS: tuple[str, ...] = ("rate", "cycle_count", "temperature", "voltage")
QUALIFIERS: tuple[str, ...] = ("charge", "discharge", "initial", "restored")

# The two templates V3 changes, their contract ids, and the field names the condition surface
# adds to each. The S-08 check enforces the same names; asserting them here pins the step's own
# "prompt names the condition field and closed kinds" criterion by name.
CHANGED: tuple[tuple[str, str, str, str, tuple[str, ...]], ...] = (
    (
        "martes.prompt.extraction",
        "extraction.md",
        "martes.extraction_reply/1",
        "0.5.0",
        ("conditions", "kind", "amount", "qualifier"),
    ),
    (
        "martes.prompt.claim_set",
        "claim_set.md",
        "martes.claim_set/2",
        "0.4.0",
        ("conditions", "kind", "amount", "qualifier"),
    ),
)


def _index() -> dict[str, dict[str, Any]]:
    idx = json.loads((PROMPTS / "index.json").read_text("utf-8"))
    entries: dict[str, dict[str, Any]] = {entry["id"]: entry for entry in idx["prompts"]}
    return entries


def _missing_names(text: str) -> list[str]:
    """The condition-surface names the prompt text does not carry, in backticked form."""
    names = ("conditions", "kind", "amount", "qualifier")
    missing = [name for name in names if f"`{name}`" not in text]
    missing += [lit for lit in (*KINDS, *QUALIFIERS) if f"`{lit}`" not in text]
    return missing


def _reply(conditions: list[dict[str, Any]]) -> dict[str, Any]:
    """A scripted ``martes.extraction_reply/1`` reply for one value under one condition set."""
    return {
        "input": "martes.prompt_input.extraction/1",
        "profile_id": "profile.m3.1",
        "publication_id": PUB,
        "items": [
            {
                "sentence_id": "s1",
                "property_id": "specific_capacity",
                "value": 150.0,
                "unit": "mAh/g",
                "conditions": conditions,
                "confidence": "high",
                "material_mention": "LiFePO4",
            }
        ],
    }


def test_the_closed_sets_are_exactly_the_ruling_sets() -> None:
    """Ruling 2's two closed sets, with ``other`` dropped from both."""
    assert set(get_args(ConditionKind)) == set(KINDS)
    assert set(get_args(ConditionQualifier)) == set(QUALIFIERS)
    assert "other" not in get_args(ConditionKind)
    assert "other" not in get_args(ConditionQualifier)


@pytest.mark.parametrize(
    ("prompt_id", "path", "contract_id", "version", "names"),
    CHANGED,
    ids=["extraction", "claim_set"],
)
def test_both_changed_prompts_name_the_condition_surface(
    prompt_id: str, path: str, contract_id: str, version: str, names: tuple[str, ...]
) -> None:
    text = (PROMPTS / path).read_text("utf-8")
    entry = _index()[prompt_id]
    # The index moves with the file: version bumped for the behaviour change, sha on the bytes.
    assert entry["contract_id"] == contract_id
    assert entry["version"] == version
    assert hashlib.sha256((PROMPTS / path).read_bytes()).hexdigest() == entry["sha256"]
    assert _missing_names(text) == []
    for name in names:
        assert f"`{name}`" in text
    assert "`other`" in text and "at most four" in text


@pytest.mark.parametrize(
    "condition",
    [
        {"kind": "rate", "amount": 0.2, "unit": "C", "qualifier": "charge"},
        {"kind": "cycle_count", "amount": 500.0, "unit": "cycles"},
        {"kind": "temperature", "amount": 25.0, "unit": "°C"},
        {"kind": "voltage", "amount": 3.45, "unit": "V"},
        {"qualifier": "discharge"},
        {"qualifier": "initial"},
        {"qualifier": "restored"},
    ],
    ids=[
        "rate+charge",
        "cycle_count",
        "temperature",
        "voltage",
        "discharge",
        "initial",
        "restored",
    ],
)
def test_a_scripted_reply_with_a_supported_condition_parses(condition: dict[str, Any]) -> None:
    """Emission: every closed kind and every closed label survives the contract parse."""
    extraction = ExtractionReply.model_validate_json(json.dumps(_reply([condition])))
    parsed = extraction.items[0].conditions[0]
    assert parsed.kind == condition.get("kind")
    assert parsed.qualifier == condition.get("qualifier")
    if "amount" in condition:
        assert parsed.amount == condition["amount"]
        assert parsed.unit == condition["unit"]


@pytest.mark.parametrize(
    "condition",
    [
        {"kind": "other", "amount": 1.0, "unit": "C"},
        {"kind": "pressure", "amount": 1.0, "unit": "bar"},
        {"qualifier": "other"},
        {"qualifier": "after_rest"},
    ],
    ids=["kind-other", "kind-pressure", "label-other", "label-after_rest"],
)
def test_a_scripted_reply_with_an_unsupported_kind_or_label_is_refused(
    condition: dict[str, Any],
) -> None:
    """Rejection: the closed sets admit nothing outside them, ``other`` included."""
    with pytest.raises(ValidationError):
        ExtractionReply.model_validate_json(json.dumps(_reply([condition])))


def test_an_empty_condition_is_refused() -> None:
    """Presence: a condition names a kind or a label; an empty one is refused."""
    with pytest.raises(ValidationError):
        ExtractionReply.model_validate_json(json.dumps(_reply([{}])))


@pytest.mark.parametrize(
    "condition",
    [{"kind": "rate"}, {"kind": "voltage", "amount": 3.2}],
    ids=["no-amount-no-unit", "no-unit"],
)
def test_a_numeric_kind_without_its_amount_and_unit_is_refused(
    condition: dict[str, Any],
) -> None:
    """Presence: a numeric condition states both its amount and its unit, or it is refused."""
    with pytest.raises(ValidationError):
        ExtractionReply.model_validate_json(json.dumps(_reply([condition])))


def test_a_condition_the_source_sentence_does_not_state_is_rejected() -> None:
    """The presence check V4 wires into the stage: stated passes, unstated is rejected."""
    profile = M3Profile.from_package()
    rate = [Condition(kind="rate", amount=0.2, unit="C")]
    stated = "The specific capacity of LiFePO4 is 150 mAh/g at 0.2 C."
    unstated = "The specific capacity of LiFePO4 is 150 mAh/g."
    assert conditions_stated(stated, rate, profile)
    assert not conditions_stated(unstated, rate, profile)


def test_both_condition_limbs_route_through_the_one_shared_helper() -> None:
    """Red-on-revert: extraction and claim verification must import the same presence check."""
    from martes.claims import verification
    from martes.extraction import normalise
    from martes.extraction import stage as extraction_stage

    assert extraction_stage.conditions_stated is normalise.conditions_stated
    assert verification.conditions_stated is normalise.conditions_stated


def test_the_condition_block_is_load_bearing() -> None:
    """Red-on-revert witness: the structure check reddens when the condition block is removed."""
    shipped = (PROMPTS / "extraction.md").read_text("utf-8")
    assert _missing_names(shipped) == []
    head, _, rest = shipped.partition("  - `conditions`:")
    assert rest, "the conditions bullet is missing from extraction.md"
    _, _, tail = rest.partition("  - `confidence`:")
    reverted = head + "  - `confidence`:" + tail
    assert _missing_names(reverted) != []
