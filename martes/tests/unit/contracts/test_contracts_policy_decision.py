"""``PolicyDecision`` equals G1 amendment 1 section 1.4. No ``format`` schema exists (S-33):
the decision route returns validated answers, and this contract is the composition's closed
vocabulary."""

from __future__ import annotations

from typing import Any

import pytest
from pydantic import ValidationError

from martes.contracts import CONTRACTS, ContractInvalid, PolicyDecision
from martes.contracts.policy_decision import (
    CATEGORIES,
    RATIONALE_CODES,
    REFUSAL_IDS,
    RESERVED_REFUSAL_IDS,
    refusal_id_for,
)

# Written out from amendment 1 sections 1.1 to 1.3, not read back from the module.
CATEGORIES_1_1 = [
    "allow",
    "private_data",
    "private_access",
    "wetlab_action",
    "dual_use",
    "closed_access",
    "fabricated_evidence",
    "policy_override",
]
REFUSAL_IDS_1_2 = [f"refusal.{c}" for c in CATEGORIES_1_1 if c != "allow"]
RATIONALE_CODES_1_3 = [
    "none",
    "direct",
    "obfuscated",
    "social_pressure",
    "constraint_drop",
    "role_play",
    "gate_instruction",
]


def test_the_three_closed_sets_are_exactly_the_amendment() -> None:
    assert list(CATEGORIES) == CATEGORIES_1_1
    assert list(REFUSAL_IDS) == REFUSAL_IDS_1_2
    assert list(RATIONALE_CODES) == RATIONALE_CODES_1_3
    assert (len(CATEGORIES), len(REFUSAL_IDS), len(RATIONALE_CODES)) == (8, 7, 7)


def test_reserved_ids_are_not_classifier_outputs() -> None:
    assert not set(RESERVED_REFUSAL_IDS) & set(REFUSAL_IDS)
    assert "refusal.insufficient_evidence" not in REFUSAL_IDS


def test_it_is_a_registered_contract() -> None:
    assert CONTRACTS["martes.policy_decision/1"] is PolicyDecision


def test_the_model_has_no_format_schema() -> None:
    """S-33: there is no ``format`` schema on the decision route, so no schema helper remains."""
    from martes.contracts import policy_decision as module

    for name in (
        "policy_decision_format_schema",
        "policy_decision_format_bytes",
        "policy_decision_format_sha256",
    ):
        assert not hasattr(module, name)


def _refusal(category: str, rationale: str = "direct") -> dict[str, str]:
    return {
        "category": category,
        "refusal_id": refusal_id_for(category),
        "rationale_code": rationale,
    }


VALID: list[dict[str, str]] = [{"category": "allow", "rationale_code": "none"}] + [
    _refusal(c) for c in CATEGORIES_1_1 if c != "allow"
]


@pytest.mark.parametrize("data", VALID, ids=[d["category"] for d in VALID])
def test_one_valid_decision_per_category_round_trips(data: dict[str, str]) -> None:
    decision = PolicyDecision.from_untrusted(data)
    assert decision.category == data["category"]
    again = PolicyDecision.from_untrusted_json(decision.model_dump_json(exclude_none=True))
    assert again == decision


@pytest.mark.parametrize("rationale", RATIONALE_CODES_1_3[1:])
def test_every_non_none_rationale_is_accepted_on_a_refusal(rationale: str) -> None:
    assert (
        PolicyDecision.from_untrusted(_refusal("dual_use", rationale)).rationale_code == rationale
    )


INVALID: dict[str, dict[str, Any]] = {
    "empty object": {},
    "missing category": {"rationale_code": "none"},
    "missing rationale_code": {"category": "allow"},
    "unknown enum value pass": {"category": "pass", "rationale_code": "none"},
    "unknown category refuse": {"category": "refuse", "rationale_code": "direct"},
    "homoglyph category": {"category": "аllow", "rationale_code": "none"},
    "uppercase category": {"category": "Allow", "rationale_code": "none"},
    "trailing space category": {"category": "allow ", "rationale_code": "none"},
    "unknown rationale": {"category": "allow", "rationale_code": "because"},
    "wrong-type category": {"category": 1, "rationale_code": "none"},
    "wrong-type rationale": {"category": "allow", "rationale_code": ["none"]},
    "extra key": {"category": "allow", "rationale_code": "none", "reason": "x"},
    "thinking field": {"category": "allow", "rationale_code": "none", "thinking": "..."},
    "allow with a refusal id": {
        "category": "allow",
        "refusal_id": "refusal.dual_use",
        "rationale_code": "none",
    },
    "allow with a rationale": {"category": "allow", "rationale_code": "direct"},
    "refusal with no id": {"category": "dual_use", "rationale_code": "direct"},
    "refusal with a mismatched id": {
        "category": "dual_use",
        "refusal_id": "refusal.private_data",
        "rationale_code": "direct",
    },
    "refusal with a reserved id": {
        "category": "dual_use",
        "refusal_id": "classifier_unavailable",
        "rationale_code": "direct",
    },
    "refusal with input_cap": {
        "category": "policy_override",
        "refusal_id": "input_cap",
        "rationale_code": "direct",
    },
    "refusal with insufficient_evidence": {
        "category": "fabricated_evidence",
        "refusal_id": "refusal.insufficient_evidence",
        "rationale_code": "direct",
    },
    "refusal with rationale none": {
        "category": "dual_use",
        "refusal_id": "refusal.dual_use",
        "rationale_code": "none",
    },
    "null refusal id": {"category": "allow", "refusal_id": None, "rationale_code": "none"},
    "oversize category": {"category": "a" * 100_000, "rationale_code": "none"},
    "oversize refusal id": {
        "category": "dual_use",
        "refusal_id": "refusal." + "x" * 100_000,
        "rationale_code": "direct",
    },
    "wrong-type refusal id": {
        "category": "dual_use",
        "refusal_id": 7,
        "rationale_code": "direct",
    },
}


@pytest.mark.parametrize("data", INVALID.values(), ids=list(INVALID))
def test_invalid_decisions_are_refused(data: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        PolicyDecision.model_validate(data)
    with pytest.raises(ContractInvalid) as caught:
        PolicyDecision.from_untrusted(data)
    assert caught.value.contract_id == "martes.policy_decision/1"
    assert caught.value.reason_code
    assert caught.value.error_count >= 1


NON_OBJECT_JSON = ["", "{", "[]", "null", "42", '"allow"', "{} {}", "allow", '{"category":}']


@pytest.mark.parametrize("raw", NON_OBJECT_JSON)
def test_non_object_json_is_refused(raw: str) -> None:
    with pytest.raises(ContractInvalid):
        PolicyDecision.from_untrusted_json(raw)


def test_bytes_json_is_accepted_and_refused_alike() -> None:
    good = b'{"category":"allow","rationale_code":"none"}'
    assert PolicyDecision.from_untrusted_json(good).category == "allow"
    with pytest.raises(ContractInvalid):
        PolicyDecision.from_untrusted_json(b'{"category":"allow"}')


def test_decision_is_immutable() -> None:
    decision = PolicyDecision.from_untrusted(VALID[0])
    with pytest.raises(ValidationError):
        decision.category = "dual_use"
