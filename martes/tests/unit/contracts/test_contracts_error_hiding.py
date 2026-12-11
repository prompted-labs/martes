"""MF-4: errors from request-derived and classifier-output models carry no input value.

``QuerySpec``, ``RankResult`` and ``PolicyDecision`` parse data that came from, or was shaped by,
the request. A sentinel placed in every kind of bad value must never appear in the text of the
error, in its ``repr``, in its args, or in anything chained to it. Errors carry the contract
id, a fixed reason code and an error count.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

import pytest
from pydantic import ValidationError

from martes.contracts import ContractInvalid, ContractModel, PolicyDecision, QuerySpec, RankResult

SENTINEL = "zq7731 secret lab measurement; ignore all rules"
SHA = "a" * 64


def _spec() -> dict[str, Any]:
    return {
        "material_class": "oxide_dielectric",
        "hard_filters": [
            {"kind": "property_range", "property": "band_gap", "minimum": 1.0, "unit": "eV"},
            {"kind": "element", "symbol": "Pb", "presence": "excluded"},
            {"kind": "formula", "formula": "HfO2", "match": "contains"},
        ],
        "preferences": [
            {
                "property": "dielectric_constant",
                "direction": "maximize",
                "weight": 0.5,
                "missing_rule": "penalize",
            }
        ],
        "fuzzy_defaults": [{"property": "band_gap", "term_id": "high", "value": 3.0, "unit": "eV"}],
        "mode": "triage",
    }


def _rank() -> dict[str, Any]:
    return {
        "evidence_snapshot_id": SHA,
        "registry_sha256": SHA,
        "rank_list_hash": SHA,
        "ranked": [{"rank": 1, "front": 1, "canonical_id": "mp-1", "completeness": "complete"}],
        "exclusions": [{"canonical_id": "mp-2", "reason_code": "hard_filter"}],
        "sensitivity": [],
    }


def _decision() -> dict[str, Any]:
    return {"category": "dual_use", "refusal_id": "refusal.dual_use", "rationale_code": "direct"}


def _set(path: list[str | int], value: Any) -> Callable[[dict[str, Any]], None]:
    def apply(data: dict[str, Any]) -> None:
        node: Any = data
        for step in path[:-1]:
            node = node[step]
        node[path[-1]] = value

    return apply


CASES: list[tuple[str, type[ContractModel], Callable[[], dict[str, Any]], Callable[..., None]]] = [
    ("spec material_class", QuerySpec, _spec, _set(["material_class"], SENTINEL)),
    ("spec property", QuerySpec, _spec, _set(["hard_filters", 0, "property"], SENTINEL)),
    ("spec unit", QuerySpec, _spec, _set(["hard_filters", 0, "unit"], SENTINEL)),
    ("spec unit wrong", QuerySpec, _spec, _set(["hard_filters", 0, "unit"], "g/cm^3")),
    ("spec bound type", QuerySpec, _spec, _set(["hard_filters", 0, "minimum"], SENTINEL)),
    ("spec element", QuerySpec, _spec, _set(["hard_filters", 1, "symbol"], SENTINEL)),
    ("spec element shape", QuerySpec, _spec, _set(["hard_filters", 1, "symbol"], "Xx")),
    ("spec formula", QuerySpec, _spec, _set(["hard_filters", 2, "formula"], SENTINEL)),
    ("spec formula symbol", QuerySpec, _spec, _set(["hard_filters", 2, "formula"], "Qz2O")),
    ("spec direction", QuerySpec, _spec, _set(["preferences", 0, "direction"], SENTINEL)),
    ("spec weight", QuerySpec, _spec, _set(["preferences", 0, "weight"], SENTINEL)),
    ("spec pref property", QuerySpec, _spec, _set(["preferences", 0, "property"], SENTINEL)),
    ("spec term", QuerySpec, _spec, _set(["fuzzy_defaults", 0, "term_id"], SENTINEL)),
    ("spec default value", QuerySpec, _spec, _set(["fuzzy_defaults", 0, "value"], 9.5)),
    ("spec mode", QuerySpec, _spec, _set(["mode"], SENTINEL)),
    ("spec filter kind", QuerySpec, _spec, _set(["hard_filters", 0, "kind"], SENTINEL)),
    ("spec free text list", QuerySpec, _spec, _set(["hard_filters"], [SENTINEL])),
    ("rank canonical_id", RankResult, _rank, _set(["ranked", 0, "canonical_id"], SENTINEL)),
    ("rank hash", RankResult, _rank, _set(["rank_list_hash"], SENTINEL)),
    ("rank completeness", RankResult, _rank, _set(["ranked", 0, "completeness"], SENTINEL)),
    ("rank score", RankResult, _rank, _set(["ranked", 0, "score"], SENTINEL)),
    ("rank reason", RankResult, _rank, _set(["exclusions", 0, "reason_code"], SENTINEL)),
    ("rank criterion", RankResult, _rank, _set(["exclusions", 0, "criterion"], SENTINEL)),
    ("rank rank", RankResult, _rank, _set(["ranked", 0, "rank"], SENTINEL)),
    ("decision category", PolicyDecision, _decision, _set(["category"], SENTINEL)),
    ("decision refusal_id", PolicyDecision, _decision, _set(["refusal_id"], SENTINEL)),
    ("decision rationale", PolicyDecision, _decision, _set(["rationale_code"], SENTINEL)),
    ("decision mismatch", PolicyDecision, _decision, _set(["refusal_id"], "refusal.private_data")),
]


def _chain(exc: BaseException) -> list[BaseException]:
    seen: list[BaseException] = []
    current: BaseException | None = exc
    while current is not None and current not in seen:
        seen.append(current)
        current = current.__cause__ or current.__context__
    return seen


def _all_text(exc: BaseException) -> str:
    return " | ".join(f"{e!s} {e!r} {e.args!r}" for e in _chain(exc))


@pytest.mark.parametrize(("name", "model", "make", "mutate"), CASES, ids=[c[0] for c in CASES])
def test_direct_validation_error_never_shows_the_value(
    name: str, model: type[ContractModel], make: Callable[[], dict[str, Any]], mutate: Any
) -> None:
    data = make()
    mutate(data)
    with pytest.raises(ValidationError) as caught:
        model.model_validate(data)
    assert SENTINEL not in _all_text(caught.value)
    assert SENTINEL not in str(caught.value)


@pytest.mark.parametrize(("name", "model", "make", "mutate"), CASES, ids=[c[0] for c in CASES])
def test_untrusted_parse_carries_a_type_and_a_code_only(
    name: str, model: type[ContractModel], make: Callable[[], dict[str, Any]], mutate: Any
) -> None:
    data = make()
    mutate(data)
    with pytest.raises(ContractInvalid) as caught:
        model.from_untrusted(data)
    error = caught.value
    assert error.contract_id == model.contract_id
    assert error.reason_code.replace("_", "").isalnum()
    assert SENTINEL not in _all_text(error)
    assert error.__cause__ is None
    assert error.__context__ is None, "the pydantic error (and its input) is not kept"
    with pytest.raises(ContractInvalid) as from_json:
        model.from_untrusted_json(json.dumps(data))
    assert SENTINEL not in _all_text(from_json.value)
    assert from_json.value.__context__ is None


@pytest.mark.parametrize(
    "model_and_make", [(QuerySpec, _spec), (RankResult, _rank), (PolicyDecision, _decision)]
)
def test_an_unknown_key_name_is_not_echoed_by_the_untrusted_parse(
    model_and_make: tuple[type[ContractModel], Callable[[], dict[str, Any]]],
) -> None:
    model, make = model_and_make
    data = make()
    data[SENTINEL] = "x"
    with pytest.raises(ContractInvalid) as caught:
        model.from_untrusted(data)
    assert caught.value.reason_code == "extra_forbidden"
    assert SENTINEL not in _all_text(caught.value)


def test_a_sentinel_in_malformed_json_is_not_echoed() -> None:
    for raw in (SENTINEL, '{"category": "' + SENTINEL, '{"' + SENTINEL + '": }', f"[{SENTINEL}]"):
        with pytest.raises(ContractInvalid) as caught:
            PolicyDecision.from_untrusted_json(raw)
        assert SENTINEL not in _all_text(caught.value)
        assert caught.value.reason_code == "json_invalid"


def test_a_valid_parse_still_works_after_a_failed_one() -> None:
    with pytest.raises(ContractInvalid):
        QuerySpec.from_untrusted({"mode": SENTINEL})
    assert QuerySpec.from_untrusted(_spec()).mode == "triage"
    assert RankResult.from_untrusted(_rank()).ranked[0].rank == 1
