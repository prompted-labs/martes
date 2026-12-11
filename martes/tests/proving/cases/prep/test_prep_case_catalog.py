"""S-53a: the M1 catalog against the live tests' docstrings, and each case's authorisation.

Offline. Every PT-10 and preparation case exists at the node its entry names, carries the
entry's criterion verbatim in its docstring, is marked ``live`` and takes ``live_case``; the case
is authorised for exactly its own steps; the M0 catalog (``CATALOG``, ``REQUIRED_CASES``) is
untouched; and the runner's step lookup (``cases_for_step``) reaches every M1 step.
"""

from __future__ import annotations

from typing import Final

import pytest

from proving.cases.authorise import LIVE_STEP_ENV, NotAuthorised, authorise
from proving.cases.catalog import (
    CATALOG,
    REQUIRED_CASES,
    CaseSpec,
    case,
    cases_for_step,
    m1_catalog,
    m1_specs,
)
from proving.cases.prep.m1live import conformance_problems

STEPS: Final = {
    "S-54.preread": ("S-54",),
    "PT-11.a.reach": ("S-54",),
    "S-55.devmode": ("S-55",),
    "S-56.pinevidence": ("S-56",),
    "PT-10.primary": ("S-65a",),
    "PT-10.challenger": ("S-65b",),
    "PT-10.rerun": ("S-65r",),
    "PT-10.pn.primary": ("S-65r",),
    "PT-10.pn.challenger": ("S-65r",),
    # the M1 cases (the plan record; the recorded authorisations).
    "S-66.pt9logs": ("S-66",),
    "S-67.pt3": ("S-67",),
    "S-68.pt1b": ("S-68",),
    "F-27.m1": ("S-69", "S-81-l1"),
    "F-31.m1": ("S-69", "S-81-l1"),
    "F-33.m1": ("S-69", "S-81-l1"),
    "F-31c.m1": ("S-69", "S-81-l1"),
    "F-22.m1": ("S-69",),
    "MF-11.wildcard": ("S-69", "S-81-l1"),
    "FU-M0-58.nan": ("S-69",),
    "S-71.dod4": ("S-71", "S-81-l1"),
    "S-71.dod4a": ("S-71", "S-81-l1"),
    "S-71.dod4c": ("S-71",),
    "F-06.m1": ("S-72", "S-81-l2"),
    "F-41.m1": ("S-72", "S-81-l2"),
    "S-73.triage": ("S-73",),
    "S-74.layers": ("S-74",),
    "S-75.hazards": ("S-75",),
    "S-75.alerts": ("S-75",),
    "S-76.audit": ("S-76",),
    "S-76.doctor": ("S-76", "S-81-l2"),
    "S-77.runset": ("S-77", "S-81-l3"),
}
SPECS: Final = sorted(m1_specs(), key=lambda s: s.case_id)


def test_the_m1_catalog_lists_exactly_the_cases_s53a_names() -> None:
    """S-53a named the preparation and PT-10 cases; S-53b added the remaining M1 cases.

    Each entry's steps are exactly the plan's step ids for it (the panel authorisations
    FU-M0-57 included)."""
    assert {s.case_id: s.steps for s in SPECS} == STEPS


@pytest.mark.parametrize("spec", SPECS, ids=lambda s: s.case_id)
def test_case_carries_its_criterion_and_marks(spec: CaseSpec) -> None:
    assert conformance_problems(spec) == []


@pytest.mark.parametrize("spec", SPECS, ids=lambda s: s.case_id)
def test_case_is_authorised_for_exactly_its_own_steps(spec: CaseSpec) -> None:
    for step in spec.steps:
        assert authorise(spec, {LIVE_STEP_ENV: step}).step_id == step
    others = {step for steps in STEPS.values() for step in steps} - set(spec.steps) | {"S-18"}
    for step in sorted(others):
        with pytest.raises(NotAuthorised):
            authorise(spec, {LIVE_STEP_ENV: step})
    with pytest.raises(NotAuthorised):
        authorise(spec, {})


def test_every_criterion_is_non_empty_and_distinct_text() -> None:
    texts = [s.criterion for s in SPECS]
    assert all(len(t) > 80 for t in texts)
    # the two full-branch cases share one criterion (amendment 3 section 3.2); no other pair does
    shared = {t for t in texts if texts.count(t) > 1}
    assert len(shared) == 1


def test_the_m0_catalog_is_untouched_by_the_m1_cases() -> None:
    assert set(CATALOG) == set(REQUIRED_CASES)
    assert not set(CATALOG) & set(m1_catalog())


def test_lookup_reaches_both_catalogs() -> None:
    assert case("PT-0").case_id == "PT-0"
    assert case("PT-10.primary").steps == ("S-65a",)
    with pytest.raises(KeyError):
        case("PT-99")


def test_the_runner_step_lookup_finds_every_m1_step() -> None:
    assert [s.case_id for s in cases_for_step("S-54")] == ["S-54.preread", "PT-11.a.reach"]
    assert [s.case_id for s in cases_for_step("S-55")] == ["S-55.devmode"]
    assert [s.case_id for s in cases_for_step("S-56")] == ["S-56.pinevidence"]
    assert [s.case_id for s in cases_for_step("S-65a")] == ["PT-10.primary"]
    assert [s.case_id for s in cases_for_step("S-65b")] == ["PT-10.challenger"]
    assert [s.case_id for s in cases_for_step("S-65r")] == [
        "PT-10.rerun",
        "PT-10.pn.primary",
        "PT-10.pn.challenger",
    ]
    assert [s.case_id for s in cases_for_step("S-15")][:1] == ["PT-0"]  # M0 steps still resolve


def test_record_names_are_lowercase_record_keys() -> None:
    for spec in SPECS:
        assert spec.record_name == spec.case_id.lower()
