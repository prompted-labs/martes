"""Pins for the public catalog accessors (S-98-r2).

``case()`` and ``cases_for_step()`` are the only public lookups: the run records, the live
authorisation and the harness resolve cases through them. The M0 list (``CATALOG`` /
``REQUIRED_CASES``) and the earlier step sets stay untouched; this module pins that the S-98w
falsifier cases are reachable through those accessors, and that adding them did not disturb the
F-48 (S-98v) entry.

These pins fail on the pre-fix accessors: ``case("F-49")`` raises ``KeyError`` and
``cases_for_step("S-98w")`` returns ``()``.
"""

from __future__ import annotations

import pytest

from proving.cases.catalog import (
    CATALOG,
    S98W_REQUIRED_CASES,
    case,
    cases_for_step,
    s98w_specs,
)


def test_case_resolves_every_s98w_case() -> None:
    """Each S-98w case id resolves through ``case()`` to its own spec."""
    for case_id in S98W_REQUIRED_CASES:
        spec = case(case_id)
        assert spec.case_id == case_id
        assert "S-98w" in spec.steps


def test_cases_for_step_s98w_is_exactly_the_four() -> None:
    """``cases_for_step("S-98w")`` returns exactly the four S-98w cases, in one order."""
    resolved = tuple(spec.case_id for spec in cases_for_step("S-98w"))
    assert resolved == S98W_REQUIRED_CASES
    assert len(set(resolved)) == len(resolved)


def test_f48_resolves_exactly_once() -> None:
    """The S-98v F-48 entry still resolves once through both accessors."""
    assert case("F-48").case_id == "F-48"
    assert tuple(s.case_id for s in cases_for_step("S-98v")) == ("F-48",)
    assert "F-48" not in {spec.case_id for spec in s98w_specs()}


def test_the_s98w_ids_are_not_duplicated_elsewhere() -> None:
    """The S-98w ids are new: none repeats an M0 catalog id."""
    s98w_ids = {spec.case_id for spec in s98w_specs()}
    assert s98w_ids.isdisjoint(CATALOG)


def test_an_unknown_case_id_still_raises_keyerror() -> None:
    """The accessor's miss behaviour is unchanged: an unknown id raises ``KeyError``."""
    with pytest.raises(KeyError):
        case("F-98-r2-does-not-exist")
