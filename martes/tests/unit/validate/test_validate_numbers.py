"""C-17 fixed number normalisation (K-13): extraction and matching. Pure, offline."""

from __future__ import annotations

from decimal import Decimal

import pytest

from martes.contracts import EvalVerdict
from martes.validate import match_number, matches_any, normalise_text, numbers_in
from martes.validate.numbers import NORMALISER_VERSION


def nums(text: str) -> list[str]:
    return [str(n) for n in numbers_in(normalise_text(text))]


def test_the_normaliser_version_is_pinned() -> None:
    # A version that can change silently is not a version: the literal is the falsifier.
    assert NORMALISER_VERSION == "martes.normaliser/1"


def test_an_eval_verdict_row_records_the_normaliser_version_and_round_trips() -> None:
    row = EvalVerdict(
        set_id="ct1_shortlist",
        member_id="m-01",
        run_id="run-1",
        limb="q2",
        verdict="pass",
        splitter_version="martes.splitter/1",
        normaliser_version=NORMALISER_VERSION,
    )
    assert row.normaliser_version == NORMALISER_VERSION
    assert EvalVerdict.model_validate(row.model_dump()) == row


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("a band gap of 3.6 eV", ["3.6"]),
        ("1,234.5 and 7", ["1234.5", "7"]),
        ("a drop of −2.5 eV", ["-2.5"]),  # the Unicode minus is a minus
        ("３．６ eV", ["3.6"]),  # fullwidth digits: NFKC
        ("1.5e-3 S/cm", ["0.0015"]),
        ("about 2 eV and 2.0 eV", ["2", "2.0"]),
        ("sp3 hybrids, HSE06, v1.2.3", []),  # a digit that runs into a letter is not a number
        ("no numbers here", []),
    ],
)
def test_numbers_are_found_after_the_fixed_normalisation(text: str, expected: list[str]) -> None:
    assert nums(text) == expected


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("5.1 g/cm^3", ["5.1"]),  # S-46f: the exponent of a unit is part of the unit
        ("5.1 g/cm³", ["5.1"]),  # superscript three: NFKC makes it cm3, which is no number
        ("5.1 g cm^-3", ["5.1"]),
        ("5.1 g cm⁻³", ["5.1"]),  # superscript minus three: NFKC makes it cm-3
        ("5.1 g/cm**3", ["5.1"]),
        ("0.05 e/Å^3", ["0.05"]),
        ("0.05 e Å-3", ["0.05"]),
        ("2 per m^{-3}", ["2"]),
        ("5.1 g/cm^3 and 4.9 g/cm^3", ["5.1", "4.9"]),
        ("3", ["3"]),  # a bare 3 is a number
        ("rank-3 and a 3", ["3", "3"]),  # only a length unit and a power mark lend an exponent
        ("a 2m-3 span", ["2", "3"]),  # a digit before the letters is not a unit
        ("5.1 g/cm^3 vs 3", ["5.1", "3"]),  # the exponent goes, a stated 3 stays
        ("from 4-3", ["4", "3"]),  # unchanged: no unit letters
    ],
)
def test_a_unit_exponent_is_not_a_number(text: str, expected: list[str]) -> None:
    assert nums(text) == expected


def _all_match(text: str, cited: list[float]) -> bool:
    return all(matches_any(n, cited) for n in numbers_in(normalise_text(text)))


def test_a_density_with_a_cubic_unit_matches_only_its_cited_value() -> None:
    assert _all_match("a density of 5.1 g/cm^3", [5.1])  # passes: the 3 is no number
    assert not _all_match("a density of 5.1 g/cm^3", [4.9])  # fails: 5.1 is not 4.9
    assert not _all_match("a count of 3", [5.1])  # a bare 3 with no matching value fails


@pytest.mark.parametrize(
    ("stated", "value", "expected"),
    [
        ("3.6", 3.6, True),
        ("3.60", 3.6, True),
        ("3.6", 3.5996, True),  # rounded at the stated precision
        ("3.5", 3.6, False),
        ("3.64", 3.6, False),  # a stated digit the value does not have
        ("4", 3.6, True),  # an integer states one significant figure and is matched as such
        ("2.68", 2.675, True),  # half up, not half even
        ("-1.1", -1.1, True),
        ("1.1", -1.1, False),  # the sign is part of the number
        ("0.0015", 0.0015, True),
    ],
)
def test_a_number_matches_a_value_at_the_precision_it_states(
    stated: str, value: float, expected: bool
) -> None:
    assert match_number(Decimal(stated), value) is expected


def test_a_number_matches_when_any_cited_value_matches() -> None:
    assert matches_any(Decimal("2.9"), [3.6, 2.9])
    assert not matches_any(Decimal("2.8"), [3.6, 2.9])
    assert not matches_any(Decimal("2.9"), [])


def test_an_absurd_precision_matches_nothing_rather_than_raising() -> None:
    assert not match_number(Decimal("1." + "0" * 40), 1.0)
    assert not match_number(Decimal("1e999"), 1.0)
