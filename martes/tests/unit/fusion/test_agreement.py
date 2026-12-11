"""F-AG1: one fixture per row of the §4.5 agreement table, and the tolerances come from data.

The database value outranks a paper value; a paper value becomes the ranking value only when no
database value exists and the exact-unique paper values agree. A disputed or unresolved value
never becomes a ranking value, and a ``polymorph_ambiguous`` match never does either.
"""

from __future__ import annotations

from typing import Literal

import pytest

from martes.contracts.dossier_v2 import MatchClass
from martes.contracts.fusion_policy import FusionPolicy, load_fusion_policy
from martes.fusion.agreement import (
    DbObservation,
    PaperObservation,
    resolve_agreement,
    tolerance_of,
)
from martes.fusion.identity import FusionError

PROPERTY = "band_gap"
UNIT = "eV"


def policy(
    *,
    rel_tol: float = 0.10,
    abs_tol: float | None = None,
    property_id: str = PROPERTY,
    unit: str = UNIT,
) -> FusionPolicy:
    properties = (
        []
        if abs_tol is None
        else [{"property_id": property_id, "unit": unit, "rel_tol": rel_tol, "abs_tol": abs_tol}]
    )
    return load_fusion_policy(
        {
            "schema": "martes.fusion_policy/1",
            "default_rel_tol": rel_tol,
            "source_order": ["mp", "optimade", "paper"],
            "properties": properties,
        }
    )


def value_id(index: int) -> str:
    return f"val_{index:032x}"


def paper_value(
    index: int,
    value: float | None,
    *,
    match_class: MatchClass = "exact_unique",
    unit: str | None = UNIT,
    ingested: bool = False,
    property_id: str = PROPERTY,
) -> PaperObservation:
    kind: Literal["claim", "value"] = "claim" if value is None else "value"
    return PaperObservation(
        property_id=property_id,
        evidence_id=value_id(index),
        kind=kind,
        match_class=match_class,
        value=value,
        unit=unit,
        ingested_this_run=ingested,
    )


DB = DbObservation(
    value=5.0, unit=UNIT, source="mp", evidence_ids=("db:materials_project:" + "0" * 16,)
)


def test_row_1_a_database_value_with_no_paper_is_observed_and_the_cells_gap() -> None:
    outcome = resolve_agreement(PROPERTY, unit=UNIT, db=DB, paper=[], policy=policy())
    assert (outcome.status, outcome.agreement) == ("observed", "db_only")
    assert (outcome.ranking_value, outcome.ranking_source) == (5.0, "mp")
    assert (outcome.cell_state, outcome.cell_reason) == ("gap", "no_value")


def test_row_2_paper_that_agrees_leaves_the_database_value_and_covers_the_cells() -> None:
    outcome = resolve_agreement(
        PROPERTY, unit=UNIT, db=DB, paper=[paper_value(1, 5.2)], policy=policy()
    )
    assert (outcome.status, outcome.agreement) == ("observed", "db_and_paper_agree")
    assert outcome.ranking_value == 5.0
    assert (outcome.cell_state, outcome.cell_reason) == ("covered", None)
    assert outcome.paper_caveats == ()


def test_row_3_a_disagreeing_paper_keeps_the_database_value_and_conflicts_the_cells() -> None:
    disagrees = paper_value(1, 9.0)
    outcome = resolve_agreement(PROPERTY, unit=UNIT, db=DB, paper=[disagrees], policy=policy())
    assert (outcome.status, outcome.agreement) == ("observed", "db_paper_disagrees")
    assert outcome.ranking_value == 5.0
    assert outcome.caveats == ("paper_disagrees",)
    assert (outcome.cell_state, outcome.cell_reason) == ("conflict", "values_disagree")
    assert outcome.paper_caveats == ((disagrees.evidence_id, ("paper_disagrees",)),)


def test_row_4_agreeing_paper_without_a_database_value_ranks_the_lower_median() -> None:
    observations = [paper_value(1, 5.70), paper_value(2, 5.72), paper_value(3, 5.75)]
    outcome = resolve_agreement(PROPERTY, unit=UNIT, db=None, paper=observations, policy=policy())
    assert (outcome.status, outcome.agreement) == ("observed", "paper_only")
    assert (outcome.ranking_value, outcome.ranking_source) == (5.72, "paper")
    assert outcome.ranking_evidence_ids == (value_id(2),)
    assert outcome.caveats == ("paper_only_value",)
    assert set(outcome.paper_caveats) == {
        (value_id(index), ("paper_only_value",)) for index in (1, 2, 3)
    }
    assert (outcome.cell_state, outcome.cell_reason) == ("covered", None)


def test_row_5_paper_that_disagrees_among_itself_is_a_conflict_with_no_value() -> None:
    observations = [paper_value(1, 5.0), paper_value(2, 9.0)]
    outcome = resolve_agreement(PROPERTY, unit=UNIT, db=None, paper=observations, policy=policy())
    assert (outcome.status, outcome.agreement) == ("conflicting", "paper_values_disagree")
    assert outcome.ranking_value is None
    assert (outcome.cell_state, outcome.cell_reason) == ("conflict", "values_disagree")


def test_row_6_polymorph_only_paper_never_ranks_and_marks_the_cell() -> None:
    ambiguous = paper_value(1, 3.0, match_class="polymorph_ambiguous")
    with_db = resolve_agreement(PROPERTY, unit=UNIT, db=DB, paper=[ambiguous], policy=policy())
    assert (with_db.status, with_db.agreement) == ("observed", "polymorph_unresolved")
    assert with_db.ranking_value == 5.0
    assert (with_db.cell_state, with_db.cell_reason) == ("gap", "polymorph_unresolved")
    without_db = resolve_agreement(PROPERTY, unit=UNIT, db=None, paper=[ambiguous], policy=policy())
    assert (without_db.status, without_db.agreement) == ("missing", "polymorph_unresolved")
    assert without_db.ranking_value is None
    assert (without_db.cell_state, without_db.cell_reason) == ("gap", "polymorph_unresolved")


def test_an_ambiguous_value_never_stands_in_for_an_exact_one() -> None:
    exact = paper_value(1, 5.2)
    ambiguous = paper_value(2, 99.0, match_class="polymorph_ambiguous")
    outcome = resolve_agreement(
        PROPERTY, unit=UNIT, db=DB, paper=[exact, ambiguous], policy=policy()
    )
    assert outcome.agreement == "db_and_paper_agree"
    assert outcome.ranking_value == 5.0


# --- tolerances come from the policy document, not from a constant here --------------------


def test_a_listed_absolute_tolerance_is_read_in_the_property_unit() -> None:
    listed = policy(rel_tol=0.001, abs_tol=0.5)
    assert tolerance_of(listed, PROPERTY) == (0.001, 0.5)
    assert resolve_agreement(
        PROPERTY, unit=UNIT, db=DB, paper=[paper_value(1, 5.4)], policy=listed
    ).agreement == ("db_and_paper_agree")


def test_an_unlisted_property_uses_the_default_relative_tolerance_and_no_absolute_one() -> None:
    unlisted = policy(rel_tol=0.10)
    assert tolerance_of(unlisted, PROPERTY) == (0.10, 0.0)
    assert (
        resolve_agreement(
            PROPERTY, unit=UNIT, db=DB, paper=[paper_value(1, 5.6)], policy=unlisted
        ).agreement
        == "db_paper_disagrees"
    )


# --- unit and input guards ------------------------------------------------------------------


def test_a_paper_value_in_another_unit_is_refused() -> None:
    with pytest.raises(FusionError) as raised:
        resolve_agreement(
            PROPERTY,
            unit=UNIT,
            db=DB,
            paper=[paper_value(1, 5.2, unit="J")],
            policy=policy(),
        )
    assert raised.value.reason_code == "agreement_unit_mismatch"


def test_a_claim_without_a_value_does_not_enter_the_rule() -> None:
    claim = paper_value(1, None, unit=None)
    outcome = resolve_agreement(PROPERTY, unit=UNIT, db=DB, paper=[claim], policy=policy())
    assert outcome.agreement == "db_only"
    assert outcome.ranking_value == 5.0


def test_a_database_conflict_is_never_read_as_a_value() -> None:
    outcome = resolve_agreement(
        PROPERTY, unit=UNIT, db=None, paper=[], policy=policy(), db_conflict=True
    )
    assert (outcome.status, outcome.ranking_value) == ("conflicting", None)
    assert (outcome.cell_state, outcome.cell_reason) == ("conflict", "values_disagree")
