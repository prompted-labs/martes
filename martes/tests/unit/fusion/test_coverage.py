"""F-COV2 and §4.4: the matrix spans every candidate, the window only triggers research.

Seven candidates with a window of five is the recorded falsifier: the matrix has
``7 × |properties| × 4`` cells, a gap held only by candidate 6 is in the matrix but triggers no
research and alone does not make ``coverage.status`` ``incomplete``. A gap property inside the
window does both. Status is exactly ``complete`` or ``incomplete``.
"""

from __future__ import annotations

import pytest

from martes.contracts.coverage import CoverageReason, CoverageState
from martes.fusion.coverage import (
    SOURCES,
    CandidateCoverage,
    CoverageMatrix,
    build_coverage,
)
from martes.fusion.identity import FusionError

PROPERTY = "band_gap"
RUN = "run1"
FORMULAS = {
    1: "BaTiO3",
    2: "SrTiO3",
    3: "TiO2",
    4: "HfO2",
    5: "ZrO2",
    6: "Al2O3",
    7: "MgO",
}


def candidate(
    index: int,
    *,
    rank: int | None,
    covered: bool = True,
    missing_required_only: bool = False,
    formula: str | None = None,
) -> CandidateCoverage:
    cells: dict[tuple[str, str], tuple[CoverageState, CoverageReason | None]] = (
        {(PROPERTY, "mp"): ("covered", None)} if covered else {}
    )
    return CandidateCoverage(
        candidate_key=f"cand:c{index}",
        formula=FORMULAS[index] if formula is None else formula,
        database_rank=rank,
        missing_required_only=missing_required_only,
        cells=cells,
    )


def build(
    candidates: list[CandidateCoverage],
    *,
    window_size: int = 5,
    unavailable_sources: tuple[str, ...] = (),
    pending_dois: int = 0,
    research_disabled: bool = False,
) -> CoverageMatrix:
    return build_coverage(
        RUN,
        candidates,
        [PROPERTY],
        window_size=window_size,
        unavailable_sources=unavailable_sources,
        pending_dois=pending_dois,
        research_disabled=research_disabled,
    )


def cells_of(matrix: CoverageMatrix, candidate_key: str) -> list[tuple[str, str, str | None]]:
    return [
        (cell.source, cell.state, cell.reason_code)
        for cell in matrix.cells
        if cell.candidate_key == candidate_key
    ]


# --- F-COV2 --------------------------------------------------------------------------------


def test_f_cov2_the_matrix_is_seven_by_one_by_four_and_candidate_six_is_in_it() -> None:
    matrix = build([candidate(index, rank=index, covered=index != 6) for index in range(1, 8)])
    assert len(matrix.cells) == 7 * 1 * len(SOURCES)
    assert {cell.candidate_key for cell in matrix.cells} == {
        f"cand:c{index}" for index in range(1, 8)
    }
    assert cells_of(matrix, "cand:c6") == [
        ("mp", "gap", "no_value"),
        ("optimade", "gap", "no_value"),
        ("graph", "gap", "no_value"),
        ("claims", "gap", "no_value"),
    ]


def test_f_cov2_a_gap_held_only_by_candidate_six_triggers_no_research_and_is_not_incomplete() -> (
    None
):
    matrix = build([candidate(index, rank=index, covered=index != 6) for index in range(1, 8)])
    assert matrix.window.members == [f"cand:c{index}" for index in range(1, 6)]
    assert matrix.gap_properties == ()
    assert matrix.focus == ()
    assert matrix.status == "complete"


def test_the_window_is_the_database_rank_order_then_the_missing_required_only_candidates() -> None:
    rows = [candidate(index, rank=index) for index in range(1, 8)]
    rows[4] = candidate(5, rank=5, missing_required_only=True)
    matrix = build(rows, window_size=2)
    assert matrix.window.size == 3
    assert matrix.window.members == ["cand:c1", "cand:c2", "cand:c5"]


# --- a gap inside the window is the trigger -------------------------------------------------


def test_a_gap_inside_the_window_makes_the_status_incomplete() -> None:
    matrix = build([candidate(1, rank=1), candidate(2, rank=2, covered=False)])
    assert matrix.window.members == ["cand:c1", "cand:c2"]
    assert matrix.gap_properties == (PROPERTY,)
    assert matrix.status == "incomplete"


def test_research_focus_is_gap_properties_times_reduced_compositions_of_gap_window_subjects() -> (
    None
):
    matrix = build([candidate(1, rank=1), candidate(2, rank=2, covered=False)])
    # Only the subject holding the gap is searched; the covered candidate 1 is not.
    assert matrix.focus == ((PROPERTY, "O3|Sr1|Ti1"),)


def test_sec_nd_a_surface_string_can_never_become_a_focus_formula() -> None:
    with pytest.raises(FusionError) as raised:
        build(
            [
                candidate(1, rank=1),
                candidate(2, rank=2, covered=False, formula="barium titanate powder"),
            ]
        )
    assert raised.value.reason_code == "focus_not_composition"


def test_a_gap_window_subject_the_stores_did_not_return_is_not_searched() -> None:
    rows = [candidate(1, rank=1), candidate(2, rank=2, covered=False)]
    rows[1] = CandidateCoverage(
        candidate_key="cand:c2",
        formula=FORMULAS[2],
        database_rank=2,
        returned_by_store=False,
    )
    matrix = build(rows)
    assert matrix.gap_properties == (PROPERTY,)
    assert matrix.focus == ()


# --- research disabled and the two status values -------------------------------------------


def test_research_disabled_relabels_the_window_gaps_and_stays_incomplete() -> None:
    rows = [
        candidate(1, rank=1),
        candidate(2, rank=2, covered=False),
        candidate(3, rank=None, covered=False),
    ]
    matrix = build(rows, window_size=2, research_disabled=True)
    assert cells_of(matrix, "cand:c2") == [
        ("mp", "gap", "research_disabled"),
        ("optimade", "gap", "research_disabled"),
        ("graph", "gap", "research_disabled"),
        ("claims", "gap", "research_disabled"),
    ]
    assert cells_of(matrix, "cand:c3")[0] == ("mp", "gap", "no_value")
    assert matrix.status == "incomplete"


def test_coverage_status_has_two_values_only() -> None:
    complete = build([candidate(1, rank=1)])
    incomplete = build([candidate(1, rank=1, covered=False)])
    assert {complete.status, incomplete.status} == {"complete", "incomplete"}


# --- optional sources and pending DOIs ------------------------------------------------------


def test_an_unavailable_optional_source_is_a_gap_entry_and_incomplete() -> None:
    matrix = build([candidate(1, rank=1)], unavailable_sources=("optimade",))
    assert cells_of(matrix, "cand:c1") == [
        ("mp", "covered", None),
        ("optimade", "gap", "source_unavailable"),
        ("graph", "gap", "no_value"),
        ("claims", "gap", "no_value"),
    ]
    assert [(gap.kind, gap.source) for gap in matrix.gaps] == [("source_unavailable", "optimade")]
    assert matrix.status == "incomplete"


def test_a_down_web_search_is_its_own_kind_of_gap_entry() -> None:
    matrix = build([candidate(1, rank=1)], unavailable_sources=("search",))
    assert [(gap.kind, gap.source) for gap in matrix.gaps] == [
        ("search_provider_unavailable", "search")
    ]
    assert matrix.status == "incomplete"


def test_a_pending_nominated_doi_makes_the_status_incomplete() -> None:
    assert build([candidate(1, rank=1)], pending_dois=1).status == "incomplete"


def test_a_negative_window_is_refused() -> None:
    with pytest.raises(FusionError) as raised:
        build([candidate(1, rank=1)], window_size=-1)
    assert raised.value.reason_code == "coverage_window_size"
