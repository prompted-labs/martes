"""§4.4 coverage: every candidate × requested property × source, and what the window triggers.

A **cell** is one requested property of one candidate from one source, in one of three states.
The matrix spans the **whole candidate set** (`amd` §5): a cell is a lookup over evidence the run
already holds, so computing it for every candidate costs no paid call, and narrowing it to the
window would hide gaps from the user for no saving.

The **window** is the trigger, and only the trigger: the top ``coverage.window`` candidates of the
**database-only** ranking plus every candidate excluded only by ``missing_required``. A **gap
property** is a requested property for which at least one window subject has no covered cell in
any source. ``coverage.status`` is exactly ``complete`` or ``incomplete``: complete iff every
window subject has a covered cell for every requested property after research, no optional source
was unavailable, and no nominated DOI is pending.

Research focus is gap properties × the reduced compositions of the gap window subjects the
database or the graph returned. Every formula passes :func:`focus_formula`, so a raw paper
surface string can never reach a search query or a helper prompt (SEC-ND).

With research disabled, a gap property's ``no_value`` cells for the window carry
``research_disabled`` instead (``des:435``); the gaps remain, so such a run is ``incomplete``.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Final, Literal

from pydantic import ValidationError

from martes.contracts.coverage import (
    CoverageCell,
    CoverageCounts,
    CoverageGap,
    CoverageReason,
    CoverageSource,
    CoverageState,
    CoverageWindow,
)
from martes.fusion.identity import FusionError, focus_formula

__all__ = [
    "CandidateCoverage",
    "CoverageMatrix",
    "CoverageStatus",
    "SOURCES",
    "build_coverage",
]

SOURCES: Final[tuple[CoverageSource, ...]] = ("mp", "optimade", "graph", "claims")
CoverageStatus = Literal["complete", "incomplete"]

# Missing keys take the default: a gap with ``no_value``. A source the run could not reach is a
# gap naming that source instead; a caller's explicit cell always wins.
_DEFAULT_CELL_STATE: Final[CoverageState] = "gap"
_DEFAULT_CELL_REASON: Final[CoverageReason] = "no_value"


@dataclass(frozen=True, slots=True)
class CandidateCoverage:
    """One candidate's rank, window eligibility and the cells the run observed for it."""

    candidate_key: str
    formula: str
    database_rank: int | None = None
    missing_required_only: bool = False
    returned_by_store: bool = True
    cells: Mapping[tuple[str, str], tuple[CoverageState, CoverageReason | None]] = field(
        default_factory=dict
    )


@dataclass(frozen=True, slots=True)
class CoverageMatrix:
    """The built matrix, its window, its counts, its source gaps, and its two-valued status."""

    status: CoverageStatus
    window: CoverageWindow
    cells: tuple[CoverageCell, ...]
    per_property_summary: tuple[CoverageCounts, ...]
    gap_properties: tuple[str, ...]
    focus: tuple[tuple[str, str], ...]
    gaps: tuple[CoverageGap, ...] = ()


def _window_members(candidates: list[CandidateCoverage], window_size: int) -> tuple[str, ...]:
    ranked = sorted(
        (item for item in candidates if item.database_rank is not None),
        key=lambda item: (item.database_rank, item.candidate_key),
    )[:window_size]
    members = [item.candidate_key for item in ranked]
    seen = set(members)
    for item in sorted(candidates, key=lambda item: item.candidate_key):
        if item.missing_required_only and item.candidate_key not in seen:
            members.append(item.candidate_key)
            seen.add(item.candidate_key)
    return tuple(members)


def _covered(state: CoverageState) -> bool:
    return state == "covered"


def build_coverage(
    run_id: str,
    candidates: Iterable[CandidateCoverage],
    properties: Iterable[str],
    *,
    window_size: int,
    unavailable_sources: Iterable[str] = (),
    pending_dois: int = 0,
    research_disabled: bool = False,
) -> CoverageMatrix:
    """Build the whole-candidate matrix and the windowed trigger and status.

    ``window_size`` is the shortlist size ``k`` unless the configuration sets it. The caller
    passes only *optional* sources in ``unavailable_sources``: a required store being down is a
    named error and exit 3 before coverage is built (`des:413-422`).
    """
    if type(window_size) is not int or window_size < 0:
        raise FusionError("coverage_window_size")
    wanted = tuple(sorted(set(properties)))
    ordered = sorted(candidates, key=lambda item: item.candidate_key)
    unavailable = frozenset(unavailable_sources)

    states: dict[tuple[str, str, str], tuple[CoverageState, CoverageReason | None]] = {}
    for candidate in ordered:
        for property_id in wanted:
            for source in SOURCES:
                explicit = candidate.cells.get((property_id, source))
                if explicit is not None:
                    states[(candidate.candidate_key, property_id, source)] = explicit
                elif source in unavailable:
                    states[(candidate.candidate_key, property_id, source)] = (
                        "gap",
                        "source_unavailable",
                    )
                else:
                    states[(candidate.candidate_key, property_id, source)] = (
                        _DEFAULT_CELL_STATE,
                        _DEFAULT_CELL_REASON,
                    )

    members = _window_members(ordered, window_size)
    member_set = set(members)

    def has_covered(candidate_key: str, property_id: str) -> bool:
        return any(_covered(states[(candidate_key, property_id, source)][0]) for source in SOURCES)

    gap_properties = tuple(
        property_id
        for property_id in wanted
        if any(not has_covered(member, property_id) for member in members)
    )

    if research_disabled:
        for member in members:
            for property_id in gap_properties:
                for source in SOURCES:
                    key = (member, property_id, source)
                    if states[key] == (_DEFAULT_CELL_STATE, _DEFAULT_CELL_REASON):
                        states[key] = ("gap", "research_disabled")

    focus: set[tuple[str, str]] = set()
    formulas = {candidate.candidate_key: candidate.formula for candidate in ordered}
    returned = {
        candidate.candidate_key
        for candidate in ordered
        if candidate.returned_by_store and candidate.candidate_key in member_set
    }
    for property_id in gap_properties:
        for member in members:
            if member in returned and not has_covered(member, property_id):
                focus.add((property_id, focus_formula(formulas[member])))

    complete = (
        all(has_covered(member, property_id) for member in members for property_id in wanted)
        and not unavailable
        and pending_dois == 0
    )

    rows: list[CoverageCell] = []
    for candidate in ordered:
        for property_id in wanted:
            for source in SOURCES:
                state, reason = states[(candidate.candidate_key, property_id, source)]
                try:
                    rows.append(
                        CoverageCell(
                            run_id=run_id,
                            candidate_key=candidate.candidate_key,
                            property_id=property_id,
                            source=source,
                            state=state,
                            reason_code=reason,
                        )
                    )
                except ValidationError:
                    raise FusionError("coverage_cell_invalid") from None

    summary: list[CoverageCounts] = []
    for property_id in wanted:
        for source in SOURCES:
            counts = {"covered": 0, "gap": 0, "conflict": 0}
            for candidate in ordered:
                counts[states[(candidate.candidate_key, property_id, source)][0]] += 1
            summary.append(
                CoverageCounts(
                    property_id=property_id,
                    source=source,
                    covered=counts["covered"],
                    gap=counts["gap"],
                    conflict=counts["conflict"],
                )
            )

    gaps: list[CoverageGap] = []
    for gap_source in sorted(unavailable):
        if gap_source == "search":
            gaps.append(CoverageGap(kind="search_provider_unavailable", source="search"))
        elif gap_source in SOURCES:
            gaps.append(CoverageGap(kind="source_unavailable", source=gap_source))

    return CoverageMatrix(
        status="complete" if complete else "incomplete",
        window=CoverageWindow(size=len(members), members=list(members)),
        cells=tuple(rows),
        per_property_summary=tuple(summary),
        gap_properties=gap_properties,
        focus=tuple(sorted(focus)),
        gaps=tuple(gaps),
    )
