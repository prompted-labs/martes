"""§4.5 agreement rule: one database value against the paper values, tolerances from data.

The rule is the six-row table of ``des:214-223``. A database value outranks a paper one (source
order ``mp > optimade > paper``, read from ``martes.fusion_policy/1``); a paper value is used as a
ranking value only when no database value exists and the exact-unique paper values agree among
themselves. A value that is disputed or unresolved never becomes a ranking value (R20), and a
``polymorph_ambiguous`` value never does either — it only marks the cell.

What the table calls a property's status is :class:`AgreementOutcome`; the graph and claims
cells it names are the same verdict for both sources, so the outcome carries one pair, which the
coverage builder applies to each. The property-level caveat names are returned so the dossier
builder can attach them to the observations they belong to: ``observations`` is the only place
``martes.dossier/2`` carries a caveat.

Tolerances come from the policy document, never from a constant here: a listed property's
``abs_tol`` is in that property's registry unit, and an unlisted one uses ``default_rel_tol``
with no absolute tolerance (the shipped policy document lists ``properties: []``).
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Final, Literal

from martes.contracts.coverage import CoverageReason, CoverageState
from martes.contracts.dossier_v2 import AgreementStatus, MatchClass, PropertyStatusV2
from martes.contracts.fusion_policy import FusionPolicy
from martes.fusion.identity import FusionError

__all__ = [
    "AgreementOutcome",
    "DbObservation",
    "DbSource",
    "PaperObservation",
    "resolve_agreement",
    "tolerance_of",
]

DbSource = Literal["mp", "optimade"]
RankingSource = Literal["mp", "optimade", "paper"]

_NO_ABSOLUTE_TOLERANCE: Final = 0.0


@dataclass(frozen=True, slots=True)
class DbObservation:
    """The database value the ranking may use, with the ids that back it."""

    value: float
    unit: str
    source: DbSource
    evidence_ids: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class PaperObservation:
    """One paper item for one property: a claim (no value) or a value with its unit."""

    property_id: str
    evidence_id: str
    kind: Literal["claim", "value", "reviewed_value"]
    match_class: MatchClass
    value: float | None = None
    unit: str | None = None
    ingested_this_run: bool = False


@dataclass(frozen=True, slots=True)
class AgreementOutcome:
    """One property's agreed status, the value the ranker reads, and its graph/claims cells."""

    status: PropertyStatusV2
    ranking_value: float | None
    ranking_unit: str | None
    ranking_source: RankingSource | None
    ranking_evidence_ids: tuple[str, ...]
    agreement: AgreementStatus
    caveats: tuple[str, ...]
    cell_state: CoverageState
    cell_reason: CoverageReason | None
    paper_caveats: tuple[tuple[str, tuple[str, ...]], ...] = ()


def tolerance_of(policy: FusionPolicy, property_id: str) -> tuple[float, float]:
    """``(rel_tol, abs_tol)`` for ``property_id``; the default carries no absolute tolerance."""
    for entry in policy.properties:
        if entry.property_id == property_id:
            return entry.rel_tol, entry.abs_tol
    return policy.default_rel_tol, _NO_ABSOLUTE_TOLERANCE


def _agree(left: float, right: float, rel_tol: float, abs_tol: float) -> bool:
    allowed = max(rel_tol * max(abs(left), abs(right)), abs_tol)
    return abs(left - right) <= allowed


def _agree_among(values: Sequence[float], rel_tol: float, abs_tol: float) -> bool:
    return _agree(min(values), max(values), rel_tol, abs_tol)


def _lower_median(values: Sequence[float]) -> float:
    ordered = sorted(values)
    return ordered[(len(ordered) - 1) // 2]


def _chosen_paper(values: Sequence[PaperObservation]) -> PaperObservation:
    """The lower-median observation, ties broken by evidence id: a cited value, never computed."""
    ordered = sorted(values, key=lambda item: (_value_of(item), item.evidence_id))
    return ordered[(len(ordered) - 1) // 2]


def _value_of(observation: PaperObservation) -> float:
    if observation.value is None:
        raise FusionError("agreement_value_missing")
    return observation.value


def _check_unit(observation: PaperObservation, unit: str) -> None:
    if observation.value is None:
        return
    if observation.unit is None:
        raise FusionError("agreement_unit_missing")
    if observation.unit != unit:
        raise FusionError("agreement_unit_mismatch")


def _outcome(
    *,
    status: PropertyStatusV2,
    ranking: tuple[float, str, RankingSource, tuple[str, ...]] | None,
    agreement: AgreementStatus,
    caveats: tuple[str, ...],
    cell: tuple[CoverageState, CoverageReason | None],
    exact: Sequence[PaperObservation],
    ambiguous: Sequence[PaperObservation],
    db: DbObservation | None,
    rel_tol: float,
    abs_tol: float,
) -> AgreementOutcome:
    """Assemble the outcome and the per-observation caveats the dossier builder attaches."""
    if agreement == "db_paper_disagrees" and db is not None:
        paper_caveats = tuple(
            (item.evidence_id, ("paper_disagrees",))
            for item in exact
            if not _agree(db.value, _value_of(item), rel_tol, abs_tol)
        )
    elif agreement == "paper_only":
        paper_caveats = tuple((item.evidence_id, ("paper_only_value",)) for item in exact)
    elif agreement == "paper_values_disagree":
        paper_caveats = tuple((item.evidence_id, ("paper_values_disagree",)) for item in exact)
    elif agreement == "polymorph_unresolved":
        paper_caveats = tuple((item.evidence_id, ("polymorph_unresolved",)) for item in ambiguous)
    else:
        paper_caveats = ()
    value, unit, source, ids = ranking if ranking is not None else (None, None, None, ())
    return AgreementOutcome(
        status=status,
        ranking_value=value,
        ranking_unit=unit,
        ranking_source=source,
        ranking_evidence_ids=ids,
        agreement=agreement,
        caveats=caveats,
        cell_state=cell[0],
        cell_reason=cell[1],
        paper_caveats=paper_caveats,
    )


def resolve_agreement(
    property_id: str,
    *,
    unit: str,
    db: DbObservation | None,
    paper: Sequence[PaperObservation],
    policy: FusionPolicy,
    db_conflict: bool = False,
) -> AgreementOutcome:
    """The agreement table's row for one property.

    ``db`` is the fused database value when this run's database observations agree, and ``None``
    otherwise; ``db_conflict`` says the observations disagreed among themselves. Paper items
    with a ``polymorph_ambiguous`` match never enter the value comparison.
    """
    rel_tol, abs_tol = tolerance_of(policy, property_id)
    exact = [
        item
        for item in paper
        if item.property_id == property_id
        and item.match_class == "exact_unique"
        and item.value is not None
    ]
    ambiguous = [
        item
        for item in paper
        if item.property_id == property_id
        and item.match_class == "polymorph_ambiguous"
        and item.value is not None
    ]
    for item in exact + ambiguous:
        _check_unit(item, unit)
    if db is not None and db.unit != unit:
        raise FusionError("agreement_unit_mismatch")

    def decided(
        *,
        status: PropertyStatusV2,
        ranking: tuple[float, str, RankingSource, tuple[str, ...]] | None,
        agreement: AgreementStatus,
        caveats: tuple[str, ...],
        cell: tuple[CoverageState, CoverageReason | None],
    ) -> AgreementOutcome:
        return _outcome(
            status=status,
            ranking=ranking,
            agreement=agreement,
            caveats=caveats,
            cell=cell,
            exact=exact,
            ambiguous=ambiguous,
            db=db,
            rel_tol=rel_tol,
            abs_tol=abs_tol,
        )

    database: tuple[float, str, RankingSource, tuple[str, ...]] | None = (
        None if db is None else (db.value, db.unit, db.source, db.evidence_ids)
    )

    if db_conflict:
        return decided(
            status="conflicting",
            ranking=None,
            agreement="db_paper_disagrees" if exact else "db_only",
            caveats=("paper_disagrees",) if exact else (),
            cell=("conflict", "values_disagree"),
        )

    if db is not None:
        if not exact:
            if ambiguous:
                return decided(
                    status="observed",
                    ranking=database,
                    agreement="polymorph_unresolved",
                    caveats=("polymorph_unresolved",),
                    cell=("gap", "polymorph_unresolved"),
                )
            return decided(
                status="observed",
                ranking=database,
                agreement="db_only",
                caveats=(),
                cell=("gap", "no_value"),
            )
        if any(not _agree(db.value, _value_of(item), rel_tol, abs_tol) for item in exact):
            return decided(
                status="observed",
                ranking=database,
                agreement="db_paper_disagrees",
                caveats=("paper_disagrees",),
                cell=("conflict", "values_disagree"),
            )
        return decided(
            status="observed",
            ranking=database,
            agreement="db_and_paper_agree",
            caveats=(),
            cell=("covered", None),
        )

    if not exact:
        if ambiguous:
            return decided(
                status="missing",
                ranking=None,
                agreement="polymorph_unresolved",
                caveats=("polymorph_unresolved",),
                cell=("gap", "polymorph_unresolved"),
            )
        return decided(
            status="missing",
            ranking=None,
            agreement="db_only",
            caveats=(),
            cell=("gap", "no_value"),
        )

    values = [_value_of(item) for item in exact]
    if not _agree_among(values, rel_tol, abs_tol):
        return decided(
            status="conflicting",
            ranking=None,
            agreement="paper_values_disagree",
            caveats=("paper_values_disagree",),
            cell=("conflict", "values_disagree"),
        )
    chosen = _chosen_paper(exact)
    if chosen.unit is None:
        raise FusionError("agreement_unit_missing")
    return decided(
        status="observed",
        ranking=(_value_of(chosen), chosen.unit, "paper", (chosen.evidence_id,)),
        agreement="paper_only",
        caveats=("paper_only_value",),
        cell=("covered", None),
    )
