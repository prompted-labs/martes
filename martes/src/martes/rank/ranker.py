"""``rank(spec, snapshot, dossiers) -> RankResult`` (design C-16; plan S-45, DoD 6).

The candidates are the dossiers (C-15), taken as they come: the ranker does not group evidence
itself, so it never assumes one candidate per formula, and a ``conflicting`` property is a missing
value under that property's missing rule, never a value. The snapshot supplies the evidence
snapshot id and the registry version, and every evidence id a dossier cites must be in it.

The order of operations, fixed:

1. **hard filters** -- every filter of the spec, applied here (``martes.rank.filters``), then the
   dossier's own hazard outcome (``excluded``), then the ``exclude`` missing rule;
2. **non-dominated fronts** over the effective criteria (``martes.rank.ordering``);
3. **weighted order within each front**;
4. **canonical-id tie-break**, so the order is total.

Each ranked candidate carries its completeness level over the criteria (``complete``: every
criterion observed; ``minimal``: none; ``partial``: some), and the result carries the
sensitivity grid: for each criterion, its weight scaled by 0.8 and by 1.2 (the others unchanged,
all renormalised), the hash of the order that gives, and whether the top candidate changed.

**Pure.** The result is a function of ``spec``, ``snapshot``, ``dossiers``, ``settings`` and
the registry only: no I/O, no clock, no randomness, no iteration over an unordered collection.
``rank_list_hash`` is the SHA-256 of the canonical JSON of the snapshot id, the registry digest,
the ranked list (rank, front, canonical id, completeness), the exclusions, and what the ranker
was told about truncation and caps; same inputs give the same hash, byte for byte (F-02).

**Honesty about what the ranker could not see.** ``RankResult`` has no field for it, so
``rank_outcome`` returns the result with a ``RankOutcome``: the providers whose fetch was
``truncated`` (echoed from ``settings``), and how many ranked or excluded candidates the
contract's size caps (1000 ranked, 10000 exclusions) cut off. ``candidate_set_complete`` is
``True`` only when none of that happened. All of it is in the hash.

Errors are ``RankInputInvalid`` with a fixed reason code: the spec is request-derived (MF-4).
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Final, Literal

from martes.contracts.dossier import Dossier
from martes.contracts.query_spec import QuerySpec
from martes.contracts.rank_result import (
    Completeness,
    Exclusion,
    RankedCandidate,
    RankResult,
    SensitivityCell,
)
from martes.rank.candidates import Candidate, candidates_from_dossiers
from martes.rank.errors import RankInputInvalid
from martes.rank.filters import CompiledFilters, compile_filters, hard_filter_verdict
from martes.rank.ordering import fronts_of, order_pool, scores_of
from martes.rank.settings import (
    AppliedCriterion,
    RankSettings,
    required_properties,
    resolve_criteria,
)
from martes.registry import Registry, package_registry

if TYPE_CHECKING:
    from martes.evidence.snapshot import EvidenceSnapshot

__all__ = [
    "MAX_EXCLUSIONS",
    "MAX_RANKED",
    "RANK_LIST_LABEL",
    "SENSITIVITY_FACTOR",
    "RankOutcome",
    "rank",
    "rank_outcome",
]

RANK_LIST_LABEL: Final = "martes.rank_list/1"
SENSITIVITY_FACTOR: Final = 0.2
MAX_RANKED: Final = 1000  # RankResult.ranked
MAX_EXCLUSIONS: Final = 10_000  # RankResult.exclusions
_PROVIDER: Final = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_DEFAULT_SETTINGS: Final = RankSettings()
_PERTURBATIONS: Final[tuple[tuple[Literal["minus", "plus"], float], ...]] = (
    ("minus", 1.0 - SENSITIVITY_FACTOR),
    ("plus", 1.0 + SENSITIVITY_FACTOR),
)


@dataclass(frozen=True, slots=True)
class RankOutcome:
    """A ``RankResult`` and what it could not say about the candidate set."""

    result: RankResult
    criteria: tuple[AppliedCriterion, ...]
    candidate_count: int
    truncated_providers: tuple[str, ...]
    dropped_ranked: int
    dropped_exclusions: int

    @property
    def candidate_set_complete(self) -> bool:
        """``True`` only if no source was truncated and no size cap cut a list."""
        return not (self.truncated_providers or self.dropped_ranked or self.dropped_exclusions)


def rank(
    spec: QuerySpec,
    snapshot: EvidenceSnapshot,
    dossiers: Sequence[Dossier],
    settings: RankSettings | None = None,
    *,
    registry: Registry | None = None,
) -> RankResult:
    """The ranking of ``snapshot`` for ``spec``; see :func:`rank_outcome` for the full outcome."""
    return rank_outcome(spec, snapshot, dossiers, settings, registry=registry).result


def rank_outcome(
    spec: QuerySpec,
    snapshot: EvidenceSnapshot,
    dossiers: Sequence[Dossier],
    settings: RankSettings | None = None,
    *,
    registry: Registry | None = None,
) -> RankOutcome:
    """Rank ``snapshot`` for ``spec`` and report what the ranking could not see."""
    active = settings if settings is not None else _DEFAULT_SETTINGS
    known = registry if registry is not None else package_registry()
    if not isinstance(spec, QuerySpec) or not isinstance(active, RankSettings):
        raise RankInputInvalid("input_type")
    if snapshot.registry_version != known.registry_version:
        raise RankInputInvalid("registry_mismatch")
    truncated = _truncated(active)
    criteria = resolve_criteria(spec, active, known)
    candidates = candidates_from_dossiers(dossiers)
    _check_dossiers(spec, snapshot, candidates, active, known)
    compiled = compile_filters(spec.hard_filters)

    exclusions: list[Exclusion] = []
    pool: list[Candidate] = []
    for candidate in candidates:
        removed = _exclusion(candidate, compiled, criteria)
        if removed is None:
            pool.append(candidate)
        else:
            exclusions.append(removed)

    fronts = fronts_of(pool, criteria)
    base_weights = [c.weight for c in criteria]
    scores = scores_of(pool, criteria, base_weights)
    order = order_pool(pool, fronts, scores)
    ranked_all = [
        RankedCandidate(
            rank=position,
            front=fronts[index],
            canonical_id=pool[index].canonical_id,
            completeness=_completeness(pool[index], criteria),
            score=scores[index] if criteria else None,
        )
        for position, index in enumerate(order, start=1)
    ]
    ranked = ranked_all[:MAX_RANKED]
    kept_exclusions = exclusions[:MAX_EXCLUSIONS]
    dropped_ranked = len(ranked_all) - len(ranked)
    dropped_exclusions = len(exclusions) - len(kept_exclusions)

    sensitivity = _sensitivity(pool, fronts, criteria, [c.canonical_id for c in ranked])
    registry_sha = known.tree_sha256
    result = RankResult(
        evidence_snapshot_id=snapshot.snapshot_id,
        registry_sha256=registry_sha,
        rank_list_hash=_rank_list_hash(
            snapshot.snapshot_id,
            registry_sha,
            ranked,
            kept_exclusions,
            truncated,
            dropped_ranked,
            dropped_exclusions,
        ),
        ranked=ranked,
        exclusions=kept_exclusions,
        sensitivity=sensitivity,
    )
    return RankOutcome(
        result=result,
        criteria=criteria,
        candidate_count=len(candidates),
        truncated_providers=truncated,
        dropped_ranked=dropped_ranked,
        dropped_exclusions=dropped_exclusions,
    )


def _truncated(settings: RankSettings) -> tuple[str, ...]:
    names = list(settings.truncated_providers)
    if any(not isinstance(n, str) or _PROVIDER.fullmatch(n) is None for n in names):
        raise RankInputInvalid("settings_truncated_invalid")
    return tuple(sorted(set(names)))


def _check_dossiers(
    spec: QuerySpec,
    snapshot: EvidenceSnapshot,
    candidates: Sequence[Candidate],
    settings: RankSettings,
    registry: Registry,
) -> None:
    """The dossiers must be this snapshot's and built for every property the ranking uses."""
    held = {stored.record.evidence_id for stored in snapshot.records}
    needed = required_properties(spec, settings, registry)
    for candidate in candidates:
        if not set(candidate.evidence_ids) <= held:
            raise RankInputInvalid("dossier_foreign_evidence")
        if any(property_id not in candidate.observations for property_id in needed):
            raise RankInputInvalid("dossier_property_absent")


def _exclusion(
    candidate: Candidate,
    compiled: CompiledFilters,
    criteria: Sequence[AppliedCriterion],
) -> Exclusion | None:
    verdict = hard_filter_verdict(candidate, compiled)
    if verdict is not None and verdict.reason == "hard_filter":
        return Exclusion(
            canonical_id=candidate.canonical_id,
            reason_code="hard_filter",
            criterion=verdict.criterion,
        )
    if candidate.hazard_outcome == "excluded":
        return Exclusion(canonical_id=candidate.canonical_id, reason_code="hazard")
    if verdict is not None:
        return Exclusion(
            canonical_id=candidate.canonical_id,
            reason_code="missing_required",
            criterion=verdict.criterion,
        )
    for criterion in criteria:
        if criterion.missing_rule == "exclude" and candidate.value_of(criterion.property) is None:
            return Exclusion(
                canonical_id=candidate.canonical_id,
                reason_code="missing_required",
                criterion=criterion.property,
            )
    return None


def _completeness(candidate: Candidate, criteria: Sequence[AppliedCriterion]) -> Completeness:
    observed = sum(1 for c in criteria if candidate.value_of(c.property) is not None)
    if observed == len(criteria):
        return "complete"
    return "minimal" if observed == 0 else "partial"


def _sensitivity(
    pool: Sequence[Candidate],
    fronts: Sequence[int],
    criteria: Sequence[AppliedCriterion],
    base_ids: Sequence[str],
) -> list[SensitivityCell]:
    cells: list[SensitivityCell] = []
    for position, criterion in enumerate(criteria):
        for label, factor in _PERTURBATIONS:
            weights = [c.weight for c in criteria]
            weights[position] = weights[position] * factor
            order = order_pool(pool, fronts, scores_of(pool, criteria, weights))
            ids = [pool[i].canonical_id for i in order][:MAX_RANKED]
            cells.append(
                SensitivityCell(
                    property=criterion.property,
                    perturbation=label,
                    order_sha256=_sha256_json(ids),
                    top_changed=bool(ids and base_ids and ids[0] != base_ids[0]),
                )
            )
    return cells


def _rank_list_hash(
    snapshot_id: str,
    registry_sha256: str,
    ranked: Sequence[RankedCandidate],
    exclusions: Sequence[Exclusion],
    truncated: Sequence[str],
    dropped_ranked: int,
    dropped_exclusions: int,
) -> str:
    return _sha256_json(
        {
            "label": RANK_LIST_LABEL,
            "snapshot": snapshot_id,
            "registry": registry_sha256,
            "ranked": [[c.rank, c.front, c.canonical_id, c.completeness] for c in ranked],
            "exclusions": [[e.canonical_id, e.reason_code, e.criterion] for e in exclusions],
            "truncated_providers": list(truncated),
            "dropped": [dropped_ranked, dropped_exclusions],
        }
    )


def _sha256_json(value: object) -> str:
    text = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()
