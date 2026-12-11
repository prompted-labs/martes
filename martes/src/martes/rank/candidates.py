"""Candidates from dossiers (design C-16, C-15; plan S-45).

The ranker does not decide what a candidate is: the dossier stage (C-15) does, and the ranker
takes its ``Dossier`` objects as they come. A candidate is one dossier, its **canonical id** is
the dossier's ``candidate_id`` carried through untouched (so the dossier, the hazard record, the
ranking and the master result all name a candidate the same way), and nothing here assumes one
candidate per formula: two dossiers with one formula (for example two polymorphs, told apart by
space group in the id) are two candidates. Whatever identity the dossier id carries, a space
group included, reaches ``RankResult.canonical_id`` unchanged; the contract has no other field
for it.

Per property a candidate has at most one usable value: the dossier's ``observed`` value.
``missing`` and ``conflicting`` properties have none, and the ranker treats a conflict exactly
as it treats a missing value, under that property's missing rule: a conflict is never read as a
value. The hazard outcome comes from the dossier's own hazard evaluation record.

Imports only the pure contracts: no I/O module.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Literal

from martes.contracts.dossier import Dossier
from martes.rank.errors import RankInputInvalid

__all__ = ["Candidate", "Observation", "candidates_from_dossiers"]


@dataclass(frozen=True, slots=True)
class Observation:
    """What the dossier says about one property of one candidate."""

    status: Literal["observed", "missing", "conflicting"]
    value: float | None
    evidence_ids: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class Candidate:
    canonical_id: str
    formula: str
    elements: tuple[str, ...]
    observations: dict[str, Observation]
    hazard_outcome: Literal["none", "caveat", "excluded"]
    evidence_ids: tuple[str, ...]

    def value_of(self, property_id: str) -> float | None:
        """The usable observed value, or ``None`` when missing, conflicting or not built."""
        found = self.observations.get(property_id)
        return None if found is None else found.value


def candidates_from_dossiers(dossiers: Sequence[Dossier]) -> tuple[Candidate, ...]:
    """One candidate per dossier, in canonical-id order; a repeated id is refused."""
    built: dict[str, Candidate] = {}
    for dossier in dossiers:
        if not isinstance(dossier, Dossier):
            raise RankInputInvalid("input_type")
        if dossier.candidate_id in built:
            raise RankInputInvalid("dossier_duplicate")
        observations = {
            p.property: Observation(
                status=p.status,
                value=p.value if p.status == "observed" else None,
                evidence_ids=tuple(p.evidence_ids),
            )
            for p in dossier.properties
        }
        built[dossier.candidate_id] = Candidate(
            canonical_id=dossier.candidate_id,
            formula=dossier.formula,
            elements=tuple(sorted(dossier.elements)),
            observations=observations,
            hazard_outcome=dossier.hazard.outcome,
            evidence_ids=tuple(sorted(dossier.evidence_ids)),
        )
    return tuple(built[key] for key in sorted(built))
