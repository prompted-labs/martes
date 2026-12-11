"""Candidates from dossiers (design C-16, C-15; M4 §4.7).

The ranker does not decide what a candidate is: the dossier stage (C-15) does, and the ranker
takes its dossiers as they come. A candidate is one dossier, its **canonical id** is the
dossier's ``candidate_id`` carried through untouched (so the dossier, the hazard record, the
ranking and the master result all name a candidate the same way), and nothing here assumes one
candidate per formula: two dossiers with one formula (for example two polymorphs, told apart by
space group in the id) are two candidates. Whatever identity the dossier id carries, a space
group included, reaches ``RankResult.canonical_id`` unchanged; the contract has no other field
for it.

Per property a candidate has at most one usable value: the dossier's ``observed`` value under
``/1``, and under ``/2`` the one value the fused dossier marks ``ranking_value``. ``missing`` and
``conflicting`` properties have none, and the ranker treats a conflict exactly as it treats a
missing value, under that property's missing rule: a conflict is never read as a value. The
hazard outcome comes from the dossier's own hazard evaluation record.

A ``/2`` dossier also cites paper ids (``clm_``/``val_``). They are not database evidence rows,
so they are kept apart from ``evidence_ids`` (which the ranker checks against the evidence
snapshot) and carried in ``paper_evidence_ids``. When the caller supplies the snapshot's paper
members, a paper id outside them is refused with the same ``dossier_foreign_evidence`` code as a
foreign database id.

Imports only the pure contracts: no I/O module.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Final, Literal

from martes.contracts.dossier import Dossier
from martes.contracts.dossier_v2 import DossierV2
from martes.rank.errors import RankInputInvalid

__all__ = ["Candidate", "Observation", "candidates_from_dossiers"]

_DB_ID: Final = re.compile(r"^db:")
_PAPER_ID: Final = re.compile(r"^(?:clm_|val_)[0-9a-f]{32}$")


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
    paper_evidence_ids: tuple[str, ...] = ()

    def value_of(self, property_id: str) -> float | None:
        """The usable observed value, or ``None`` when missing, conflicting or not built."""
        found = self.observations.get(property_id)
        return None if found is None else found.value


def _from_dossier(dossier: Dossier) -> Candidate:
    observations = {
        p.property: Observation(
            status=p.status,
            value=p.value if p.status == "observed" else None,
            evidence_ids=tuple(p.evidence_ids),
        )
        for p in dossier.properties
    }
    return Candidate(
        canonical_id=dossier.candidate_id,
        formula=dossier.formula,
        elements=tuple(sorted(dossier.elements)),
        observations=observations,
        hazard_outcome=dossier.hazard.outcome,
        evidence_ids=tuple(sorted(dossier.evidence_ids)),
    )


def _from_dossier_v2(dossier: DossierV2, paper_members: frozenset[str] | None) -> Candidate:
    cited = set(dossier.evidence_ids)
    foreign = {
        evidence_id
        for evidence_id in cited
        if _DB_ID.match(evidence_id) is None and _PAPER_ID.match(evidence_id) is None
    }
    if foreign:
        raise RankInputInvalid("dossier_foreign_evidence")
    paper_ids = tuple(sorted(evidence_id for evidence_id in cited if _PAPER_ID.match(evidence_id)))
    if paper_members is not None and not set(paper_ids) <= paper_members:
        raise RankInputInvalid("dossier_foreign_evidence")
    observations: dict[str, Observation] = {}
    for prop in dossier.properties:
        ranking = prop.ranking_value
        cited_ids = {observation.evidence_id for observation in prop.observations}
        if ranking is not None:
            cited_ids.update(ranking.evidence_ids)
        observations[prop.property_id] = Observation(
            status=prop.status,
            value=ranking.value if prop.status == "observed" and ranking is not None else None,
            evidence_ids=tuple(sorted(cited_ids)),
        )
    return Candidate(
        canonical_id=dossier.candidate_id,
        formula=dossier.formula,
        elements=tuple(sorted(dossier.elements)),
        observations=observations,
        hazard_outcome=dossier.hazard.outcome,
        evidence_ids=tuple(
            sorted(evidence_id for evidence_id in cited if _DB_ID.match(evidence_id))
        ),
        paper_evidence_ids=paper_ids,
    )


def candidates_from_dossiers(
    dossiers: Sequence[Dossier | DossierV2],
    *,
    paper_members: Iterable[str] | None = None,
) -> tuple[Candidate, ...]:
    """One candidate per dossier, in canonical-id order; a repeated id is refused.

    ``paper_members`` is the snapshot's paper-id set. Supplying it makes a ``/2`` dossier's paper
    citations subject to the foreign-evidence check; omitting it defers that check to the caller.
    """
    members = None if paper_members is None else frozenset(paper_members)
    built: dict[str, Candidate] = {}
    for dossier in dossiers:
        if isinstance(dossier, DossierV2):
            candidate = _from_dossier_v2(dossier, members)
        elif isinstance(dossier, Dossier):
            candidate = _from_dossier(dossier)
        else:
            raise RankInputInvalid("input_type")
        if candidate.canonical_id in built:
            raise RankInputInvalid("dossier_duplicate")
        built[candidate.canonical_id] = candidate
    return tuple(built[key] for key in sorted(built))
