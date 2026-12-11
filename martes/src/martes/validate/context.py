"""What the validator checks a write-up against (design C-17; plan S-46).

The run's evidence set is the frozen snapshot's records; the slots are the ``RankResult``'s
ranks, each joined to its dossier for the formula and the evidence ids the candidate carries.
Nothing here is request-derived: every field is a stored record or a ranker output.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from martes.contracts.dossier import Dossier
from martes.contracts.evidence import EvidenceRecord
from martes.contracts.rank_result import RankResult
from martes.validate.errors import WriteUpInvalid

if TYPE_CHECKING:
    from martes.evidence.snapshot import EvidenceSnapshot

__all__ = ["SlotInfo", "ValidationContext", "evidence_index"]


def evidence_index(
    evidence: EvidenceSnapshot | Mapping[str, EvidenceRecord] | Iterable[EvidenceRecord],
) -> dict[str, EvidenceRecord]:
    """The run's evidence set as ``evidence_id -> record``.

    Takes the frozen snapshot, a mapping already in that shape, or the records themselves.
    """
    stored: Any = getattr(evidence, "records", None)
    loose: Any = evidence
    index: dict[Any, Any]
    if isinstance(evidence, Mapping):
        index = dict(evidence)
    elif stored is not None:
        index = {s.record.evidence_id: s.record for s in stored}
    else:
        index = {getattr(r, "evidence_id", None): r for r in loose}
    if any(
        not isinstance(key, str)
        or not isinstance(value, EvidenceRecord)
        or value.evidence_id != key
        for key, value in index.items()
    ):
        raise WriteUpInvalid("context_evidence_invalid")
    return index


@dataclass(frozen=True, slots=True)
class SlotInfo:
    """One rank slot: the candidate in it, its formula and the evidence ids it carries."""

    canonical_id: str
    formula: str
    evidence_ids: frozenset[str]


@dataclass(frozen=True, slots=True)
class ValidationContext:
    """The run's evidence set and its rank slots (slot numbers are 1-based, as in ``rank``)."""

    evidence: Mapping[str, EvidenceRecord]
    slots: Mapping[int, SlotInfo]

    @classmethod
    def build(
        cls,
        evidence: EvidenceSnapshot | Mapping[str, EvidenceRecord] | Iterable[EvidenceRecord],
        rank: RankResult,
        dossiers: Sequence[Dossier],
    ) -> ValidationContext:
        """The context for one run: ``rank`` supplies the slots, ``dossiers`` the candidates."""
        by_id = {d.candidate_id: d for d in dossiers}
        slots: dict[int, SlotInfo] = {}
        for ranked in rank.ranked:
            dossier = by_id.get(ranked.canonical_id)
            if dossier is None:
                raise WriteUpInvalid("context_dossier_missing")
            slots[ranked.rank] = SlotInfo(
                canonical_id=ranked.canonical_id,
                formula=dossier.formula,
                evidence_ids=frozenset(dossier.evidence_ids),
            )
        return cls(evidence=evidence_index(evidence), slots=slots)
