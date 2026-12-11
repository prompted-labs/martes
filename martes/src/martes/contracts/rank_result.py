"""``RankResult``: what the pure ranker returns (design C-16; S-33).

Hard filters, then non-dominated fronts, then weighted order within fronts, then tie-break on
canonical id (so the order is total and ``rank`` is 1..n with no gaps). Each ranked candidate
carries its completeness level; the result carries the sensitivity grid and the hashes that tie
it to one frozen evidence snapshot and one registry. The renderer takes order and membership
from this model only.

The ranker's input includes request-derived data, so errors carry fixed codes only (MF-4).
"""

from __future__ import annotations

from typing import Annotated, ClassVar, Final, Literal

from pydantic import Field, model_validator
from pydantic_core import PydanticCustomError

from ._base import ContractModel
from ._types import RecordId, Sha256Hex
from .query_spec import PropertyId

CONTRACT_ID: Final = "martes.rank_result/1"

Completeness = Literal["complete", "partial", "minimal"]
ExclusionReason = Literal["hard_filter", "hazard", "missing_required"]


class RankedCandidate(ContractModel):
    rank: Annotated[int, Field(ge=1, le=100_000)]
    front: Annotated[int, Field(ge=1, le=100_000)]
    canonical_id: RecordId
    completeness: Completeness
    score: Annotated[float, Field(allow_inf_nan=False)] | None = None


class Exclusion(ContractModel):
    """A candidate that was removed, with the fixed reason and the criterion that removed it."""

    canonical_id: RecordId
    reason_code: ExclusionReason
    criterion: PropertyId | None = None


class SensitivityCell(ContractModel):
    """One weight perturbation: hash of the resulting order, and whether the top moved."""

    property: PropertyId
    perturbation: Literal["minus", "plus"]
    order_sha256: Sha256Hex
    top_changed: bool


class RankResult(ContractModel):
    contract_id: ClassVar[str] = CONTRACT_ID

    evidence_snapshot_id: Sha256Hex
    registry_sha256: Sha256Hex
    rank_list_hash: Sha256Hex
    ranked: Annotated[list[RankedCandidate], Field(max_length=1000)]
    exclusions: Annotated[list[Exclusion], Field(max_length=10_000)]
    sensitivity: Annotated[list[SensitivityCell], Field(max_length=256)]

    @model_validator(mode="after")
    def _consistent(self) -> RankResult:
        check_ranked(self.ranked)
        ids = [c.canonical_id for c in self.ranked] + [e.canonical_id for e in self.exclusions]
        if len(ids) != len(set(ids)):
            raise PydanticCustomError("rank_candidate_duplicate", "a candidate appears once")
        return self


def check_ranked(ranked: list[RankedCandidate]) -> None:
    """Ranks run 1..n in list order and fronts never decrease along the ranking."""
    for index, candidate in enumerate(ranked, start=1):
        if candidate.rank != index:
            raise PydanticCustomError("rank_not_contiguous", "ranks run 1..n in order")
    if any(a.front > b.front for a, b in zip(ranked, ranked[1:], strict=False)):
        raise PydanticCustomError("rank_front_order", "fronts do not decrease along the ranking")
