"""``martes.review_decision/1``: one resolution of one conflicted value group (§4.15; D9).

One-shot and append-only: a group is resolved once, the row is never updated and never deleted,
and a second resolve is refused before it reaches this shape. An ``accept`` names the member it
accepted; a ``reject`` names none. The row is ids and one timestamp — never a value, a quote or
a DOI. The accepted member becomes a ``reviewed_value`` paper item elsewhere; this row creates
no evidence id and no ranking value.
"""

from __future__ import annotations

from typing import ClassVar, Final, Literal

from pydantic import model_validator
from pydantic_core import PydanticCustomError

from ._base import ContractModel
from ._types import ConflictGroupId, PublicationId, RecordId, UtcTimestamp, ValueId

CONTRACT_ID: Final = "martes.review_decision/1"

Decision = Literal["accept", "reject"]


class ReviewDecision(ContractModel):
    """One ``review_decision`` row."""

    contract_id: ClassVar[str] = CONTRACT_ID

    decision_id: RecordId
    conflict_group_id: ConflictGroupId
    publication_id: PublicationId
    decision: Decision
    accepted_value_id: ValueId | None = None
    decided_at: UtcTimestamp

    @model_validator(mode="after")
    def _shape(self) -> ReviewDecision:
        if (self.decision == "accept") != (self.accepted_value_id is not None):
            raise PydanticCustomError("decision_value", "an accept names the member it accepted")
        return self
