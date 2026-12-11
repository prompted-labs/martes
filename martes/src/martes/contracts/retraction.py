"""``martes.retraction/1``: one retraction row, append-only and never pruned (§4.14).

A row moves one way through a fixed state order and is never deleted or rewritten: the state
column may only advance, and the identity columns (``publication_id``, ``doi``,
``requested_at``) may not change at all. ``pdf_sha256`` is the provenance a security
review asked for; it is captured when known and never rewritten.
``completed_at`` is present exactly when the state is ``complete``.
"""

from __future__ import annotations

from typing import ClassVar, Final, Literal

from pydantic import model_validator
from pydantic_core import PydanticCustomError

from ._base import ContractModel
from ._types import PublicationId, RecordId, Sha256Hex, UtcTimestamp
from .provider import Doi

CONTRACT_ID: Final = "martes.retraction/1"

RetractionState = Literal["requested", "graph_dropped", "points_deleted", "complete"]


class Retraction(ContractModel):
    """One ``retraction`` row."""

    contract_id: ClassVar[str] = CONTRACT_ID

    retraction_id: RecordId
    publication_id: PublicationId
    doi: Doi
    state: RetractionState
    requested_at: UtcTimestamp
    completed_at: UtcTimestamp | None = None
    pdf_sha256: Sha256Hex | None = None

    @model_validator(mode="after")
    def _shape(self) -> Retraction:
        if (self.state == "complete") != (self.completed_at is not None):
            raise PydanticCustomError("retraction_completed_at", "only complete is completed")
        return self
