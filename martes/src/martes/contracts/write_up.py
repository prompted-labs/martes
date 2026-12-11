"""``WriteUp``: cited sentences for the triage write-up (S-07).

Every sentence cites at least one evidence id (C-17's rule, shape level). Candidates are
addressed by rank slot only, never by name.
"""

from __future__ import annotations

from typing import Annotated, ClassVar, Final

from pydantic import Field

from ._base import ContractModel
from ._types import RecordId, Sentence

CONTRACT_ID: Final = "martes.write_up/1"


class WriteUpSentence(ContractModel):
    text: Sentence
    evidence_ids: Annotated[list[RecordId], Field(min_length=1, max_length=16)]
    candidate_slot: Annotated[int, Field(ge=1, le=1000)] | None = None


class WriteUp(ContractModel):
    contract_id: ClassVar[str] = CONTRACT_ID

    sentences: Annotated[list[WriteUpSentence], Field(min_length=1, max_length=100)]
