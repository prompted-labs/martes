"""``Transcription``: M0 draft of the vision transcription of one rendered page (S-07, PT-2/PT-4).

Draft (``/0``): the ingestion milestone may reshape it. ``numeric_tokens`` carries the numbers
exactly as read, so PT-4's fixed normalisation can compare them to the text layer.
"""

from __future__ import annotations

from typing import Annotated, ClassVar, Final

from pydantic import Field

from ._base import ContractModel
from ._types import Prose, RecordId

CONTRACT_ID: Final = "martes.transcription/0"

_NumericToken = Annotated[str, Field(min_length=1, max_length=64)]


class Transcription(ContractModel):
    contract_id: ClassVar[str] = CONTRACT_ID

    page_id: RecordId
    text: Prose
    numeric_tokens: Annotated[list[_NumericToken], Field(max_length=2000)]
