"""``CropCheck``: M0 draft of the vision check of one panel crop (S-07, PT-2).

Draft (``/0``). Closed enums only: the model reports what the crop is and what is wrong with
it, never free text.
"""

from __future__ import annotations

from typing import Annotated, ClassVar, Final, Literal

from pydantic import Field

from ._base import ContractModel
from ._types import RecordId

CONTRACT_ID: Final = "martes.crop_check/0"

CropIssue = Literal["cut_off", "blurry", "rotated", "overlapping_panels", "empty"]


class CropCheck(ContractModel):
    contract_id: ClassVar[str] = CONTRACT_ID

    crop_id: RecordId
    content: Literal["table", "figure", "text", "equation", "blank"]
    is_complete: bool
    issues: Annotated[list[CropIssue], Field(max_length=5)]
