"""``Narration``: vision narration of one crop with approximate values (S-07, PT-2).

Shape fixed by the design: ``Narration{crop_id, prose, values[{value, unit, approximate: true}]}``.
Values read from a narration are always approximate and are never promoted to evidence.
"""

from __future__ import annotations

from typing import Annotated, ClassVar, Final, Literal

from pydantic import Field

from ._base import ContractModel
from ._types import Prose, RecordId, Unit

CONTRACT_ID: Final = "martes.narration/1"


class NarratedValue(ContractModel):
    value: Annotated[float, Field(allow_inf_nan=False)]
    unit: Unit
    approximate: Literal[True] = True


class Narration(ContractModel):
    contract_id: ClassVar[str] = CONTRACT_ID

    crop_id: RecordId
    prose: Prose
    values: Annotated[list[NarratedValue], Field(max_length=200)]
