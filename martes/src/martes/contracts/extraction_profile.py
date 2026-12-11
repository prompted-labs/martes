"""``ExtractionProfile``: M0 draft of what to extract from one paper (S-07).

Draft (``/0``). A profile names the material class, the properties to look for and the
paper sections to read; it holds no free text.
"""

from __future__ import annotations

from typing import Annotated, ClassVar, Final, Literal

from pydantic import Field

from ._base import ContractModel
from ._types import Identifier, RecordId

CONTRACT_ID: Final = "martes.extraction_profile/0"

Section = Literal[
    "abstract", "introduction", "methods", "results", "discussion", "tables", "figures"
]


class ExtractionProfile(ContractModel):
    contract_id: ClassVar[str] = CONTRACT_ID

    profile_id: RecordId
    material_class: Identifier
    property_ids: Annotated[list[Identifier], Field(min_length=1, max_length=32)]
    sections: Annotated[list[Section], Field(min_length=1, max_length=7)]
