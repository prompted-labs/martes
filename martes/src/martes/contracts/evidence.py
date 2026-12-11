"""``EvidenceRecord``: one stored public database observation (design C-07, T-4; S-33).

A record is either a ``property`` observation (a registry property, a value and the registry
unit) or a ``composition`` observation (a formula and no value). It carries the provider's own
record id, the database release it came from, the public link a reader can follow, and a content
hash: the evidence snapshot id is ``sha256(sorted (evidence_id, content_hash) ...)``. No field
holds request text or brief text.

``space_group`` is the source record's space-group number (1 to 230) when the source reports one,
else ``None``. Every row of one source record carries the same value; the dossier uses it to tell
polymorphs of one formula apart (S-44f). It is part of the content hash.
"""

from __future__ import annotations

from typing import Annotated, ClassVar, Final, Literal

from pydantic import Field, model_validator
from pydantic_core import PydanticCustomError

from ._base import ContractModel
from ._types import (
    CitationUrl,
    Formula,
    Identifier,
    RecordId,
    Sha256Hex,
    Unit,
    UtcTimestamp,
    VersionLabel,
)
from .query_spec import PropertyId, check_registry_unit

CONTRACT_ID: Final = "martes.evidence/1"


class EvidenceRecord(ContractModel):
    contract_id: ClassVar[str] = CONTRACT_ID

    evidence_id: RecordId
    kind: Literal["property", "composition"]
    provider: Identifier
    source_record_id: RecordId
    formula: Formula
    space_group: Annotated[int, Field(ge=1, le=230)] | None = None
    property: PropertyId | None = None
    value: Annotated[float, Field(allow_inf_nan=False)] | None = None
    unit: Unit | None = None
    database_version: VersionLabel | None = None
    source_url: CitationUrl
    retrieved_at: UtcTimestamp
    content_hash: Sha256Hex

    @model_validator(mode="after")
    def _kind_shape(self) -> EvidenceRecord:
        if self.kind == "composition":
            if self.property is not None or self.value is not None or self.unit is not None:
                raise PydanticCustomError("evidence_composition_shape", "composition has no value")
            return self
        if self.property is None or self.value is None or self.unit is None:
            raise PydanticCustomError("evidence_property_shape", "property needs a value")
        check_registry_unit(self.property, self.unit)
        return self
