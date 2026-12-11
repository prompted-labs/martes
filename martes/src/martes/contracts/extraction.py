"""``martes.extraction/2``: the values one paper yields under a profile (design §B.4.1).

Promoted from the ``/0`` draft; ``/2`` adds the typed measurement conditions Ruling 2 fixes. Each
value locates its source the way the Qdrant payload does (page, section, sentence hash, origin)
**and** names the span that resolves the sentence, so the provenance chain runs claim -> sentence
-> span -> page -> markdown -> PDF -> DOI. A value also carries its material mention,
deterministic key and resolved entity id, the conditions it was measured under, the prompt and
model that produced it, and its disposition when it conflicts with another value.
"""

from __future__ import annotations

from typing import Annotated, ClassVar, Final, Literal

from pydantic import Field, model_validator
from pydantic_core import PydanticCustomError

from ._base import ContractModel
from ._types import (
    Condition,
    ConflictGroupId,
    EntityId,
    Identifier,
    MaterialKey,
    MaterialMention,
    RecordId,
    SemVer,
    Sentence,
    Sha256Hex,
    SpanId,
    Unit,
    ValueId,
)

CONTRACT_ID: Final = "martes.extraction/2"

Disposition = Literal["asserted", "disputed", "duplicate"]


class SourceSpan(ContractModel):
    page: Annotated[int, Field(ge=1)]
    section: Identifier | None = None
    sentence_hash: Sha256Hex
    origin: Literal["text", "table", "figure"]
    span_id: SpanId


class ExtractedValue(ContractModel):
    value_id: ValueId
    property_id: Identifier
    value: Annotated[float, Field(allow_inf_nan=False)] | None
    unit: Unit
    conditions: Annotated[list[Condition], Field(max_length=4)] = []
    quote: Sentence
    confidence: Literal["high", "low"]
    material_mention: MaterialMention | None = None
    material_key: MaterialKey | None = None
    material_entity_id: EntityId | None = None
    source: SourceSpan
    disposition: Disposition = "asserted"
    conflict_group_id: ConflictGroupId | None = None
    prompt_id: RecordId
    prompt_version: SemVer
    model_tag: RecordId

    @model_validator(mode="after")
    def _consistent(self) -> ExtractedValue:
        if (self.disposition == "disputed") != (self.conflict_group_id is not None):
            raise PydanticCustomError(
                "extraction_conflict_shape", "only a disputed value names its conflict group"
            )
        if self.material_key is not None and self.material_mention is None:
            raise PydanticCustomError(
                "extraction_key_mention", "a deterministic key needs its material mention"
            )
        if self.material_entity_id is not None and self.material_mention is None:
            raise PydanticCustomError(
                "extraction_entity_mention", "a resolved entity needs its material mention"
            )
        if self.material_key is not None and self.material_entity_id is None:
            raise PydanticCustomError(
                "extraction_key_entity", "a deterministic key yields an entity id"
            )
        return self


class Extraction(ContractModel):
    contract_id: ClassVar[str] = CONTRACT_ID

    profile_id: RecordId
    publication_id: RecordId
    items: Annotated[list[ExtractedValue], Field(max_length=500)]

    @model_validator(mode="after")
    def _consistent(self) -> Extraction:
        ids = [item.value_id for item in self.items]
        if len(set(ids)) != len(ids):
            raise PydanticCustomError("extraction_value_repeated", "a value id appears once")
        return self
