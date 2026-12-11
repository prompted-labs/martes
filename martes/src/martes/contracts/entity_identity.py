"""``martes.entity_identity/1``: one material identity and its merge provenance (design §2.5).

A deterministic identity carries a recomputable composition key and needs no review. A
model-assisted merge is recorded only when the deterministic key fails; it names its rule,
prompt and model, its source identities and evidence, and a review status. No merge row ever
overrides two differing deterministic keys — that outcome is a refusal, recorded as such.
"""

from __future__ import annotations

from typing import Annotated, ClassVar, Final, Literal

from pydantic import Field, model_validator
from pydantic_core import PydanticCustomError

from ._base import ContractModel
from ._types import EntityId, Identifier, MaterialKey, RecordId, SemVer, UtcTimestamp, VersionLabel

CONTRACT_ID: Final = "martes.entity_identity/1"

ReviewStatus = Literal["confirmed", "pending", "refused"]


class EntityIdentity(ContractModel):
    """The ``martes.entity_identity/1`` identity row for one material entity."""

    contract_id: ClassVar[str] = CONTRACT_ID

    entity_id: EntityId
    material_key: MaterialKey | None
    model_assisted: bool
    source_entity_ids: Annotated[list[EntityId], Field(max_length=64)]
    rule_id: Identifier | None
    rule_version: VersionLabel | None
    evidence_ids: Annotated[list[RecordId], Field(max_length=64)]
    review_status: ReviewStatus
    prompt_id: RecordId | None
    prompt_version: SemVer | None
    model_tag: RecordId | None
    created_at: UtcTimestamp

    @model_validator(mode="after")
    def _consistent(self) -> EntityIdentity:
        if len(set(self.source_entity_ids)) != len(self.source_entity_ids):
            raise PydanticCustomError("entity_source_repeated", "a source identity appears once")
        if len(set(self.evidence_ids)) != len(self.evidence_ids):
            raise PydanticCustomError("entity_evidence_repeated", "an evidence id appears once")
        if self.entity_id in self.source_entity_ids:
            raise PydanticCustomError("entity_source_self", "an identity is not its own source")
        provenance = (self.rule_id, self.rule_version, self.prompt_id, self.prompt_version)
        if self.model_assisted:
            if not self.source_entity_ids:
                raise PydanticCustomError("entity_merge_sources", "a merge names its sources")
            if any(value is None for value in provenance) or self.model_tag is None:
                raise PydanticCustomError(
                    "entity_merge_provenance", "a merge names its rule, prompt and model"
                )
        else:
            if self.material_key is None:
                raise PydanticCustomError(
                    "entity_key_missing", "a deterministic identity carries its key"
                )
            if self.source_entity_ids or any(value is not None for value in provenance):
                raise PydanticCustomError(
                    "entity_deterministic_shape", "a deterministic identity merges nothing"
                )
            if self.model_tag is not None or self.review_status != "confirmed":
                raise PydanticCustomError(
                    "entity_deterministic_review", "a deterministic identity needs no review"
                )
        return self
