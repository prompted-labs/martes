"""``martes.claim_selection/2``: the Claimify selection stage's typed reply (design round 2 §E).

The Claimify method selects check-worthy sentences before decomposition; this contract gives
that stage a closed typed output so nothing downstream parses free text. ``reason_code`` is a
fixed code, not a closed vocabulary invented here: the selection prompt's reason set is
the prompt owner's at S10, and a contract module should not pre-empt it.

**Version 2 (a recorded change).** The model-facing reply carries **stage-global short sentence
ids** (``s1..sN`` over the stage's own input list, sliced per window) instead of 64-hex
``sentence_hash`` values: copying ~900 opaque 64-character hashes across 15 windows produced one
fabricated hash and failed a paid run. Code maps each ``id`` back to the real ``sentence_hash``.
The ``/2`` reply also drops the write-only fields (publication id, prompt triple, model tag) the
prompt forbids the model to invent and code supplied afterwards.

``SentenceSelection`` and the ``/1`` ``ClaimSelection`` document below are unchanged in shape and
version: they are the domain objects the mapper builds and the persisted records carry, never what
a model returns. The module's ``CONTRACT_ID`` names the registered ``/2`` reply; the retained
``/1`` document keeps its own id explicitly.
"""

from __future__ import annotations

from typing import Annotated, ClassVar, Final, Literal

from pydantic import Field, StringConstraints, model_validator
from pydantic_core import PydanticCustomError

from ._base import ContractModel
from ._types import PublicationId, ReasonCode, RecordId, SemVer, Sha256Hex

CONTRACT_ID: Final = "martes.claim_selection/2"
# The retained ``/1`` domain document's id; a ``/2`` bump in the same registry slot does not move
# the persisted/domain shape, which keeps this version.
_SELECTION_DOCUMENT_ID: Final = "martes.claim_selection/1"

SelectionDecision = Literal["selected", "dropped"]

# A stage-global short sentence id: ``s`` plus a positive integer (``s1``, ``s121``). The form is
# narrow on purpose: a 64-hex ``sentence_hash`` cannot match it, so the reply schema itself refuses
# a hash the model copies back.
ShortSentenceId = Annotated[
    str, StringConstraints(pattern=r"^s[1-9][0-9]{0,8}$", min_length=2, max_length=10)
]


class SentenceSelection(ContractModel):
    """One sentence's selection decision; a dropped sentence says why."""

    sentence_hash: Sha256Hex
    decision: SelectionDecision
    reason_code: ReasonCode | None = None

    @model_validator(mode="after")
    def _consistent(self) -> SentenceSelection:
        if (self.decision == "dropped") != (self.reason_code is not None):
            raise PydanticCustomError(
                "selection_reason_shape", "only a dropped sentence carries a reason code"
            )
        return self


class ClaimSelection(ContractModel):
    """The ``martes.claim_selection/1`` document for one publication."""

    contract_id: ClassVar[str] = _SELECTION_DOCUMENT_ID

    publication_id: PublicationId
    items: Annotated[list[SentenceSelection], Field(min_length=1, max_length=2000)]
    prompt_id: RecordId
    prompt_version: SemVer
    model_tag: RecordId

    @model_validator(mode="after")
    def _consistent(self) -> ClaimSelection:
        hashes = [item.sentence_hash for item in self.items]
        if len(set(hashes)) != len(hashes):
            raise PydanticCustomError("selection_sentence_repeated", "a sentence appears once")
        return self


class SentenceReply(ContractModel):
    """One sentence's decision in the ``/2`` reply, by short id; a dropped sentence says why."""

    id: ShortSentenceId
    decision: SelectionDecision
    reason_code: ReasonCode | None = None

    @model_validator(mode="after")
    def _consistent(self) -> SentenceReply:
        if (self.decision == "dropped") != (self.reason_code is not None):
            raise PydanticCustomError(
                "selection_reason_shape", "only a dropped sentence carries a reason code"
            )
        return self


class ClaimSelectionReply(ContractModel):
    """The ``martes.claim_selection/2`` reply document for one window."""

    contract_id: ClassVar[str] = CONTRACT_ID

    items: Annotated[list[SentenceReply], Field(min_length=1, max_length=2000)]

    @model_validator(mode="after")
    def _consistent(self) -> ClaimSelectionReply:
        ids = [item.id for item in self.items]
        if len(set(ids)) != len(ids):
            raise PydanticCustomError("selection_sentence_repeated", "a sentence appears once")
        return self
