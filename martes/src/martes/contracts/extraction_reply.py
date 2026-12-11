"""``martes.extraction_reply/1``: the compact model-facing reply the extraction stage maps.

``martes.extraction/2`` is the record code writes; this is what the model may emit. Asking the
model for the record itself made it copy the sentence text, the 64-hex ``sentence_hash``, page,
section and origin, and forbade it in words to invent the ``value_id``, material and prompt fields
the record *requires* — a prompt and a schema that could not both be obeyed, with the fabrication
growing as items grew (an implementation stop; a review ruling §3). The reply carries content only: the model
points at a sentence by its stage-global short id (``s1..sN``, body order) and states the
property, number, unit, typed conditions, confidence and material mention. Code resolves the id to
exactly one sentence and supplies ``quote``, the whole ``source`` block, ``value_id``, the material
key/entity, ``disposition``, ``conflict_group_id`` and the prompt triple.

``items`` is capped at 500, mirroring the record (``extraction.py``): the cap is load-bearing,
because item count would otherwise be the model's choice and the reply's bounded worst case would
not hold. ``ContractModel``'s ``extra="forbid"`` is the fail-closed edge — a reply carrying any
code-owned field is refused, never repaired.
"""

from __future__ import annotations

from typing import Annotated, ClassVar, Final, Literal

from pydantic import Field, StringConstraints

from ._base import ContractModel
from ._types import Condition, Identifier, MaterialMention, PublicationId, RecordId, Unit

__all__ = ["ExtractionReply", "ReplyItem"]

CONTRACT_ID: Final = "martes.extraction_reply/1"

# The input document's format id, which the reply echoes. It is a literal, not a free string, so
# a model still answering the superseded ``/0`` document fails closed rather than validating. The
# document's own constant is ``extraction/passages.py::INPUT_FORMAT``; a contract module must not
# import the extraction lane (that direction is a cycle), so the two are pinned together by test.
InputFormat = Literal["martes.prompt_input.extraction/1"]

# A stage-global short sentence id: ``s`` plus a positive integer, the extraction lane's form of
# ``claim_selection/2``'s ``s1..sN``. Narrow on purpose, so a 64-hex hash cannot pass as one.
ShortSentenceId = Annotated[
    str, StringConstraints(pattern=r"^s[1-9][0-9]{0,8}$", min_length=2, max_length=10)
]


class ReplyItem(ContractModel):
    """One stated value as the model reports it: content only, no id, quote or source."""

    sentence_id: ShortSentenceId
    property_id: Identifier
    value: Annotated[float, Field(allow_inf_nan=False)] | None
    unit: Unit
    conditions: Annotated[list[Condition], Field(max_length=4)] = []
    confidence: Literal["high", "low"]
    material_mention: MaterialMention | None = None


class ExtractionReply(ContractModel):
    """The ``martes.extraction_reply/1`` document: one paper's stated values, by sentence."""

    contract_id: ClassVar[str] = CONTRACT_ID

    input: InputFormat
    profile_id: RecordId
    publication_id: PublicationId
    items: Annotated[list[ReplyItem], Field(max_length=500)]
