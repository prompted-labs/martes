"""``martes.term_mapping/1``: one entry of the global, append-only mapping log (round 1 §2).

A mapping ties one paper term (a global ``term_id``) to a core identity. The log has **no CAS
object**: it is the ``term_mappings`` state table plus a keyed audit row per append (V2 owns the
DDL, V10 appends). This contract's fields mirror that table's columns exactly — ``source_term_id``,
``target_kind``, ``target_ref``, ``relation``, ``status``, ``evidence_kind``,
``origin_publication``, ``scope`` and ``confirmed_for`` — so an entry round-trips through the log;
``entry_seq`` and ``created_at`` are log metadata, supplied by the table, not part of the entry.

Activation is code's rule, not the contract's: ``exact_label`` is deterministic, ``mapped_core``
is model-proposed and inert, and ``refused`` grants nothing. The contract fixes the closed
enumerations, the status/evidence pairing, and the confirmation coupling (security V5 consult §2):
a confirming entry must carry its publication list — an empty list must never read as
``everywhere`` — while a non-confirming entry carries no confirmation at all. ``confirmed_for`` is
a list of publication ids, so ``"*"``, ``"ALL"`` and ``""`` fail the id shape: there is no wildcard
grant (round 3 §6.5). ``origin_publication`` is required, so a mapping always names the paper it
was proposed for (round 2 §4.1).
"""

from __future__ import annotations

from typing import Annotated, ClassVar, Final, Literal

from pydantic import Field, StringConstraints, model_validator
from pydantic_core import PydanticCustomError

from ._base import ContractModel
from ._types import PublicationId, TermId

__all__ = [
    "EvidenceKind",
    "MappingRelation",
    "MappingStatus",
    "TargetKind",
    "TermMapping",
]

CONTRACT_ID: Final = "martes.term_mapping/1"

TargetKind = Literal["class", "property", "unit", "condition"]
MappingRelation = Literal["exact", "broader", "narrower", "related"]
MappingStatus = Literal["exact_label", "mapped_core", "review_confirmed", "refused"]
EvidenceKind = Literal["label_equality", "model_proposal", "review"]

# A shipped core identity: printable ASCII only (the table's own GLOB), bounded.
TargetRef = Annotated[
    str, StringConstraints(pattern=r"^[!-~]{1,2048}$", min_length=1, max_length=2048)
]

# The design fixes the pairing: the deterministic label fold, the inert model proposal, and the
# review that confirms or refuses.
_STATUS_EVIDENCE: Final = {
    "exact_label": "label_equality",
    "mapped_core": "model_proposal",
    "review_confirmed": "review",
    "refused": "review",
}


class TermMapping(ContractModel):
    """One ``martes.term_mapping/1`` entry."""

    contract_id: ClassVar[str] = CONTRACT_ID

    source_term_id: TermId
    target_kind: TargetKind
    target_ref: TargetRef
    relation: MappingRelation
    status: MappingStatus
    evidence_kind: EvidenceKind
    origin_publication: PublicationId
    scope: Literal["global"] = "global"
    confirmed_for: Annotated[list[PublicationId], Field(max_length=10_000)] = []

    @model_validator(mode="after")
    def _consistent(self) -> TermMapping:
        if _STATUS_EVIDENCE[self.status] != self.evidence_kind:
            raise PydanticCustomError(
                "mapping_evidence_status", "the status and the evidence kind agree"
            )
        if len(set(self.confirmed_for)) != len(self.confirmed_for):
            raise PydanticCustomError(
                "mapping_confirmation_repeated", "a confirmation appears once"
            )
        # A non-confirming entry (model proposal or refusal) grants nothing; a deterministic label
        # match must name its publications; a review may name them or be a recorded global review.
        if self.status not in ("exact_label", "review_confirmed") and self.confirmed_for:
            raise PydanticCustomError(
                "mapping_inert_grant", "a non-confirming entry grants nothing"
            )
        if self.status == "exact_label" and not self.confirmed_for:
            raise PydanticCustomError(
                "mapping_confirmation_required", "a confirmed mapping names its publications"
            )
        return self
