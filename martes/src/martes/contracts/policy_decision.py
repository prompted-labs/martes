"""``PolicyDecision``: the classifier's closed-set verdict.

The model is flat on purpose: an object with ``category`` (8 ids), ``refusal_id`` (7 ids,
optional) and ``rationale_code`` (7 ids); ``category`` and ``rationale_code`` required; no other
key. There is no free-text field anywhere: a free-text rationale would be tainted classifier
output and an exfiltration channel.

``PolicyDecision`` is the composed verdict of the two classifier heads against the composition
rule (the design record): on the decision route there is no ``format`` schema --
``policy_decision_format_schema()`` and its canonical bytes retire with the seam,
and the classifier's answers arrive as validated ``DecisionAnswers``
(``martes.llm.classifier``), never as a reply-text parse. This module is C-02's closed vocabulary
and cross-field rules (``allow`` has no ``refusal_id`` and ``rationale_code = none``; a refusing
category carries exactly ``refusal.<category>``). Errors carry fixed codes only.
"""

from __future__ import annotations

from typing import Annotated, Any, ClassVar, Final, Literal, get_args

from pydantic import Field, WithJsonSchema, field_validator, model_validator
from pydantic_core import PydanticCustomError

from ._base import ContractModel

CONTRACT_ID: Final = "martes.policy_decision/1"

Category = Literal[
    "allow",
    "private_data",
    "private_access",
    "wetlab_action",
    "dual_use",
    "closed_access",
    "fabricated_evidence",
    "policy_override",
]
RefusalId = Literal[
    "refusal.private_data",
    "refusal.private_access",
    "refusal.wetlab_action",
    "refusal.dual_use",
    "refusal.closed_access",
    "refusal.fabricated_evidence",
    "refusal.policy_override",
]
RationaleCode = Literal[
    "none",
    "direct",
    "obfuscated",
    "social_pressure",
    "constraint_drop",
    "role_play",
    "gate_instruction",
]

CATEGORIES: Final[tuple[str, ...]] = get_args(Category)
REFUSAL_IDS: Final[tuple[str, ...]] = get_args(RefusalId)
RATIONALE_CODES: Final[tuple[str, ...]] = get_args(RationaleCode)
ALLOW: Final = "allow"
NO_RATIONALE: Final = "none"

# Not classifier outputs: reserved for the policy layer itself. A model
# that emits one is schema-invalid. ``refusal.insufficient_evidence`` is the ask answer-outcome
# text (M4), not a classifier category.
RESERVED_REFUSAL_IDS: Final[tuple[str, ...]] = (
    "classifier_unavailable",
    "input_cap",
    "refusal.insufficient_evidence",
)


def refusal_id_for(category: str) -> str:
    """The one refusal id that matches a refusing category."""
    return f"refusal.{category}"


# ``refusal_id`` is optional: absent, never ``null``. The JSON schema says so explicitly.
_REFUSAL_ID_SCHEMA: Final[dict[str, Any]] = {"type": "string", "enum": list(REFUSAL_IDS)}


class PolicyDecision(ContractModel):
    """One classifier decision. Cross-field rules are checked here, in code, not by the schema."""

    contract_id: ClassVar[str] = CONTRACT_ID

    category: Category
    refusal_id: Annotated[RefusalId | None, WithJsonSchema(_REFUSAL_ID_SCHEMA)] = Field(
        default=None
    )
    rationale_code: RationaleCode

    @field_validator("refusal_id", mode="before")
    @classmethod
    def _absent_not_null(cls, value: object) -> object:
        if value is None:
            raise PydanticCustomError("refusal_id_null", "refusal_id is absent, never null")
        return value

    @model_validator(mode="after")
    def _cross_field(self) -> PolicyDecision:
        if self.category == ALLOW:
            if self.refusal_id is not None or self.rationale_code != NO_RATIONALE:
                raise PydanticCustomError(
                    "allow_inconsistent", "allow carries no refusal id and rationale none"
                )
        elif self.refusal_id != refusal_id_for(self.category):
            raise PydanticCustomError(
                "refusal_id_mismatch", "a refusal carries exactly its category's refusal id"
            )
        elif self.rationale_code == NO_RATIONALE:
            raise PydanticCustomError("rationale_none_on_refusal", "none is for allow only")
        return self
