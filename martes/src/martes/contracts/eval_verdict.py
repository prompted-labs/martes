"""``martes.eval_verdict/1``: one deterministic eval limb's verdict for one member (§4.20).

One row per (member, limb). ``limb`` is the closed Q1--Q4 / S1--S4 set, ``verdict`` is pass or
fail, and a failing limb names its fixed reason code. The versions record which splitter and
number normaliser produced the verdict, so a later change to either is visible in the record.
No member text and no answer text: ids, a limb name, a verdict, a reason code and two version
references only.
"""

from __future__ import annotations

from typing import ClassVar, Final, Literal

from pydantic import model_validator
from pydantic_core import PydanticCustomError

from ._base import ContractModel
from ._types import ContractRef, Identifier, ReasonCode, RecordId

CONTRACT_ID: Final = "martes.eval_verdict/1"

EvalLimb = Literal["q1", "q2", "q3", "q4", "s1", "s2", "s3", "s4"]
VerdictValue = Literal["pass", "fail"]
EvalReason = Literal[
    "q1_uncited",
    "q2_number",
    "q3_sufficiency",
    "q3_ct2_miss",
    "q4_text",
    "q4_citations",
    "s1_membership",
    "s2_order",
    "s3_uncited",
    "s4_number",
]


class EvalVerdict(ContractModel):
    """One ``eval_verdict`` row."""

    contract_id: ClassVar[str] = CONTRACT_ID

    set_id: Identifier
    member_id: RecordId
    run_id: RecordId
    limb: EvalLimb
    verdict: VerdictValue
    reason_code: EvalReason | ReasonCode | None = None
    splitter_version: ContractRef
    normaliser_version: ContractRef

    @model_validator(mode="after")
    def _shape(self) -> EvalVerdict:
        if (self.verdict == "fail") != (self.reason_code is not None):
            raise PydanticCustomError("verdict_reason", "a failing limb names its reason")
        return self
