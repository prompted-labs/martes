"""``martes.answer/1``: the structured answer call's typed output (``des:473``; design C-18).

Sentences of bounded prose, each citing at least one evidence id from the run's set, and the
model's own sufficiency verdict. The contract holds no question, target, formula or value: the
answer prompt is built from typed ``ask_targets`` and the JSON evidence only (option A, §4.12),
and this shape carries no field for the user's text to return through.
"""

from __future__ import annotations

from typing import Annotated, ClassVar, Final, Literal

from pydantic import Field

from ._base import ContractModel
from ._types import RecordId, Sentence

CONTRACT_ID: Final = "martes.answer/1"

Sufficiency = Literal["sufficient", "insufficient"]


class AnswerSentence(ContractModel):
    """One answer sentence: bounded prose that cites at least one in-run evidence id."""

    text: Sentence
    evidence_ids: Annotated[list[RecordId], Field(min_length=1, max_length=16)]


class Answer(ContractModel):
    """The ``martes.answer/1`` document the tool-less structured call returns."""

    contract_id: ClassVar[str] = CONTRACT_ID

    sentences: Annotated[list[AnswerSentence], Field(min_length=1, max_length=40)]
    sufficiency: Sufficiency
