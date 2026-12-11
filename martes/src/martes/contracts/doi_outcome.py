"""``martes.doi_outcome/1``: one nominated DOI's disposition row (§4.17.2).

The join the log lines may not carry: a DOI and its ``publication_id`` meet here, in SQLite,
never on a line or a counter label. One row per DOI per round, counted exactly once.

``reason_code`` is the state's fixed reason and is absent exactly for ``published`` and
``abstract_only``. ``pending`` is **not terminal**: §4.9 leaves one only when the run does not
exit 0, carrying its reason (``spend_cap`` or ``time_budget``) and a persisted inbox job. The
state and reason vocabularies are the coverage contract's own, so a row and the result's
``dois[]`` entry cannot drift apart.

``quarantined`` is the **one open arm**: its reason is M3's quarantine vocabulary, referenced
rather than re-enumerated, and the DDL checks only the code's shape
(``state/fusion_schema.py`` ``reason_code`` CHECK). ``refused`` and ``pending`` are bound to
their closed sets below; the docstring's "fixed reason" claim is scoped to those.
"""

from __future__ import annotations

from typing import Annotated, ClassVar, Final, get_args

from pydantic import Field, model_validator
from pydantic_core import PydanticCustomError

from ._base import ContractModel
from ._types import PublicationId, ReasonCode, RecordId, UtcTimestamp
from .coverage import DoiState, PendingReason, RefusalReason
from .provider import Doi

CONTRACT_ID: Final = "martes.doi_outcome/1"

OutcomeState = DoiState

_REFUSAL_REASONS: Final = frozenset(get_args(RefusalReason))
_PENDING_REASONS: Final = frozenset(get_args(PendingReason))


class DoiOutcome(ContractModel):
    """One ``doi_outcome`` row."""

    contract_id: ClassVar[str] = CONTRACT_ID

    run_id: RecordId
    round: Annotated[int, Field(ge=1, le=3)]
    doi: Doi
    publication_id: PublicationId | None = None
    job_id: RecordId | None = None
    state: OutcomeState
    reason_code: RefusalReason | PendingReason | ReasonCode | None = None
    decided_at: UtcTimestamp

    @model_validator(mode="after")
    def _shape(self) -> DoiOutcome:
        if (self.state == "published") != (self.publication_id is not None):
            raise PydanticCustomError("outcome_publication", "only a published DOI names one")
        if (self.state in {"published", "abstract_only"}) != (self.reason_code is None):
            raise PydanticCustomError("outcome_reason", "this state carries its reason")
        if self.state == "refused" and self.reason_code not in _REFUSAL_REASONS:
            raise PydanticCustomError("outcome_refusal_reason", "not a refusal reason")
        if self.state == "pending" and self.reason_code not in _PENDING_REASONS:
            raise PydanticCustomError("outcome_pending_reason", "not a pending reason")
        if self.state == "refused" and self.job_id is not None:
            raise PydanticCustomError("outcome_refused_job", "a refused DOI created no job")
        # ``quarantined`` is the one open arm, by design: its reason is M3's registry vocabulary.
        return self
