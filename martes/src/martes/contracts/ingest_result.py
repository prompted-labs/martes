"""``martes.ingest_result/2``: one publication ingest's result document (design §B.9.5, §B.10.5).

Carries the stage rows the run produced, the optional per-stage spend split (populated by S19
at the same call site as the meter), the three report-only signals, and (v2) the four persisted
vocabulary numbers when the run's ontology/mapping work reported them. The signals are a
value, not a gauge: ``publish_uncommitted_age_seconds`` is clamped at zero by the clock rule,
so a clean run reports zero rather than a lifetime maximum.
"""

from __future__ import annotations

from typing import Annotated, ClassVar, Final

from pydantic import Field, model_validator
from pydantic_core import PydanticCustomError

from ._base import ContractModel
from ._types import PublicationId, RecordId
from .stage import STAGE_ORDER, Stage, StageName

CONTRACT_ID: Final = "martes.ingest_result/2"

_Usd = Annotated[float, Field(ge=0.0, allow_inf_nan=False)]
_Fraction = Annotated[float, Field(ge=0.0, le=1.0, allow_inf_nan=False)]


class StageSpend(ContractModel):
    """The metered subset for one stage: its calls, tokens and dollars."""

    stage: StageName
    calls: Annotated[int, Field(ge=0)]
    input_tokens: Annotated[int, Field(ge=0)]
    output_tokens: Annotated[int, Field(ge=0)]
    usd: _Usd


class IngestVocabulary(ContractModel):
    """The four persisted vocabulary numbers of one publication (A3; V11's in-process carrier).

    ``None`` on the signals when the run did not reach the ontology/mapping work. The same four
    numbers also persist on the ``publications`` row, which is what ``doctor`` reads.
    """

    term_count: Annotated[int, Field(ge=0)]
    unmapped_count: Annotated[int, Field(ge=0)]
    conflicted_count: Annotated[int, Field(ge=0)]
    append_refused_count: Annotated[int, Field(ge=0)]


class IngestSignals(ContractModel):
    """The three report-only signals, plus the v2 vocabulary carrier; no alert evaluates them."""

    provenance_drop_fraction: _Fraction | None
    publish_abandoned_count: Annotated[int, Field(ge=0)]
    publish_uncommitted_age_seconds: Annotated[int, Field(ge=0)]
    vocabulary: IngestVocabulary | None = None


class IngestResult(ContractModel):
    """The ``martes.ingest_result/2`` document for one publication ingest."""

    contract_id: ClassVar[str] = CONTRACT_ID

    run_id: RecordId
    publication_id: PublicationId
    stages: Annotated[list[Stage], Field(min_length=1, max_length=len(STAGE_ORDER))]
    stage_spend: Annotated[list[StageSpend], Field(max_length=len(STAGE_ORDER))] | None = None
    signals: IngestSignals

    @model_validator(mode="after")
    def _consistent(self) -> IngestResult:
        names = [stage.stage for stage in self.stages]
        if len(set(names)) != len(names):
            raise PydanticCustomError("ingest_stage_repeated", "a stage row appears once")
        if any(stage.publication_id != self.publication_id for stage in self.stages):
            raise PydanticCustomError("ingest_stage_publication", "a stage belongs to the result")
        if self.stage_spend is not None:
            spent = [row.stage for row in self.stage_spend]
            if len(set(spent)) != len(spent):
                raise PydanticCustomError("ingest_spend_repeated", "a spend row appears once")
        return self
