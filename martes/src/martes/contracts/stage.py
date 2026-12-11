"""``martes.stage/2``: one stage row per publication stage, with its terminal state (design §B.6.2).

Twelve stages, in the card's order as a subsequence with five interleaved stages. ``seq`` is
derived from the stage name, not chosen: a row whose ``seq`` disagrees with the order its
``stage_order_version`` names fails the contract. Two orders are shipped and dispatched by that
field — version 1 is the historical eleven-stage order (no ``ontology``), version 2 is the current
twelve-stage order — so a historical ``publish`` row at seq 11 keeps validating while a new row is
seq 12. ``skipped`` belongs to ``transcribe`` alone (no page needed it), a failure carries its
reason code, and a successful row carries none.
"""

from __future__ import annotations

from typing import Annotated, ClassVar, Final, Literal

from pydantic import Field, model_validator
from pydantic_core import PydanticCustomError

from ._base import ContractModel
from ._types import PublicationId, ReasonCode, UtcTimestamp

CONTRACT_ID: Final = "martes.stage/2"

# The historical eleven-stage order, kept for every recorded row that predates the ontology
# stage. A row dispatches to it by `stage_order_version == 1`, so a `publish` row at seq 11 (and
# every other pre-ontology seq) keeps validating.
STAGE_ORDER_V1: Final = (
    "admission",
    "parse",
    "transcribe",
    "markdown",
    "extract",
    "resolve",
    "graph",
    "claimify",
    "graph_claims",
    "qdrant",
    "publish",
)

# The current twelve-stage order: `ontology` sits between `extract` and `resolve` (seq 6).
STAGE_ORDER_V2: Final = (
    "admission",
    "parse",
    "transcribe",
    "markdown",
    "extract",
    "ontology",
    "resolve",
    "graph",
    "claimify",
    "graph_claims",
    "qdrant",
    "publish",
)

# The current order. Historical rows dispatch to ``STAGE_ORDER_V1`` by ``stage_order_version``.
STAGE_ORDER: Final = STAGE_ORDER_V2

StageName = Literal[
    "admission",
    "parse",
    "transcribe",
    "markdown",
    "extract",
    "ontology",
    "resolve",
    "graph",
    "claimify",
    "graph_claims",
    "qdrant",
    "publish",
]

StageState = Literal["ok", "failed", "skipped"]

StageOrderVersion = Literal[1, 2]


class Stage(ContractModel):
    """The ``martes.stage/2`` row for one stage of one publication."""

    contract_id: ClassVar[str] = CONTRACT_ID

    publication_id: PublicationId
    stage: StageName
    seq: Annotated[int, Field(ge=1, le=len(STAGE_ORDER))]
    state: StageState
    reason_code: ReasonCode | None = None
    duration_ms: Annotated[int, Field(ge=0)]
    started_at: UtcTimestamp
    # Which fixed order ``seq`` is the place in. Version 1 is the historical eleven-stage order;
    # version 2 is the current twelve-stage order. A new row defaults to today's order.
    stage_order_version: StageOrderVersion = 2

    @model_validator(mode="after")
    def _consistent(self) -> Stage:
        order = STAGE_ORDER_V1 if self.stage_order_version == 1 else STAGE_ORDER_V2
        if self.stage not in order:
            raise PydanticCustomError(
                "stage_order_membership", "the stage is not in that stage order"
            )
        if self.seq != order.index(self.stage) + 1:
            raise PydanticCustomError("stage_seq", "seq is the stage's place in the fixed order")
        if self.state == "skipped" and self.stage != "transcribe":
            raise PydanticCustomError("stage_skipped_shape", "only transcribe may be skipped")
        if (self.state == "failed") != (self.reason_code is not None):
            raise PydanticCustomError("stage_reason_shape", "a failure carries its reason code")
        return self
