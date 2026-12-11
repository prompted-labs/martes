"""``martes.store_query/1``: one graph or claims read, recorded for D1 and observability (§4.3).

One row per call: the run, its sequence and stage, which store, the template or collection the
call used, a hash of the binding values (never the values themselves), the row count and the
duration. Graph reads carry a ``template_id``; claims reads carry a ``collection``. Exactly one
of the two is present, and the store decides which. No value, DOI, formula or free text.
"""

from __future__ import annotations

from typing import Annotated, ClassVar, Final, Literal

from pydantic import Field, model_validator
from pydantic_core import PydanticCustomError

from ._base import ContractModel
from ._types import Identifier, RecordId, Sha256Hex

CONTRACT_ID: Final = "martes.store_query/1"

StoreKind = Literal["graph", "claims"]


class StoreQuery(ContractModel):
    """One ``store_query`` row."""

    contract_id: ClassVar[str] = CONTRACT_ID

    run_id: RecordId
    seq: Annotated[int, Field(ge=1)]
    stage: Identifier
    store: StoreKind
    template_id: RecordId | None = None
    collection: Identifier | None = None
    binding_sha256: Sha256Hex
    row_count: Annotated[int, Field(ge=0)]
    duration_ms: Annotated[int, Field(ge=0)]

    @model_validator(mode="after")
    def _shape(self) -> StoreQuery:
        if self.store == "graph":
            if self.template_id is None or self.collection is not None:
                raise PydanticCustomError("store_query_graph", "a graph read names its template")
        elif self.collection is None or self.template_id is not None:
            raise PydanticCustomError("store_query_claims", "a claims read names its collection")
        return self
