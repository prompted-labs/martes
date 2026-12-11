"""``martes.paper_evidence/1``: one citable paper fact from the graph or the claims store (§4.6).

An item is keyed by M3's own derived id (``clm_`` for a claim, ``val_`` for a value), so the
snapshot can freeze it without inventing an identifier. It carries the provenance needed to
resolve it (publication, page, span, sentence hash) and the reduced composition the identity
join matched on — and **never the claim text**. A reviewed value (§4.15) is its own ``val_``
item with ``kind=reviewed_value``.

Values and units travel together: a value with no unit, or a unit with no value, is not an
observation, so this contract refuses the half-pair; a reader that meets one in the store builds
a value-less item instead. A ``val_`` item must carry its value. A ``clm_`` item may carry a
value and unit, or neither. On a claim, the value is the number the claim verifier matched
against the cited source sentence at six significant digits; that shows the number is stated in
that sentence, not that it is the value of the named property.

``ingested_this_run`` records that the paper entered the stores during this run (SEC N-2), so a
ranking can say the value has had no human review beyond M3's gates.
"""

from __future__ import annotations

from typing import Annotated, ClassVar, Final, Literal

from pydantic import Field, model_validator
from pydantic_core import PydanticCustomError

from ._base import ContractModel
from ._types import (
    ClaimId,
    EntityId,
    MaterialKey,
    PublicationId,
    Sha256Hex,
    SpanId,
    Unit,
    ValueId,
)
from .provider import Doi
from .query_spec import PropertyId

CONTRACT_ID: Final = "martes.paper_evidence/1"

EvidenceId = ClaimId | ValueId

PaperItemKind = Literal["claim", "value", "reviewed_value"]
MatchClass = Literal["exact_unique", "polymorph_ambiguous", "unmatched"]
RetrievedVia = Literal["graph", "claims", "both"]


class PaperEvidence(ContractModel):
    """One citable paper fact, resolved to its provenance and frozen in the snapshot."""

    contract_id: ClassVar[str] = CONTRACT_ID

    evidence_id: EvidenceId
    kind: PaperItemKind
    publication_id: PublicationId
    doi: Doi
    page: Annotated[int, Field(ge=1)]
    span_id: SpanId
    sentence_hash: Sha256Hex
    material_entity_id: EntityId
    reduced_key: MaterialKey
    match_class: MatchClass
    property_id: PropertyId
    value: Annotated[float, Field(allow_inf_nan=False)] | None = None
    unit: Unit | None = None
    retrieved_via: RetrievedVia
    ingested_this_run: bool
    content_hash: Sha256Hex
    statement_sha256: Sha256Hex | None = None

    @model_validator(mode="after")
    def _shape(self) -> PaperEvidence:
        claim = self.evidence_id.startswith("clm_")
        if (self.kind == "claim") != claim:
            raise PydanticCustomError("paper_id_kind", "a claim is a clm_ id; a value is val_")
        if (self.value is None) != (self.unit is None):
            raise PydanticCustomError("paper_value_unit", "a value and its unit travel together")
        if self.kind != "claim" and self.value is None:
            raise PydanticCustomError("paper_value_missing", "a value item carries its value")
        return self
