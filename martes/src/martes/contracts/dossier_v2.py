"""``martes.dossier/2``: one candidate's fused evidence, database and paper (§4.7).

Each property carries its status, the single value the ranker reads (``ranking_value``, present
only where one exists), up to 32 observations from the sources, and the closed ``agreement``
verdict of the agreement rule. A paper-only value is a cited value with ``source=paper``; a
disputed or unresolved value never becomes a ranking value (R20). Everything else is today's
dossier: caveats, hazard, missing fields and the cited evidence ids (cap 1024, A-7).

Observations cite one id each; ``ranking_value`` cites the ids that back it. Claim text is not
part of an observation: it stays in the stores, keyed by the id.
"""

from __future__ import annotations

from typing import Annotated, ClassVar, Final, Literal

from pydantic import Field, model_validator
from pydantic_core import PydanticCustomError

from ._base import ContractModel
from ._types import ElementSymbol, Formula, Identifier, RecordId, Unit
from .dossier import HazardEvaluation
from .query_spec import PropertyId, check_registry_unit

CONTRACT_ID: Final = "martes.dossier/2"

PropertyStatusV2 = Literal["observed", "missing", "conflicting"]
# M4 source kinds; ``mp`` is the Materials Project, M3's provider label ``materials_project``
# (``evidence/normalize.py:62``). See ``coverage.py``'s module docstring for the mapping.
ObservationSource = Literal["mp", "optimade", "graph", "claims", "paper"]
ObservationKind = Literal["database", "claim", "value", "reviewed_value"]
MatchClass = Literal["exact_unique", "polymorph_ambiguous", "unmatched"]
AgreementStatus = Literal[
    "db_only",
    "db_and_paper_agree",
    "db_paper_disagrees",
    "paper_only",
    "paper_values_disagree",
    "polymorph_unresolved",
]


class RankingValue(ContractModel):
    """The one value the ranker reads, with the source that gave it and its evidence ids."""

    value: Annotated[float, Field(allow_inf_nan=False)]
    unit: Unit
    source: ObservationSource
    evidence_ids: Annotated[list[RecordId], Field(min_length=1, max_length=16)]


class PropertyObservation(ContractModel):
    """One source's observation of one property, citing one evidence id."""

    source: ObservationSource
    kind: ObservationKind
    value: Annotated[float, Field(allow_inf_nan=False)] | None = None
    unit: Unit | None = None
    evidence_id: RecordId
    match_class: MatchClass | None = None
    caveats: Annotated[list[Identifier], Field(max_length=16)]

    @model_validator(mode="after")
    def _shape(self) -> PropertyObservation:
        if (self.value is None) != (self.unit is None):
            raise PydanticCustomError("observation_value_unit", "a value and unit travel together")
        paper = self.source == "paper"
        if paper != (self.match_class is not None):
            raise PydanticCustomError("observation_match_class", "a paper observation is matched")
        if self.kind in {"claim", "value", "reviewed_value"} and not paper:
            raise PydanticCustomError("observation_kind_source", "a paper kind has a paper source")
        return self


class DossierPropertyV2(ContractModel):
    """One property of one candidate under the fused dossier shape."""

    property_id: PropertyId
    status: PropertyStatusV2
    ranking_value: RankingValue | None = None
    observations: Annotated[list[PropertyObservation], Field(max_length=32)]
    agreement: AgreementStatus

    @model_validator(mode="after")
    def _shape(self) -> DossierPropertyV2:
        if self.status == "missing":
            if self.ranking_value is not None:
                raise PydanticCustomError("property_missing_value", "a missing value ranks nothing")
        elif self.status == "observed":
            if self.ranking_value is None:
                raise PydanticCustomError("property_observed_value", "an observed value ranks")
        elif self.ranking_value is not None:
            raise PydanticCustomError("property_conflict_value", "a conflict ranks no value")
        if self.status == "missing" and self.observations:
            raise PydanticCustomError("property_missing_observations", "missing carries none")
        if self.ranking_value is not None:
            check_registry_unit(self.property_id, self.ranking_value.unit)
        for observation in self.observations:
            if observation.unit is not None:
                check_registry_unit(self.property_id, observation.unit)
        if self.agreement == "paper_only" and (
            self.ranking_value is None or self.ranking_value.source != "paper"
        ):
            raise PydanticCustomError("property_paper_only", "a paper-only value comes from paper")
        return self


class DossierV2(ContractModel):
    """The ``martes.dossier/2`` document for one candidate."""

    contract_id: ClassVar[str] = CONTRACT_ID

    candidate_id: RecordId
    formula: Formula
    elements: Annotated[list[ElementSymbol], Field(min_length=1, max_length=16)]
    properties: Annotated[list[DossierPropertyV2], Field(max_length=64)]
    caveats: Annotated[list[Identifier], Field(max_length=16)]
    hazard: HazardEvaluation
    missing_fields: Annotated[list[PropertyId], Field(max_length=64)]
    evidence_ids: Annotated[list[RecordId], Field(max_length=1024)]

    @model_validator(mode="after")
    def _consistent(self) -> DossierV2:
        if self.hazard.candidate_id != self.candidate_id:
            raise PydanticCustomError("dossier_hazard_candidate", "hazard record is another's")
        if any(flag.element not in self.elements for flag in self.hazard.flags):
            raise PydanticCustomError("dossier_hazard_element", "flag element not in candidate")
        ids = [entry.property_id for entry in self.properties]
        if len(ids) != len(set(ids)):
            raise PydanticCustomError("dossier_property_duplicate", "one entry per property")
        missing = {entry.property_id for entry in self.properties if entry.status == "missing"}
        if set(self.missing_fields) != missing or len(self.missing_fields) != len(missing):
            raise PydanticCustomError("dossier_missing_fields", "missing_fields lists the missing")
        cited: set[str] = set()
        for entry in self.properties:
            cited.update(observation.evidence_id for observation in entry.observations)
            if entry.ranking_value is not None:
                cited.update(entry.ranking_value.evidence_ids)
        if not cited <= set(self.evidence_ids):
            raise PydanticCustomError("dossier_evidence_ids", "a property cites an unlisted id")
        return self
