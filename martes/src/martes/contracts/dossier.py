"""``Dossier`` and ``HazardEvaluation``: the per-candidate evidence object (design C-15, C-21).

A dossier is built only from evidence ids. Every candidate carries a hazard evaluation record:
a candidate with no record is a failure, not a silent pass (DoD 8), so the record is a required
field of the dossier and ``missing_fields`` is always present.

``HazardEvaluation`` has its own contract id because the hazard stage writes it on its own
(``martes.hazard_evaluation/1``); the dossier embeds it.
"""

from __future__ import annotations

from typing import Annotated, ClassVar, Final, Literal

from pydantic import Field, model_validator
from pydantic_core import PydanticCustomError

from ._base import ContractModel
from ._types import ElementSymbol, Formula, Identifier, RecordId, Sha256Hex, Unit
from .query_spec import PropertyId, check_registry_unit

CONTRACT_ID: Final = "martes.dossier/1"
HAZARD_CONTRACT_ID: Final = "martes.hazard_evaluation/1"

PropertyStatus = Literal["observed", "missing", "conflicting"]
Confidence = Literal["high", "medium", "low", "none"]
HazardMode = Literal["caveat", "exclude"]
HazardOutcome = Literal["none", "caveat", "excluded"]
# Where the mode in force came from, so a downgrade is visible after the fact (S44-03):
# ``site_config`` a ``hazards.mode.<preset>`` the site set (only the site layer may set it);
# ``preset_default`` the registry preset's own ``hazard_mode_default``; ``entry_default`` the
# default of a matched list entry; ``built_in_default`` nothing set, nothing matched, no preset.
HazardModeSource = Literal["site_config", "preset_default", "entry_default", "built_in_default"]


class HazardFlag(ContractModel):
    """One hazard-list entry that matched a candidate element; the entry cites a public source."""

    element: ElementSymbol
    entry_id: RecordId
    citation_id: RecordId


class HazardEvaluation(ContractModel):
    contract_id: ClassVar[str] = HAZARD_CONTRACT_ID

    candidate_id: RecordId
    list_sha256: Sha256Hex
    mode: HazardMode
    mode_source: HazardModeSource
    status: Literal["clear", "flagged"]
    flags: Annotated[list[HazardFlag], Field(max_length=32)]
    outcome: HazardOutcome

    @model_validator(mode="after")
    def _consistent(self) -> HazardEvaluation:
        if (self.status == "flagged") != bool(self.flags):
            raise PydanticCustomError("hazard_status_flags", "flagged exactly when flags exist")
        if self.mode_source == "entry_default" and self.status != "flagged":
            raise PydanticCustomError("hazard_source_entry", "an entry default needs a match")
        if self.mode_source == "built_in_default" and self.mode != "caveat":
            raise PydanticCustomError("hazard_source_built_in", "the built-in default is caveat")
        expected: HazardOutcome = "none"
        if self.status == "flagged":
            expected = "caveat" if self.mode == "caveat" else "excluded"
        if self.outcome != expected:
            raise PydanticCustomError("hazard_outcome_mode", "outcome follows status and mode")
        return self


class DossierProperty(ContractModel):
    """One property of one candidate: its value, status, confidence and the ids that back it."""

    property: PropertyId
    value: Annotated[float, Field(allow_inf_nan=False)] | None = None
    unit: Unit
    status: PropertyStatus
    confidence: Confidence
    evidence_ids: Annotated[list[RecordId], Field(max_length=16)]

    @model_validator(mode="after")
    def _status_shape(self) -> DossierProperty:
        check_registry_unit(self.property, self.unit)
        if self.status == "missing":
            if self.value is not None or self.evidence_ids or self.confidence != "none":
                raise PydanticCustomError("property_missing_shape", "missing carries no value")
        elif self.status == "observed":
            if self.value is None or not self.evidence_ids or self.confidence == "none":
                raise PydanticCustomError("property_observed_shape", "observed needs evidence")
        elif len(self.evidence_ids) < 2:
            raise PydanticCustomError("property_conflicting_shape", "conflict needs two sources")
        return self


class Dossier(ContractModel):
    contract_id: ClassVar[str] = CONTRACT_ID

    candidate_id: RecordId
    formula: Formula
    elements: Annotated[list[ElementSymbol], Field(min_length=1, max_length=16)]
    properties: Annotated[list[DossierProperty], Field(max_length=64)]
    caveats: Annotated[list[Identifier], Field(max_length=16)]
    hazard: HazardEvaluation
    missing_fields: Annotated[list[PropertyId], Field(max_length=64)]
    evidence_ids: Annotated[list[RecordId], Field(max_length=256)]

    @model_validator(mode="after")
    def _consistent(self) -> Dossier:
        if self.hazard.candidate_id != self.candidate_id:
            raise PydanticCustomError("dossier_hazard_candidate", "hazard record is another's")
        if any(flag.element not in self.elements for flag in self.hazard.flags):
            raise PydanticCustomError("dossier_hazard_element", "flag element not in candidate")
        if len({p.property for p in self.properties}) != len(self.properties):
            raise PydanticCustomError("dossier_property_duplicate", "one entry per property")
        missing = {p.property for p in self.properties if p.status == "missing"}
        if set(self.missing_fields) != missing or len(self.missing_fields) != len(missing):
            raise PydanticCustomError("dossier_missing_fields", "missing_fields lists the missing")
        cited = {eid for p in self.properties for eid in p.evidence_ids}
        if not cited <= set(self.evidence_ids):
            raise PydanticCustomError("dossier_evidence_ids", "a property cites an unlisted id")
        return self
