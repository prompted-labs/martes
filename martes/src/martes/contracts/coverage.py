"""``martes.coverage/1``: per-cell, per-property and whole-run coverage of one request (M4 §4.4).

A **cell** is one requested property for one candidate (triage) or one ask target, from one
source, in one of three states. Only a *covered* cell has no reason code; a *gap* or a *conflict*
always names its fixed reason, and a conflict is always ``values_disagree``.

The run-level ``Coverage`` is the ``martes.result/3`` coverage object: the window of ranking
subjects research ran for, per-property per-source counts, the source gaps, one disposition per
nominated DOI, and the billed spend by unit. It carries no value, evidence id, DOI text in a
counter label, or free text.

``CoverageCell`` is the SQLite row (``coverage_cell``); the rest are result shapes.

**Source labels.** ``mp``, ``optimade``, ``graph`` and ``claims`` are the M4 source *kinds* the
design fixes (``des:204``). ``mp`` names the Materials Project, whose own provider label
is ``materials_project`` (``evidence/normalize.py:62`` ``MP_PROVIDER``, ``evidence/plan.py:92``):
the result's ``sources[].provider`` carries the M3 spelling, this row carries the M4 kind, and
the mapping is ``mp <-> materials_project``, stated here so no reader has to infer it.

**Open reason.** A ``quarantined`` DOI's reason is M3's registry vocabulary, referenced rather
than re-enumerated; that arm is deliberately open. The validator binds the
``refused`` and ``pending`` arms and the DDL checks only the code's shape.
"""

from __future__ import annotations

from typing import Annotated, ClassVar, Final, Literal

from pydantic import Field, model_validator
from pydantic_core import PydanticCustomError

from ._base import ContractModel
from ._types import ReasonCode, RecordId
from .provider import Doi
from .query_spec import PropertyId

CONTRACT_ID: Final = "martes.coverage/1"

# M4 source kinds (``des:204``). ``mp`` is the Materials Project; M3's provider label
# for it is ``materials_project`` (``evidence/normalize.py:62``). See the module docstring.
CoverageSource = Literal["mp", "optimade", "graph", "claims"]
CoverageState = Literal["covered", "gap", "conflict"]
CoverageReason = Literal[
    "no_value",
    "source_unavailable",
    "profile_property_absent",
    "no_extraction_profile",
    "polymorph_unresolved",
    "provenance_unresolved",
    "published_under_other_profile",
    "values_disagree",
    "research_disabled",
]

# §4.9's closed DOI lifecycle, as a result records it (``pending`` only when the run does not
# exit 0). A DOI in any state is counted exactly once.
DoiState = Literal["published", "abstract_only", "quarantined", "refused", "pending"]
RefusalReason = Literal[
    "retracted",
    "paper_ceiling",
    "nomination_rejected",
    "acquire_refused_by_policy",
    "acquire_service_unavailable",
]
PendingReason = Literal["spend_cap", "time_budget"]

_REFUSAL_REASONS: Final = frozenset(
    {
        "retracted",
        "paper_ceiling",
        "nomination_rejected",
        "acquire_refused_by_policy",
        "acquire_service_unavailable",
    }
)
_PENDING_REASONS: Final = frozenset({"spend_cap", "time_budget"})

_Usd = Annotated[float, Field(ge=0.0, allow_inf_nan=False)]


class CoverageCell(ContractModel):
    """One ``coverage_cell`` row: a candidate × property × source cell and its state."""

    run_id: RecordId
    candidate_key: RecordId
    property_id: PropertyId
    source: CoverageSource
    state: CoverageState
    reason_code: CoverageReason | None = None

    @model_validator(mode="after")
    def _state_shape(self) -> CoverageCell:
        if self.state == "covered":
            if self.reason_code is not None:
                raise PydanticCustomError("cell_covered_reason", "a covered cell has no reason")
        elif self.reason_code is None:
            raise PydanticCustomError("cell_reason_missing", "a gap or conflict names its reason")
        if self.state == "conflict" and self.reason_code != "values_disagree":
            raise PydanticCustomError("cell_conflict_reason", "a conflict is a value disagreement")
        return self


class CoverageCounts(ContractModel):
    """One property's cell counts at one source, by state."""

    property_id: PropertyId
    source: CoverageSource
    covered: Annotated[int, Field(ge=0)]
    gap: Annotated[int, Field(ge=0)]
    conflict: Annotated[int, Field(ge=0)]


class CoverageWindow(ContractModel):
    """The ranking subjects research ran for: their candidate keys, and how many."""

    size: Annotated[int, Field(ge=0, le=1000)]
    members: Annotated[list[RecordId], Field(max_length=1000)]

    @model_validator(mode="after")
    def _consistent(self) -> CoverageWindow:
        if len(self.members) != self.size:
            raise PydanticCustomError("window_size", "size counts the window members")
        if len(self.members) != len(set(self.members)):
            raise PydanticCustomError("window_duplicate", "a window member appears once")
        return self


class CoverageGap(ContractModel):
    """A source that was down for part of the run (``gaps[]``); never a DOI or a value."""

    kind: Literal["source_unavailable", "search_provider_unavailable"]
    source: CoverageSource | Literal["search"]
    provider_id: RecordId | None = None

    @model_validator(mode="after")
    def _shape(self) -> CoverageGap:
        if (self.kind == "search_provider_unavailable") != (self.source == "search"):
            raise PydanticCustomError("gap_kind_source", "the gap kind names its source")
        if self.provider_id is not None and self.source != "optimade":
            raise PydanticCustomError("gap_provider", "only an OPTIMADE gap names a provider")
        return self


class CoverageDoi(ContractModel):
    """One nominated DOI's disposition: state, and the reason that state carries.

    ``quarantined``'s reason is M3's quarantine vocabulary and is open by reference;
    the other reasoned states are bound to their closed sets below.
    """

    doi: Doi
    state: DoiState
    reason_code: RefusalReason | PendingReason | ReasonCode | None = None

    @model_validator(mode="after")
    def _shape(self) -> CoverageDoi:
        if self.state in {"published", "abstract_only"}:
            if self.reason_code is not None:
                raise PydanticCustomError("doi_reason_unexpected", "this state carries no reason")
            return self
        if self.reason_code is None:
            raise PydanticCustomError("doi_reason_missing", "this state names its reason")
        if self.state == "refused" and self.reason_code not in _REFUSAL_REASONS:
            raise PydanticCustomError("doi_refusal_reason", "not a refusal reason")
        if self.state == "pending" and self.reason_code not in _PENDING_REASONS:
            raise PydanticCustomError("doi_pending_reason", "not a pending reason")
        # ``quarantined`` is the one open arm, by design: its reason is M3's registry vocabulary.
        return self


class SpendUsed(ContractModel):
    """The run's billed units (D6); result/2's four fields renamed, two added (§4.16)."""

    martes_usd: _Usd
    helpers_usd: _Usd
    ingestion_usd: _Usd
    search_usd: _Usd
    openalex_usd: _Usd
    total_usd: _Usd


class Coverage(ContractModel):
    """The ``martes.result/3`` coverage object."""

    contract_id: ClassVar[str] = CONTRACT_ID

    status: Literal["complete", "incomplete"]
    window: CoverageWindow
    rounds: Annotated[int, Field(ge=0, le=3)]
    research_scope: Literal["window_subjects_only"] = "window_subjects_only"
    per_property_summary: Annotated[list[CoverageCounts], Field(max_length=256)]
    gaps: Annotated[list[CoverageGap], Field(max_length=64)]
    dois: Annotated[list[CoverageDoi], Field(max_length=1024)]
    spend_used: SpendUsed

    @model_validator(mode="after")
    def _consistent(self) -> Coverage:
        pairs = [(counts.property_id, counts.source) for counts in self.per_property_summary]
        if len(pairs) != len(set(pairs)):
            raise PydanticCustomError("coverage_count_repeated", "a property-source pair is once")
        kinds = [(gap.kind, gap.source, gap.provider_id) for gap in self.gaps]
        if len(kinds) != len(set(kinds)):
            raise PydanticCustomError("coverage_gap_repeated", "a gap appears once")
        dois = [entry.doi for entry in self.dois]
        if len(dois) != len(set(dois)):
            raise PydanticCustomError("coverage_doi_repeated", "a DOI is disposed once")
        return self
