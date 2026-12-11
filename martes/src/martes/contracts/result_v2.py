"""``MasterResultV2`` (``martes.result/2``): the M2 research/ingest result (manifest C5; N4).

``mode`` is ``triage`` or ``ingest``; a triage result carries ``candidates`` (the ranked
database shortlist, as ``martes.result/1``) and an ingest result carries ``acquisition_rows``
— never both. ``coverage`` is the research arm's report: ``pending_dois[]`` is the per-DOI
disposition record — exactly one ``{doi, state}`` entry per nominated (or, for an ingest
run, requested) DOI, ``state`` one of the five-member terminal set — and ``gaps[]`` carries
the two gap kinds with counts and no DOI identifiers, so every DOI is counted exactly once,
here and nowhere else. ``status`` states whether every nomination reached a state
(``complete``) or not (``incomplete``). ``spend_used`` breaks spend into the billed units
(D5): cloud helper tokens, search requests, OpenAlex credits and the total — no free
credit is ever netted.

Not an LLM contract: it is in ``RECORD_CONTRACTS``, and no model ever returns it.
The CLI stdout envelope ``martes.result/1`` and M1's ``martes.result/1`` are untouched.
"""

from __future__ import annotations

from typing import Annotated, ClassVar, Final, Literal

from pydantic import Field, model_validator
from pydantic_core import PydanticCustomError

from ._base import ContractModel
from ._types import RecordId, Sha256Hex
from .inbox_job import DocumentId
from .provider import Doi, License, OaStatus
from .result import ResultCandidate, SourceRef, Versions

CONTRACT_ID: Final = "martes.result/2"

# D2's five-member terminal set; the two gap kinds inside it (manifest C5).
GAP_KINDS: Final = ("search_provider_unavailable", "acquire_refused_by_policy")

TerminalState = Literal[
    "inbox_job_created",
    "nomination_rejected",
    "abstract_only",
    "gap(search_provider_unavailable)",
    "gap(acquire_refused_by_policy)",
]

GapKind = Literal["search_provider_unavailable", "acquire_refused_by_policy"]

VerifiedBy = Literal["crossref", "openalex"]

Resolver = Literal["unpaywall", "openalex", "arxiv"]

_Usd = Annotated[float, Field(ge=0.0, allow_inf_nan=False)]


def gap_state(kind: str) -> str:
    """The terminal state for a gap kind: ``gap(<kind>)``."""
    return f"gap({kind})"


class DoiDisposition(ContractModel):
    """One nominated (or requested) DOI's single terminal disposition."""

    doi: Doi
    state: TerminalState


class DocumentDisposition(ContractModel):
    """One document publication's terminal disposition.

    The document lane is not DOI-keyed, so its disposition lives here rather than in
    ``pending_dois``: a run either carries DOI dispositions or at most one document one.
    """

    document_id: DocumentId
    state: Literal["document_admitted"]


class GapCount(ContractModel):
    """A gap kind and how many dispositions carry it — never a DOI identifier."""

    kind: GapKind
    count: Annotated[int, Field(ge=0)]


class SpendUsed(ContractModel):
    """Spend by billed unit (D5): cloud helper model calls, search requests, OpenAlex
    credits, and the run total."""

    cloud_helpers_usd: _Usd
    search_requests_usd: _Usd
    openalex_usd: _Usd
    total_usd: _Usd


class Coverage(ContractModel):
    """The research arm's coverage: one disposition per DOI, gaps by kind only."""

    status: Literal["complete", "incomplete"]
    pending_dois: Annotated[list[DoiDisposition], Field(max_length=1024)]
    documents: Annotated[list[DocumentDisposition], Field(max_length=1)] = []
    gaps: Annotated[list[GapCount], Field(max_length=2)]
    spend_used: SpendUsed

    @model_validator(mode="after")
    def _consistent(self) -> Coverage:
        dois = [entry.doi for entry in self.pending_dois]
        if len(dois) != len(set(dois)):
            raise PydanticCustomError("coverage_doi_repeated", "a DOI is disposed exactly once")
        kinds = [gap.kind for gap in self.gaps]
        if len(kinds) != len(set(kinds)):
            raise PydanticCustomError("coverage_gap_kind_repeated", "a gap kind appears once")
        for gap in self.gaps:
            counted = sum(1 for entry in self.pending_dois if entry.state == gap_state(gap.kind))
            if counted != gap.count:
                raise PydanticCustomError(
                    "coverage_gap_count", "a gap's count matches its dispositions"
                )
        return self


class AcquisitionRow(ContractModel):
    """One requested DOI's acquisition result for an ``ingest`` run; D1's verification
    (a), resolution (b), CAS record (c) and inbox job (d) are reported here."""

    doi: Doi
    state: TerminalState
    doi_verified_by: Annotated[list[VerifiedBy], Field(max_length=2)] = []
    resolver: Resolver | None = None
    license: License | None = None
    oa_status: OaStatus | None = None
    sha256: Sha256Hex | None = None
    byte_length: Annotated[int, Field(ge=0)] | None = None
    evidence_id: RecordId | None = None
    inbox_job_id: RecordId | None = None

    @model_validator(mode="after")
    def _consistent(self) -> AcquisitionRow:
        by = self.doi_verified_by
        if len(by) != len(set(by)):
            raise PydanticCustomError("acquisition_verifier_repeated", "a verifier is named once")
        if self.state == "inbox_job_created":
            if (
                not by
                or self.resolver is None
                or self.sha256 is None
                or self.byte_length is None
                or self.evidence_id is None
                or self.inbox_job_id is None
            ):
                raise PydanticCustomError(
                    "acquisition_created_shape",
                    "an acquired row carries its verifiers, resolver and CAS record",
                )
        elif (
            self.sha256 is not None
            or self.byte_length is not None
            or self.evidence_id is not None
            or self.inbox_job_id is not None
        ):
            raise PydanticCustomError(
                "acquisition_state_shape",
                "only an acquired row carries CAS and inbox references",
            )
        if self.state == "nomination_rejected":
            if by or self.resolver is not None or self.oa_status is not None:
                raise PydanticCustomError(
                    "acquisition_rejected_shape",
                    "a rejected nomination was neither verified nor resolved",
                )
        elif not by:
            raise PydanticCustomError(
                "acquisition_verifier_missing", "a processed DOI names its verifiers"
            )
        return self


class MasterResultV2(ContractModel):
    """The ``martes.result/2`` document for one research or ingest run."""

    contract_id: ClassVar[str] = CONTRACT_ID

    run_id: RecordId
    mode: Literal["triage", "ingest"]
    sources: Annotated[list[SourceRef], Field(min_length=1, max_length=16)]
    versions: Versions
    coverage: Coverage
    candidates: Annotated[list[ResultCandidate], Field(max_length=1000)] | None = None
    acquisition_rows: Annotated[list[AcquisitionRow], Field(max_length=1024)] | None = None

    @model_validator(mode="after")
    def _consistent(self) -> MasterResultV2:
        if self.mode == "triage":
            if self.acquisition_rows is not None or self.candidates is None:
                raise PydanticCustomError(
                    "result_mode_shape",
                    "a triage result carries candidates and no acquisition rows",
                )
            canonical_ids = [candidate.canonical_id for candidate in self.candidates]
            if len(canonical_ids) != len(set(canonical_ids)):
                raise PydanticCustomError("result_candidate_duplicate", "a candidate appears once")
        else:
            if self.candidates is not None or self.acquisition_rows is None:
                raise PydanticCustomError(
                    "result_mode_shape",
                    "an ingest result carries acquisition rows and no candidates",
                )
            dois = [row.doi for row in self.acquisition_rows]
            if len(dois) != len(set(dois)):
                raise PydanticCustomError("result_doi_repeated", "a DOI is acquired once")
        return self
