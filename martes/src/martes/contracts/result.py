"""``MasterResult`` (``martes.result/1``): the one result both output styles render from (T-4).

M1 shape: database evidence only, so ``coverage`` says research is absent and carries no pending
DOIs, there is no ontology version, and the mode is ``triage``. The M5 ``ask`` result and any
paper evidence arrive as a later contract version, never by loosening this one.

Order and membership of ``candidates`` come from the :class:`RankResult`; the write-up sentences
are validated (C-17) before they appear here, and a withheld write-up carries none. Not an LLM
contract: it is not in ``CONTRACTS``, and no model ever returns it.
"""

from __future__ import annotations

from typing import Annotated, ClassVar, Final, Literal

from pydantic import Field, StringConstraints, model_validator
from pydantic_core import PydanticCustomError

from ._base import ContractModel
from ._types import Formula, Identifier, RecordId, SemVer, Sha256Hex, VersionLabel
from .dossier import DossierProperty, HazardEvaluation
from .query_spec import PropertyId, QuerySpec
from .rank_result import Completeness, Exclusion, RankedCandidate, SensitivityCell, check_ranked
from .write_up import WriteUpSentence

CONTRACT_ID: Final = "martes.result/1"

_Seconds = Annotated[float, Field(ge=0.0, allow_inf_nan=False)]


class SourceRef(ContractModel):
    """A public database the run read, with the release it answered from when it says.

    ``martes.result/1`` names public databases only. ``martes.result/2`` additionally admits the
    ``synthetic_document`` origin a document run names; this shared class carries the wording,
    and each result contract decides which providers its own ``sources`` admits.
    """

    provider: Identifier
    database_version: VersionLabel | None = None


class ResultCandidate(ContractModel):
    rank: Annotated[int, Field(ge=1, le=100_000)]
    front: Annotated[int, Field(ge=1, le=100_000)]
    canonical_id: RecordId
    completeness: Completeness
    material: Formula
    properties: Annotated[list[DossierProperty], Field(max_length=64)]
    caveats: Annotated[list[Identifier], Field(max_length=16)]
    missing_fields: Annotated[list[PropertyId], Field(max_length=64)]
    hazard: HazardEvaluation
    rationale_sentences: Annotated[list[WriteUpSentence], Field(max_length=32)]


class WriteupStatus(ContractModel):
    """``validated``, or ``withheld`` with a fixed reason code."""

    state: Literal["validated", "withheld"]
    reason: Identifier | None = None

    @model_validator(mode="after")
    def _reason_iff_withheld(self) -> WriteupStatus:
        if (self.state == "withheld") != (self.reason is not None):
            raise PydanticCustomError("writeup_reason", "a reason goes with withheld only")
        return self


class Coverage(ContractModel):
    """Database-only coverage at M1: research is absent, so nothing is pending."""

    status: Literal["database_only"]
    research: Literal["absent"]
    pending_dois: Annotated[list[Identifier], Field(max_length=0)]
    gaps: Annotated[list[Identifier], Field(max_length=64)]
    spend_used: _Seconds


class PromptVersion(ContractModel):
    id: RecordId
    version: SemVer
    sha256: Sha256Hex


class ModelVersion(ContractModel):
    """One role's model. ``kind`` is the role class (``remote`` or ``local``)."""

    role: Identifier
    tag: RecordId
    path: Identifier
    kind: Literal["remote", "local"]
    remote_model: RecordId | None = None
    digest_or_unknown: Annotated[
        str, StringConstraints(pattern=r"^(?:sha256:[0-9a-f]{64}|[0-9a-f]{64}|unknown)$")
    ]


class Versions(ContractModel):
    package: SemVer
    registry: Sha256Hex
    registry_version: SemVer
    ontology: Literal["absent"]
    prompts: Annotated[list[PromptVersion], Field(max_length=16)]
    daemon_version: VersionLabel | None = None
    models: Annotated[list[ModelVersion], Field(max_length=8)]


class MasterResult(ContractModel):
    contract_id: ClassVar[str] = CONTRACT_ID

    run_id: RecordId
    mode: Literal["triage"]
    query_spec: QuerySpec
    effective_config_hash: Sha256Hex
    evidence_snapshot_id: Sha256Hex
    rank_list_hash: Sha256Hex
    sources: Annotated[list[SourceRef], Field(min_length=1, max_length=16)]
    candidates: Annotated[list[ResultCandidate], Field(max_length=1000)]
    exclusions: Annotated[list[Exclusion], Field(max_length=10_000)]
    sensitivity: Annotated[list[SensitivityCell], Field(max_length=256)]
    writeup_status: WriteupStatus
    coverage: Coverage
    versions: Versions
    timings: Annotated[dict[Identifier, _Seconds], Field(max_length=32)]

    @model_validator(mode="after")
    def _consistent(self) -> MasterResult:
        if any(source.provider == "synthetic_document" for source in self.sources):
            raise PydanticCustomError(
                "result_source_synthetic",
                "a martes.result/1 document names public databases only",
            )
        check_ranked(
            [
                RankedCandidate(
                    rank=c.rank,
                    front=c.front,
                    canonical_id=c.canonical_id,
                    completeness=c.completeness,
                )
                for c in self.candidates
            ]
        )
        ids = [c.canonical_id for c in self.candidates] + [e.canonical_id for e in self.exclusions]
        if len(ids) != len(set(ids)):
            raise PydanticCustomError("result_candidate_duplicate", "a candidate appears once")
        if any(c.hazard.candidate_id != c.canonical_id for c in self.candidates):
            raise PydanticCustomError("result_hazard_candidate", "hazard record is another's")
        if self.writeup_status.state == "withheld" and any(
            c.rationale_sentences for c in self.candidates
        ):
            raise PydanticCustomError("result_withheld_sentences", "withheld carries no sentences")
        return self
