"""``martes.result/3``: the M4 master result for ``triage`` and ``ask`` (§5.1; design C-18).

One document, two modes. A ``triage`` result carries the fused candidate list, the rank hash and
the write-up status; an ``ask`` result carries the answer outcome and neither candidates nor a
rank hash. Both carry the typed ``QuerySpec/2``, the published-set id, the fused ``coverage``
object, the render options used and the versions that tie the result to its evidence.

``ingest`` stays on ``martes.result/2``. The stdout record schema ``martes.result/1``
(``obs/results.py``) is a different thing and is unchanged (IO N-1).
"""

from __future__ import annotations

from typing import Annotated, ClassVar, Final, Literal

from pydantic import Field, model_validator
from pydantic_core import PydanticCustomError

from ._base import ContractModel
from ._types import (
    ContractRef,
    Formula,
    Identifier,
    RecordId,
    SemVer,
    Sha256Hex,
    VersionLabel,
)
from .answer import AnswerSentence
from .coverage import Coverage
from .dossier import HazardEvaluation
from .dossier_v2 import DossierPropertyV2
from .query_spec import PropertyId, QuerySpecV2
from .rank_result import (
    Completeness,
    Exclusion,
    RankedCandidate,
    SensitivityCell,
    check_ranked,
)
from .result import ModelVersion, PromptVersion, SourceRef, WriteupStatus
from .write_up import WriteUpSentence

CONTRACT_ID: Final = "martes.result/3"

_Seconds = Annotated[float, Field(ge=0.0, allow_inf_nan=False)]

AnswerState = Literal["validated", "withheld", "insufficient_evidence"]


class ResultCandidateV3(ContractModel):
    """One ranked candidate under the fused dossier shape (``dossier/2``)."""

    rank: Annotated[int, Field(ge=1, le=100_000)]
    front: Annotated[int, Field(ge=1, le=100_000)]
    canonical_id: RecordId
    completeness: Completeness
    material: Formula
    properties: Annotated[list[DossierPropertyV2], Field(max_length=64)]
    caveats: Annotated[list[Identifier], Field(max_length=16)]
    missing_fields: Annotated[list[PropertyId], Field(max_length=64)]
    hazard: HazardEvaluation
    rationale_sentences: Annotated[list[WriteUpSentence], Field(max_length=32)]


class AnswerOutcome(ContractModel):
    """The ``ask`` answer block: the answer, or the fixed refusal, and its sufficiency."""

    status: AnswerState
    reason: Literal["validation"] | None = None
    sentences: Annotated[list[AnswerSentence], Field(max_length=40)] = []
    sufficiency: Literal["sufficient", "insufficient"]

    @model_validator(mode="after")
    def _shape(self) -> AnswerOutcome:
        if self.status == "validated":
            if self.reason is not None or not self.sentences:
                raise PydanticCustomError("answer_validated_shape", "a validated answer has text")
            if self.sufficiency != "sufficient":
                raise PydanticCustomError("answer_validated_sufficiency", "a validated answer is")
        elif self.status == "withheld":
            if self.reason != "validation" or self.sentences:
                raise PydanticCustomError("answer_withheld_shape", "a withheld answer has none")
        else:
            if self.reason is not None or self.sentences:
                raise PydanticCustomError("answer_refusal_shape", "the refusal carries no answer")
            if self.sufficiency != "insufficient":
                raise PydanticCustomError("answer_refusal_sufficiency", "the refusal is short")
        return self


class TerminologyRef(ContractModel):
    """Which terminology map rendered the result: the default, a registered name, or a path."""

    source: Literal["default", "name", "path"] = "default"
    name: Identifier | None = None
    sha256: Sha256Hex | None = None

    @model_validator(mode="after")
    def _shape(self) -> TerminologyRef:
        if self.source == "default":
            if self.name is not None or self.sha256 is not None:
                raise PydanticCustomError("terminology_default", "the default has no name")
        elif self.source == "name":
            if self.name is None:
                raise PydanticCustomError("terminology_name", "a named map names it")
        elif self.name is not None:
            raise PydanticCustomError("terminology_path", "a path map has no registered name")
        return self


class RenderOptions(ContractModel):
    """The ``output.*`` settings the result was rendered under."""

    style: Literal["pi", "audit"]
    format: Literal["html", "md", "terminal"]
    verbosity: Literal["brief", "standard", "full"]
    terminology: TerminologyRef


class ProfileVersion(ContractModel):
    """One extraction profile in force, with the sha the loader checked."""

    profile_id: RecordId
    sha256: Sha256Hex


class TemplateVersion(ContractModel):
    """One M4 query template, with the sha M3's registry pins."""

    template_id: RecordId
    sha256: Sha256Hex


class VersionsV3(ContractModel):
    """The result's versions: M1/M2's set, plus the M4 profile, policy and matcher pins."""

    package: SemVer
    registry: Sha256Hex
    registry_version: SemVer
    ontology: VersionLabel
    prompts: Annotated[list[PromptVersion], Field(max_length=16)]
    daemon_version: VersionLabel | None = None
    models: Annotated[list[ModelVersion], Field(max_length=8)]
    profiles: Annotated[list[ProfileVersion], Field(max_length=8)]
    fusion_policy_sha: Sha256Hex
    splitter: ContractRef
    binding_matcher: ContractRef
    templates: Annotated[list[TemplateVersion], Field(max_length=8)]


class MasterResultV3(ContractModel):
    """The ``martes.result/3`` document for one triage or ask run."""

    contract_id: ClassVar[str] = CONTRACT_ID

    run_id: RecordId
    mode: Literal["triage", "ask"]
    query_spec: QuerySpecV2
    effective_config_hash: Sha256Hex
    evidence_snapshot_id: Sha256Hex
    published_set_id: Sha256Hex
    rank_list_hash: Sha256Hex | None = None
    sources: Annotated[list[SourceRef], Field(min_length=1, max_length=16)]
    candidates: Annotated[list[ResultCandidateV3], Field(max_length=1000)] | None = None
    exclusions: Annotated[list[Exclusion], Field(max_length=10_000)]
    sensitivity: Annotated[list[SensitivityCell], Field(max_length=256)]
    writeup_status: WriteupStatus | None = None
    answer: AnswerOutcome | None = None
    coverage: Coverage
    render_options: RenderOptions
    versions: VersionsV3
    timings: Annotated[dict[Identifier, _Seconds], Field(max_length=32)]

    @model_validator(mode="after")
    def _consistent(self) -> MasterResultV3:
        if self.query_spec.mode != self.mode:
            raise PydanticCustomError("result_spec_mode", "the spec names the result's mode")
        if self.mode == "triage":
            if self.candidates is None or self.writeup_status is None:
                raise PydanticCustomError("result_mode_shape", "a triage result has candidates")
            if self.answer is not None or self.rank_list_hash is None:
                raise PydanticCustomError("result_mode_shape", "a triage result has no answer")
            check_ranked(
                [
                    RankedCandidate(
                        rank=candidate.rank,
                        front=candidate.front,
                        canonical_id=candidate.canonical_id,
                        completeness=candidate.completeness,
                    )
                    for candidate in self.candidates
                ]
            )
            ids = [candidate.canonical_id for candidate in self.candidates] + [
                exclusion.canonical_id for exclusion in self.exclusions
            ]
            if len(ids) != len(set(ids)):
                raise PydanticCustomError("result_candidate_duplicate", "a candidate appears once")
            if any(
                candidate.hazard.candidate_id != candidate.canonical_id
                for candidate in self.candidates
            ):
                raise PydanticCustomError("result_hazard_candidate", "hazard record is another's")
            if self.writeup_status.state == "withheld" and any(
                candidate.rationale_sentences for candidate in self.candidates
            ):
                raise PydanticCustomError(
                    "result_withheld_sentences", "withheld carries no sentences"
                )
        else:
            if self.candidates is not None or self.writeup_status is not None:
                raise PydanticCustomError("result_mode_shape", "an ask result has no candidates")
            if self.answer is None or self.rank_list_hash is not None:
                raise PydanticCustomError("result_mode_shape", "an ask result carries its answer")
        return self
