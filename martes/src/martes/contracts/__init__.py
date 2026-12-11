"""Typed contracts (S-07, S-33, S-88, M3).

``CONTRACTS`` maps id to model for the seventeen LLM-role contracts: the eight M0 contracts
(M4's ``QuerySpecV2`` standing in the query-spec slot), ``PolicyDecision`` (the classifier's
verdict), M2's ``ResearchPlan`` and ``Brief``, M3's ``ClaimSelectionReply`` (the ``/2``
short-id reply), M3's ``VocabularyReply`` (the ontology stage's merged generation reply),
M3's ``VocabularyTermsReply`` and ``VocabularyAssertionsReply`` (the ontology stage's two half
replies, V14n), M3's ``ExtractionReply`` (the extraction stage's compact content-only reply)
and M4's ``Answer``. It holds what a prompt can **produce**, so ``martes.query_spec/1`` is
deliberately absent while ``QuerySpec`` stays importable: reading an old document is a reader
concern (``QuerySpecV2`` is its superset). ``RECORD_CONTRACTS`` does the same for the records
martes itself writes (evidence, dossier, hazard evaluation, rank result, the two master
results, helper query, inbox job, M3's thirteen knowledge-store records, and M4's coverage,
paper-evidence, dossier, store-query, DOI-outcome, retraction, review, eval-verdict and master
result v3 records): no model ever returns one of those.
``RequestDerived`` is the taint wrapper, not a contract; the ``martes.provider/1`` surface
(search results, DOI records, OA locations, call outcomes) is in-memory only and exported as
typed values, never registered. Each module records its version in ``CONTRACT_ID``.

Three shipped records diverge from the module-name equality the registry test asserts: they are
listed in that test's ``EXEMPT_FROM_MODULE_EQUALITY`` rather than renamed, because each
divergence is deliberate and a rename would move a frozen M1/M2 surface for no M3 gain.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Final

from ._base import ContractInvalid, ContractModel
from .answer import Answer
from .brief import Brief
from .claim_selection import ClaimSelection, ClaimSelectionReply
from .claim_set import ClaimSet
from .coverage import Coverage
from .crop import Crop
from .crop_check import CropCheck
from .doi_outcome import DoiOutcome
from .dossier import Dossier, HazardEvaluation
from .dossier_v2 import DossierV2
from .entity_identity import EntityIdentity
from .eval_verdict import EvalVerdict
from .evidence import EvidenceRecord
from .extraction import Extraction
from .extraction_profile import ExtractionProfile
from .extraction_reply import ExtractionReply
from .helper_query import HelperQuery
from .inbox_job import InboxJob
from .ingest_result import IngestResult
from .markdown import Markdown
from .narration import Narration
from .ontology import Ontology
from .paper_evidence import PaperEvidence
from .paper_vocabulary import PaperVocabulary
from .parse import Parse
from .parse_job import ParseJob
from .policy_decision import PolicyDecision
from .provider import (
    Doi,
    DoiRecord,
    Host,
    License,
    OaLocation,
    OaStatus,
    ProviderId,
    ProviderOutcome,
    WebSearchResult,
)
from .publish import Publication
from .query_spec import QuerySpec, QuerySpecV2
from .rank_result import RankResult
from .request_derived import RequestDerived
from .research_plan import ResearchPlan
from .result import MasterResult
from .result_v2 import MasterResultV2
from .result_v3 import MasterResultV3
from .retraction import Retraction
from .review_decision import ReviewDecision
from .shacl_report import ShaclReport
from .stage import Stage
from .store_query import StoreQuery
from .term_mapping import TermMapping
from .transcription import Transcription
from .vector_point import VectorPoint
from .vocabulary_assertions import VocabularyAssertionsReply
from .vocabulary_reply import VocabularyReply
from .vocabulary_terms import VocabularyTermsReply
from .write_up import WriteUp

CONTRACTS: Final[Mapping[str, type[ContractModel]]] = {
    model.contract_id: model
    for model in (
        QuerySpecV2,
        WriteUp,
        Transcription,
        CropCheck,
        Narration,
        ExtractionProfile,
        Extraction,
        ClaimSet,
        PolicyDecision,
        ResearchPlan,
        Brief,
        # The M3 Claimify selection reply (`/2`): the model returns short ids, code maps them to
        # hashes. The `/1` `ClaimSelection` document is retained but unregistered (the domain
        # shape the mapper builds; see `claim_selection.py`).
        ClaimSelectionReply,
        # The M3 ontology stage's generation reply (`/1`): the model returns terms and assertion
        # triples by stage-local short ids and grounding; code computes `term_id` and builds the
        # record (see `vocabulary_reply.py`). The merged document also carries every cross-list
        # validator; V14n splits the two generation calls into the two half replies below.
        VocabularyReply,
        # V14n: the ontology stage's two half replies. Neither carries a cross-list validator;
        # the checks fire once on the merged `VocabularyReply`. Each bounded by its own section.
        VocabularyTermsReply,
        VocabularyAssertionsReply,
        # The M3 extraction stage's compact reply (`/1`, V14j D1): the model returns content only,
        # pointing at a sentence by stage-global short id; code supplies every id, quote and
        # source and builds the unchanged `martes.extraction/2` record (see `extraction_reply.py`).
        ExtractionReply,
        # The M4 answer (`martes.answer/1`): the synthesis stage's reply.
        Answer,
    )
}

RECORD_CONTRACTS: Final[Mapping[str, type[ContractModel]]] = {
    model.contract_id: model
    for model in (
        EvidenceRecord,
        Dossier,
        HazardEvaluation,
        RankResult,
        MasterResult,
        MasterResultV2,
        HelperQuery,
        InboxJob,
        Parse,
        Markdown,
        Crop,
        Ontology,
        EntityIdentity,
        VectorPoint,
        Publication,
        Stage,
        IngestResult,
        ShaclReport,
        ParseJob,
        # M3 open vocabulary: one record, two immutable documents, plus the
        # mapping log entry. `term_mapping/1` has a state table and audit rows, no CAS object.
        PaperVocabulary,
        TermMapping,
        # M4 query-fusion records.
        Coverage,
        PaperEvidence,
        DossierV2,
        StoreQuery,
        DoiOutcome,
        Retraction,
        ReviewDecision,
        EvalVerdict,
        MasterResultV3,
    )
}

__all__ = [
    "CONTRACTS",
    "RECORD_CONTRACTS",
    "Answer",
    "Brief",
    "ClaimSelection",
    "ClaimSelectionReply",
    "ClaimSet",
    "ContractInvalid",
    "ContractModel",
    "Coverage",
    "Crop",
    "CropCheck",
    "Doi",
    "DoiRecord",
    "DoiOutcome",
    "Dossier",
    "DossierV2",
    "EntityIdentity",
    "EvalVerdict",
    "EvidenceRecord",
    "Extraction",
    "ExtractionProfile",
    "ExtractionReply",
    "HazardEvaluation",
    "HelperQuery",
    "Host",
    "InboxJob",
    "IngestResult",
    "License",
    "Markdown",
    "MasterResult",
    "MasterResultV2",
    "MasterResultV3",
    "Narration",
    "OaLocation",
    "OaStatus",
    "Ontology",
    "PaperEvidence",
    "PaperVocabulary",
    "Parse",
    "ParseJob",
    "PolicyDecision",
    "ProviderId",
    "ProviderOutcome",
    "Publication",
    "QuerySpec",
    "QuerySpecV2",
    "RankResult",
    "RequestDerived",
    "ResearchPlan",
    "Retraction",
    "ReviewDecision",
    "ShaclReport",
    "Stage",
    "StoreQuery",
    "TermMapping",
    "Transcription",
    "VectorPoint",
    "VocabularyAssertionsReply",
    "VocabularyReply",
    "VocabularyTermsReply",
    "WebSearchResult",
    "WriteUp",
]
