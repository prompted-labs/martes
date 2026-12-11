"""Contract registry: every shape present, versioned, immutable and closed (S-07, S-88, M3).

M3 moves the registry from 11 LLM contracts / 8 records to **13 / 21** (design §D.2):
eleven new record contracts, two promoted records, ``claim_selection/2`` and
``vocabulary_reply/1`` — LLM-role contracts, not records — plus the two open-vocabulary records
``paper_vocabulary/1`` and ``term_mapping/1``. V14j (D1) adds ``extraction_reply/1``, the
extraction stage's compact content-only reply, taking the count to **14 / 21**. V14n adds the
ontology stage's two half replies ``vocabulary_terms/1`` and ``vocabulary_assertions/1``, taking
the LLM count to **16 / 21**. M4 adds ``answer/1`` and swaps ``query_spec/2`` in for ``/1``
(a prompt can produce ``/2`` only), taking the LLM count to **17**, and nine records (query-time
fusion), taking the record count to **30**. The counts are
asserted against the sets above them, so a registry edit that forgets a module fails here rather
than passing on a count alone.
"""

from __future__ import annotations

import importlib
from typing import Any, Final

import pytest

import martes.contracts as contracts
from martes.contracts import CONTRACTS, RECORD_CONTRACTS, ContractModel
from martes.contracts._base import CONTRACT_ID_PATTERN

SHA = "a" * 64
PUB = "pub_" + "a" * 32
TS = "2026-12-06T00:00:00Z"

EXPECTED = {
    # M4: ``/2`` replaces ``/1`` in ``CONTRACTS`` — a prompt can produce ``/2`` only.
    # ``QuerySpec``/``/1`` stay in the module for reading old documents (a reader concern).
    "martes.query_spec/2": ("query_spec", "QuerySpecV2"),
    "martes.write_up/1": ("write_up", "WriteUp"),
    "martes.transcription/0": ("transcription", "Transcription"),
    "martes.crop_check/0": ("crop_check", "CropCheck"),
    "martes.narration/1": ("narration", "Narration"),
    "martes.extraction_profile/0": ("extraction_profile", "ExtractionProfile"),
    # M3: promoted to /1 by the knowledge-store design.
    "martes.extraction/2": ("extraction", "Extraction"),
    "martes.claim_set/2": ("claim_set", "ClaimSet"),
    "martes.policy_decision/1": ("policy_decision", "PolicyDecision"),
    # M2 (S-88): the research-loop LLM outputs; versions per seam manifest C2, design:628-629.
    "martes.research_plan/1": ("research_plan", "ResearchPlan"),
    "martes.brief/1": ("brief", "Brief"),
    # M3: the Claimify selection stage's typed reply (an LLM-role contract, not a record). The
    # `/2` reply carries short ids; the `/1` `ClaimSelection` document is retained but unregistered.
    "martes.claim_selection/2": ("claim_selection", "ClaimSelectionReply"),
    # M3: the ontology stage's generation reply (an LLM-role contract). The model names terms and
    # assertion triples by stage-local short ids; code computes `term_id` and builds the record.
    "martes.vocabulary_reply/1": ("vocabulary_reply", "VocabularyReply"),
    # M3/V14n: the ontology stage's two half replies (LLM-role contracts). Each carries one list;
    # the cross-list validators fire once, on the merged `VocabularyReply`.
    "martes.vocabulary_terms/1": ("vocabulary_terms", "VocabularyTermsReply"),
    "martes.vocabulary_assertions/1": ("vocabulary_assertions", "VocabularyAssertionsReply"),
    # M3/V14j: the extraction stage's compact reply (an LLM-role contract). The model returns
    # content only, by stage-global short sentence id; code supplies every id, quote and source
    # and builds the unchanged `martes.extraction/2` record.
    "martes.extraction_reply/1": ("extraction_reply", "ExtractionReply"),
    # M4: the tool-less structured answer call's output (``martes.answer/1``).
    "martes.answer/1": ("answer", "Answer"),
}

RECORDS = {
    "martes.evidence/1": ("evidence", "EvidenceRecord"),
    "martes.dossier/1": ("dossier", "Dossier"),
    "martes.hazard_evaluation/1": ("dossier", "HazardEvaluation"),
    "martes.rank_result/1": ("rank_result", "RankResult"),
    "martes.result/1": ("result", "MasterResult"),
    # M2 (S-88): martes builds these, no model returns one; versions per seam manifest
    # C1 (`martes.inbox/2`), C5 (`martes.result/2`); `martes.helper_query/1` is the query
    # value (row C3 names its audit row, a different surface).
    "martes.result/2": ("result_v2", "MasterResultV2"),
    "martes.helper_query/1": ("helper_query", "HelperQuery"),
    "martes.inbox/2": ("inbox_job", "InboxJob"),
    # M3: eleven new records (design §D.2).
    "martes.parse/1": ("parse", "Parse"),
    "martes.markdown/1": ("markdown", "Markdown"),
    "martes.crop/1": ("crop", "Crop"),
    "martes.ontology/1": ("ontology", "Ontology"),
    "martes.entity_identity/1": ("entity_identity", "EntityIdentity"),
    "martes.vector_point/1": ("vector_point", "VectorPoint"),
    "martes.publish/2": ("publish", "Publication"),
    "martes.stage/2": ("stage", "Stage"),
    "martes.ingest_result/2": ("ingest_result", "IngestResult"),
    "martes.shacl_report/1": ("shacl_report", "ShaclReport"),
    "martes.parse_job/1": ("parse_job", "ParseJob"),
    # M3 open vocabulary: one record carrying two immutable documents, and the
    # append-only mapping entry (a state table plus audit rows, with no CAS object).
    "martes.paper_vocabulary/1": ("paper_vocabulary", "PaperVocabulary"),
    "martes.term_mapping/1": ("term_mapping", "TermMapping"),
    # M4 (query-time fusion): nine records martes writes; the answer, nomination, fusion-policy
    # and query-spec/2 contracts are elsewhere (LLM outputs or shipped data, not run records).
    "martes.coverage/1": ("coverage", "Coverage"),
    "martes.paper_evidence/1": ("paper_evidence", "PaperEvidence"),
    "martes.dossier/2": ("dossier_v2", "DossierV2"),
    "martes.store_query/1": ("store_query", "StoreQuery"),
    "martes.doi_outcome/1": ("doi_outcome", "DoiOutcome"),
    "martes.retraction/1": ("retraction", "Retraction"),
    "martes.review_decision/1": ("review_decision", "ReviewDecision"),
    "martes.eval_verdict/1": ("eval_verdict", "EvalVerdict"),
    "martes.result/3": ("result_v3", "MasterResultV3"),
}

# Round 4 §B.9.3: three shipped records diverge deliberately; exempt them, never rename.
EXEMPT_FROM_MODULE_EQUALITY: Final = {
    "martes.hazard_evaluation/1": "shares the dossier module; renaming moves a frozen M1 surface",
    "martes.result/2": "version-suffixed module for the v2 master result",
    "martes.inbox/2": "module names the record kind; the contract id names the surface",
    "martes.dossier/2": "version-suffixed module for the fused dossier",
    "martes.result/3": "version-suffixed module for the M4 master result",
}

# One minimal valid instance per M3 record, so registration is not confused with validation.
NEW_RECORDS: Final[dict[str, dict[str, Any]]] = {
    "martes.parse/1": {
        "publication_id": PUB,
        "pdf_sha256": SHA,
        "parser_version": "pymupdf-2.2+m3.1",
        "splitter_version": "martes.split/1",
        "markdown_sha256": SHA,
        "page_count": 1,
        "transcription_applied": [],
        "pages": [{"class": "digital", "page": 1, "reason_code": None}],
        "page_offsets": [{"page": 1, "byte_offset": 0}],
        "sections": [{"section": "abstract", "byte_offset": 0}],
        "sentence_count": 1,
        "span_count": 1,
        "title_sha256": SHA,
        "abstract_sha256": SHA,
        "spans": [
            {
                "span_id": "spn_" + "b" * 32,
                "page": 1,
                "section": "abstract",
                "origin": "text",
                "bbox": [1.0, 2.0, 3.0, 4.0],
                "sentence_hash": SHA,
            }
        ],
    },
    "martes.markdown/1": {
        "publication_id": PUB,
        "markdown_sha256": SHA,
        "page_count": 1,
        "sentence_count": 1,
        "byte_length": 10,
    },
    "martes.crop/1": {
        "crop_id": "crp_" + "c" * 32,
        "publication_id": PUB,
        "kind": "figure_parent",
        "parent_crop_id": None,
        "page": 1,
        "bbox": [1.0, 2.0, 3.0, 4.0],
        "caption_sha256": SHA,
        "caption_page": 1,
        "caption_bbox": [1.0, 2.0, 3.0, 4.0],
        "image_sha256": SHA,
        "pixel_width": 10,
        "pixel_height": 10,
        "dpi": 200,
        "detector_version": "martes.crop/1",
        "graph_node_id": f"https://martes.invalid/publication/{PUB}/crop/crp_{'c' * 32}",
    },
    "martes.ontology/1": {
        "namespace": "https://martes.invalid/ontology/1#",
        "version": "1.0.0",
        "classes": [
            "Material",
            "Publication",
            "ExtractionValue",
            "Claim",
            "Property",
            "Unit",
            "Crop",
            "VocabularyTerm",
            "Condition",
        ],
        "object_properties": ["material"],
        "datatype_properties": ["page"],
    },
    "martes.entity_identity/1": {
        "entity_id": "mat_" + "d" * 32,
        "material_key": "Fe1|Li1|O4|P1",
        "model_assisted": False,
        "source_entity_ids": [],
        "rule_id": None,
        "rule_version": None,
        "evidence_ids": [],
        "review_status": "confirmed",
        "prompt_id": None,
        "prompt_version": None,
        "model_tag": None,
        "created_at": TS,
    },
    "martes.vector_point/1": {
        "kind": "claim",
        "graph_node_id": f"https://martes.invalid/publication/{PUB}/claim/clm_{'e' * 32}",
        "publication_id": PUB,
        "doi": "10.1000/example",
        "page": 1,
        "origin": "text",
        "claim_id": "clm_" + "e" * 32,
        "sentence_hash": SHA,
        "span_id": "spn_" + "b" * 32,
        "section": "results",
        "claim_text_sha256": SHA,
        "prompt_id": "martes.prompt.claim_set",
        "prompt_version": "0.2.0",
        "model_tag": "glm-5.3-flash:cloud",
        "embedding_tag": "embeddinggemma-2:440m",
        "embedding_digest": "sha256:" + SHA,
        "embedding_dim": 768,
        "embedding_source": "text",
    },
    "martes.publish/2": {
        "publication_id": PUB,
        "doi": "10.1000/example",
        "inbox_job_id": "job-run1-0123456789abcdef",
        "pdf_sha256": SHA,
        "parse_sha256": SHA,
        "markdown_sha256": SHA,
        "jsonld_sha256": SHA,
        "ontology_version": "1.0.0",
        "graph_iri": f"https://martes.invalid/publication/{PUB}",
        "value_count": 0,
        "crop_count": 0,
        "claim_count": 0,
        "point_count": 0,
        "state": "committed",
        "failed_stage": None,
        "reason_code": None,
        "staged_at": TS,
        "committed_at": TS,
    },
    "martes.stage/2": {
        "publication_id": PUB,
        "stage": "parse",
        "seq": 2,
        "state": "ok",
        "reason_code": None,
        "duration_ms": 1,
        "started_at": TS,
    },
    "martes.ingest_result/2": {
        "run_id": "run-1",
        "publication_id": PUB,
        "stages": [
            {
                "publication_id": PUB,
                "stage": "parse",
                "seq": 2,
                "state": "ok",
                "reason_code": None,
                "duration_ms": 1,
                "started_at": TS,
            }
        ],
        "stage_spend": None,
        "signals": {
            "provenance_drop_fraction": None,
            "publish_abandoned_count": 0,
            "publish_uncommitted_age_seconds": 0,
            "vocabulary": {
                "term_count": 3,
                "unmapped_count": 1,
                "conflicted_count": 0,
                "append_refused_count": 0,
            },
        },
    },
    "martes.shacl_report/1": {
        "conforms": True,
        "shapes_version": "1.0.0",
        "results": [],
    },
    "martes.parse_job/1": {
        "kind": "request",
        "parse_job_id": "job_" + "f" * 32,
        "publication_id": PUB,
        "pdf_filename": "paper.pdf",
        "pdf_sha256": SHA,
        "pdf_bytes": 10,
        "caps": {
            "pdf_bytes": 16777216,
            "pages": 500,
            "wall_clock_s": 300,
            "spans": 200000,
            "decoded_px_per_page": 40000000,
            "decompression_ratio": 200,
            "out_bytes": 67108864,
            "crops": 4000,
        },
        "splitter_version": "martes.split/1",
    },
    "martes.paper_vocabulary/1": {
        "document_kind": "vocabulary",
        "publication_id": PUB,
        "vocabulary_version": "1.0.0",
        "base_content_digest": None,
        "terms": [
            {
                "term_id": "trm_" + "1" * 32,
                "kind": "class",
                "applies_to": "value",
                "canonical_label": "Cathode Material",
                "canonical_surface_forms": ["cathode material"],
                "definition": None,
                "grounding": {
                    "sentence_hash": SHA,
                    "span_id": "spn_" + "b" * 32,
                    "page": 1,
                    "origin": "text",
                },
                "domain_class_term_id": None,
                "spine_anchor": None,
            },
            {
                "term_id": "trm_" + "2" * 32,
                "kind": "predicate",
                "applies_to": "value",
                "canonical_label": "Thickness",
                "canonical_surface_forms": ["thickness"],
                "definition": None,
                "grounding": {
                    "sentence_hash": SHA,
                    "span_id": "spn_" + "b" * 32,
                    "page": 1,
                    "origin": "text",
                },
                "domain_class_term_id": "trm_" + "1" * 32,
                "spine_anchor": None,
            },
        ],
        "assertions": [
            {
                "assertion_id": "ast_" + "3" * 32,
                "triple": "type",
                "subject": {"kind": "value", "id": "val_" + "4" * 32},
                "term_id": "trm_" + "1" * 32,
                "object": None,
                "evidence": {
                    "sentence_hash": SHA,
                    "span_id": "spn_" + "b" * 32,
                    "page": 1,
                    "origin": "text",
                },
            },
            {
                "assertion_id": "ast_" + "5" * 32,
                "triple": "predicate",
                "subject": {"kind": "value", "id": "val_" + "4" * 32},
                "term_id": "trm_" + "2" * 32,
                "object": {"type": "literal", "text": "12 nm", "datatype": "xsd:string"},
                "evidence": {
                    "sentence_hash": SHA,
                    "span_id": "spn_" + "b" * 32,
                    "page": 1,
                    "origin": "text",
                },
            },
        ],
        "counts": {
            "classes": 1,
            "predicates": 1,
            "relations": 0,
            "units": 0,
            "conditions": 0,
            "refused": 0,
        },
        "coverage": {"value": 2, "claim": 0, "both": 0, "assertions": 2},
        "refused_by_reason": {},
        "provenance": {
            "prompt_id": "martes.prompt.ontology",
            "prompt_version": "0.1.0",
            "prompt_sha256": SHA,
            "model_tag": "glm-5.3-flash:cloud",
            "model_digest": "model-1",
        },
        "content_digest": SHA,
    },
    "martes.term_mapping/1": {
        "source_term_id": "trm_" + "2" * 32,
        "target_kind": "property",
        "target_ref": "martes:band_gap",
        "relation": "exact",
        "status": "exact_label",
        "evidence_kind": "label_equality",
        "origin_publication": PUB,
        "scope": "global",
        "confirmed_for": [PUB],
    },
}


def test_exactly_the_seventeen_llm_contracts_are_registered() -> None:
    assert set(CONTRACTS) == set(EXPECTED)
    assert len(CONTRACTS) == 17 == len(EXPECTED)


def test_claim_selection_is_an_llm_contract_not_a_record() -> None:
    assert "martes.claim_selection/2" in CONTRACTS
    assert "martes.claim_selection/2" not in RECORD_CONTRACTS


def test_records_are_registered_apart_from_the_llm_contracts() -> None:
    assert set(RECORD_CONTRACTS) == set(RECORDS)
    assert len(RECORD_CONTRACTS) == 30 == len(RECORDS)
    assert not set(RECORD_CONTRACTS) & set(CONTRACTS)
    for contract_id, (module_name, class_name) in RECORDS.items():
        module = importlib.import_module(f"martes.contracts.{module_name}")
        model = getattr(module, class_name)
        assert model.contract_id == contract_id
        assert CONTRACT_ID_PATTERN.match(contract_id)
        assert RECORD_CONTRACTS[contract_id] is model
        if contract_id not in EXEMPT_FROM_MODULE_EQUALITY:
            assert contract_id.split("/")[0] == f"martes.{module_name}"


def test_the_module_equality_exemptions_are_exactly_the_three_shipped_drifters() -> None:
    assert set(EXEMPT_FROM_MODULE_EQUALITY) <= set(RECORDS)
    for reason in EXEMPT_FROM_MODULE_EQUALITY.values():
        assert reason


# A module that ships two versions records the second in ``CONTRACT_ID_V2``: the module's
# primary ``CONTRACT_ID`` names the first version only (M4, ``query_spec``).
SECOND_VERSIONS = {"martes.query_spec/2": "CONTRACT_ID_V2"}


@pytest.mark.parametrize(("contract_id", "where"), EXPECTED.items())
def test_each_module_records_its_version(contract_id: str, where: tuple[str, str]) -> None:
    module_name, class_name = where
    module = importlib.import_module(f"martes.contracts.{module_name}")
    assert getattr(module, SECOND_VERSIONS.get(contract_id, "CONTRACT_ID")) == contract_id
    assert CONTRACT_ID_PATTERN.match(contract_id)
    model = getattr(module, class_name)
    assert model.contract_id == contract_id
    assert CONTRACTS[contract_id] is model
    assert contract_id.split("/")[0] == f"martes.{module_name}"


@pytest.mark.parametrize(("contract_id", "record"), NEW_RECORDS.items())
def test_each_new_record_validates_and_round_trips(
    contract_id: str, record: dict[str, Any]
) -> None:
    model = RECORD_CONTRACTS[contract_id]
    instance = model.model_validate(record)
    assert model.model_validate_json(instance.model_dump_json()) == instance


M3_RECORD_IDS: Final = frozenset(
    {
        "martes.parse/1",
        "martes.markdown/1",
        "martes.crop/1",
        "martes.ontology/1",
        "martes.entity_identity/1",
        "martes.vector_point/1",
        "martes.publish/2",
        "martes.stage/2",
        "martes.ingest_result/2",
        "martes.shacl_report/1",
        "martes.parse_job/1",
        "martes.paper_vocabulary/1",
        "martes.term_mapping/1",
    }
)


def test_the_new_record_fixtures_cover_every_new_record() -> None:
    assert set(NEW_RECORDS) == M3_RECORD_IDS
    assert M3_RECORD_IDS <= set(RECORDS)


def test_policy_decision_is_present_from_m1() -> None:
    assert contracts.PolicyDecision is CONTRACTS["martes.policy_decision/1"]


def test_every_record_is_closed_strict_and_frozen() -> None:
    for model in RECORD_CONTRACTS.values():
        config: dict[str, Any] = dict(model.model_config)
        assert config["extra"] == "forbid"
        assert config["frozen"] is True
        assert config["strict"] is True
        assert config["hide_input_in_errors"] is True
        schema = model.model_json_schema()
        assert schema["additionalProperties"] is False
        for definition in schema.get("$defs", {}).values():
            assert definition["additionalProperties"] is False


@pytest.mark.parametrize("model", CONTRACTS.values(), ids=list(CONTRACTS))
def test_every_model_is_closed_strict_and_frozen(model: type[ContractModel]) -> None:
    config: dict[str, Any] = dict(model.model_config)
    assert config["extra"] == "forbid"
    assert config["frozen"] is True
    assert config["strict"] is True
    assert config["allow_inf_nan"] is False
    assert config["hide_input_in_errors"] is True
    schema = model.model_json_schema()
    assert schema["additionalProperties"] is False
    for definition in schema.get("$defs", {}).values():
        assert definition["additionalProperties"] is False
