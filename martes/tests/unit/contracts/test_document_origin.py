"""The document-origin contract surface (design §1.4).

Four widened contracts (``inbox_job``, ``publish``, ``claim_set``, ``vector_point``) carry a
nullable ``doi`` under a required origin discriminator, ``martes.result/2`` admits a
``DocumentDisposition`` and a ``synthetic_document`` source, and ``contracts/inbox_job.py`` owns
the one derivation of a ``doc_<32>`` id. The accepted set is a strict superset: every DOI-bearing
document written today parses unchanged, and the new origin fields default to "none"/"doi".
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

import martes.contracts as contracts
from martes.contracts import (
    CONTRACTS,
    RECORD_CONTRACTS,
    ClaimSet,
    InboxJob,
    MasterResult,
    MasterResultV2,
    Publication,
    VectorPoint,
)
from martes.contracts.inbox_job import (
    SYNTHETIC_DOCUMENT_STATEMENT,
    DocumentOrigin,
    document_id_for_sha256,
)
from martes.contracts.result_v2 import DocumentDisposition
from martes.vector.payload import payload_for, point_from_payload

SHA = "a" * 64
SEED_SHA = "b0b113cc4338b0b4471d85eb23046a4cfc3c37dc9960b15aa09f65fe15c82898"
SEED_DOCUMENT_ID = "doc_b0b113cc4338b0b4471d85eb23046a4c"
DOCUMENT = "doc_" + "b" * 32
PUB = "pub_" + "a" * 32
CLAIM = "clm_" + "c" * 32
ENTITY = "mat_" + "d" * 32
SPAN = "spn_" + "e" * 32
DOI = "10.1000/example"
TS = "2026-12-06T00:00:00Z"

_SRC = Path(__file__).resolve().parents[3] / "src"


def origin(**over: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "kind": "synthetic",
        "document_id": DOCUMENT,
        "statement": SYNTHETIC_DOCUMENT_STATEMENT,
        "authored_by": "operator-7",
    }
    base.update(over)
    return base


def inbox_job(**over: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "job_id": "job-0001",
        "doi": DOI,
        "doi_verified_by": "crossref",
        "resolver": "arxiv",
        "oa_status": "green",
        "license": "pd-arXiv-1",
        "oa_location": {
            "host": "arxiv.org",
            "scheme": "https",
            "url_without_query_or_fragment": "https://arxiv.org/pdf/2601.00001v1",
        },
        "location_query_stripped": True,
        "sha256": SHA,
        "byte_length": 12345,
        "digest_source": "oa_location",
        "fetch_run_id": "run-2026-12-06-0001",
        "evidence_id": "ev-acquire-0001",
        "created_at": TS,
        "contract_version": "martes.inbox/2",
    }
    base.update(over)
    return base


def document_inbox_job(**over: Any) -> dict[str, Any]:
    data = inbox_job(
        doi=None,
        doi_verified_by=None,
        resolver=None,
        oa_status=None,
        license=None,
        oa_location=None,
        digest_source="operator_local",
        document_origin=origin(),
    )
    data.update(over)
    return data


def publication(**over: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "publication_id": PUB,
        "doi": DOI,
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
    }
    base.update(over)
    return base


def claim(**over: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "claim_id": CLAIM,
        "publication_id": PUB,
        "doi": DOI,
        "material_mention": "LiFePO4",
        "material_key": "Fe1|Li1|O4|P1",
        "material_entity_id": ENTITY,
        "property_id": "band_gap",
        "value": 2.31,
        "unit": "eV",
        "statement": "LiFePO4 has a band gap of 2.31 eV.",
        "source": {
            "sentence_hash": SHA,
            "span_id": SPAN,
            "page": 3,
            "section": "results",
            "origin": "text",
        },
        "decomposition_index": 0,
        "claimify": {
            "selection": "selected",
            "disambiguation": "resolved",
            "stage_prompt_ids": ["martes.prompt.claimify_select"],
        },
        "verification": "verified",
        "withheld_reason": None,
        "graph_node_id": None,
        "qdrant_point_id": None,
        "prompt_id": "martes.prompt.claim_set",
        "prompt_version": "0.2.0",
        "model_tag": "glm-5.3-flash:cloud",
    }
    base.update(over)
    return base


def claim_set(**over: Any) -> dict[str, Any]:
    base: dict[str, Any] = {"publication_id": PUB, "claims": [claim()]}
    base.update(over)
    return base


def vector_point(**over: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "kind": "claim",
        "graph_node_id": f"https://martes.invalid/publication/{PUB}/claim/{CLAIM}",
        "publication_id": PUB,
        "doi": DOI,
        "page": 1,
        "origin": "text",
        "claim_id": CLAIM,
        "sentence_hash": SHA,
        "span_id": SPAN,
        "section": "results",
        "claim_text_sha256": SHA,
        "prompt_id": "martes.prompt.claim_set",
        "prompt_version": "0.2.0",
        "model_tag": "glm-5.3-flash:cloud",
        "embedding_tag": "embeddinggemma-2:440m",
        "embedding_digest": "sha256:" + SHA,
        "embedding_dim": 768,
        "embedding_source": "text",
    }
    base.update(over)
    return base


def result_v1() -> dict[str, Any]:
    """The smallest valid ``martes.result/1`` document: database evidence only."""
    return {
        "run_id": "run-2026-11-29-0001",
        "mode": "triage",
        "query_spec": {
            "material_class": "oxide_dielectric",
            "hard_filters": [],
            "preferences": [],
            "fuzzy_defaults": [],
            "mode": "triage",
        },
        "effective_config_hash": SHA,
        "evidence_snapshot_id": SHA,
        "rank_list_hash": SHA,
        "sources": [{"provider": "materials_project", "database_version": "2026.09.28"}],
        "candidates": [
            {
                "rank": 1,
                "front": 1,
                "canonical_id": "mp-149",
                "completeness": "complete",
                "material": "SiO2",
                "properties": [],
                "caveats": [],
                "missing_fields": [],
                "hazard": {
                    "candidate_id": "mp-149",
                    "list_sha256": SHA,
                    "mode": "caveat",
                    "mode_source": "preset_default",
                    "status": "clear",
                    "flags": [],
                    "outcome": "none",
                },
                "rationale_sentences": [],
            }
        ],
        "exclusions": [],
        "sensitivity": [],
        "writeup_status": {"state": "validated"},
        "coverage": {
            "status": "database_only",
            "research": "absent",
            "pending_dois": [],
            "gaps": [],
            "spend_used": 0.0,
        },
        "versions": {
            "package": "0.0.0",
            "registry": SHA,
            "registry_version": "1.0.0",
            "ontology": "absent",
            "prompts": [],
            "models": [],
        },
        "timings": {},
    }


def spend() -> dict[str, float]:
    return {
        "cloud_helpers_usd": 0.0,
        "search_requests_usd": 0.0,
        "openalex_usd": 0.0,
        "total_usd": 0.0,
    }


def result_v2(**over: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "run_id": "run-2026-12-06-0001",
        "mode": "ingest",
        "sources": [{"provider": "crossref"}, {"provider": "openalex"}],
        "versions": {
            "package": "0.0.0",
            "registry": SHA,
            "registry_version": "1.0.0",
            "ontology": "absent",
            "prompts": [],
            "models": [],
        },
        "coverage": {
            "status": "complete",
            "pending_dois": [{"doi": DOI, "state": "nomination_rejected"}],
            "gaps": [],
            "spend_used": spend(),
        },
        "acquisition_rows": [{"doi": DOI, "state": "nomination_rejected"}],
    }
    base.update(over)
    return base


def document_result_v2() -> dict[str, Any]:
    return {
        "run_id": "run-2026-12-06-0001",
        "mode": "ingest",
        "sources": [{"provider": "synthetic_document"}],
        "versions": {
            "package": "0.0.0",
            "registry": SHA,
            "registry_version": "1.0.0",
            "ontology": "absent",
            "prompts": [],
            "models": [],
        },
        "coverage": {
            "status": "complete",
            "pending_dois": [],
            "documents": [{"document_id": DOCUMENT, "state": "document_admitted"}],
            "gaps": [],
            "spend_used": spend(),
        },
        "acquisition_rows": [],
    }


# ---- the one derivation of a document id ----------------------------------------------------


def test_the_helper_reproduces_the_seeds_pinned_document_id() -> None:
    assert document_id_for_sha256(SEED_SHA) == SEED_DOCUMENT_ID


def test_the_helper_is_the_pinned_truncation_not_a_second_rule() -> None:
    assert document_id_for_sha256(SEED_SHA) == "doc_" + SEED_SHA[:32]
    assert document_id_for_sha256(SHA) == "doc_" + SHA[:32]
    assert document_id_for_sha256(SHA) == document_id_for_sha256(SHA)


def test_the_helper_returns_the_same_value_in_a_second_process() -> None:
    code = (
        "from martes.contracts.inbox_job import document_id_for_sha256;"
        f"print(document_id_for_sha256({SEED_SHA!r}))"
    )
    # The command is a fixed literal (an import and one call), never assembled from input.
    result = subprocess.run(  # noqa: S603
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        check=True,
        env={**os.environ, "PYTHONPATH": str(_SRC)},
    )
    assert result.stdout.strip() == SEED_DOCUMENT_ID


@pytest.mark.parametrize("bad", ["", SHA[:-1], SHA + "a", SHA.upper(), "g" * 64])
def test_the_helper_refuses_anything_but_a_lowercase_sha256(bad: str) -> None:
    with pytest.raises(ValueError):
        document_id_for_sha256(bad)


# ---- DocumentOrigin -------------------------------------------------------------------------


def test_a_valid_origin_round_trips_and_the_statement_is_the_constant() -> None:
    parsed = DocumentOrigin.model_validate(origin())
    assert parsed.statement == SYNTHETIC_DOCUMENT_STATEMENT == "synthetic-document-v1"
    assert DocumentOrigin.model_validate_json(parsed.model_dump_json()) == parsed


@pytest.mark.parametrize("field", ["kind", "document_id", "statement", "authored_by"])
def test_every_origin_field_is_required(field: str) -> None:
    data = origin()
    del data[field]
    with pytest.raises(ValidationError):
        DocumentOrigin.model_validate(data)


@pytest.mark.parametrize("value", ["", " ", "\t", "\n  "])
def test_a_whitespace_only_attester_is_refused(value: str) -> None:
    with pytest.raises(ValidationError):
        DocumentOrigin.model_validate(origin(authored_by=value))


def test_the_statement_and_the_document_id_are_closed_shapes() -> None:
    with pytest.raises(ValidationError):
        DocumentOrigin.model_validate(origin(statement="synthetic-document-v2"))
    with pytest.raises(ValidationError):
        DocumentOrigin.model_validate(origin(document_id="doc_" + "Z" * 32))
    with pytest.raises(ValidationError):
        DocumentOrigin.model_validate(origin(authored_by="operator-" + "x" * 121))


# ---- pin delta 0 ----------------------------------------------------------------------------


def test_the_origin_models_are_unregistered_and_not_re_exported() -> None:
    # Delta 0 for the origin models: the merged registry is 16 + M4's `answer/1` = 17 LLM
    # contracts and 21 + M4's nine query-fusion records = 30 records.
    assert len(CONTRACTS) == 17
    assert len(RECORD_CONTRACTS) == 30
    assert "martes.document_origin/1" not in CONTRACTS
    assert "martes.document_origin/1" not in RECORD_CONTRACTS
    assert not hasattr(contracts, "DocumentOrigin")
    assert not hasattr(contracts, "DocumentDisposition")
    assert "contract_id" not in DocumentOrigin.model_fields
    assert "contract_id" not in DocumentDisposition.model_fields


# ---- the strict superset --------------------------------------------------------------------


DOI_DOCUMENTS: list[tuple[type[Any], dict[str, Any]]] = [
    (InboxJob, inbox_job()),
    (Publication, publication()),
    (ClaimSet, claim_set()),
    (VectorPoint, vector_point()),
    (MasterResult, result_v1()),
    (MasterResultV2, result_v2()),
]


@pytest.mark.parametrize(
    ("model", "data"), DOI_DOCUMENTS, ids=[model.__name__ for model, _ in DOI_DOCUMENTS]
)
def test_every_doi_document_written_today_parses_unchanged(
    model: type[Any], data: dict[str, Any]
) -> None:
    parsed = model.model_validate(data)
    assert model.model_validate_json(parsed.model_dump_json()) == parsed


def test_the_new_origin_fields_default_to_no_document_origin() -> None:
    assert InboxJob.model_validate(inbox_job()).document_origin is None
    assert Publication.model_validate(publication()).document_origin is None
    assert ClaimSet.model_validate(claim_set()).claims[0].document_id is None
    point = VectorPoint.model_validate(vector_point())
    assert point.publication_origin == "doi" and point.document_id is None
    assert MasterResultV2.model_validate(result_v2()).coverage.documents == []


# ---- exactly one origin ---------------------------------------------------------------------


def test_an_inbox_row_names_exactly_one_origin() -> None:
    assert InboxJob.model_validate(inbox_job()).doi == DOI
    document = InboxJob.model_validate(document_inbox_job())
    assert document.doi is None and document.document_origin is not None
    with pytest.raises(ValidationError):  # neither
        InboxJob.model_validate(
            inbox_job(
                doi=None,
                doi_verified_by=None,
                resolver=None,
                oa_status=None,
                oa_location=None,
            )
        )
    with pytest.raises(ValidationError):  # both
        InboxJob.model_validate(document_inbox_job(doi=DOI))


def test_a_document_inbox_row_carries_no_doi_only_fields() -> None:
    with pytest.raises(ValidationError):
        InboxJob.model_validate(document_inbox_job(oa_status="green"))
    with pytest.raises(ValidationError):
        InboxJob.model_validate(document_inbox_job(digest_source="oa_location"))


def test_a_doi_inbox_row_keeps_its_acquisition_fields() -> None:
    with pytest.raises(ValidationError):
        InboxJob.model_validate(inbox_job(oa_status=None))
    with pytest.raises(ValidationError):
        InboxJob.model_validate(inbox_job(oa_location=None))


def test_a_publication_names_exactly_one_origin() -> None:
    assert Publication.model_validate(publication()).doi == DOI
    document = Publication.model_validate(publication(doi=None, document_origin=origin()))
    assert document.doi is None
    with pytest.raises(ValidationError):  # neither
        Publication.model_validate(publication(doi=None))
    with pytest.raises(ValidationError):  # both
        Publication.model_validate(publication(document_origin=origin()))


def test_a_claim_names_at_most_one_origin() -> None:
    # The model's pre-code reply for a document publication has a null doi and no document id;
    # the stage sets the code-owned origin, so the contract admits neither but not both.
    ClaimSet.model_validate(claim_set(claims=[claim(doi=None)]))
    with pytest.raises(ValidationError):
        ClaimSet.model_validate(claim_set(claims=[claim(document_id=DOCUMENT)]))


def test_a_vector_point_names_exactly_one_origin() -> None:
    assert VectorPoint.model_validate(vector_point()).publication_origin == "doi"
    document = VectorPoint.model_validate(
        vector_point(doi=None, publication_origin="document", document_id=DOCUMENT)
    )
    assert document.document_id == DOCUMENT
    with pytest.raises(ValidationError):  # a DOI point without a DOI
        VectorPoint.model_validate(vector_point(doi=None))
    with pytest.raises(ValidationError):  # a document point with a DOI
        VectorPoint.model_validate(
            vector_point(publication_origin="document", document_id=DOCUMENT)
        )
    with pytest.raises(ValidationError):  # a document point without a document id
        VectorPoint.model_validate(vector_point(doi=None, publication_origin="document"))


# ---- the result surface ---------------------------------------------------------------------


def test_coverage_documents_default_empty_and_admit_one_disposition() -> None:
    assert MasterResultV2.model_validate(result_v2()).coverage.documents == []
    parsed = MasterResultV2.model_validate(document_result_v2())
    assert parsed.coverage.documents == [
        DocumentDisposition(document_id=DOCUMENT, state="document_admitted")
    ]
    data = result_v2()
    data["coverage"]["documents"] = [
        {"document_id": DOCUMENT, "state": "document_admitted"},
        {"document_id": "doc_" + "f" * 32, "state": "document_admitted"},
    ]
    with pytest.raises(ValidationError):
        MasterResultV2.model_validate(data)


def test_result_v1_refuses_a_synthetic_document_source() -> None:
    data = result_v1()
    data["sources"] = [{"provider": "synthetic_document"}]
    with pytest.raises(ValidationError):
        MasterResult.model_validate(data)


def test_result_v2_admits_a_synthetic_document_source() -> None:
    parsed = MasterResultV2.model_validate(document_result_v2())
    assert [source.provider for source in parsed.sources] == ["synthetic_document"]


def test_a_document_point_round_trips_through_its_payload() -> None:
    document = VectorPoint.model_validate(
        vector_point(doi=None, publication_origin="document", document_id=DOCUMENT)
    )
    payload = payload_for(document)
    assert payload["publication_origin"] == "document"
    assert payload["document_id"] == DOCUMENT
    assert "doi" not in payload
    assert point_from_payload(payload) == document
