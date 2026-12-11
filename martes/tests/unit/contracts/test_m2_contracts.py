"""The M2 contracts: research plan, brief, helper query, inbox job, the provider surface and
``martes.result/2`` (seam manifest C1, C2, C4, C5; plan S-88; G1 amendments 1–2).

Offline: everything is built from fixtures, nothing is fetched. The checks: every contract id
equals its manifest version; the registration splits LLM-returned from martes-built; provider
result text has no field to ride in on a brief, an inbox row or a ``martes.result/2``
document; ``HelperQuery`` has no free-text field; ``coverage.pending_dois[]`` admits a
``{doi, state}`` entry for each of the five terminal states and ``gaps[]`` admits kinds only.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import pytest
from pydantic import ValidationError

from martes.contracts import (
    CONTRACTS,
    RECORD_CONTRACTS,
    Brief,
    ContractModel,
    DoiRecord,
    HelperQuery,
    InboxJob,
    MasterResultV2,
    OaLocation,
    ProviderOutcome,
    ResearchPlan,
    WebSearchResult,
)

SHA_A = "a" * 64
DOI = "10.1234/nominated-doi"
CREATED_AT = "2026-12-03T10:00:00Z"
LLM_CONTRACTS = (ResearchPlan, Brief)
RECORD_MODELS = (HelperQuery, InboxJob, MasterResultV2)
PROVIDER_MODELS = (WebSearchResult, DoiRecord, OaLocation, ProviderOutcome)


def research_plan(**over: Any) -> dict[str, Any]:
    angles = [
        {"angle": a, "focus": f"Focus {a}.", "task": f"Task {a}."}
        for a in ("arxiv_sweep", "repository_hunt", "publisher_check")
    ]
    base = {"properties": [{"property": "band_gap", "angle_tasks": angles}]}
    base.update(over)
    return base


def brief(**over: Any) -> dict[str, Any]:
    base = {
        "angle": "arxiv_sweep",
        "summary_text": "The fetched page reports the band gap and names the paper.",
        "nominated_dois": [DOI],
    }
    base.update(over)
    return base


def inbox_location() -> dict[str, Any]:
    return {
        "host": "arxiv.org",
        "scheme": "https",
        "url_without_query_or_fragment": "https://arxiv.org/pdf/2601.00001v1",
    }


def inbox_job(**over: Any) -> dict[str, Any]:
    base = {
        "job_id": "job-0001",
        "doi": DOI,
        "doi_verified_by": "crossref",
        "resolver": "arxiv",
        "oa_status": "green",
        "license": "pd-arXiv-1",
        "oa_location": inbox_location(),
        "location_query_stripped": True,
        "sha256": SHA_A,
        "byte_length": 12345,
        "digest_source": "oa_location",
        "fetch_run_id": "run-2026-12-03-0001",
        "evidence_id": "ev-acquire-0001",
        "created_at": CREATED_AT,
        "contract_version": "martes.inbox/2",
    }
    base.update(over)
    return base


def spend() -> dict[str, Any]:
    return {
        "cloud_helpers_usd": 0.0,
        "search_requests_usd": 0.005,
        "openalex_usd": 0.0,
        "total_usd": 0.005,
    }


def result_v2(**over: Any) -> dict[str, Any]:
    base = {
        "run_id": "run-2026-12-03-0001",
        "mode": "ingest",
        "sources": [{"provider": "crossref"}, {"provider": "unpaywall"}],
        "versions": {
            "package": "0.0.0",
            "registry": SHA_A,
            "registry_version": "1.0.0",
            "ontology": "absent",
            "prompts": [],
            "models": [],
        },
        "coverage": {
            "status": "complete",
            "pending_dois": [{"doi": DOI, "state": "inbox_job_created"}],
            "gaps": [],
            "spend_used": spend(),
        },
        "acquisition_rows": [
            {
                "doi": DOI,
                "state": "inbox_job_created",
                "doi_verified_by": ["crossref"],
                "resolver": "arxiv",
                "license": "pd-arXiv-1",
                "oa_status": "green",
                "sha256": SHA_A,
                "byte_length": 12345,
                "evidence_id": "ev-acquire-0001",
                "inbox_job_id": "job-0001",
            }
        ],
    }
    base.update(over)
    return base


def triage_v2(coverage: dict[str, Any]) -> dict[str, Any]:
    """A research (triage) result document carrying one coverage snapshot."""
    return result_v2(mode="triage", acquisition_rows=None, candidates=[], coverage=coverage)


@pytest.mark.parametrize(
    ("model", "contract_id"),
    [(ResearchPlan, "martes.research_plan/1"), (Brief, "martes.brief/1")],
)
def test_the_llm_contracts_register_under_their_manifest_ids(
    model: type[ContractModel], contract_id: str
) -> None:
    assert model in CONTRACTS.values() and model.contract_id == contract_id
    assert CONTRACTS[contract_id] is model


def test_the_record_contracts_register_apart_from_the_llm_contracts() -> None:
    ids = {
        HelperQuery: "martes.helper_query/1",
        InboxJob: "martes.inbox/2",
        MasterResultV2: "martes.result/2",
    }
    for model, contract_id in ids.items():
        assert model in RECORD_CONTRACTS.values() and model.contract_id == contract_id
        assert RECORD_CONTRACTS[contract_id] is model
        assert model not in CONTRACTS.values()


def test_the_provider_surface_is_exported_but_never_registered() -> None:
    for model in PROVIDER_MODELS:
        assert model not in CONTRACTS.values() and model not in RECORD_CONTRACTS.values()


@pytest.mark.parametrize(
    ("model", "factory"),
    [
        (ResearchPlan, research_plan),
        (Brief, brief),
        (HelperQuery, lambda: {"terms": ["band_gap", "Li", "LiFePO4"]}),
        (InboxJob, inbox_job),
        (MasterResultV2, result_v2),
    ],
)
def test_a_valid_m2_contract_round_trips(
    model: type[ContractModel], factory: Callable[[], dict[str, Any]]
) -> None:
    record = model.model_validate(factory())
    assert model.from_untrusted_json(record.model_dump_json()) == record


@pytest.mark.parametrize(
    "model",
    (*LLM_CONTRACTS, *RECORD_MODELS, *PROVIDER_MODELS),
)
def test_m2_models_are_closed_strict_and_frozen(model: type[ContractModel]) -> None:
    config = dict(model.model_config)
    assert config["extra"] == "forbid" and config["frozen"] is True and config["strict"] is True
    assert config["hide_input_in_errors"] is True and config["allow_inf_nan"] is False
    schema = model.model_json_schema()
    assert schema["additionalProperties"] is False
    for definition in schema.get("$defs", {}).values():
        assert definition["additionalProperties"] is False


# ---- HelperQuery: no free text ---------------------------------------------------------------


def test_helper_query_has_no_free_text_field_at_all() -> None:
    assert set(HelperQuery.model_fields) == {"terms"}


def test_an_empty_or_whitespace_query_is_refused_and_terms_bounded() -> None:
    with pytest.raises(ValidationError):
        HelperQuery.model_validate({"terms": []})
    with pytest.raises(ValidationError):
        HelperQuery.model_validate({"terms": [" "]})
    with pytest.raises(ValidationError):
        HelperQuery.model_validate({"terms": [" term"]})
    assert HelperQuery.model_validate({"terms": ["band gap"]}).terms[0] == "band gap"


# ---- ResearchPlan: exactly three angles ------------------------------------------------------


def test_a_property_exactly_three_distinct_angles() -> None:
    plan = ResearchPlan.model_validate(research_plan())
    assert [task.angle for task in plan.properties[0].angle_tasks] == [
        "arxiv_sweep",
        "repository_hunt",
        "publisher_check",
    ]
    data = research_plan()
    data["properties"][0]["angle_tasks"] = data["properties"][0]["angle_tasks"][:2]
    with pytest.raises(ValidationError):
        ResearchPlan.model_validate(data)
    data = research_plan()
    angles = data["properties"][0]["angle_tasks"]
    data["properties"][0]["angle_tasks"] = [angles[0], angles[0], angles[1]]
    with pytest.raises(ValidationError):
        ResearchPlan.model_validate(data)  # research_angle_duplicate


def test_a_property_is_planned_once_and_is_a_registry_property() -> None:
    with pytest.raises(ValidationError):
        ResearchPlan.model_validate(
            research_plan(properties=[research_plan()["properties"][0]] * 2)
        )
    data = research_plan()
    data["properties"][0]["property"] = "coolness"
    with pytest.raises(ValidationError):
        ResearchPlan.model_validate(data)


# ---- Brief: the amendment-2 §4 provenance rule ------------------------------------------------


def test_brief_summary_text_carries_the_provenance_rule_in_its_field_description() -> None:
    description = Brief.model_fields["summary_text"].description or ""
    assert "martes-fetched page content or from evidence ids" in description
    assert "never from provider snippet or title text" in description
    schema = Brief.model_json_schema()
    assert (
        "never from provider snippet or title text"
        in schema["properties"]["summary_text"]["description"]
    )


def test_brief_has_the_di_list_as_its_only_actionable_field() -> None:
    assert set(Brief.model_fields) == {"angle", "summary_text", "nominated_dois"}
    record = Brief.model_validate(brief())
    assert record.nominated_dois == [DOI]


def test_a_brief_cannot_carry_a_provider_field_even_by_another_name() -> None:
    for field in ("url", "title", "snippet", "extra_snippets"):
        with pytest.raises(ValidationError):
            Brief.model_validate(brief(**{field: "http://example.org/x"}))


def test_a_brief_nominates_only_doi_shaped_values() -> None:
    for bad_doi in ("not-a-doi", "10.1234 has spaces", "11.1234/abc", "10.12/abc"):
        with pytest.raises(ValidationError):
            Brief.model_validate(brief(nominated_dois=[bad_doi]))


# ---- Provider surface: in-memory only --------------------------------------------------------


def test_web_search_result_carries_exactly_the_manifest_fields() -> None:
    assert set(WebSearchResult.model_fields) == {"url", "host", "title", "snippet"}
    result = WebSearchResult.model_validate(
        {
            "url": "https://example.org/paper?from=search",
            "host": "example.org",
            "title": "A paper title.",
            "snippet": "A search snippet.",
        }
    )
    assert result.title is not None and result.snippet is not None
    bare = WebSearchResult.model_validate({"url": "https://example.org/", "host": "example.org"})
    assert bare.title is None and bare.snippet is None
    assert set(DoiRecord.model_fields) == {
        "doi",
        "verified_by",
        "agency",
        "oa_status",
        "title_sha256",
        "abstract_sha256",
    }
    assert set(OaLocation.model_fields) == {"url", "host", "license"}
    assert set(ProviderOutcome.model_fields) == {
        "provider",
        "state",
        "doi",
        "results",
        "record",
        "location",
    }


def test_an_ok_provider_outcome_carries_a_payload_and_a_failure_carries_none() -> None:
    ok = ProviderOutcome.model_validate(
        {
            "provider": "brave",
            "state": "ok",
            "results": [{"url": "https://example.org/", "host": "example.org"}],
        }
    )
    assert ok.state == "ok"
    with pytest.raises(ValidationError):
        ProviderOutcome.model_validate({"provider": "crossref", "state": "ok", "doi": DOI})
    failure = ProviderOutcome.model_validate(
        {"provider": "crossref", "state": "not_found", "doi": DOI}
    )
    assert failure.record is None and failure.location is None
    with pytest.raises(ValidationError):
        ProviderOutcome.model_validate(
            {
                "provider": "crossref",
                "state": "not_found",
                "doi": DOI,
                "record": {"doi": DOI, "verified_by": "crossref"},
            }
        )


# ---- InboxJob: the closed whitelist ----------------------------------------------------------


def test_inbox_job_whitelist_is_exactly_the_manifest_set() -> None:
    assert set(InboxJob.model_fields) == {
        "job_id",
        "doi",
        "doi_verified_by",
        "resolver",
        "oa_status",
        "license",
        "oa_location",
        "document_origin",
        "location_query_stripped",
        "sha256",
        "byte_length",
        "digest_source",
        "operator_rights_attested",
        "operator_rights_attested_by",
        "operator_rights_attested_at",
        "operator_rights_statement",
        "fetch_run_id",
        "evidence_id",
        "created_at",
        "contract_version",
    }


def test_inbox_job_contract_version_is_pinned_verbatim() -> None:
    record = InboxJob.model_validate(inbox_job())
    assert record.contract_version == "martes.inbox/2"
    with pytest.raises(ValidationError):
        InboxJob.model_validate(inbox_job(contract_version="martes.inbox/1"))


def test_a_digest_source_is_required_and_closed() -> None:
    data = inbox_job()
    del data["digest_source"]
    with pytest.raises(ValidationError):
        InboxJob.model_validate(data)
    with pytest.raises(ValidationError):
        InboxJob.model_validate(inbox_job(digest_source="local"))
    assert InboxJob.model_validate(inbox_job(digest_source="operator_local")).digest_source == (
        "operator_local"
    )


_ATTESTATION = {
    "operator_rights_attested": True,
    "operator_rights_attested_by": "operator-7",
    "operator_rights_attested_at": CREATED_AT,
    "operator_rights_statement": "licensed-copy-v1",
}


def test_the_operator_attestation_is_all_present_or_all_absent() -> None:
    complete = InboxJob.model_validate(inbox_job(digest_source="operator_local", **_ATTESTATION))
    assert complete.operator_rights_attested is True
    # All-NULL stays representable: admission precedes attestation; the gate is what refuses.
    bare = InboxJob.model_validate(inbox_job(digest_source="operator_local"))
    assert bare.operator_rights_attested is None
    # A partly-filled attestation is refused (the table CHECK mirrors this).
    partial = dict(_ATTESTATION)
    del partial["operator_rights_attested_by"]
    with pytest.raises(ValidationError):
        InboxJob.model_validate(inbox_job(digest_source="operator_local", **partial))


def test_only_an_operator_local_row_may_carry_an_attestation() -> None:
    with pytest.raises(ValidationError):
        InboxJob.model_validate(inbox_job(digest_source="oa_location", **_ATTESTATION))


def test_the_attestation_statement_is_pinned_verbatim() -> None:
    with pytest.raises(ValidationError):
        InboxJob.model_validate(
            inbox_job(
                digest_source="operator_local",
                **{**_ATTESTATION, "operator_rights_statement": "licensed-copy-v2"},
            )
        )


@pytest.mark.parametrize(
    "mutate",
    [
        lambda d: d["oa_location"].update(evidence="deprecated"),
        lambda d: d["oa_location"].update(updated="deprecated"),
        lambda d: d["oa_location"].update(
            url_without_query_or_fragment="https://arxiv.org/pdf/x?q=1"
        ),
        lambda d: d["oa_location"].update(
            url_without_query_or_fragment="https://arxiv.org/pdf/x#frag"
        ),
        lambda d: d["oa_location"].update(scheme="ftp"),
        lambda d: d["oa_location"].update(url_without_query_or_fragment="https://example.org/x"),
        lambda d: d.update(request_header="x"),
        lambda d: d.update(provider_snippet="text"),
        lambda d: d.update(file_path="quarantine/path.bin"),
    ],
)
def test_inbox_job_refuses_everything_outside_the_whitelist(
    mutate: Callable[[dict[str, Any]], None],
) -> None:
    data = inbox_job()
    mutate(data)
    with pytest.raises(ValidationError):
        InboxJob.model_validate(data)


def test_an_explicit_null_licence_is_a_captured_fact_not_a_missing_record() -> None:
    record = InboxJob.model_validate(inbox_job(license=None))
    assert record.license is None
    data = inbox_job()
    del data["license"]
    with pytest.raises(ValidationError):
        InboxJob.model_validate(data)


# ---- martes.result/2: the per-DOI disposition record -----------------------------------------


def test_pending_dois_admits_each_of_the_five_terminal_states() -> None:
    dois = [f"10.1234/state-{n}" for n in range(5)]
    states = [
        "inbox_job_created",
        "nomination_rejected",
        "abstract_only",
        "gap(search_provider_unavailable)",
        "gap(acquire_refused_by_policy)",
    ]
    parsed = MasterResultV2.model_validate(
        triage_v2(
            {
                "status": "complete",
                "pending_dois": [
                    {"doi": doi, "state": state} for doi, state in zip(dois, states, strict=True)
                ],
                "gaps": [],
                "spend_used": spend(),
            }
        )
    )
    assert [entry.state for entry in parsed.coverage.pending_dois] == states


def test_gaps_carry_kinds_with_counts_and_never_a_doi() -> None:
    parsed = MasterResultV2.model_validate(
        triage_v2(
            {
                "status": "complete",
                "pending_dois": [
                    {"doi": "10.1234/gap-a", "state": "gap(search_provider_unavailable)"},
                    {"doi": "10.5678/gap-b", "state": "gap(search_provider_unavailable)"},
                ],
                "gaps": [{"kind": "search_provider_unavailable", "count": 2}],
                "spend_used": spend(),
            }
        )
    )
    assert parsed.coverage.gaps[0].count == 2
    with pytest.raises(ValidationError):  # a gap entry has no doi member at all
        MasterResultV2.model_validate(
            triage_v2(
                {
                    "status": "complete",
                    "pending_dois": [],
                    "gaps": [{"kind": "search_provider_unavailable", "count": 1, "doi": DOI}],
                    "spend_used": spend(),
                }
            )
        )


def test_a_gap_count_must_match_its_dispositions() -> None:
    with pytest.raises(ValidationError):  # coverage_gap_count
        MasterResultV2.model_validate(
            triage_v2(
                {
                    "status": "incomplete",
                    "pending_dois": [
                        {"doi": "10.1234/gap-a", "state": "gap(search_provider_unavailable)"}
                    ],
                    "gaps": [{"kind": "search_provider_unavailable", "count": 2}],
                    "spend_used": spend(),
                }
            )
        )


def test_a_doi_is_disposed_exactly_once_in_coverage() -> None:
    with pytest.raises(ValidationError):  # coverage_doi_repeated
        MasterResultV2.model_validate(
            triage_v2(
                {
                    "status": "complete",
                    "pending_dois": [
                        {"doi": DOI, "state": "inbox_job_created"},
                        {"doi": DOI, "state": "abstract_only"},
                    ],
                    "gaps": [],
                    "spend_used": spend(),
                }
            )
        )


def test_a_triage_result_carries_candidates_and_an_ingest_result_acquisition_rows() -> None:
    parsed = MasterResultV2.model_validate(result_v2())
    assert parsed.mode == "ingest" and parsed.acquisition_rows is not None
    with pytest.raises(ValidationError):  # ingest with candidates, no rows
        MasterResultV2.model_validate(result_v2(acquisition_rows=None, candidates=[]))
    with pytest.raises(ValidationError):  # ingest with neither
        MasterResultV2.model_validate(result_v2(candidates=None, acquisition_rows=None))
    with pytest.raises(ValidationError):  # triage with acquisition rows
        MasterResultV2.model_validate(result_v2(mode="triage"))
    bare = MasterResultV2.model_validate(
        result_v2(mode="triage", acquisition_rows=None, candidates=[])
    )
    assert bare.candidates == []


def test_an_acquisition_row_reports_d1_verification_resolution_cas_and_inbox() -> None:
    row = result_v2()["acquisition_rows"][0]
    for missing in ("sha256", "byte_length", "evidence_id", "inbox_job_id", "resolver"):
        with pytest.raises(ValidationError):  # acquisition_created_shape
            MasterResultV2.model_validate(result_v2(acquisition_rows=[{**row, missing: None}]))
    rejected = MasterResultV2.model_validate(
        result_v2(
            acquisition_rows=[{"doi": DOI, "state": "nomination_rejected"}],
            coverage={
                "status": "complete",
                "pending_dois": [{"doi": DOI, "state": "nomination_rejected"}],
                "gaps": [],
                "spend_used": spend(),
            },
        )
    )
    assert rejected.acquisition_rows is not None
    assert rejected.acquisition_rows[0].doi_verified_by == []
    abstract = MasterResultV2.model_validate(
        result_v2(
            acquisition_rows=[
                {
                    **row,
                    "state": "abstract_only",
                    "license": None,
                    "oa_status": "closed",
                    "sha256": None,
                    "byte_length": None,
                    "evidence_id": None,
                    "inbox_job_id": None,
                    "resolver": None,
                }
            ]
        )
    )
    assert abstract.acquisition_rows is not None
    assert abstract.acquisition_rows[0].state == "abstract_only"
    assert abstract.acquisition_rows[0].sha256 is None
