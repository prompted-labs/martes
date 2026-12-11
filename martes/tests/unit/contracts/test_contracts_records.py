"""Evidence, dossier, hazard evaluation, ``RankResult`` and ``martes.result/1`` (S-33)."""

from __future__ import annotations

import copy
from collections.abc import Callable
from typing import Any

import pytest
from pydantic import ValidationError

from martes.contracts import (
    ContractInvalid,
    ContractModel,
    Dossier,
    EvidenceRecord,
    HazardEvaluation,
    MasterResult,
    RankResult,
)

SHA_A = "a" * 64
SHA_B = "b" * 64


def evidence() -> dict[str, Any]:
    return {
        "evidence_id": "ev-mp-149-band_gap",
        "kind": "property",
        "provider": "materials_project",
        "source_record_id": "mp-149",
        "formula": "SiO2",
        "property": "band_gap",
        "value": 5.7,
        "unit": "eV",
        "database_version": "2026.09.28",
        "source_url": "https://next-gen.materialsproject.org/materials/mp-149",
        "retrieved_at": "2026-11-29T19:02:37Z",
        "content_hash": SHA_A,
    }


def hazard(candidate: str = "mp-149", **over: Any) -> dict[str, Any]:
    base = {
        "candidate_id": candidate,
        "list_sha256": SHA_B,
        "mode": "caveat",
        "mode_source": "preset_default",
        "status": "clear",
        "flags": [],
        "outcome": "none",
    }
    base.update(over)
    return base


def dossier() -> dict[str, Any]:
    return {
        "candidate_id": "mp-149",
        "formula": "SiO2",
        "elements": ["Si", "O"],
        "properties": [
            {
                "property": "band_gap",
                "value": 5.7,
                "unit": "eV",
                "status": "observed",
                "confidence": "high",
                "evidence_ids": ["ev-mp-149-band_gap"],
            },
            {
                "property": "dielectric_constant",
                "value": None,
                "unit": "1",
                "status": "missing",
                "confidence": "none",
                "evidence_ids": [],
            },
        ],
        "caveats": ["single_source"],
        "hazard": hazard(),
        "missing_fields": ["dielectric_constant"],
        "evidence_ids": ["ev-mp-149-band_gap"],
    }


def rank_result() -> dict[str, Any]:
    return {
        "evidence_snapshot_id": SHA_A,
        "registry_sha256": SHA_B,
        "rank_list_hash": SHA_A,
        "ranked": [
            {
                "rank": 1,
                "front": 1,
                "canonical_id": "mp-149",
                "completeness": "complete",
                "score": 0.9,
            },
            {
                "rank": 2,
                "front": 1,
                "canonical_id": "mp-2",
                "completeness": "partial",
                "score": 0.7,
            },
            {"rank": 3, "front": 2, "canonical_id": "mp-3", "completeness": "minimal"},
        ],
        "exclusions": [
            {"canonical_id": "mp-9", "reason_code": "hard_filter", "criterion": "band_gap"},
            {"canonical_id": "mp-10", "reason_code": "hazard"},
        ],
        "sensitivity": [
            {
                "property": "band_gap",
                "perturbation": "plus",
                "order_sha256": SHA_B,
                "top_changed": False,
            }
        ],
    }


def master() -> dict[str, Any]:
    return {
        "run_id": "run-2026-11-29-0001",
        "mode": "triage",
        "query_spec": {
            "material_class": "oxide_dielectric",
            "hard_filters": [
                {"kind": "element", "symbol": "O", "presence": "required"},
            ],
            "preferences": [
                {
                    "property": "band_gap",
                    "direction": "maximize",
                    "weight": 0.5,
                    "missing_rule": "penalize",
                }
            ],
            "fuzzy_defaults": [],
            "mode": "triage",
        },
        "effective_config_hash": SHA_A,
        "evidence_snapshot_id": SHA_A,
        "rank_list_hash": SHA_B,
        "sources": [{"provider": "materials_project", "database_version": "2026.09.28"}],
        "candidates": [
            {
                "rank": 1,
                "front": 1,
                "canonical_id": "mp-149",
                "completeness": "partial",
                "material": "SiO2",
                "properties": dossier()["properties"],
                "caveats": ["single_source"],
                "missing_fields": ["dielectric_constant"],
                "hazard": hazard(),
                "rationale_sentences": [
                    {"text": "Band gap 5.7 eV.", "evidence_ids": ["ev-mp-149-band_gap"]}
                ],
            }
        ],
        "exclusions": [{"canonical_id": "mp-9", "reason_code": "hard_filter"}],
        "sensitivity": [],
        "writeup_status": {"state": "validated"},
        "coverage": {
            "status": "database_only",
            "research": "absent",
            "pending_dois": [],
            "gaps": ["no_paper_evidence"],
            "spend_used": 0.0,
        },
        "versions": {
            "package": "0.0.0",
            "registry": SHA_A,
            "registry_version": "1.0.0",
            "ontology": "absent",
            "prompts": [{"id": "martes.prompt.write_up", "version": "0.1.0", "sha256": SHA_B}],
            "daemon_version": "0.13.0",
            "models": [
                {
                    "role": "martes",
                    "tag": "deepseek-v4.1-flash:cloud",
                    "path": "chat_completions",
                    "kind": "remote",
                    "remote_model": "deepseek-v4.1-flash",
                    "digest_or_unknown": "unknown",
                }
            ],
        },
        "timings": {"interpret": 1.2, "rank": 0.01},
    }


RECORDS: list[tuple[type[ContractModel], Callable[[], dict[str, Any]]]] = [
    (EvidenceRecord, evidence),
    (HazardEvaluation, hazard),
    (Dossier, dossier),
    (RankResult, rank_result),
    (MasterResult, master),
]


@pytest.mark.parametrize(("model", "make"), RECORDS, ids=[m.__name__ for m, _ in RECORDS])
def test_a_valid_record_round_trips(
    model: type[ContractModel], make: Callable[[], dict[str, Any]]
) -> None:
    record = model.model_validate(make())
    assert model.from_untrusted_json(record.model_dump_json()) == record


@pytest.mark.parametrize(("model", "make"), RECORDS, ids=[m.__name__ for m, _ in RECORDS])
def test_unknown_and_missing_fields_are_refused(
    model: type[ContractModel], make: Callable[[], dict[str, Any]]
) -> None:
    extra = make()
    extra["unexpected"] = 1
    with pytest.raises(ValidationError):
        model.model_validate(extra)
    for key in list(make()):
        data = make()
        data.pop(key)
        if key in model.model_fields and not model.model_fields[key].is_required():
            continue
        with pytest.raises(ValidationError):
            model.model_validate(data)


def _expect_invalid(model: type[ContractModel], data: dict[str, Any], code: str) -> None:
    with pytest.raises(ContractInvalid) as caught:
        model.from_untrusted(data)
    assert caught.value.reason_code == code


# ---- evidence -------------------------------------------------------------------------------


def test_evidence_property_needs_value_and_the_registry_unit() -> None:
    data = evidence()
    data["unit"] = "meV"
    _expect_invalid(EvidenceRecord, data, "registry_unit_mismatch")
    data = evidence()
    data["value"] = None
    _expect_invalid(EvidenceRecord, data, "evidence_property_shape")
    data = evidence()
    data["property"] = "coolness"
    _expect_invalid(EvidenceRecord, data, "registry_property_unknown")


def test_evidence_space_group_is_an_optional_number_from_1_to_230() -> None:
    assert EvidenceRecord.model_validate(evidence()).space_group is None
    for good in (1, 99, 230):
        assert (
            EvidenceRecord.model_validate({**evidence(), "space_group": good}).space_group == good
        )
    composition = {
        **evidence(),
        "kind": "composition",
        "property": None,
        "value": None,
        "unit": None,
    }
    assert EvidenceRecord.model_validate({**composition, "space_group": 221}).space_group == 221
    for bad, code in (
        (0, "greater_than_equal"),
        (231, "less_than_equal"),
        (True, "int_type"),
        (2.0, "int_type"),
        ("221", "int_type"),
    ):
        _expect_invalid(EvidenceRecord, {**evidence(), "space_group": bad}, code)
    with pytest.raises(ContractInvalid) as caught:
        EvidenceRecord.from_untrusted({**evidence(), "space_group": 99999})
    assert "99999" not in str(caught.value)  # MF-4: no value echoed


def test_evidence_composition_carries_no_value() -> None:
    data = evidence()
    data.update(kind="composition", property=None, value=None, unit=None)
    assert EvidenceRecord.model_validate(data).kind == "composition"
    data["value"] = 1.0
    _expect_invalid(EvidenceRecord, data, "evidence_composition_shape")


@pytest.mark.parametrize(
    "mutate",
    [
        lambda d: d.update(source_url="javascript:alert(1)"),
        lambda d: d.update(source_url="file:///etc/passwd"),
        lambda d: d.update(source_url="https://example.org/a b"),
        lambda d: d.update(retrieved_at="yesterday"),
        lambda d: d.update(content_hash="abc"),
        lambda d: d.update(value=float("inf")),
        lambda d: d.update(formula="not a formula"),
        lambda d: d.update(evidence_id="has space"),
    ],
)
def test_evidence_shape_violations_are_refused(mutate: Callable[[dict[str, Any]], None]) -> None:
    data = evidence()
    mutate(data)
    with pytest.raises(ValidationError):
        EvidenceRecord.model_validate(data)


# ---- hazard evaluation ----------------------------------------------------------------------


FLAG = {"element": "Pb", "entry_id": "haz-pb", "citation_id": "cite-pb-1"}


@pytest.mark.parametrize(
    ("mode", "outcome"), [("caveat", "caveat"), ("exclude", "excluded")], ids=["caveat", "exclude"]
)
def test_flagged_outcome_follows_the_mode(mode: str, outcome: str) -> None:
    ok = hazard(mode=mode, status="flagged", flags=[FLAG], outcome=outcome)
    assert HazardEvaluation.model_validate(ok).outcome == outcome
    other = "excluded" if outcome == "caveat" else "caveat"
    _expect_invalid(
        HazardEvaluation,
        hazard(mode=mode, status="flagged", flags=[FLAG], outcome=other),
        "hazard_outcome_mode",
    )
    _expect_invalid(
        HazardEvaluation,
        hazard(mode=mode, status="flagged", flags=[FLAG], outcome="none"),
        "hazard_outcome_mode",
    )


def test_flagged_exactly_when_flags_exist() -> None:
    _expect_invalid(HazardEvaluation, hazard(status="flagged"), "hazard_status_flags")
    _expect_invalid(HazardEvaluation, hazard(flags=[FLAG]), "hazard_status_flags")
    _expect_invalid(HazardEvaluation, hazard(outcome="caveat"), "hazard_outcome_mode")


@pytest.mark.parametrize(
    "source", ["site_config", "preset_default", "entry_default", "built_in_default"]
)
def test_the_mode_source_is_a_closed_set_and_required(source: str) -> None:
    flagged = {"status": "flagged", "flags": [FLAG], "outcome": "caveat"}
    record = HazardEvaluation.model_validate(hazard(mode_source=source, **flagged))
    assert record.mode_source == source
    for bad in ("scientist", "per_query", "site", "", "default"):
        with pytest.raises(ValidationError):
            HazardEvaluation.model_validate(hazard(mode_source=bad, **flagged))
    missing = hazard(**flagged)
    del missing["mode_source"]
    with pytest.raises(ValidationError):
        HazardEvaluation.model_validate(missing)


def test_an_entry_default_needs_a_match_and_the_built_in_default_is_caveat() -> None:
    _expect_invalid(HazardEvaluation, hazard(mode_source="entry_default"), "hazard_source_entry")
    flagged = {"status": "flagged", "flags": [FLAG]}
    ok = hazard(mode_source="entry_default", mode="exclude", outcome="excluded", **flagged)
    assert HazardEvaluation.model_validate(ok).outcome == "excluded"
    _expect_invalid(
        HazardEvaluation,
        hazard(mode_source="built_in_default", mode="exclude"),
        "hazard_source_built_in",
    )


def test_a_flag_names_an_element_and_a_public_citation() -> None:
    bad = dict(FLAG, element="Xx")
    with pytest.raises(ValidationError):
        HazardEvaluation.model_validate(hazard(status="flagged", flags=[bad], outcome="caveat"))
    no_cite = {k: v for k, v in FLAG.items() if k != "citation_id"}
    with pytest.raises(ValidationError):
        HazardEvaluation.model_validate(hazard(status="flagged", flags=[no_cite], outcome="caveat"))


# ---- dossier --------------------------------------------------------------------------------


def test_a_dossier_always_carries_a_hazard_record_and_missing_fields() -> None:
    for key in ("hazard", "missing_fields"):
        data = dossier()
        data.pop(key)
        with pytest.raises(ValidationError):
            Dossier.model_validate(data)


def test_missing_fields_must_list_exactly_the_missing_properties() -> None:
    data = dossier()
    data["missing_fields"] = []
    _expect_invalid(Dossier, data, "dossier_missing_fields")
    data = dossier()
    data["missing_fields"] = ["dielectric_constant", "dielectric_constant"]
    _expect_invalid(Dossier, data, "dossier_missing_fields")
    data = dossier()
    data["missing_fields"] = ["dielectric_constant", "band_gap"]
    _expect_invalid(Dossier, data, "dossier_missing_fields")


def test_a_missing_value_never_carries_a_number_or_evidence() -> None:
    for patch in ({"value": 0.0}, {"evidence_ids": ["ev-x"]}, {"confidence": "low"}):
        data = dossier()
        data["properties"][1].update(patch)
        _expect_invalid(Dossier, data, "property_missing_shape")


def test_an_observed_value_needs_evidence_and_confidence() -> None:
    patches: list[dict[str, Any]] = [{"value": None}, {"evidence_ids": []}, {"confidence": "none"}]
    for patch in patches:
        data = dossier()
        data["properties"][0].update(patch)
        _expect_invalid(Dossier, data, "property_observed_shape")


def test_a_conflict_cites_two_sources() -> None:
    data = dossier()
    data["properties"][0].update(status="conflicting", confidence="low")
    _expect_invalid(Dossier, data, "property_conflicting_shape")
    data["properties"][0]["evidence_ids"] = ["ev-mp-149-band_gap", "ev-alexandria-1"]
    data["evidence_ids"] = ["ev-mp-149-band_gap", "ev-alexandria-1"]
    assert Dossier.model_validate(data).properties[0].status == "conflicting"


def test_dossier_cross_checks() -> None:
    data = dossier()
    data["hazard"] = hazard(candidate="mp-other")
    _expect_invalid(Dossier, data, "dossier_hazard_candidate")
    data = dossier()
    data["hazard"] = hazard(status="flagged", flags=[FLAG], outcome="caveat")
    _expect_invalid(Dossier, data, "dossier_hazard_element")
    data = dossier()
    data["properties"].append(copy.deepcopy(data["properties"][0]))
    _expect_invalid(Dossier, data, "dossier_property_duplicate")
    data = dossier()
    data["evidence_ids"] = []
    _expect_invalid(Dossier, data, "dossier_evidence_ids")
    data = dossier()
    data["properties"][0]["unit"] = "g/cm^3"
    _expect_invalid(Dossier, data, "registry_unit_mismatch")


# ---- rank result ----------------------------------------------------------------------------


def test_ranks_run_one_to_n_in_order_and_fronts_do_not_decrease() -> None:
    data = rank_result()
    data["ranked"][1]["rank"] = 3
    _expect_invalid(RankResult, data, "rank_not_contiguous")
    data = rank_result()
    data["ranked"][0]["rank"] = 2
    _expect_invalid(RankResult, data, "rank_not_contiguous")
    data = rank_result()
    data["ranked"][2]["front"] = 0
    with pytest.raises(ValidationError):
        RankResult.model_validate(data)
    data = rank_result()
    data["ranked"][0]["front"] = 3
    _expect_invalid(RankResult, data, "rank_front_order")


def test_a_candidate_is_ranked_or_excluded_never_both_and_never_twice() -> None:
    data = rank_result()
    data["exclusions"][0]["canonical_id"] = "mp-149"
    _expect_invalid(RankResult, data, "rank_candidate_duplicate")
    data = rank_result()
    data["ranked"][1]["canonical_id"] = "mp-149"
    _expect_invalid(RankResult, data, "rank_candidate_duplicate")


def test_a_missing_value_cannot_be_a_score() -> None:
    data = rank_result()
    data["ranked"][0]["score"] = float("nan")
    with pytest.raises(ValidationError):
        RankResult.model_validate(data)
    assert RankResult.model_validate(rank_result()).ranked[2].score is None


@pytest.mark.parametrize(
    "mutate",
    [
        lambda d: d["exclusions"][0].update(reason_code="because"),
        lambda d: d["exclusions"][0].update(criterion="coolness"),
        lambda d: d["ranked"][0].update(completeness="unknown"),
        lambda d: d["sensitivity"][0].update(perturbation="sideways"),
        lambda d: d.update(registry_sha256="short"),
    ],
)
def test_rank_result_closed_sets_are_enforced(mutate: Callable[[dict[str, Any]], None]) -> None:
    data = rank_result()
    mutate(data)
    with pytest.raises(ValidationError):
        RankResult.model_validate(data)


# ---- master result --------------------------------------------------------------------------


def test_master_result_is_database_only_at_m1() -> None:
    for patch in (
        {"status": "partial"},
        {"research": "present"},
        {"pending_dois": ["10.1000/x"]},
        {"spend_used": -1.0},
    ):
        data = master()
        data["coverage"].update(patch)
        with pytest.raises(ValidationError):
            MasterResult.model_validate(data)
    data = master()
    data["mode"] = "ask"
    with pytest.raises(ValidationError):
        MasterResult.model_validate(data)
    data = master()
    data["versions"]["ontology"] = "v1"
    with pytest.raises(ValidationError):
        MasterResult.model_validate(data)


def test_writeup_status_reason_goes_with_withheld_only() -> None:
    data = master()
    data["writeup_status"] = {"state": "validated", "reason": "numbers_mismatch"}
    _expect_invalid(MasterResult, data, "writeup_reason")
    data["writeup_status"] = {"state": "withheld"}
    _expect_invalid(MasterResult, data, "writeup_reason")


def test_a_withheld_writeup_carries_no_sentences() -> None:
    data = master()
    data["writeup_status"] = {"state": "withheld", "reason": "numbers_mismatch"}
    _expect_invalid(MasterResult, data, "result_withheld_sentences")
    data["candidates"][0]["rationale_sentences"] = []
    assert MasterResult.model_validate(data).writeup_status.state == "withheld"


def test_master_result_cross_checks() -> None:
    data = master()
    data["candidates"][0]["rank"] = 2
    _expect_invalid(MasterResult, data, "rank_not_contiguous")
    data = master()
    data["exclusions"][0]["canonical_id"] = "mp-149"
    _expect_invalid(MasterResult, data, "result_candidate_duplicate")
    data = master()
    data["candidates"][0]["hazard"] = hazard(candidate="mp-other")
    _expect_invalid(MasterResult, data, "result_hazard_candidate")


def test_master_result_embeds_a_registry_bound_query_spec() -> None:
    data = master()
    data["query_spec"]["material_class"] = "coolness"
    with pytest.raises(ValidationError):
        MasterResult.model_validate(data)
    data = master()
    data["query_spec"]["notes"] = "free text"
    with pytest.raises(ValidationError):
        MasterResult.model_validate(data)


def test_a_rationale_sentence_still_cites_evidence() -> None:
    data = master()
    data["candidates"][0]["rationale_sentences"][0]["evidence_ids"] = []
    with pytest.raises(ValidationError):
        MasterResult.model_validate(data)


def test_a_model_digest_is_a_hash_or_unknown() -> None:
    data = master()
    for ok in ("unknown", "sha256:" + SHA_A, SHA_A):
        data["versions"]["models"][0]["digest_or_unknown"] = ok
        MasterResult.model_validate(data)
    for bad in ("", "sha256:short", "UNKNOWN", "sha256:unknown"):
        data["versions"]["models"][0]["digest_or_unknown"] = bad
        with pytest.raises(ValidationError):
            MasterResult.model_validate(data)
