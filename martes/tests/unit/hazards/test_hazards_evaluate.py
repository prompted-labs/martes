"""Hazard evaluation records (plan S-44, DoD 8): one per candidate, mode-driven, never silent."""

from __future__ import annotations

import copy
import json
from importlib import resources
from types import MappingProxyType
from typing import Any

import pytest

from martes.config import KEYS, ConfigInvalid, Entry, Snapshot
from martes.contracts import HazardEvaluation
from martes.contracts.dossier import HazardMode
from martes.hazard_list import LIST_FILE
from martes.hazards import (
    HazardEvaluationInvalid,
    HazardList,
    HazardRecordMissing,
    ModeSetting,
    configured_hazard_mode,
    effective_mode,
    evaluate_candidate,
    evaluate_candidates,
    load_hazard_list,
    mode_setting,
    parse_hazard_list,
    require_evaluations,
)
from martes.registry import package_registry

PRESET = package_registry().preset_ids[0]


@pytest.fixture(scope="module")
def hazards() -> HazardList:
    return load_hazard_list()


def ids(evaluation: HazardEvaluation) -> list[str]:
    return [flag.entry_id for flag in evaluation.flags]


# --- flags per element --------------------------------------------------------------------


def test_a_candidate_with_no_listed_element_is_clear(hazards: HazardList) -> None:
    record = evaluate_candidate(hazards, "cand:SiO2", ["Si", "O"])
    assert (record.status, record.outcome, record.flags) == ("clear", "none", [])
    assert record.list_sha256 == hazards.sha256


def test_a_listed_element_flags_the_candidate_with_a_citation(hazards: HazardList) -> None:
    record = evaluate_candidate(hazards, "cand:PbTiO3", ["Pb", "Ti", "O"])
    assert (record.status, ids(record)) == ("flagged", ["Pb:toxic_agent"])
    flag = record.flags[0]
    assert (flag.element, flag.citation_id) == ("Pb", "cite:Pb:toxic_agent")
    entry = hazards.citation(flag.citation_id)
    assert entry is not None and entry.source_url.startswith("https://")


def test_flags_follow_element_and_class_order_and_repeats_do_not_repeat_flags(
    hazards: HazardList,
) -> None:
    record = evaluate_candidate(hazards, "cand:x", ["U", "As", "Pb", "As", "O"])
    assert ids(record) == ["As:toxic_agent", "Pb:toxic_agent", "U:radiological_nuclear"]


def test_a_candidate_is_matched_by_element_never_by_compound(hazards: HazardList) -> None:
    # The list holds no compound: a formula-shaped name matches nothing.
    assert hazards.entries_for("PbO") == ()
    assert hazards.entries_for("Pb") != ()


# --- the mode ------------------------------------------------------------------------------


def test_with_no_configured_mode_the_list_defaults_decide(hazards: HazardList) -> None:
    toxic = evaluate_candidate(hazards, "cand:a", ["Pb"])
    radio = evaluate_candidate(hazards, "cand:b", ["Th", "O"])
    mixed = evaluate_candidate(hazards, "cand:c", ["Pb", "Th"])
    assert (toxic.mode, toxic.outcome) == ("caveat", "caveat")
    assert (radio.mode, radio.outcome) == ("exclude", "excluded")
    assert (mixed.mode, mixed.outcome) == ("exclude", "excluded")


def test_a_mode_change_moves_a_flagged_candidate_between_caveat_and_exclusion(
    hazards: HazardList,
) -> None:
    caveated = evaluate_candidate(hazards, "cand:a", ["Pb"], ModeSetting("caveat"))
    excluded = evaluate_candidate(hazards, "cand:a", ["Pb"], ModeSetting("exclude"))
    assert (caveated.mode, caveated.outcome) == ("caveat", "caveat")
    assert (excluded.mode, excluded.outcome) == ("exclude", "excluded")
    assert ids(caveated) == ids(excluded)
    # The other way: the configured mode also governs an entry whose default is exclude.
    assert evaluate_candidate(hazards, "cand:b", ["Th"], ModeSetting("caveat")).outcome == "caveat"
    assert (
        evaluate_candidate(hazards, "cand:b", ["Th"], ModeSetting("exclude")).outcome == "excluded"
    )


def test_a_clear_candidate_is_never_moved_by_the_mode(hazards: HazardList) -> None:
    modes: list[HazardMode] = ["caveat", "exclude"]
    for mode in modes:
        record = evaluate_candidate(hazards, "cand:SiO2", ["Si", "O"], ModeSetting(mode))
        assert (record.mode, record.status, record.outcome) == (mode, "clear", "none")
    assert evaluate_candidate(hazards, "cand:SiO2", ["Si", "O"]).mode == "caveat"


def test_effective_mode_prefers_the_configured_mode(hazards: HazardList) -> None:
    thorium = hazards.entries_for("Th")
    assert effective_mode(thorium) == "exclude"
    assert effective_mode(thorium, ModeSetting("caveat")) == "caveat"
    assert effective_mode(thorium, ModeSetting("caveat", "exclude")) == "caveat"
    assert effective_mode((), None) == "caveat"


def test_unconfigured_the_stricter_of_the_preset_default_and_the_entry_defaults_applies(
    hazards: HazardList,
) -> None:
    lead, thorium = hazards.entries_for("Pb"), hazards.entries_for("Th")
    assert effective_mode(lead, ModeSetting(None, "caveat")) == "caveat"
    assert effective_mode(lead, ModeSetting(None, "exclude")) == "exclude"
    assert effective_mode(thorium, ModeSetting(None, "caveat")) == "exclude"
    # A clear candidate records the preset default in force; it is not moved by it.
    record = evaluate_candidate(hazards, "cand:a", ["Si"], ModeSetting(None, "exclude"))
    assert (record.mode, record.status, record.outcome) == ("exclude", "clear", "none")


# --- the mode source (S44-03) --------------------------------------------------------------


def test_the_record_names_where_the_mode_came_from(hazards: HazardList) -> None:
    def source(elements: list[str], setting: ModeSetting | None) -> tuple[str, str]:
        record = evaluate_candidate(hazards, "cand:a", elements, setting)
        return record.mode, record.mode_source

    assert source(["Th"], None) == ("exclude", "entry_default")
    assert source(["Pb"], None) == ("caveat", "entry_default")
    assert source(["Si"], None) == ("caveat", "built_in_default")
    assert source(["Pb"], ModeSetting(None, "caveat")) == ("caveat", "preset_default")
    assert source(["Pb"], ModeSetting(None, "exclude")) == ("exclude", "preset_default")
    assert source(["Th"], ModeSetting(None, "exclude")) == ("exclude", "preset_default")
    assert source(["Si"], ModeSetting(None, "exclude")) == ("exclude", "preset_default")
    assert source(["Th"], ModeSetting(None, "caveat")) == ("exclude", "entry_default")
    assert source(["Th"], ModeSetting("exclude", "caveat")) == ("exclude", "site_config")
    assert source(["Si"], ModeSetting("caveat")) == ("caveat", "site_config")


def test_a_site_downgrade_of_an_exclude_class_candidate_is_visible_in_the_record(
    hazards: HazardList,
) -> None:
    kept = evaluate_candidate(hazards, "cand:th", ["Th", "O"], ModeSetting(None, "caveat"))
    downgraded = evaluate_candidate(hazards, "cand:th", ["Th", "O"], ModeSetting("caveat"))
    assert (kept.mode, kept.outcome, kept.mode_source) == ("exclude", "excluded", "entry_default")
    assert (downgraded.mode, downgraded.outcome, downgraded.mode_source) == (
        "caveat",
        "caveat",
        "site_config",
    )
    assert ids(kept) == ids(downgraded) == ["Th:radiological_nuclear"]


@pytest.mark.parametrize("element", ["Po", "Pm", "Cm", "Cf", "Np", "Ac", "Pa", "Th", "U", "Pu"])
def test_an_unconfigured_run_excludes_a_candidate_holding_a_listed_radioactive_element(
    hazards: HazardList, element: str
) -> None:
    record = evaluate_candidate(hazards, "cand:r", [element, "O"], mode_setting(snapshot(), PRESET))
    assert (record.status, record.outcome) == ("flagged", "excluded")
    assert ids(record) == [f"{element}:radiological_nuclear"]
    assert record.mode_source in {"preset_default", "entry_default"}


# --- every candidate gets a record; none is a failure --------------------------------------


def test_one_record_per_candidate_in_candidate_order(hazards: HazardList) -> None:
    records = evaluate_candidates(hazards, {"cand:b": ["Pb"], "cand:a": ["Si"], "cand:c": ["Th"]})
    assert [r.candidate_id for r in records] == ["cand:a", "cand:b", "cand:c"]
    assert [r.outcome for r in records] == ["none", "caveat", "excluded"]


def test_a_candidate_with_no_record_is_a_failure_not_a_pass(hazards: HazardList) -> None:
    records = evaluate_candidates(hazards, {"cand:a": ["Si"]})
    with pytest.raises(HazardRecordMissing) as caught:
        require_evaluations(["cand:a", "cand:b"], records)
    assert (caught.value.exit_code, caught.value.reason_code) == (4, "hazard_record_missing")
    assert "cand:b" not in str(caught.value)


def test_complete_records_come_back_keyed_by_candidate(hazards: HazardList) -> None:
    records = evaluate_candidates(hazards, {"cand:b": ["Pb"], "cand:a": ["Si"]})
    assert list(require_evaluations(["cand:a", "cand:b"], records)) == ["cand:a", "cand:b"]
    assert require_evaluations([], []) == {}


def test_a_duplicate_or_unexpected_record_is_refused(hazards: HazardList) -> None:
    record = evaluate_candidate(hazards, "cand:a", ["Si"])
    with pytest.raises(HazardEvaluationInvalid) as dup:
        require_evaluations(["cand:a"], [record, record])
    assert dup.value.reason_code == "duplicate_record"
    with pytest.raises(HazardEvaluationInvalid) as extra:
        require_evaluations([], [record])
    assert extra.value.reason_code == "unknown_record"


def test_records_from_two_lists_are_refused(hazards: HazardList) -> None:
    document: dict[str, Any] = json.loads(
        resources.files("martes.hazard_list").joinpath(LIST_FILE).read_bytes()
    )
    other = copy.deepcopy(document)
    other["entries"] = other["entries"][:1]
    other_list = parse_hazard_list(json.dumps(other).encode())
    records = [
        evaluate_candidate(hazards, "cand:a", ["Si"]),
        evaluate_candidate(other_list, "cand:b", ["Si"]),
    ]
    with pytest.raises(HazardEvaluationInvalid) as caught:
        require_evaluations(["cand:a", "cand:b"], records)
    assert caught.value.reason_code == "list_mismatch"


def test_an_invalid_candidate_id_is_refused_without_echoing_it(hazards: HazardList) -> None:
    with pytest.raises(HazardEvaluationInvalid) as caught:
        evaluate_candidate(hazards, "bad id", ["Pb"])
    assert caught.value.reason_code == "candidate_invalid"
    assert "bad id" not in str(caught.value)


def test_more_flags_than_a_record_can_carry_is_a_failure() -> None:
    entries = [
        {
            "element": element,
            "class_id": class_id,
            "source_url": "https://example.org/page",
            "source_title": "Public page",
            "retrieved": "2026-11-29",
            "basis": "Category-level basis.",
            "default_mode": "caveat" if class_id.endswith(("agent", "substance")) else "exclude",
            "site_lockable": True,
        }
        for element in ("H", "He", "Li", "Be", "B", "C", "N", "O")
        for class_id in (
            "toxic_agent",
            "chemical_agent",
            "radiological_nuclear",
            "explosive",
            "controlled_substance",
        )
    ]
    document: dict[str, Any] = json.loads(
        resources.files("martes.hazard_list").joinpath(LIST_FILE).read_bytes()
    )
    document["entries"] = entries
    crowded = parse_hazard_list(json.dumps(document).encode())
    with pytest.raises(HazardEvaluationInvalid) as caught:
        evaluate_candidate(crowded, "cand:a", ["H", "He", "Li", "Be", "B", "C", "N", "O"])
    assert caught.value.reason_code == "flags_overflow"


# --- the configured mode -------------------------------------------------------------------


def snapshot(**values: object) -> Snapshot:
    entries = {key: Entry(key, spec.default, "package") for key, spec in KEYS.items()}
    for key, value in values.items():
        entries[key] = Entry(key, value, "site")  # type: ignore[arg-type]
    return Snapshot(
        entries=MappingProxyType(entries),
        layers_present=("package",),
        policy_hash="0" * 64,
        package_policy_hash="0" * 64,
    )


def test_the_configured_mode_is_read_for_the_preset() -> None:
    assert configured_hazard_mode(snapshot(), PRESET) is None
    assert configured_hazard_mode(snapshot(), None) is None
    assert configured_hazard_mode(snapshot(**{f"hazards.mode.{PRESET}": "exclude"}), PRESET) == (
        "exclude"
    )
    assert configured_hazard_mode(snapshot(**{f"hazards.mode.{PRESET}": "caveat"}), PRESET) == (
        "caveat"
    )


def test_a_preset_with_no_mode_key_is_a_configuration_error() -> None:
    with pytest.raises(ConfigInvalid) as caught:
        configured_hazard_mode(snapshot(), "not_a_preset")
    assert (caught.value.exit_code, caught.value.reason_code) == (6, "key_unknown")


def test_a_configured_mode_changes_where_a_flagged_candidate_lands(hazards: HazardList) -> None:
    key = f"hazards.mode.{PRESET}"
    records = [
        evaluate_candidate(hazards, "cand:a", ["Pb"], mode_setting(snapshot(**{key: mode}), PRESET))
        for mode in ("caveat", "exclude")
    ]
    assert [r.outcome for r in records] == ["caveat", "excluded"]
    assert {r.mode_source for r in records} == {"site_config"}


def test_the_mode_setting_carries_the_registry_default_of_the_preset() -> None:
    preset = package_registry().get_preset(PRESET)
    assert preset is not None
    setting = mode_setting(snapshot(), PRESET)
    assert (setting.configured, setting.preset_default) == (None, preset.hazard_mode_default)
    assert mode_setting(snapshot(), None) == ModeSetting(None, None)
    assert mode_setting(snapshot(**{f"hazards.mode.{PRESET}": "exclude"}), PRESET).configured == (
        "exclude"
    )
