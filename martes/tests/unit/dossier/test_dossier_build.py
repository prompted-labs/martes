"""C-15 database dossiers (plan S-44; Q-D2): built from a frozen snapshot, hazard-evaluated."""

from __future__ import annotations

import hashlib
from collections.abc import Iterator
from pathlib import Path
from typing import Literal

import pytest

from martes.contracts import Dossier, EvidenceRecord, QuerySpec
from martes.dossier import (
    AGREEMENT_RELATIVE_TOLERANCE,
    CANDIDATE_PREFIX,
    DossierBuild,
    DossierError,
    SpaceGroups,
    build_dossiers,
    candidate_id_for,
    requested_properties,
    source_candidate_id,
)
from martes.evidence import EvidenceSnapshot, freeze_snapshot, load_snapshot
from martes.hazards import HazardList, ModeSetting, load_hazard_list
from martes.registry import package_registry
from martes.state import (
    Database,
    RunStart,
    StoredEvidence,
    ensure_evidence_schema,
    insert_evidence,
    prepare_data_directory,
    start_run,
)

TS = "2026-11-29T10:00:00.000Z"


def make(
    n: int,
    formula: str,
    prop: str | None,
    value: float | None,
    provider: str = "materials_project",
    run_id: str = "run1",
    record: str | None = None,
) -> StoredEvidence:
    kind: Literal["property", "composition"] = "composition" if prop is None else "property"
    registered = None if prop is None else package_registry().get_property(prop)
    unit = None if registered is None else registered.unit
    evidence = EvidenceRecord(
        evidence_id=f"db:{provider}:{n:016x}",
        kind=kind,
        provider=provider,
        source_record_id=record if record is not None else f"rec-{n}",
        formula=formula,
        property=prop,
        value=value,
        unit=unit,
        database_version="2026.09.28",
        source_url=f"https://example.org/records/{n}",
        retrieved_at="2026-11-29T10:00:00Z",
        content_hash=hashlib.sha256(f"{n}:{value}".encode()).hexdigest(),
    )
    return StoredEvidence(
        record=evidence, fetch_run_id=run_id, anchor="field", body_sha256="c" * 64
    )


def snapshot_of(*rows: StoredEvidence) -> EvidenceSnapshot:
    ordered = tuple(sorted(rows, key=lambda r: r.record.evidence_id))
    return EvidenceSnapshot(snapshot_id="a" * 64, registry_version="1.0.0", records=ordered)


@pytest.fixture(scope="module")
def hazards() -> HazardList:
    return load_hazard_list()


def same_space_group(rows: list[StoredEvidence]) -> dict[tuple[str, str], int]:
    return {(r.record.provider, r.record.source_record_id): 1 for r in rows}


def build(
    rows: list[StoredEvidence],
    hazards: HazardList,
    properties: tuple[str, ...] = ("band_gap",),
    mode: ModeSetting | None = None,
    space_groups: SpaceGroups | None = None,
) -> DossierBuild:
    # By default every record shares one space group, so records merge on their formula.
    groups = space_groups if space_groups is not None else same_space_group(rows)
    return build_dossiers(
        snapshot_of(*rows), properties=properties, hazards=hazards, mode=mode, space_groups=groups
    )


def only(built: DossierBuild) -> Dossier:
    assert len(built.dossiers) == 1 and built.skipped == ()
    return built.dossiers[0]


# --- one dossier per candidate -------------------------------------------------------------


def test_a_candidate_is_one_formula_and_space_group_across_records_and_providers(
    hazards: HazardList,
) -> None:
    rows = [
        make(1, "O2Si", None, None, record="mp-1"),
        make(2, "O2Si", "band_gap", 5.7, record="mp-1"),
        make(3, "O2Si", "band_gap", 5.65, provider="optimade_x", record="x-9"),
        make(4, "BaO3Ti", "band_gap", 3.2),
    ]
    built = build(rows, hazards)
    assert [d.candidate_id for d in built.dossiers] == ["cand:BaO3Ti:sg1", "cand:O2Si:sg1"]
    silica = built.dossiers[1]
    assert (silica.formula, silica.elements) == ("O2Si", ["O", "Si"])
    assert candidate_id_for("O2Si", 14) == f"{CANDIDATE_PREFIX}O2Si:sg14"


def test_the_dossier_lists_the_ids_it_cites_and_the_composition_ids(hazards: HazardList) -> None:
    rows = [make(1, "O2Si", None, None), make(2, "O2Si", "band_gap", 5.7)]
    dossier = only(build(rows, hazards))
    assert dossier.evidence_ids == sorted(r.record.evidence_id for r in rows)
    assert dossier.properties[0].evidence_ids == [rows[1].record.evidence_id]


def test_the_dossier_depends_on_evidence_only_so_it_is_deterministic(hazards: HazardList) -> None:
    rows = [make(2, "O2Si", "band_gap", 5.7), make(1, "BaO3Ti", "band_gap", 3.2)]
    assert build(rows, hazards) == build(list(reversed(rows)), hazards)


def test_an_empty_snapshot_gives_no_dossiers(hazards: HazardList) -> None:
    assert build([], hazards) == DossierBuild(dossiers=(), skipped=())


# --- status, confidence, missing_fields -----------------------------------------------------


def test_a_property_no_record_carries_is_missing_with_no_value_and_no_evidence(
    hazards: HazardList,
) -> None:
    dossier = only(build([make(1, "O2Si", None, None)], hazards, ("band_gap", "density")))
    by_id = {p.property: p for p in dossier.properties}
    assert set(by_id) == {"band_gap", "density"}
    for prop in by_id.values():
        assert (prop.status, prop.confidence, prop.value, prop.evidence_ids) == (
            "missing",
            "none",
            None,
            [],
        )
    assert dossier.missing_fields == ["band_gap", "density"]
    assert "properties_missing" in dossier.caveats


def test_missing_fields_is_always_present_even_when_empty(hazards: HazardList) -> None:
    dossier = only(build([make(1, "O2Si", "band_gap", 5.7)], hazards))
    assert dossier.missing_fields == []
    assert "missing_fields" in dossier.model_dump()
    assert "properties_missing" not in dossier.caveats


def test_one_record_is_observed_with_medium_confidence(hazards: HazardList) -> None:
    prop = only(build([make(1, "O2Si", "band_gap", 5.7)], hazards)).properties[0]
    assert (prop.status, prop.confidence, prop.value, prop.unit) == (
        "observed",
        "medium",
        5.7,
        "eV",
    )


def test_two_providers_that_agree_give_high_confidence_and_an_observed_value(
    hazards: HazardList,
) -> None:
    rows = [
        make(1, "O2Si", "band_gap", 5.70),
        make(2, "O2Si", "band_gap", 5.75, provider="optimade_x"),
    ]
    prop = only(build(rows, hazards)).properties[0]
    assert (prop.status, prop.confidence) == ("observed", "high")
    assert prop.value == 5.70  # the lower median: an observed value, never a computed one
    assert len(prop.evidence_ids) == 2


def test_records_of_one_provider_that_agree_stay_medium(hazards: HazardList) -> None:
    rows = [make(1, "O2Si", "band_gap", 5.70), make(2, "O2Si", "band_gap", 5.71)]
    prop = only(build(rows, hazards)).properties[0]
    assert (prop.status, prop.confidence) == ("observed", "medium")


def test_values_that_disagree_are_conflicting_with_no_value(hazards: HazardList) -> None:
    rows = [
        make(1, "O2Si", "band_gap", 5.0),
        make(2, "O2Si", "band_gap", 5.0 * (1 + 2 * AGREEMENT_RELATIVE_TOLERANCE)),
    ]
    dossier = only(build(rows, hazards))
    prop = dossier.properties[0]
    assert (prop.status, prop.confidence, prop.value) == ("conflicting", "low", None)
    assert len(prop.evidence_ids) == 2
    assert "property_conflict" in dossier.caveats
    assert dossier.missing_fields == []


def test_agreement_is_judged_at_the_tolerance_edge_and_near_zero(hazards: HazardList) -> None:
    edge = [make(1, "O2Si", "band_gap", 10.0), make(2, "O2Si", "band_gap", 10.4)]
    assert only(build(edge, hazards)).properties[0].status == "observed"
    zero = [make(1, "O2Si", "band_gap", 0.0), make(2, "O2Si", "band_gap", 0.0)]
    assert only(build(zero, hazards)).properties[0].status == "observed"
    apart = [make(1, "O2Si", "band_gap", 0.0), make(2, "O2Si", "band_gap", 0.1)]
    assert only(build(apart, hazards)).properties[0].status == "conflicting"


def test_only_the_requested_properties_appear(hazards: HazardList) -> None:
    rows = [make(1, "O2Si", "band_gap", 5.7), make(2, "O2Si", "density", 2.2)]
    assert [p.property for p in only(build(rows, hazards)).properties] == ["band_gap"]
    both = only(build(rows, hazards, ("density", "band_gap", "band_gap")))
    assert [p.property for p in both.properties] == ["band_gap", "density"]


def test_cited_ids_are_capped_by_the_contract_but_agreement_sees_every_record(
    hazards: HazardList,
) -> None:
    rows = [make(n, "O2Si", "band_gap", 5.7) for n in range(1, 21)]
    prop = only(build(rows, hazards)).properties[0]
    assert (prop.status, len(prop.evidence_ids)) == ("observed", 16)
    outlier = [*rows, make(99, "O2Si", "band_gap", 1.0)]
    assert only(build(outlier, hazards)).properties[0].status == "conflicting"


# --- the hazard evaluation record -----------------------------------------------------------


def test_every_candidate_carries_a_hazard_evaluation_record(hazards: HazardList) -> None:
    rows = [
        make(1, "O2Si", "band_gap", 5.7),
        make(2, "O3PbTi", "band_gap", 3.0),
        make(3, "O2Th", "band_gap", 6.0),
    ]
    built = build(rows, hazards)
    records = {d.candidate_id: d.hazard for d in built.dossiers}
    assert set(records) == {d.candidate_id for d in built.dossiers} and len(records) == 3
    assert records["cand:O2Si:sg1"].outcome == "none"
    assert records["cand:O3PbTi:sg1"].outcome == "caveat"
    assert records["cand:O2Th:sg1"].outcome == "excluded"
    assert all(r.list_sha256 == hazards.sha256 for r in records.values())
    flagged = next(d for d in built.dossiers if d.candidate_id == "cand:O3PbTi:sg1")
    assert [f.citation_id for f in flagged.hazard.flags] == ["cite:Pb:toxic_agent"]
    assert "hazard_caveat" in flagged.caveats


def test_a_mode_change_moves_a_flagged_candidate_between_caveat_and_exclusion(
    hazards: HazardList,
) -> None:
    rows = [make(1, "O3PbTi", "band_gap", 3.0)]
    caveat = only(build(rows, hazards, mode=ModeSetting("caveat")))
    exclude = only(build(rows, hazards, mode=ModeSetting("exclude")))
    assert (caveat.hazard.outcome, exclude.hazard.outcome) == ("caveat", "excluded")
    assert "hazard_caveat" in caveat.caveats and "hazard_excluded" not in caveat.caveats
    assert "hazard_excluded" in exclude.caveats and "hazard_caveat" not in exclude.caveats
    # The excluded candidate is still a dossier: the ranker, not the dossier, applies the exclusion.
    assert exclude.formula == "O3PbTi"
    # The mode's source travels into the dossier: a configured mode is visible as such.
    assert (caveat.hazard.mode_source, exclude.hazard.mode_source) == ("site_config",) * 2
    unset = only(build(rows, hazards))
    assert (unset.hazard.mode, unset.hazard.mode_source) == ("caveat", "entry_default")


def test_a_candidate_is_matched_on_its_elements(hazards: HazardList) -> None:
    dossier = only(build([make(1, "Hg2O", "band_gap", 2.0)], hazards))
    assert dossier.elements == ["Hg", "O"]
    assert [f.element for f in dossier.hazard.flags] == ["Hg"]


# --- candidates the contract cannot carry ---------------------------------------------------


def test_a_formula_that_is_not_canonical_is_listed_as_skipped_not_dropped_silently(
    hazards: HazardList,
) -> None:
    rows = [make(1, "Ba(TiO3)2", "band_gap", 3.0), make(2, "O2Si", "band_gap", 5.7)]
    built = build(rows, hazards)
    assert [d.candidate_id for d in built.dossiers] == ["cand:O2Si:sg1"]
    assert built.skipped == (("Ba(TiO3)2", "formula_not_canonical"),)


def test_more_than_sixteen_elements_is_skipped_with_a_reason(hazards: HazardList) -> None:
    symbols = ["H", "He", "Li", "Be", "B", "C", "N", "O", "F", "Ne", "Na", "Mg", "Al", "Si", "P"]
    formula = "".join(sorted([*symbols, "S", "Cl"]))
    built = build([make(1, formula, "band_gap", 1.0)], hazards)
    assert built.dossiers == ()
    assert built.skipped == ((candidate_id_for(formula, 1), "too_many_elements"),)


def test_a_dossier_that_would_cite_more_ids_than_the_contract_carries_is_skipped(
    hazards: HazardList,
) -> None:
    every = package_registry().property_ids
    rows = [
        make(1000 * i + n, "O2Si", prop, 1.0)
        for i, prop in enumerate(every, start=1)
        for n in range(16)
    ]
    built = build(rows, hazards, every)
    assert built.dossiers == ()
    assert built.skipped == (("cand:O2Si:sg1", "evidence_overflow"),)


# --- from the real snapshot ------------------------------------------------------------------


@pytest.fixture
def database(tmp_path: Path) -> Iterator[Database]:
    db = Database.open(prepare_data_directory(tmp_path / "data"))
    ensure_evidence_schema(db)
    try:
        yield db
    finally:
        db.close()


def test_dossiers_build_from_a_frozen_and_reloaded_snapshot(
    database: Database, hazards: HazardList
) -> None:
    start_run(
        database,
        RunStart(
            run_id="run1",
            mode="triage",
            started_at=TS,
            request_byte_length=9,
            request_keyed_hash="a" * 64,
            key_id="b" * 16,
        ),
    )
    insert_evidence(
        database,
        [
            make(1, "O2Si", None, None),
            make(2, "O2Si", "band_gap", 5.7),
            make(3, "O3PbTi", "band_gap", 3.0),
        ],
    )
    frozen = freeze_snapshot(database, run_id="run1", frozen_at=TS)
    reloaded = load_snapshot(database, frozen.snapshot_id)
    groups = same_space_group(list(frozen.records))
    first = build_dossiers(frozen, properties=["band_gap"], hazards=hazards, space_groups=groups)
    again = build_dossiers(reloaded, properties=["band_gap"], hazards=hazards, space_groups=groups)
    assert first == again
    assert [d.candidate_id for d in first.dossiers] == ["cand:O2Si:sg1", "cand:O3PbTi:sg1"]
    for dossier in first.dossiers:
        assert all(eid.startswith("db:") for eid in dossier.evidence_ids)


# --- the properties a QuerySpec asks about ---------------------------------------------------


def test_requested_properties_come_from_filters_and_preferences() -> None:
    spec = QuerySpec.model_validate(
        {
            "material_class": package_registry().material_class_ids[0],
            "hard_filters": [
                {"kind": "property_range", "property": "band_gap", "minimum": 3.0, "unit": "eV"},
                {"kind": "element", "symbol": "O", "presence": "required"},
            ],
            "preferences": [
                {
                    "property": "density",
                    "direction": "minimize",
                    "weight": 0.5,
                    "missing_rule": "penalize",
                },
                {
                    "property": "band_gap",
                    "direction": "maximize",
                    "weight": 0.5,
                    "missing_rule": "penalize",
                },
            ],
            "fuzzy_defaults": [],
            "mode": "triage",
        }
    )
    assert requested_properties(spec) == ("band_gap", "density")


# --- polymorphs are distinct materials (S-44f) ------------------------------------------------

HFO2 = "HfO2"
MONOCLINIC = ("materials_project", "mp-monoclinic")
TETRAGONAL = ("materials_project", "mp-tetragonal")


def hfo2_phases() -> list[StoredEvidence]:
    return [
        make(1, HFO2, None, None, record="mp-monoclinic"),
        make(2, HFO2, "band_gap", 5.8, record="mp-monoclinic"),
        make(3, HFO2, None, None, record="mp-tetragonal"),
        make(4, HFO2, "band_gap", 6.5, record="mp-tetragonal"),
    ]


def test_two_polymorphs_of_one_formula_stay_separate_with_their_own_band_gaps(
    hazards: HazardList,
) -> None:
    built = build(hfo2_phases(), hazards, space_groups={MONOCLINIC: 14, TETRAGONAL: 137})
    assert built.skipped == ()
    assert [d.candidate_id for d in built.dossiers] == ["cand:HfO2:sg137", "cand:HfO2:sg14"]
    by_id = {d.candidate_id: d for d in built.dossiers}
    assert by_id["cand:HfO2:sg14"].properties[0].value == 5.8
    assert by_id["cand:HfO2:sg137"].properties[0].value == 6.5
    for dossier in built.dossiers:
        assert dossier.formula == HFO2
        assert dossier.properties[0].status == "observed"
        assert "property_conflict" not in dossier.caveats
        assert "no_space_group" not in dossier.caveats
    assert by_id["cand:HfO2:sg14"].evidence_ids == [r.record.evidence_id for r in hfo2_phases()[:2]]


def test_the_same_formula_and_space_group_merge_across_providers(hazards: HazardList) -> None:
    rows = [
        make(1, HFO2, None, None, record="mp-monoclinic"),
        make(2, HFO2, "band_gap", 5.80, record="mp-monoclinic"),
        make(3, HFO2, None, None, provider="optimade_x", record="x-1"),
        make(4, HFO2, "band_gap", 5.85, provider="optimade_x", record="x-1"),
    ]
    dossier = only(build(rows, hazards, space_groups={MONOCLINIC: 14, ("optimade_x", "x-1"): 14}))
    prop = dossier.properties[0]
    assert dossier.candidate_id == "cand:HfO2:sg14"
    assert (prop.status, prop.confidence, prop.value) == ("observed", "high", 5.80)
    assert len(prop.evidence_ids) == 2


def test_the_agreement_check_still_applies_inside_one_key(hazards: HazardList) -> None:
    rows = [
        make(1, HFO2, "band_gap", 5.0, record="mp-a"),
        make(2, HFO2, "band_gap", 6.5, provider="optimade_x", record="x-a"),
    ]
    groups = {("materials_project", "mp-a"): 14, ("optimade_x", "x-a"): 14}
    prop = only(build(rows, hazards, space_groups=groups)).properties[0]
    assert (prop.status, prop.value) == ("conflicting", None)


def test_a_record_with_no_space_group_stays_its_own_candidate_and_is_labelled(
    hazards: HazardList,
) -> None:
    rows = [
        make(1, HFO2, "band_gap", 5.8, record="mp-monoclinic"),
        make(2, HFO2, "band_gap", 5.9, provider="optimade_x", record="x-1"),
        make(3, HFO2, "band_gap", 5.8, provider="optimade_y", record="y-1"),
    ]
    built = build(rows, hazards, space_groups={MONOCLINIC: 14})
    assert [d.candidate_id for d in built.dossiers] == [
        "cand:HfO2:sg14",
        "cand:optimade_x:x-1",
        "cand:optimade_y:y-1",
    ]
    labelled = {d.candidate_id: "no_space_group" in d.caveats for d in built.dossiers}
    assert labelled == {
        "cand:HfO2:sg14": False,
        "cand:optimade_x:x-1": True,
        "cand:optimade_y:y-1": True,
    }
    # They share a formula and are not merged with each other or with the keyed record.
    assert all(d.formula == HFO2 for d in built.dossiers)
    assert source_candidate_id("optimade_x", "x-1") == "cand:optimade_x:x-1"


def test_with_no_space_groups_given_every_record_is_its_own_candidate(hazards: HazardList) -> None:
    built = build_dossiers(snapshot_of(*hfo2_phases()), properties=["band_gap"], hazards=hazards)
    assert [d.candidate_id for d in built.dossiers] == [
        "cand:materials_project:mp-monoclinic",
        "cand:materials_project:mp-tetragonal",
    ]
    assert all("no_space_group" in d.caveats for d in built.dossiers)


def test_candidate_ids_do_not_depend_on_record_order(hazards: HazardList) -> None:
    groups = {MONOCLINIC: 14, TETRAGONAL: 137}
    rows = hfo2_phases()
    assert build(rows, hazards, space_groups=groups) == build(
        list(reversed(rows)), hazards, space_groups=groups
    )


@pytest.mark.parametrize("number", [0, 231, -1, True])
def test_a_space_group_outside_1_to_230_is_refused(hazards: HazardList, number: int) -> None:
    rows = [make(1, HFO2, "band_gap", 5.8, record="mp-a")]
    with pytest.raises(DossierError):
        build(rows, hazards, space_groups={("materials_project", "mp-a"): number})


def test_a_candidate_id_the_record_id_pattern_refuses_is_skipped(hazards: HazardList) -> None:
    rows = [make(1, HFO2, "band_gap", 5.8, record="x" * 120)]
    built = build(rows, hazards, space_groups={})
    assert built.dossiers == ()
    assert [reason for _, reason in built.skipped] == ["candidate_id_invalid"]
