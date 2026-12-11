"""C-16 ``rank``: the order of operations, hard filters, settings and what the ranker reports
(plan S-45, DoD 6). Offline: snapshots and dossiers are built in memory, nothing is fetched."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from typing import Any, NamedTuple

import pytest

import martes.rank.ranker as ranker_module
from martes.contracts import EvidenceRecord
from martes.contracts.dossier import Dossier, DossierProperty, HazardEvaluation, HazardFlag
from martes.contracts.query_spec import QuerySpec
from martes.contracts.rank_result import RankResult
from martes.dossier import build_dossiers, requested_properties
from martes.evidence import EvidenceSnapshot, compute_snapshot_id
from martes.hazards import load_hazard_list
from martes.rank import (
    REASON_CODES,
    RankInputInvalid,
    RankOutcome,
    RankSettings,
    candidates_from_dossiers,
    required_properties,
    resolve_criteria,
)
from martes.rank import rank as real_rank
from martes.rank import rank_outcome as real_rank_outcome
from martes.registry import package_registry
from martes.state import StoredEvidence

REGISTRY = package_registry()
PROVIDER = "materials_project"
ALL_PROPERTIES = REGISTRY.property_ids


class World(NamedTuple):
    """An evidence snapshot and the dossiers built over it (what ``rank`` is given)."""

    snapshot: EvidenceSnapshot
    dossiers: tuple[Dossier, ...]


@dataclass(frozen=True)
class Cand:
    candidate_id: str
    formula: str
    values: dict[str, float]
    conflicting: tuple[str, ...]
    hazard: str
    built: tuple[str, ...] | None


def cid(name: str) -> str:
    return f"cand:{name}"


def material(name: str, formula: str = "TiO2", /, **fields: Any) -> Cand:
    """A candidate. Keywords: ``hazard``, ``conflicting`` (property ids), ``built`` (property ids
    the dossier was built for); every other keyword is an observed property value."""
    hazard = str(fields.pop("hazard", "none"))
    conflicting = tuple(fields.pop("conflicting", ()))
    built = fields.pop("built", None)
    values = {p: float(v) for p, v in fields.items()}
    return Cand(
        cid(name), formula, values, conflicting, hazard, None if built is None else tuple(built)
    )


def evidence(
    record_id: str, formula: str, prop: str | None = None, value: float | None = None
) -> StoredEvidence:
    slot = prop or "composition"
    digest = hashlib.sha256(f"{record_id}|{slot}|{value}".encode()).hexdigest()
    registered = REGISTRY.get_property(prop) if prop else None
    return StoredEvidence(
        record=EvidenceRecord(
            evidence_id=f"db:{PROVIDER}:{digest[:16]}",
            kind="property" if prop else "composition",
            provider=PROVIDER,
            source_record_id=record_id,
            formula=formula,
            property=prop,
            value=value,
            unit=registered.unit if registered else None,
            database_version="2026.09.28",
            source_url=f"https://example.org/{record_id}",
            retrieved_at="2026-11-29T10:00:00Z",
            content_hash=digest,
        ),
        fetch_run_id="run1",
        anchor="x",
        body_sha256="c" * 64,
    )


def _hazard(cand: Cand, elements: list[str]) -> HazardEvaluation:
    flags = (
        []
        if cand.hazard == "none"
        else [
            HazardFlag(
                element=elements[0], entry_id=f"{elements[0]}:toxic", citation_id="cite:toxic"
            )
        ]
    )
    return HazardEvaluation(
        candidate_id=cand.candidate_id,
        list_sha256="a" * 64,
        mode="exclude" if cand.hazard == "excluded" else "caveat",
        mode_source="preset_default",
        status="clear" if cand.hazard == "none" else "flagged",
        flags=flags,
        outcome="none"
        if cand.hazard == "none"
        else ("excluded" if cand.hazard == "excluded" else "caveat"),
    )


def _dossier(cand: Cand, rows: list[StoredEvidence]) -> Dossier:
    composition = evidence(cand.candidate_id, cand.formula)
    rows.append(composition)
    properties: list[DossierProperty] = []
    for prop in ALL_PROPERTIES if cand.built is None else cand.built:
        unit = REGISTRY.get_property(prop).unit  # type: ignore[union-attr]
        if prop in cand.values:
            row = evidence(cand.candidate_id, cand.formula, prop, cand.values[prop])
            rows.append(row)
            properties.append(
                DossierProperty(
                    property=prop,
                    value=cand.values[prop],
                    unit=unit,
                    status="observed",
                    confidence="medium",
                    evidence_ids=[row.record.evidence_id],
                )
            )
        elif prop in cand.conflicting:
            two = [
                evidence(f"{cand.candidate_id}-{n}", cand.formula, prop, float(n)) for n in (1, 2)
            ]
            rows.extend(two)
            properties.append(
                DossierProperty(
                    property=prop,
                    value=None,
                    unit=unit,
                    status="conflicting",
                    confidence="low",
                    evidence_ids=[r.record.evidence_id for r in two],
                )
            )
        else:
            properties.append(
                DossierProperty(
                    property=prop,
                    value=None,
                    unit=unit,
                    status="missing",
                    confidence="none",
                    evidence_ids=[],
                )
            )
    elements = sorted(set(re.findall(r"[A-Z][a-z]?", cand.formula)))
    cited = {eid for p in properties for eid in p.evidence_ids}
    return Dossier(
        candidate_id=cand.candidate_id,
        formula=cand.formula,
        elements=elements,
        properties=properties,
        caveats=[],
        hazard=_hazard(cand, elements),
        missing_fields=[p.property for p in properties if p.status == "missing"],
        evidence_ids=sorted(cited | {composition.record.evidence_id}),
    )


def snapshot_of(*cands: Cand) -> World:
    rows: list[StoredEvidence] = []
    dossiers = tuple(_dossier(c, rows) for c in cands)
    pairs = [(r.record.evidence_id, r.record.content_hash) for r in rows]
    version = REGISTRY.registry_version
    snapshot = EvidenceSnapshot(compute_snapshot_id(pairs, version), version, tuple(rows))
    return World(snapshot, dossiers)


def rank(spec: QuerySpec, world: World, settings: RankSettings | None = None) -> RankResult:
    return real_rank(spec, world.snapshot, world.dossiers, settings)


def rank_outcome(
    spec: QuerySpec, world: World, settings: RankSettings | None = None
) -> RankOutcome:
    return real_rank_outcome(spec, world.snapshot, world.dossiers, settings)


def pref(
    prop: str, direction: str = "maximize", weight: float = 0.5, rule: str = "penalize"
) -> Any:
    return {"property": prop, "direction": direction, "weight": weight, "missing_rule": rule}


def rng(prop: str, lo: float | None = None, hi: float | None = None) -> Any:
    unit = REGISTRY.get_property(prop).unit  # type: ignore[union-attr]
    return {"kind": "property_range", "property": prop, "minimum": lo, "maximum": hi, "unit": unit}


def spec_of(filters: list[Any] | None = None, prefs: list[Any] | None = None) -> QuerySpec:
    return QuerySpec.model_validate(
        {
            "material_class": "oxide_dielectric",
            "hard_filters": filters or [],
            "preferences": prefs or [],
            "fuzzy_defaults": [],
            "mode": "triage",
        }
    )


def ids(result: Any) -> list[str]:
    return [c.canonical_id for c in result.ranked]


# --- the order: filters, then fronts, then weights, then id ------------------------------------


def test_the_order_is_filters_then_fronts_then_weights_then_canonical_id() -> None:
    snap = snapshot_of(
        material("mp-a", band_gap=5.0, energy_above_hull=0.1),
        material("mp-b", band_gap=4.0, energy_above_hull=0.0),
        material("mp-c", band_gap=3.0, energy_above_hull=0.2),
        material("mp-d", band_gap=5.0, energy_above_hull=0.1),  # ties with a on every value
        material("mp-e", band_gap=9.0, energy_above_hull=0.9),  # beats all on gap, filtered out
    )
    spec = spec_of(
        filters=[rng("energy_above_hull", hi=0.5)],
        prefs=[pref("band_gap", weight=0.6), pref("energy_above_hull", "minimize", 0.4)],
    )
    result = rank(spec, snap)
    assert ids(result) == [cid("mp-a"), cid("mp-d"), cid("mp-b"), cid("mp-c")]
    assert [c.front for c in result.ranked] == [1, 1, 1, 2]
    assert [c.rank for c in result.ranked] == [1, 2, 3, 4]
    assert [(e.canonical_id, e.reason_code, e.criterion) for e in result.exclusions] == [
        (cid("mp-e"), "hard_filter", "energy_above_hull")
    ]
    # e was filtered *before* the fronts: it dominates nobody, so c is front 2, not front 3.
    assert result.ranked[0].score == pytest.approx(0.8)
    assert result.ranked[2].score == pytest.approx(0.7)


def test_equal_scores_tie_break_on_the_canonical_id_not_the_input_order() -> None:
    snap = snapshot_of(
        material("mp-z", band_gap=4.0),
        material("mp-a", band_gap=4.0),
        material("mp-m", band_gap=4.0),
    )
    result = rank(spec_of(prefs=[pref("band_gap")]), snap)
    assert ids(result) == [cid("mp-a"), cid("mp-m"), cid("mp-z")]


def test_no_criteria_puts_everything_in_front_one_with_no_score() -> None:
    snap = snapshot_of(material("mp-b"), material("mp-a"))
    result = rank(spec_of(), snap)
    assert ids(result) == [cid("mp-a"), cid("mp-b")]
    assert [(c.front, c.score, c.completeness) for c in result.ranked] == [
        (1, None, "complete")
    ] * 2
    assert result.sensitivity == []


def test_an_empty_snapshot_ranks_to_an_empty_result() -> None:
    outcome = rank_outcome(spec_of(prefs=[pref("band_gap")]), snapshot_of())
    assert outcome.result.ranked == [] and outcome.result.exclusions == []
    assert outcome.candidate_set_complete


# --- hard filters -------------------------------------------------------------------------------


def verdicts(spec: QuerySpec, snap: World) -> dict[str, tuple[str, str | None]]:
    return {e.canonical_id: (e.reason_code, e.criterion) for e in rank(spec, snap).exclusions}


def test_a_range_is_inclusive_at_both_ends() -> None:
    snap = snapshot_of(
        material("mp-lo", band_gap=2.0),
        material("mp-hi", band_gap=4.0),
        material("mp-under", band_gap=1.99),
        material("mp-over", band_gap=4.01),
    )
    spec = spec_of(filters=[rng("band_gap", 2.0, 4.0)])
    assert set(ids(rank(spec, snap))) == {cid("mp-lo"), cid("mp-hi")}
    assert verdicts(spec, snap) == {
        cid("mp-under"): ("hard_filter", "band_gap"),
        cid("mp-over"): ("hard_filter", "band_gap"),
    }


def test_element_filters_use_the_candidate_formula() -> None:
    snap = snapshot_of(
        material("mp-1", "BaTiO3"), material("mp-2", "PbTiO3"), material("mp-3", "SiO2")
    )
    spec = spec_of(
        filters=[
            {"kind": "element", "symbol": "Ti", "presence": "required"},
            {"kind": "element", "symbol": "Pb", "presence": "excluded"},
        ]
    )
    assert ids(rank(spec, snap)) == [cid("mp-1")]
    assert verdicts(spec, snap) == {
        cid("mp-2"): ("hard_filter", None),
        cid("mp-3"): ("hard_filter", None),
    }


def test_a_formula_filter_matches_by_composition_ratio_or_by_containment() -> None:
    snap = snapshot_of(
        material("mp-1", "TiO2"), material("mp-2", "Ti2O3"), material("mp-3", "BaTi2O5")
    )
    exact = spec_of(filters=[{"kind": "formula", "formula": "Ti2O4", "match": "exact"}])
    assert ids(rank(exact, snap)) == [cid("mp-1")]
    contains = spec_of(filters=[{"kind": "formula", "formula": "Ti2O", "match": "contains"}])
    assert set(ids(rank(contains, snap))) == {cid("mp-2"), cid("mp-3")}
    grouped = spec_of(filters=[{"kind": "formula", "formula": "(TiO2)2", "match": "exact"}])
    assert ids(rank(grouped, snap)) == [cid("mp-1")]


def test_a_range_on_a_missing_property_is_missing_required_never_a_pass() -> None:
    snap = snapshot_of(
        material("mp-has", band_gap=3.0),
        material("mp-none", "TiO2"),
        material("mp-other", density=4.0),
    )
    spec = spec_of(filters=[rng("band_gap", lo=1.0)])
    assert ids(rank(spec, snap)) == [cid("mp-has")]
    assert verdicts(spec, snap) == {
        cid("mp-none"): ("missing_required", "band_gap"),
        cid("mp-other"): ("missing_required", "band_gap"),
    }


def test_a_definite_failure_outranks_a_missing_value_whatever_the_filter_order() -> None:
    snap = snapshot_of(material("mp-x", "PbO2", density=4.0))  # no band_gap; contains Pb
    missing_first = spec_of(
        filters=[
            rng("band_gap", lo=1.0),
            {"kind": "element", "symbol": "Pb", "presence": "excluded"},
        ]
    )
    failing_first = spec_of(
        filters=[
            {"kind": "element", "symbol": "Pb", "presence": "excluded"},
            rng("band_gap", lo=1.0),
        ]
    )
    want = {cid("mp-x"): ("hard_filter", None)}
    assert verdicts(missing_first, snap) == want
    assert verdicts(failing_first, snap) == want


def test_every_hard_filter_is_applied_by_the_ranker_over_a_pool_the_fetch_left_unfiltered() -> None:
    # The fetch pushes down required elements only (S-43), so ranges, excluded elements and
    # formula filters reach the ranker unapplied; none of them may be skipped.
    snap = snapshot_of(
        material("mp-ok", "TiO2", band_gap=3.5, density=4.0),
        material("mp-gap", "SrTiO3", band_gap=1.0, density=5.0),
        material("mp-el", "PbTiO3", band_gap=3.5, density=7.0),
        material("mp-dens", "BaTiO3", band_gap=3.5, density=9.0),
    )
    spec = spec_of(
        filters=[
            rng("band_gap", lo=3.0),
            rng("density", hi=8.0),
            {"kind": "element", "symbol": "Pb", "presence": "excluded"},
        ]
    )
    assert ids(rank(spec, snap)) == [cid("mp-ok")]
    assert verdicts(spec, snap) == {
        cid("mp-gap"): ("hard_filter", "band_gap"),
        cid("mp-el"): ("hard_filter", None),
        cid("mp-dens"): ("hard_filter", "density"),
    }


# --- exclusions that are not hard filters -------------------------------------------------------


def test_the_exclude_rule_removes_a_candidate_with_a_missing_value() -> None:
    snap = snapshot_of(material("mp-a", band_gap=3.0), material("mp-b"))
    result = rank(spec_of(prefs=[pref("band_gap", rule="exclude")]), snap)
    assert ids(result) == [cid("mp-a")]
    assert [(e.canonical_id, e.reason_code, e.criterion) for e in result.exclusions] == [
        (cid("mp-b"), "missing_required", "band_gap")
    ]


def test_hazard_excluded_candidates_leave_with_the_hazard_reason_after_definite_failures() -> None:
    world = snapshot_of(
        material("mp-a", band_gap=3.0),
        material("mp-b", band_gap=3.0, hazard="excluded"),
        material("mp-c", band_gap=0.5, hazard="excluded"),
        material("mp-d", band_gap=3.0, hazard="caveat"),  # a caveat is not an exclusion
    )
    spec = spec_of(filters=[rng("band_gap", lo=1.0)], prefs=[pref("band_gap")])
    result = rank(spec, world)
    assert ids(result) == [cid("mp-a"), cid("mp-d")]
    assert {e.canonical_id: e.reason_code for e in result.exclusions} == {
        cid("mp-b"): "hazard",
        cid("mp-c"): "hard_filter",
    }


def test_a_conflicting_property_is_a_missing_value_under_its_rule_never_a_value() -> None:
    world = snapshot_of(
        material("mp-a", band_gap=3.0, energy_above_hull=0.1),
        material("mp-b", conflicting=("band_gap",), energy_above_hull=0.1),
    )
    candidate = next(
        c for c in candidates_from_dossiers(world.dossiers) if c.canonical_id == cid("mp-b")
    )
    assert candidate.observations["band_gap"].status == "conflicting"
    assert candidate.value_of("band_gap") is None
    prefs = [pref("band_gap"), pref("energy_above_hull", "minimize")]
    result = rank(spec_of(prefs=prefs), world)
    assert ids(result) == [cid("mp-a"), cid("mp-b")]
    assert [c.completeness for c in result.ranked] == ["complete", "partial"]
    # as a range filter's property it is missing_required; under the exclude rule it excludes
    required = rank(spec_of(filters=[rng("band_gap", lo=1.0)]), world)
    assert [(e.canonical_id, e.reason_code) for e in required.exclusions] == [
        (cid("mp-b"), "missing_required")
    ]
    exclude = rank(spec_of(prefs=[pref("band_gap", rule="exclude")]), world)
    assert [(e.canonical_id, e.reason_code) for e in exclude.exclusions] == [
        (cid("mp-b"), "missing_required")
    ]
    ignore = rank(spec_of(prefs=[pref("band_gap", rule="ignore")]), world)
    assert ids(ignore) == [cid("mp-a"), cid("mp-b")] and not ignore.exclusions


# --- completeness and the sensitivity grid ------------------------------------------------------


def test_completeness_is_complete_partial_or_minimal_over_the_criteria() -> None:
    snap = snapshot_of(
        material("mp-full", band_gap=3.0, energy_above_hull=0.1),
        material("mp-half", band_gap=3.0),
        material("mp-none", density=4.0),
    )
    prefs = [pref("band_gap"), pref("energy_above_hull", "minimize")]
    got = {c.canonical_id: c.completeness for c in rank(spec_of(prefs=prefs), snap).ranked}
    assert got == {cid("mp-full"): "complete", cid("mp-half"): "partial", cid("mp-none"): "minimal"}


def test_the_sensitivity_grid_has_a_minus_and_a_plus_cell_per_criterion() -> None:
    snap = snapshot_of(
        material("mp-a", band_gap=5.0, energy_above_hull=0.2),
        material("mp-b", band_gap=3.0, energy_above_hull=0.0),
    )
    prefs = [pref("band_gap", weight=0.55), pref("energy_above_hull", "minimize", 0.45)]
    result = rank(spec_of(prefs=prefs), snap)
    assert ids(result) == [cid("mp-a"), cid("mp-b")]
    grid = {(s.property, s.perturbation): s for s in result.sensitivity}
    assert [(s.property, s.perturbation) for s in result.sensitivity] == [
        ("band_gap", "minus"),
        ("band_gap", "plus"),
        ("energy_above_hull", "minus"),
        ("energy_above_hull", "plus"),
    ]

    def order_hash(*record_ids: str) -> str:
        text = json.dumps([cid(r) for r in record_ids], sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(text.encode()).hexdigest()

    # band_gap x0.8: scores .44 vs .45 (renormalised), so b takes the top.
    assert grid[("band_gap", "minus")].top_changed
    assert grid[("band_gap", "minus")].order_sha256 == order_hash("mp-b", "mp-a")
    assert not grid[("band_gap", "plus")].top_changed
    assert grid[("band_gap", "plus")].order_sha256 == order_hash("mp-a", "mp-b")
    # a's lead survives either way on the hull weight (.55 vs .54 at most).
    assert not grid[("energy_above_hull", "minus")].top_changed
    assert not grid[("energy_above_hull", "plus")].top_changed


def test_a_single_criterion_is_insensitive_to_its_own_weight() -> None:
    snap = snapshot_of(material("mp-a", band_gap=5.0), material("mp-b", band_gap=3.0))
    result = rank(spec_of(prefs=[pref("band_gap")]), snap)
    assert [s.top_changed for s in result.sensitivity] == [False, False]
    assert len({s.order_sha256 for s in result.sensitivity}) == 1


# --- settings: preset, weights, missing rules ---------------------------------------------------


def test_a_preset_supplies_the_criteria_the_request_does_not_name() -> None:
    spec = spec_of(prefs=[pref("band_gap", "minimize", 1.0)])
    preset = REGISTRY.get_preset("oxide_dielectric")
    assert preset is not None
    applied = resolve_criteria(spec, RankSettings(preset="oxide_dielectric"), REGISTRY)
    by_property = {c.property: c for c in applied}
    assert set(by_property) == {c.property for c in preset.criteria}
    assert by_property["band_gap"].direction == "minimize"  # the request wins over the preset
    assert sum(c.weight for c in applied) == pytest.approx(1.0)
    assert [c.property for c in applied] == sorted(by_property)
    assert resolve_criteria(spec, RankSettings(), REGISTRY)[0].weight == pytest.approx(1.0)


def test_weight_and_missing_rule_overrides_replace_but_never_add_a_criterion() -> None:
    spec = spec_of(prefs=[pref("band_gap", weight=0.5), pref("density", "minimize", 0.5)])
    settings = RankSettings(
        weights={"band_gap": 0.9, "bulk_modulus": 0.9},
        missing_rules={"density": "ignore", "zt": "exclude"},
    )
    applied = {c.property: c for c in resolve_criteria(spec, settings, REGISTRY)}
    assert set(applied) == {"band_gap", "density"}
    assert applied["band_gap"].weight == pytest.approx(0.9 / 1.4)
    assert applied["density"].missing_rule == "ignore"
    assert applied["band_gap"].missing_rule == "penalize"


def test_a_zero_weight_drops_the_criterion_and_the_first_duplicate_preference_wins() -> None:
    spec = spec_of(prefs=[pref("band_gap", weight=0.5), pref("band_gap", "minimize", 0.9)])
    assert [(c.direction, c.weight) for c in resolve_criteria(spec, RankSettings(), REGISTRY)] == [
        ("maximize", 1.0)
    ]
    assert resolve_criteria(spec, RankSettings(weights={"band_gap": 0.0}), REGISTRY) == ()


@pytest.mark.parametrize(
    ("settings", "code"),
    [
        (RankSettings(preset="no_such_preset"), "settings_preset_unknown"),
        (RankSettings(weights={"no_such_property": 0.5}), "settings_property_unknown"),
        (RankSettings(missing_rules={"no_such_property": "ignore"}), "settings_property_unknown"),
        (RankSettings(weights={"band_gap": 1.5}), "settings_weight_invalid"),
        (RankSettings(weights={"band_gap": -0.1}), "settings_weight_invalid"),
        (RankSettings(weights={"band_gap": float("nan")}), "settings_weight_invalid"),
        (RankSettings(weights={"band_gap": True}), "settings_weight_invalid"),
        (RankSettings(missing_rules={"band_gap": "zero"}), "settings_missing_rule_invalid"),
        (RankSettings(truncated_providers=["Not A Provider"]), "settings_truncated_invalid"),
    ],
)
def test_bad_settings_are_refused_with_a_fixed_code(settings: RankSettings, code: str) -> None:
    snap = snapshot_of(material("mp-a", band_gap=3.0))
    with pytest.raises(RankInputInvalid) as caught:
        rank(spec_of(prefs=[pref("band_gap")]), snap, settings)
    assert caught.value.reason_code == code
    assert str(caught.value) == REASON_CODES[code]


def test_every_registry_preset_ranks_without_a_code_change() -> None:
    # DoD 6 / F-03 offline: one function serves every preset (oxide and non-oxide alike).
    snap = snapshot_of(
        material(
            "mp-a",
            "TiO2",
            band_gap=3.0,
            energy_above_hull=0.0,
            dielectric_constant=80.0,
            formation_energy=-3.0,
            bulk_modulus=200.0,
            density=4.2,
            number_of_elements=2,
        ),
        material("mp-b", "SiC", band_gap=2.4, energy_above_hull=0.02, density=3.2),
    )
    assert len(REGISTRY.presets) >= 3
    for preset in REGISTRY.presets:
        outcome = rank_outcome(spec_of(), snap, RankSettings(preset=preset.id))
        assert {c.property for c in outcome.criteria} == {c.property for c in preset.criteria}
        assert sorted(ids(outcome.result)) == [cid("mp-a"), cid("mp-b")]
        assert all(c.score is not None for c in outcome.result.ranked)


# --- what the ranker reports about the candidate set -------------------------------------------


def test_truncation_is_carried_through_and_changes_the_hash_but_not_the_order() -> None:
    snap = snapshot_of(material("mp-a", band_gap=4.0), material("mp-b", band_gap=3.0))
    spec = spec_of(prefs=[pref("band_gap")])
    whole = rank_outcome(spec, snap)
    cut = rank_outcome(spec, snap, RankSettings(truncated_providers=["oqmd", "materials_project"]))
    assert whole.candidate_set_complete and whole.truncated_providers == ()
    assert not cut.candidate_set_complete
    assert cut.truncated_providers == ("materials_project", "oqmd")  # sorted, no repeats
    assert ids(cut.result) == ids(whole.result)
    assert cut.result.rank_list_hash != whole.result.rank_list_hash
    again = rank_outcome(
        spec, snap, RankSettings(truncated_providers=["materials_project", "oqmd"])
    )
    assert again.result.rank_list_hash == cut.result.rank_list_hash


def test_a_list_the_contract_caps_is_cut_and_reported_never_silently(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    snap = snapshot_of(*(material(f"mp-{i}", band_gap=float(i)) for i in range(5)))
    spec = spec_of(prefs=[pref("band_gap")])
    monkeypatch.setattr(ranker_module, "MAX_RANKED", 3)
    outcome = rank_outcome(spec, snap)
    assert ids(outcome.result) == [cid(f"mp-{i}") for i in (4, 3, 2)]
    assert outcome.dropped_ranked == 2 and not outcome.candidate_set_complete
    monkeypatch.setattr(ranker_module, "MAX_RANKED", 1000)
    assert rank_outcome(spec, snap).result.rank_list_hash != outcome.result.rank_list_hash


# --- inputs and errors --------------------------------------------------------------------------


def test_a_snapshot_frozen_under_another_registry_is_refused() -> None:
    other = EvidenceSnapshot(compute_snapshot_id([], "0.0.1"), "0.0.1", ())
    with pytest.raises(RankInputInvalid) as caught:
        rank(spec_of(), World(other, ()))
    assert caught.value.reason_code == "registry_mismatch"


def test_rank_refuses_input_that_is_not_a_query_spec() -> None:
    with pytest.raises(RankInputInvalid) as caught:
        rank({"hard_filters": []}, snapshot_of())  # type: ignore[arg-type]
    assert caught.value.reason_code == "input_type"
    with pytest.raises(RankInputInvalid) as caught:
        real_rank(spec_of(), snapshot_of().snapshot, [{"candidate_id": "x"}])  # type: ignore[list-item]
    assert caught.value.reason_code == "input_type"


def test_an_unevaluable_formula_filter_is_refused_without_quoting_it() -> None:
    spec = spec_of(filters=[{"kind": "formula", "formula": "(((TiO2", "match": "exact"}])
    with pytest.raises(RankInputInvalid) as caught:
        rank(spec, snapshot_of(material("mp-a")))
    error = caught.value
    assert error.reason_code == "formula_filter_invalid"
    shown = " ".join([str(error), repr(error), repr(error.args), error.reason_code])
    assert "TiO2" not in shown and "(((" not in shown


def test_the_fixed_messages_name_no_value() -> None:
    assert all("{" not in text and "%" not in text for text in REASON_CODES.values())
    with pytest.raises(ValueError):
        RankInputInvalid("a code nobody defined")


# --- the dossiers are the candidates ------------------------------------------------------------


def test_a_candidate_is_a_dossier_and_one_formula_may_be_several_candidates() -> None:
    # S-44f: polymorphs of one formula are told apart by space group in the candidate id. The
    # ranker takes the ids as they come and never groups or merges by formula.
    world = snapshot_of(
        material("TiO2:sg136", "TiO2", band_gap=3.0, energy_above_hull=0.0),
        material("TiO2:sg141", "TiO2", band_gap=3.2, energy_above_hull=0.01),
        material("TiO2:sg61", "TiO2", band_gap=3.1, energy_above_hull=0.02),
    )
    prefs = [pref("band_gap", weight=0.5), pref("energy_above_hull", "minimize", 0.5)]
    result = rank(spec_of(prefs=prefs), world)
    assert sorted(ids(result)) == [cid("TiO2:sg136"), cid("TiO2:sg141"), cid("TiO2:sg61")]
    assert len(set(ids(result))) == 3
    got = candidates_from_dossiers(world.dossiers)
    assert [c.canonical_id for c in got] == sorted(c.canonical_id for c in got)
    assert {c.formula for c in got} == {"TiO2"} and got[0].elements == ("O", "Ti")


def test_the_value_ranked_on_is_the_dossiers_observed_value() -> None:
    world = snapshot_of(material("mp-a", band_gap=3.0), material("mp-b", band_gap=4.0))
    by_id = {c.canonical_id: c for c in candidates_from_dossiers(world.dossiers)}
    assert by_id[cid("mp-a")].value_of("band_gap") == 3.0
    assert by_id[cid("mp-a")].value_of("density") is None  # built, missing
    assert by_id[cid("mp-a")].value_of("not_built") is None


def test_a_repeated_candidate_id_is_refused() -> None:
    world = snapshot_of(material("mp-a", band_gap=3.0))
    with pytest.raises(RankInputInvalid) as caught:
        real_rank(spec_of(), world.snapshot, [*world.dossiers, *world.dossiers])
    assert caught.value.reason_code == "dossier_duplicate"


def test_a_dossier_citing_evidence_outside_the_snapshot_is_refused() -> None:
    first = snapshot_of(material("mp-a", band_gap=3.0))
    second = snapshot_of(material("mp-b", band_gap=4.0))
    with pytest.raises(RankInputInvalid) as caught:
        real_rank(spec_of(), first.snapshot, [*first.dossiers, *second.dossiers])
    assert caught.value.reason_code == "dossier_foreign_evidence"


def test_a_dossier_not_built_for_a_property_the_ranking_uses_is_refused() -> None:
    thin = snapshot_of(material("mp-a", built=("band_gap",), band_gap=3.0))
    assert rank(spec_of(prefs=[pref("band_gap")]), thin).ranked
    for spec in (
        spec_of(prefs=[pref("density", "minimize")]),
        spec_of(filters=[rng("density", hi=9.0)]),
    ):
        with pytest.raises(RankInputInvalid) as caught:
            rank(spec, thin)
        assert caught.value.reason_code == "dossier_property_absent"
    with pytest.raises(RankInputInvalid) as caught:  # a preset's criteria need their dossiers too
        rank(spec_of(), thin, RankSettings(preset="oxide_dielectric"))
    assert caught.value.reason_code == "dossier_property_absent"


def test_required_properties_are_the_filters_and_every_criterion_including_the_presets() -> None:
    spec = spec_of(filters=[rng("density", hi=9.0)], prefs=[pref("zt")])
    assert required_properties(spec, RankSettings(), REGISTRY) == ("density", "zt")
    preset = REGISTRY.get_preset("oxide_dielectric")
    assert preset is not None
    got = required_properties(spec, RankSettings(preset="oxide_dielectric"), REGISTRY)
    assert set(got) == {"density", "zt", *(c.property for c in preset.criteria)}
    assert got == tuple(sorted(got))
    # a zero weight drops the criterion, so its dossier is not required
    assert required_properties(spec, RankSettings(weights={"zt": 0.0}), REGISTRY) == ("density",)


def test_the_real_dossier_stage_feeds_the_ranker_end_to_end() -> None:
    hazards = load_hazard_list()
    rows = [
        evidence("mp-1", "O2Ti"),
        evidence("mp-1", "O2Ti", "band_gap", 3.0),
        evidence("mp-1", "O2Ti", "energy_above_hull", 0.0),
        evidence("mp-2", "O3Pb"),
        evidence("mp-2", "O3Pb", "band_gap", 2.0),
    ]
    pairs = [(r.record.evidence_id, r.record.content_hash) for r in rows]
    version = REGISTRY.registry_version
    snapshot = EvidenceSnapshot(compute_snapshot_id(pairs, version), version, tuple(rows))
    spec = spec_of(prefs=[pref("band_gap"), pref("energy_above_hull", "minimize")])
    built = build_dossiers(
        snapshot, properties=requested_properties(spec), hazards=hazards, mode=None
    )
    outcome = real_rank_outcome(spec, snapshot, built.dossiers)
    assert sorted(ids(outcome.result)) == sorted(d.candidate_id for d in built.dossiers)
    assert outcome.candidate_set_complete
    assert {c.canonical_id for c in outcome.result.ranked} | {
        e.canonical_id for e in outcome.result.exclusions
    } == {d.candidate_id for d in built.dossiers}


def test_ranking_does_not_modify_its_inputs() -> None:
    world = snapshot_of(material("mp-a", band_gap=3.0), material("mp-b", band_gap=2.0))
    spec = spec_of(prefs=[pref("band_gap")])
    before = (
        world.snapshot.snapshot_id,
        world.snapshot.records,
        world.dossiers,
        spec.model_dump_json(),
    )
    rank(spec, world)
    after = (
        world.snapshot.snapshot_id,
        world.snapshot.records,
        world.dossiers,
        spec.model_dump_json(),
    )
    assert after == before
