"""F-04: a missing value is never a zero and never lifts a candidate (plan S-45, DoD 6)."""

from __future__ import annotations

import hashlib
import random
import re
from dataclasses import dataclass
from typing import Any, NamedTuple

import pytest

from martes.contracts import EvidenceRecord
from martes.contracts.dossier import Dossier, DossierProperty, HazardEvaluation, HazardFlag
from martes.contracts.query_spec import QuerySpec
from martes.contracts.rank_result import RankResult
from martes.evidence import EvidenceSnapshot, compute_snapshot_id
from martes.rank import RankOutcome, RankSettings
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


# --- missing is not zero -----------------------------------------------------------------------


def test_a_missing_value_on_a_minimize_criterion_is_not_read_as_the_best_value_zero() -> None:
    snap = snapshot_of(
        material("mp-z", band_gap=3.0, energy_above_hull=0.0),  # a real, perfect 0.0
        material("mp-y", band_gap=3.0, energy_above_hull=0.5),
        material("mp-x", band_gap=3.0),  # missing: read as 0.0 it would tie mp-z
    )
    prefs = [pref("band_gap", weight=0.5), pref("energy_above_hull", "minimize", 0.5)]
    result = rank(spec_of(prefs=prefs), snap)
    assert ids(result) == [cid("mp-z"), cid("mp-y"), cid("mp-x")]
    assert [c.front for c in result.ranked] == [1, 2, 3]  # x is dominated by y: missing is worse
    by_id = {c.canonical_id: c for c in result.ranked}
    # band_gap is equal everywhere (utility 1); hull utilities are 1 / 0 / missing (contributes 0).
    assert by_id[cid("mp-z")].score == pytest.approx(1.0)
    assert by_id[cid("mp-y")].score == pytest.approx(0.5)
    assert by_id[cid("mp-x")].score == pytest.approx(0.5)  # not 1.0: no zero was substituted
    assert by_id[cid("mp-x")].completeness == "partial"


def test_a_missing_value_is_worse_than_the_worst_observed_value_in_the_pareto_order() -> None:
    snap = snapshot_of(
        material("mp-bad", band_gap=1.0),
        material("mp-none", density=4.0),
        material("mp-ok", band_gap=3.0),
    )
    result = rank(spec_of(prefs=[pref("band_gap")]), snap)
    assert ids(result) == [cid("mp-ok"), cid("mp-bad"), cid("mp-none")]
    assert [c.front for c in result.ranked] == [1, 2, 3]


def test_ignore_scores_what_is_observed_where_penalize_scores_the_gap_as_the_worst() -> None:
    snap = snapshot_of(
        material("mp-x", band_gap=10.0),  # no hull value
        material("mp-y", band_gap=5.0, energy_above_hull=0.5),
        material("mp-w", band_gap=0.0, energy_above_hull=1.0),
        material("mp-u", band_gap=5.0, energy_above_hull=0.0),
    )

    def order(rule: str) -> list[str]:
        prefs = [pref("band_gap", weight=0.3), pref("energy_above_hull", "minimize", 0.7, rule)]
        return ids(rank(spec_of(prefs=prefs), snap))

    assert order("penalize") == [cid(r) for r in ("mp-u", "mp-x", "mp-y", "mp-w")]
    assert order("ignore") == [cid(r) for r in ("mp-x", "mp-u", "mp-y", "mp-w")]


# --- the property: removing a value never lifts a candidate -------------------------------------

PROPS = (
    ("band_gap", "maximize", 0.0, 10.0),
    ("energy_above_hull", "minimize", 0.0, 1.0),
    ("density", "minimize", 1.0, 9.0),
    ("dielectric_constant", "maximize", 1.0, 100.0),
)


def random_pool(r: random.Random) -> list[Cand]:
    """Two anchors that hold the best and the worst value of every property, so that dropping a
    value from another candidate cannot move any normalisation bound, and a random crowd."""
    best = {p: (hi if d == "maximize" else lo) for p, d, lo, hi in PROPS}
    worst = {p: (lo if d == "maximize" else hi) for p, d, lo, hi in PROPS}
    pool = [material("mp-anchor-best", **best), material("mp-anchor-worst", **worst)]
    for index in range(r.randint(3, 14)):
        props = {p: round(r.uniform(lo, hi), 2) for p, _, lo, hi in PROPS if r.random() < 0.85}
        pool.append(material(f"mp-c{index:02d}", **props))
    return pool


def spec_for_pool(r: random.Random) -> QuerySpec:
    chosen = r.sample(PROPS, k=r.randint(1, len(PROPS)))
    prefs = [pref(p, d, round(r.uniform(0.05, 1.0), 2), "penalize") for p, d, _, _ in chosen]
    return spec_of(prefs=prefs)


@pytest.mark.parametrize("seed", range(60))
def test_dropping_a_value_never_lifts_a_candidate_under_penalize(seed: int) -> None:
    r = random.Random(seed)  # noqa: S311 - a test generator, not a secret
    pool = random_pool(r)
    spec = spec_for_pool(r)
    index = r.randrange(2, len(pool))
    victim = pool[index]
    if not victim.values:
        return
    gone = r.choice(sorted(victim.values))
    thinned = material(
        victim.candidate_id.removeprefix("cand:"),
        **{p: v for p, v in victim.values.items() if p != gone},
    )
    before = rank(spec, snapshot_of(*pool))
    after = rank(spec, snapshot_of(*pool[:index], thinned, *pool[index + 1 :]))
    was = next(c for c in before.ranked if c.canonical_id == victim.candidate_id)
    now = next(c for c in after.ranked if c.canonical_id == victim.candidate_id)
    assert now.front >= was.front
    assert now.rank >= was.rank
    if was.score is not None and now.score is not None:
        assert now.score <= was.score + 1e-12


@pytest.mark.parametrize("seed", range(30))
def test_a_candidate_with_nothing_observed_is_in_the_last_front_under_penalize(seed: int) -> None:
    r = random.Random(1000 + seed)  # noqa: S311 - a test generator, not a secret
    pool = random_pool(r)
    spec = spec_for_pool(r)
    result = rank(spec, snapshot_of(*pool, material("mp-blank")))
    blank = next(c for c in result.ranked if c.canonical_id == cid("mp-blank"))
    assert blank.completeness == "minimal"
    assert blank.front == max(c.front for c in result.ranked)


@pytest.mark.parametrize("seed", range(30))
def test_a_conflict_ranks_exactly_as_a_missing_value_does(seed: int) -> None:
    r = random.Random(2000 + seed)  # noqa: S311 - a test generator, not a secret
    pool = random_pool(r)
    spec = spec_for_pool(r)
    index = r.randrange(2, len(pool))
    victim = pool[index]
    if not victim.values:
        return
    gone = r.choice(sorted(victim.values))
    kept = {p: v for p, v in victim.values.items() if p != gone}
    name = victim.candidate_id.removeprefix("cand:")
    as_missing = material(name, **kept)
    as_conflict = material(name, conflicting=(gone,), **kept)
    missing = rank(spec, snapshot_of(*pool[:index], as_missing, *pool[index + 1 :]))
    conflict = rank(spec, snapshot_of(*pool[:index], as_conflict, *pool[index + 1 :]))
    assert missing.ranked == conflict.ranked and missing.exclusions == conflict.exclusions


def test_missing_never_substitutes_a_value_so_no_missing_candidate_passes_a_range() -> None:
    # F-04's other face: a missing value must not satisfy "band_gap >= 0" by reading as 0.
    snap = snapshot_of(material("mp-a", band_gap=0.0), material("mp-b", density=4.0))
    result = rank(spec_of(filters=[rng("band_gap", lo=0.0)]), snap)
    assert ids(result) == [cid("mp-a")]
    assert [(e.canonical_id, e.reason_code) for e in result.exclusions] == [
        (cid("mp-b"), "missing_required")
    ]


def test_the_missing_rules_are_all_honoured_in_one_ranking() -> None:
    snap = snapshot_of(
        material("mp-a", band_gap=3.0, density=4.0, energy_above_hull=0.1),
        material("mp-b", band_gap=3.5, density=5.0),  # no hull
        material("mp-c", band_gap=2.0, energy_above_hull=0.0),  # no density
    )
    prefs = [
        pref("band_gap"),
        pref("density", "minimize", 0.3, "exclude"),
        pref("energy_above_hull", "minimize", 0.3, "ignore"),
    ]
    outcome = rank_outcome(spec_of(prefs=prefs), snap, RankSettings())
    assert ids(outcome.result) == [cid("mp-b"), cid("mp-a")]
    assert [(e.canonical_id, e.criterion) for e in outcome.result.exclusions] == [
        (cid("mp-c"), "density")
    ]
