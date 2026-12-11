"""``martes.dossier/2`` (§4.7) and F-RK1: paper evidence fuses, a DB-only fixture keeps its rank.

The ``/2`` builder keeps the ``/1`` database path and adds the paper observations the identity
join matched, deciding status and the single ranking value with the agreement rule. Because the
database-only path is unchanged, a database-only fixture ranks exactly as it did under ``/1``:
that is the recorded ``rank_list_hash`` this file pins.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence
from importlib.resources import files
from typing import Literal, cast

import pytest

from martes.contracts import EvidenceRecord
from martes.contracts.dossier import Dossier
from martes.contracts.dossier_v2 import DossierV2, MatchClass
from martes.contracts.fusion_policy import FusionPolicy, load_fusion_policy
from martes.contracts.query_spec import QuerySpec
from martes.dossier import DossierBuild, DossierError, SpaceGroups, build_dossiers
from martes.dossier.build import DossierBuildV2, build_dossiers_v2
from martes.evidence import EvidenceSnapshot
from martes.fusion.agreement import PaperObservation
from martes.hazards import HazardList, load_hazard_list
from martes.rank import candidates_from_dossiers, rank
from martes.rank.errors import RankInputInvalid
from martes.registry import package_registry
from martes.state import StoredEvidence


def shipped_policy() -> FusionPolicy:
    raw = files("martes.fusion").joinpath("fusion_policy.json").read_text(encoding="utf-8")
    return load_fusion_policy(json.loads(raw))


def make(
    n: int,
    formula: str,
    prop: str | None,
    value: float | None,
    provider: str = "materials_project",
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
        record=evidence, fetch_run_id="run1", anchor="field", body_sha256="c" * 64
    )


def snapshot_of(*rows: StoredEvidence) -> EvidenceSnapshot:
    ordered = tuple(sorted(rows, key=lambda r: r.record.evidence_id))
    return EvidenceSnapshot(snapshot_id="a" * 64, registry_version="1.0.0", records=ordered)


def same_space_group(rows: Sequence[StoredEvidence]) -> SpaceGroups:
    return {(r.record.provider, r.record.source_record_id): 1 for r in rows}


def build_v1(
    rows: list[StoredEvidence],
    hazards: HazardList,
    properties: tuple[str, ...] = ("band_gap",),
    space_groups: SpaceGroups | None = None,
) -> DossierBuild:
    groups = space_groups if space_groups is not None else same_space_group(rows)
    return build_dossiers(
        snapshot_of(*rows), properties=properties, hazards=hazards, space_groups=groups
    )


def build_v2(
    rows: list[StoredEvidence],
    hazards: HazardList,
    properties: tuple[str, ...] = ("band_gap",),
    *,
    paper: Mapping[str, Sequence[PaperObservation]] | None = None,
    policy: FusionPolicy | None = None,
    space_groups: SpaceGroups | None = None,
) -> DossierBuildV2:
    groups = space_groups if space_groups is not None else same_space_group(rows)
    return build_dossiers_v2(
        snapshot_of(*rows),
        properties=properties,
        hazards=hazards,
        policy=shipped_policy() if policy is None else policy,
        paper=paper,
        space_groups=groups,
    )


def only_v2(built: DossierBuildV2) -> DossierV2:
    assert len(built.dossiers) == 1 and built.skipped == ()
    return built.dossiers[0]


def paper(
    index: int,
    value: float | None,
    *,
    property_id: str = "band_gap",
    match_class: MatchClass = "exact_unique",
    ingested: bool = False,
) -> PaperObservation:
    registered = package_registry().get_property(property_id)
    unit = None if registered is None else registered.unit
    kind: Literal["claim", "value"] = "claim" if value is None else "value"
    return PaperObservation(
        property_id=property_id,
        evidence_id=f"val_{index:032x}",
        kind=kind,
        match_class=match_class,
        value=value,
        unit=unit,
        ingested_this_run=ingested,
    )


@pytest.fixture(scope="module")
def hazards() -> HazardList:
    return load_hazard_list()


# --- the database path is unchanged ---------------------------------------------------------


def test_a_database_only_property_is_observed_from_the_database_with_db_only_agreement(
    hazards: HazardList,
) -> None:
    dossier = only_v2(build_v2([make(1, "O2Si", "band_gap", 5.7)], hazards))
    prop = dossier.properties[0]
    assert (prop.status, prop.agreement) == ("observed", "db_only")
    assert prop.ranking_value is not None
    assert (prop.ranking_value.value, prop.ranking_value.source) == (5.7, "mp")
    assert [observation.kind for observation in prop.observations] == ["database"]


def test_two_database_providers_that_agree_keep_the_lower_median(hazards: HazardList) -> None:
    rows = [
        make(1, "O2Si", "band_gap", 5.70),
        make(2, "O2Si", "band_gap", 5.75, provider="optimade"),
    ]
    prop = only_v2(build_v2(rows, hazards)).properties[0]
    assert prop.ranking_value is not None
    assert (prop.ranking_value.value, prop.ranking_value.source) == (5.70, "mp")


def test_a_database_conflict_never_becomes_a_ranking_value(hazards: HazardList) -> None:
    rows = [
        make(1, "O2Si", "band_gap", 1.0),
        make(2, "O2Si", "band_gap", 9.0, provider="optimade"),
    ]
    prop = only_v2(build_v2(rows, hazards)).properties[0]
    assert (prop.status, prop.ranking_value) == ("conflicting", None)


def test_a_missing_property_carries_no_ranking_value_and_no_observation(
    hazards: HazardList,
) -> None:
    dossier = only_v2(build_v2([make(1, "O2Si", None, None)], hazards, ("band_gap",)))
    prop = dossier.properties[0]
    assert (prop.status, prop.ranking_value, prop.observations) == ("missing", None, [])
    assert dossier.missing_fields == ["band_gap"]


# --- paper evidence ------------------------------------------------------------------------


def test_a_paper_only_value_ranks_with_the_paper_as_its_source(hazards: HazardList) -> None:
    dossier = only_v2(
        build_v2(
            [make(1, "O2Si", None, None)],
            hazards,
            paper={"cand:O2Si:sg1": [paper(1, 3.2)]},
        )
    )
    prop = dossier.properties[0]
    assert (prop.status, prop.agreement) == ("observed", "paper_only")
    assert prop.ranking_value is not None
    assert (prop.ranking_value.value, prop.ranking_value.source) == (3.2, "paper")
    assert prop.ranking_value.evidence_ids == [f"val_{1:032x}"]
    observation = prop.observations[0]
    assert (observation.source, observation.kind, observation.match_class) == (
        "paper",
        "value",
        "exact_unique",
    )
    assert observation.caveats == ["paper_only_value"]


def test_a_db_and_paper_disagreement_keeps_the_database_value_and_caveats_the_paper(
    hazards: HazardList,
) -> None:
    rows = [make(1, "O2Si", "band_gap", 5.0)]
    dossier = only_v2(build_v2(rows, hazards, paper={"cand:O2Si:sg1": [paper(1, 9.0)]}))
    prop = dossier.properties[0]
    assert (prop.status, prop.agreement) == ("observed", "db_paper_disagrees")
    assert prop.ranking_value is not None and prop.ranking_value.value == 5.0
    by_source = {observation.source: observation for observation in prop.observations}
    assert by_source["paper"].caveats == ["paper_disagrees"]


def test_a_paper_ingested_this_run_is_caveated_as_unreviewed(hazards: HazardList) -> None:
    dossier = only_v2(
        build_v2(
            [make(1, "O2Si", None, None)],
            hazards,
            paper={"cand:O2Si:sg1": [paper(1, 3.2, ingested=True)]},
        )
    )
    caveats = dossier.properties[0].observations[0].caveats
    assert caveats == ["ingested_this_run", "paper_only_value"]


def test_an_ambiguous_paper_value_never_ranks_and_the_cell_reason_is_recorded(
    hazards: HazardList,
) -> None:
    dossier = only_v2(
        build_v2(
            [make(1, "O2Si", None, None)],
            hazards,
            paper={"cand:O2Si:sg1": [paper(1, 3.2, match_class="polymorph_ambiguous")]},
        )
    )
    prop = dossier.properties[0]
    assert (prop.status, prop.agreement) == ("missing", "polymorph_unresolved")
    assert prop.ranking_value is None
    # A missing property carries no observations (the contract), so the cell reason, not the
    # dossier, records the polymorph.
    assert prop.observations == []


def test_an_unmatched_paper_item_is_never_attached_to_a_candidate(hazards: HazardList) -> None:
    # An ``unmatched`` item belongs to no candidate; it may only serve an ``ask`` target of that
    # composition, so the dossier neither observes nor ranks it.
    dossier = only_v2(
        build_v2(
            [make(1, "O2Si", None, None)],
            hazards,
            paper={"cand:O2Si:sg1": [paper(1, 3.2, match_class="unmatched")]},
        )
    )
    prop = dossier.properties[0]
    assert (prop.status, prop.agreement) == ("missing", "db_only")
    assert prop.observations == []


def test_the_fused_builders_named_error_is_closed_and_quotes_no_input() -> None:
    # The ``/2`` builder wraps a contract-refused agreement outcome as ``agreement_invalid``; the
    # code is closed, the message is fixed and the exit is 4 (the builder's own validation class).
    error = DossierError("agreement_invalid")
    assert (error.reason_code, error.exit_code) == ("agreement_invalid", 4)
    assert str(error) == "an agreement outcome does not satisfy its contract"
    with pytest.raises(ValueError):
        DossierError("not_a_reason")


# --- the rank adapter -----------------------------------------------------------------------


def test_the_adapter_reads_ranking_value_and_keeps_paper_ids_apart(hazards: HazardList) -> None:
    dossier = only_v2(
        build_v2(
            [make(1, "O2Si", None, None)],
            hazards,
            paper={"cand:O2Si:sg1": [paper(1, 3.2)]},
        )
    )
    (candidate,) = candidates_from_dossiers([dossier])
    assert candidate.value_of("band_gap") == 3.2
    # The composition's own database id stays in ``evidence_ids``; the paper id does not.
    assert candidate.evidence_ids == ("db:materials_project:0000000000000001",)
    assert candidate.paper_evidence_ids == (f"val_{1:032x}",)


def test_a_paper_id_outside_the_snapshot_members_is_foreign_evidence(hazards: HazardList) -> None:
    dossier = only_v2(
        build_v2(
            [make(1, "O2Si", None, None)],
            hazards,
            paper={"cand:O2Si:sg1": [paper(1, 3.2)]},
        )
    )
    with pytest.raises(RankInputInvalid) as raised:
        candidates_from_dossiers([dossier], paper_members=())
    assert raised.value.reason_code == "dossier_foreign_evidence"


# --- F-RK1 ----------------------------------------------------------------------------------


SPEC = QuerySpec.model_validate(
    {
        "material_class": "oxide_dielectric",
        "hard_filters": [],
        "preferences": [
            {
                "property": "band_gap",
                "direction": "maximize",
                "weight": 0.6,
                "missing_rule": "penalize",
            },
            {
                "property": "density",
                "direction": "minimize",
                "weight": 0.4,
                "missing_rule": "penalize",
            },
        ],
        "fuzzy_defaults": [],
        "mode": "triage",
    }
)

RK_ROWS = [
    make(1, "O2Si", None, None, record="mp-1"),
    make(2, "O2Si", "band_gap", 5.7, record="mp-1"),
    make(3, "O2Si", "density", 2.2, record="mp-1"),
    make(4, "BaO3Ti", None, None, record="mp-2"),
    make(5, "BaO3Ti", "band_gap", 3.2, record="mp-2"),
    make(6, "BaO3Ti", "density", 6.0, record="mp-2"),
    make(7, "O2Ti", None, None, record="mp-3"),
    make(8, "O2Ti", "band_gap", 3.0, record="mp-3"),
]

# The database-only fixture's recorded rank hash, taken from the M1-shape path and pinned here.
RECORDED_RANK_LIST_HASH = "012cbbeed819fe70d778cdc7453923a7969b92cf58cbbe79d2240387ec4ef80d"


def test_f_rk1_a_database_only_fixture_keeps_its_recorded_rank_list_hash(
    hazards: HazardList,
) -> None:
    rows = RK_ROWS
    v1 = build_v1(rows, hazards, ("band_gap", "density"))
    v2 = build_v2(rows, hazards, ("band_gap", "density"))
    snapshot = snapshot_of(*rows)
    # The ranker's public annotation still says ``Sequence[Dossier]``; the adapter it calls
    # accepts ``/2`` dossiers, and BW-1 widens that annotation when it wires the fused path.
    as_v1 = cast("list[Dossier]", list(v2.dossiers))
    from_v2 = rank(SPEC, snapshot, as_v1)
    from_v1 = rank(SPEC, snapshot, v1.dossiers)
    assert from_v2.rank_list_hash == from_v1.rank_list_hash
    assert from_v2.rank_list_hash == RECORDED_RANK_LIST_HASH


def test_the_adapter_gives_the_same_candidates_for_both_dossier_shapes(hazards: HazardList) -> None:
    rows = RK_ROWS
    v1 = build_v1(rows, hazards, ("band_gap", "density"))
    v2 = build_v2(rows, hazards, ("band_gap", "density"))
    assert candidates_from_dossiers(v2.dossiers) == candidates_from_dossiers(v1.dossiers)
