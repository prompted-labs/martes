"""What the fetch and the dossier know reaches the ranker and the result (plan S-47; DoD 3, 5).

The space groups of the fetch outcome go to the dossier (the candidate id and the
``no_space_group`` caveat follow), a candidate the dossier skips is a coverage gap, and the preset
(explicit, configured, or the material class's own default) fixes which elements the fetch is
told the preset requires.
"""

from __future__ import annotations

from typing import Any

import pytest

from martes.evidence import EvidenceQueryUnderspecified
from martes.orchestrate import TriageOptions
from martes.orchestrate.settings import resolve_preset
from martes.registry import package_registry
from martes.state import RunRow
from martes.state import read_run as _read_run


def read_run(database: Any, run_id: str) -> RunRow:
    row = _read_run(database, run_id)
    assert row is not None
    return row


def doc(record_id: str, formula: str, **over: Any) -> dict[str, Any]:
    return {
        "material_id": record_id,
        "formula_pretty": formula,
        "e_total": 30.5,
        "band_gap": 3.2,
        "energy_above_hull": 0.01,
        "nelements": 3,
        "nsites": 5,
        **over,
    }


def test_the_space_groups_of_the_fetch_reach_the_dossier(world: Any) -> None:
    world.mp.docs = [
        doc("mp-1", "BaTiO3", symmetry={"number": 221, "symbol": "Pm-3m"}),
        doc("mp-2", "SrTiO3"),
    ]

    result = world.run().result

    by_id = {c.canonical_id: c for c in result.candidates}
    assert set(by_id) == {"cand:BaO3Ti:sg221", "cand:materials_project:mp-2"}
    assert "no_space_group" not in by_id["cand:BaO3Ti:sg221"].caveats
    assert "no_space_group" in by_id["cand:materials_project:mp-2"].caveats


def test_a_candidate_the_dossier_cannot_carry_is_a_named_gap_not_a_silent_drop(
    world: Any,
) -> None:
    # seventeen distinct elements: more than a dossier can list
    many = "HHeLiBeBCNOFNeNaMgAlSiPSCl"
    world.mp.docs = [doc("mp-1", "BaTiO3"), doc("mp-9", many)]

    result = world.run().result

    assert "dossier_skipped_too_many_elements" in result.coverage.gaps
    assert [c.canonical_id for c in result.candidates] == ["cand:materials_project:mp-1"]


@pytest.mark.parametrize(
    ("material_class", "expected"),
    [
        ("oxide_dielectric", "oxide_dielectric"),
        ("wide_gap_semiconductor", "wide_gap_semiconductor"),
        ("structural_alloy", "stiff_light_structural"),
    ],
)
def test_the_preset_defaults_to_the_material_classs_own(
    world: Any, material_class: str, expected: str
) -> None:
    spec = world.daemon.spec.model_copy(update={"material_class": material_class})
    registry = package_registry()

    assert resolve_preset(spec, None, registry) == expected
    assert resolve_preset(spec, "wide_gap_semiconductor", registry) == "wide_gap_semiconductor"


def without_element_filter(world: Any) -> None:
    """The interpreted spec names no element: only a preset can ask the fetch for oxygen."""
    spec = world.daemon.spec
    world.daemon.spec = spec.model_copy(
        update={"hard_filters": [f for f in spec.hard_filters if not hasattr(f, "symbol")]}
    )


def test_the_presets_required_elements_are_told_to_the_fetch(world: Any) -> None:
    without_element_filter(world)

    world.run()

    # oxide_dielectric requires oxygen: the Materials Project is asked for it
    assert [q["elements"] for q in world.mp.queries] == [["O"]]


def test_an_explicit_preset_replaces_the_material_classs_default(world: Any) -> None:
    without_element_filter(world)

    # that preset requires no element and the spec names none: no source can be asked (exit 4)
    with pytest.raises(EvidenceQueryUnderspecified):
        world.run(options=TriageOptions(preset="stiff_light_structural"))

    assert world.mp.calls == 0
    row = read_run(world.database, "orch1")
    assert (row.status, row.exit_code) == ("failed", 4)
