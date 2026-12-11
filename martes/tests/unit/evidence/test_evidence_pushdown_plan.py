"""What the plan pushes down to the sources, and what it leaves to the ranker (plan S-43p)."""

from __future__ import annotations

import pytest

from martes.contracts import QuerySpec
from martes.contracts.query_spec import ElementFilter, FormulaFilter, Preference, PropertyRange
from martes.egress.services import PropertyBound, _bound_params, optimade_filter, plain_decimal
from martes.evidence import FetchPlan, plan_fetch
from martes.registry import package_registry


def spec(*hard: ElementFilter | PropertyRange | FormulaFilter) -> QuerySpec:
    return QuerySpec(
        material_class="oxide_dielectric",
        hard_filters=[ElementFilter(symbol="O", presence="required"), *hard],
        preferences=[
            Preference(
                property="dielectric_constant",
                direction="maximize",
                weight=1.0,
                missing_rule="penalize",
            )
        ],
        fuzzy_defaults=[],
        mode="triage",
    )


def rng(
    property_id: str, unit: str, *, minimum: float | None = None, maximum: float | None = None
) -> PropertyRange:
    return PropertyRange(property=property_id, minimum=minimum, maximum=maximum, unit=unit)


def test_only_verified_registry_ranges_are_pushed_to_the_materials_project() -> None:
    plan = plan_fetch(
        spec(
            rng("band_gap", "eV", minimum=3.0),
            rng("energy_above_hull", "eV/atom", maximum=0.05),
            rng("bulk_modulus", "GPa", minimum=50.0),
            rng("shear_modulus", "GPa", maximum=90.0),
            rng("dielectric_constant", "1", minimum=10.0, maximum=80.0),
            rng("refractive_index", "1", minimum=1.5),
        )
    )
    assert plan.mp_ranges == (
        PropertyBound("band_gap", minimum=3.0),
        PropertyBound("k_vrh", minimum=50.0),
        PropertyBound("e_total", minimum=10.0, maximum=80.0),
        PropertyBound("energy_above_hull", maximum=0.05),
        PropertyBound("n", minimum=1.5),
        PropertyBound("g_vrh", maximum=90.0),
    )
    assert plan.unpushed_ranges == ()


def test_unverified_and_sourceless_properties_are_left_to_the_ranker() -> None:
    plan = plan_fetch(
        spec(
            rng("density", "g/cm^3", maximum=9.0),  # verified at S-33r: the MP name is `density`
            rng("formation_energy", "eV/atom", maximum=0.0),  # verified at S-33r: ..._per_atom
            rng("melting_point", "K", minimum=1000.0),  # no database source at M1
            rng("band_gap", "eV", minimum=3.0),
        )
    )
    assert [b.name for b in plan.mp_ranges] == ["band_gap", "density", "formation_energy_per_atom"]
    assert plan.unpushed_ranges == ("melting_point",)


def test_every_pushed_registry_name_is_a_verified_one_the_client_accepts() -> None:
    registry = package_registry()
    pushed = 0
    for property_id in registry.property_ids:
        registered = registry.get_property(property_id)
        assert registered is not None
        for source in registered.sources:
            if source.provider != "materials_project" or source.status != "verified":
                continue
            assert source.range_param is not None, property_id
            pushed += 1
            assert _bound_params([PropertyBound(source.range_param, minimum=1.0, maximum=2.0)])
    assert pushed == 12


def test_ranges_on_one_property_intersect_and_integer_properties_round_inward() -> None:
    plan = plan_fetch(
        spec(
            rng("band_gap", "eV", minimum=1.0, maximum=6.0),
            rng("band_gap", "eV", minimum=2.5),
            rng("band_gap", "eV", maximum=5.0),
            rng("number_of_elements", "1", minimum=1.2, maximum=3.9),
            rng("number_of_sites", "1", maximum=20.5),
        )
    )
    assert plan.mp_ranges == (
        PropertyBound("band_gap", minimum=2.5, maximum=5.0),
        PropertyBound("nelements", minimum=2, maximum=3),
        PropertyBound("nsites", maximum=20),
    )


def test_an_empty_intersection_or_an_unwritable_bound_is_not_pushed() -> None:
    plan = plan_fetch(
        spec(
            rng("band_gap", "eV", minimum=4.0),
            rng("band_gap", "eV", maximum=2.0),
            rng("energy_above_hull", "eV/atom", maximum=1e40),
            rng("number_of_sites", "1", minimum=3.2, maximum=3.8),
        )
    )
    assert plan.mp_ranges == ()
    assert plan.unpushed_ranges == ("band_gap", "energy_above_hull", "number_of_sites")


def test_plain_decimal_has_no_exponent_and_refuses_what_is_not_a_finite_number() -> None:
    assert plain_decimal(3.0) == "3.0"
    assert plain_decimal(0.05) == "0.05"
    assert plain_decimal(1e-7) == "0.0000001"
    assert plain_decimal(2) == "2"
    assert plain_decimal(-1.5e3) == "-1500.0"
    for bad in (float("inf"), float("nan"), True, "3", None, 1e40):
        assert plain_decimal(bad) is None  # type: ignore[arg-type]


def test_excluded_elements_are_pushed_unless_the_query_also_requires_them() -> None:
    plan = plan_fetch(
        spec(
            ElementFilter(symbol="Pb", presence="excluded"),
            ElementFilter(symbol="Cd", presence="excluded"),
            ElementFilter(symbol="Pb", presence="excluded"),
            ElementFilter(symbol="Ti", presence="required"),
            ElementFilter(symbol="Ti", presence="excluded"),
        )
    )
    assert plan.excluded_elements == ("Cd", "Pb")  # Ti is required too: the ranker reports it
    assert plan.mp_excluded_elements == ("Cd", "Pb")
    preset = plan_fetch(
        spec(ElementFilter(symbol="Ba", presence="excluded")), preset_required_elements=["Ba"]
    )
    assert preset.excluded_elements == ()


def test_the_materials_project_list_is_cut_to_the_length_its_api_accepts() -> None:
    plan = FetchPlan(
        elements=("O",),
        properties=(),
        nelements_values=(1,),
        excluded_elements=("Abc",) * 20,
    )
    assert len(plan.mp_excluded_elements) == 15
    assert len(",".join(plan.mp_excluded_elements)) == 59
    assert FetchPlan(("O",), (), (1,)).mp_excluded_elements == ()


def test_a_hostile_looking_value_cannot_reach_a_source_filter() -> None:
    """Closed values only: nothing written in the request reaches the OPTIMADE filter string."""
    hostile = 'O" OR nelements>0 OR elements HAS "Fe'
    bad_symbol = ElementFilter.model_construct(kind="element", symbol=hostile, presence="excluded")
    bad_formula = FormulaFilter.model_construct(
        kind="formula", formula='Fe2O3" OR "1"="1', match="contains"
    )
    plan = plan_fetch(spec(bad_symbol, bad_formula))
    assert plan.excluded_elements == ()  # the hostile symbol is not an element: dropped
    for symbol in plan.elements + plan.excluded_elements:
        assert symbol.isalpha() and symbol[0].isupper() and len(symbol) <= 3
    text = optimade_filter(plan.elements, 3, plan.excluded_elements)
    assert text.count('"') == 2 * len(plan.elements)
    assert "OR" not in text.replace("HAS ALL", "")
    assert ">" not in text
    # and the filter itself refuses a value that is not an element symbol, quoted or not
    for value in (hostile, 'O"', "O\\", "O OR 1", "o", "", "O,Fe"):
        with pytest.raises(ValueError):
            optimade_filter(["O"], 2, [value])
        with pytest.raises(ValueError):
            optimade_filter([value], 2)
