"""What the sources are asked, from a QuerySpec (plan S-43)."""

from __future__ import annotations

import pytest

from martes.contracts import QuerySpec
from martes.contracts.query_spec import ElementFilter, FormulaFilter, Preference, PropertyRange
from martes.evidence import (
    MAX_NELEMENTS_VALUES,
    EvidenceError,
    EvidenceQueryUnderspecified,
    FetchPlan,
    is_tainted,
    plan_fetch,
)


def pref(name: str, weight: float = 0.5) -> Preference:
    return Preference(property=name, direction="maximize", weight=weight, missing_rule="penalize")


def spec(
    *hard: ElementFilter | PropertyRange | FormulaFilter, prefs: list[Preference] | None = None
) -> QuerySpec:
    return QuerySpec(
        material_class="oxide_dielectric",
        hard_filters=list(hard),
        preferences=prefs if prefs is not None else [pref("dielectric_constant")],
        fuzzy_defaults=[],
        mode="triage",
    )


def required(symbol: str) -> ElementFilter:
    return ElementFilter(symbol=symbol, presence="required")


def test_the_plan_takes_required_elements_properties_and_element_counts() -> None:
    plan = plan_fetch(
        spec(
            required("Ti"),
            required("O"),
            ElementFilter(symbol="Pb", presence="excluded"),
            PropertyRange(property="band_gap", minimum=3.0, unit="eV"),
            prefs=[pref("dielectric_constant"), pref("number_of_elements", 0.2)],
        )
    )
    assert plan.elements == ("O", "Ti")
    assert plan.properties == ("band_gap", "dielectric_constant", "number_of_elements")
    assert plan.nelements_values == (2, 3, 4)
    assert plan.fields_for("materials_project") == (
        "band_gap",
        "e_total",
        "nelements",
    )
    assert plan.fields_for("optimade") == ("nelements",)


def test_the_preset_elements_and_a_formula_filters_elements_are_required() -> None:
    plan = plan_fetch(
        spec(FormulaFilter(formula="BaTiO3", match="contains")),
        preset_required_elements=("O",),
    )
    assert plan.elements == ("Ba", "O", "Ti")


def test_a_query_with_no_required_element_cannot_be_asked() -> None:
    with pytest.raises(EvidenceQueryUnderspecified) as exc:
        plan_fetch(spec(ElementFilter(symbol="Pb", presence="excluded")))
    assert exc.value.reason_code == "no_required_elements"
    assert isinstance(exc.value, EvidenceError)
    assert "Pb" not in str(exc.value)
    with pytest.raises(EvidenceQueryUnderspecified) as exc:
        plan_fetch(
            spec(required("O")),
            preset_required_elements=(
                "H",
                "He",
                "Li",
                "Be",
                "B",
                "C",
                "N",
                "F",
                "Ne",
                "Na",
                "Mg",
                "Al",
                "Si",
                "P",
                "S",
                "Cl",
                "Ar",
            ),
        )
    assert exc.value.reason_code == "too_many_required_elements"


def test_the_element_count_window_follows_the_spec_and_is_capped() -> None:
    plan = plan_fetch(
        spec(
            required("O"),
            PropertyRange(property="number_of_elements", minimum=3.0, maximum=4.0, unit="1"),
        )
    )
    assert plan.nelements_values == (3, 4)
    wide = plan_fetch(
        spec(
            required("O"),
            PropertyRange(property="number_of_elements", minimum=1.0, maximum=40.0, unit="1"),
        )
    )
    assert len(wide.nelements_values) == MAX_NELEMENTS_VALUES
    assert wide.nelements_values[0] == 1
    empty = plan_fetch(
        spec(
            required("O"),
            required("Ti"),
            PropertyRange(property="number_of_elements", maximum=1.0, unit="1"),
        )
    )
    assert empty.nelements_values == ()
    assert plan_fetch(spec(required("O")), nelements_span=1).nelements_values == (1,)
    for bad in (0, MAX_NELEMENTS_VALUES + 1, True):
        with pytest.raises(ValueError):
            plan_fetch(spec(required("O")), nelements_span=bad)


def test_a_plan_is_built_from_a_query_spec_only_and_is_tainted() -> None:
    with pytest.raises(TypeError):
        plan_fetch({"material_class": "oxide_dielectric"})  # type: ignore[arg-type]
    plan = plan_fetch(spec(required("O")))
    assert isinstance(plan, FetchPlan)
    assert is_tainted(plan)
    assert (plan.persist_text, plan.payload_class) == ("never", "request_derived")
    assert "O" not in repr(plan).replace("FetchPlan", "")
    assert "dielectric" not in repr(plan)
