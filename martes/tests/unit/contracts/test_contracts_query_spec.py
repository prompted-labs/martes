"""``QuerySpec`` shape and its no-free-text property (S-07, S-33)."""

from __future__ import annotations

from typing import Any

import pytest
from pydantic import ValidationError

from martes.contracts.query_spec import QuerySpec


def _valid() -> dict[str, Any]:
    return {
        "material_class": "oxide_dielectric",
        "hard_filters": [
            {"kind": "property_range", "property": "band_gap", "minimum": 1.0, "unit": "eV"},
            {"kind": "element", "symbol": "Li", "presence": "required"},
            {"kind": "element", "symbol": "Pb", "presence": "excluded"},
            {"kind": "formula", "formula": "LiFePO4", "match": "contains"},
        ],
        "preferences": [
            {
                "property": "dielectric_constant",
                "direction": "maximize",
                "weight": 0.7,
                "missing_rule": "penalize",
            }
        ],
        "fuzzy_defaults": [{"property": "band_gap", "term_id": "high", "value": 3.0, "unit": "eV"}],
        "mode": "triage",
    }


def _walk(node: Any) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    if isinstance(node, dict):
        found.append(node)
        for value in node.values():
            found.extend(_walk(value))
    elif isinstance(node, list):
        for item in node:
            found.extend(_walk(item))
    return found


def test_valid_spec_round_trips_through_json() -> None:
    spec = QuerySpec.model_validate(_valid())
    again = QuerySpec.model_validate_json(spec.model_dump_json())
    assert again == spec
    assert spec.mode == "triage"


def test_schema_has_no_free_text_field() -> None:
    """Every string in the schema, including nested models, is a pattern or a closed enum."""
    strings = [n for n in _walk(QuerySpec.model_json_schema()) if n.get("type") == "string"]
    assert strings, "the schema should contain string fields"
    for node in strings:
        assert "pattern" in node or "enum" in node or "const" in node, node
        if "pattern" in node:
            assert "maxLength" in node, node


def test_schema_has_no_unbounded_array() -> None:
    arrays = [n for n in _walk(QuerySpec.model_json_schema()) if n.get("type") == "array"]
    assert arrays
    assert all("maxItems" in node for node in arrays)


REQUEST_TEXT = "find me a cathode material with high conductivity for my lab"


@pytest.mark.parametrize(
    "mutate",
    [
        lambda d: d.update(material_class=REQUEST_TEXT),
        lambda d: d.update(material_class="Cathode"),
        lambda d: d.update(request_text=REQUEST_TEXT),
        lambda d: d.update(notes="anything"),
        lambda d: d["hard_filters"][0].update(property=REQUEST_TEXT),
        lambda d: d["hard_filters"][0].update(unit="electron volts please"),
        lambda d: d["hard_filters"][1].update(symbol="Xx"),
        lambda d: d["hard_filters"][1].update(symbol="lithium"),
        lambda d: d["hard_filters"][3].update(formula="Li Fe PO4"),
        lambda d: d["hard_filters"][3].update(formula="Qz2O"),
        lambda d: d["preferences"][0].update(rationale=REQUEST_TEXT),
        lambda d: d["preferences"][0].update(direction="more"),
        lambda d: d["preferences"][0].update(weight=0),
        lambda d: d["preferences"][0].update(weight=1.5),
        lambda d: d["preferences"][0].update(weight=float("nan")),
        lambda d: d["preferences"][0].update(missing_rule="guess"),
        lambda d: d["fuzzy_defaults"][0].update(term_id=REQUEST_TEXT),
        lambda d: d.update(mode="chat"),
        lambda d: d.pop("mode"),
        lambda d: d.update(hard_filters=[{"kind": "free_text", "text": REQUEST_TEXT}]),
        lambda d: d["hard_filters"].extend(d["hard_filters"] * 10),
    ],
)
def test_malformed_or_text_bearing_specs_are_refused(mutate: Any) -> None:
    data = _valid()
    mutate(data)
    with pytest.raises(ValidationError):
        QuerySpec.model_validate(data)


def test_property_range_needs_a_bound_and_ordered() -> None:
    data = _valid()
    data["hard_filters"] = [{"kind": "property_range", "property": "density", "unit": "g/cm^3"}]
    with pytest.raises(ValidationError):
        QuerySpec.model_validate(data)
    data["hard_filters"] = [
        {
            "kind": "property_range",
            "property": "density",
            "minimum": 5,
            "maximum": 2,
            "unit": "g/cm^3",
        }
    ]
    with pytest.raises(ValidationError):
        QuerySpec.model_validate(data)


def test_spec_is_immutable() -> None:
    spec = QuerySpec.model_validate(_valid())
    with pytest.raises(ValidationError):
        spec.mode = "ask"


# ---- S-33: the spec is bound to the C-20 registry -------------------------------------------


def _properties_of(schema: dict[str, Any]) -> list[dict[str, Any]]:
    return [
        node
        for node in _walk(schema)
        if "enum" in node and node.get("type") == "string" and "pattern" in node
    ]


def test_registry_bound_fields_are_closed_enums_in_the_schema() -> None:
    from martes.registry import package_registry

    registry = package_registry()
    schema = QuerySpec.model_json_schema()
    enums = [tuple(node["enum"]) for node in _properties_of(schema)]
    assert tuple(registry.material_class_ids) in enums
    assert tuple(registry.property_ids) in enums
    assert registry.fuzzy_term_ids in enums
    assert enums.count(tuple(registry.property_ids)) == 3, "range, preference and fuzzy default"


def test_schema_free_text_check_covers_every_string_after_binding() -> None:
    for node in _walk(QuerySpec.model_json_schema()):
        if node.get("type") == "string":
            assert "pattern" in node or "enum" in node or "const" in node, node


@pytest.mark.parametrize(
    "mutate",
    [
        lambda d: d.update(material_class="cathode_oxide"),
        lambda d: d["hard_filters"][0].update(property="ionic_conductance"),
        lambda d: d["preferences"][0].update(property="coolness"),
        lambda d: d["fuzzy_defaults"][0].update(property="coolness"),
        lambda d: d["fuzzy_defaults"][0].update(term_id="spiffy"),
        lambda d: d["hard_filters"][0].update(unit="meV"),
        lambda d: d["hard_filters"][0].update(unit="g/cm^3"),
        lambda d: d["fuzzy_defaults"][0].update(unit="meV"),
        lambda d: d["fuzzy_defaults"][0].update(value=2.5),
        lambda d: d["fuzzy_defaults"][0].update(term_id="stable"),
        lambda d: d["hard_filters"][0].update(kind="free_text"),
        lambda d: d["hard_filters"][0].pop("kind"),
    ],
)
def test_values_outside_the_registry_are_refused(mutate: Any) -> None:
    data = _valid()
    mutate(data)
    with pytest.raises(ValidationError):
        QuerySpec.model_validate(data)


def test_every_registry_property_and_class_is_accepted() -> None:
    from martes.registry import package_registry

    registry = package_registry()
    for cls in registry.material_classes:
        data = _valid()
        data["material_class"] = cls.id
        assert QuerySpec.model_validate(data).material_class == cls.id
    for prop in registry.properties:
        data = _valid()
        data["hard_filters"] = [
            {"kind": "property_range", "property": prop.id, "maximum": 1.0, "unit": prop.unit}
        ]
        data["preferences"] = [
            {"property": prop.id, "direction": "minimize", "weight": 0.5, "missing_rule": "ignore"}
        ]
        data["fuzzy_defaults"] = []
        assert QuerySpec.model_validate(data).hard_filters[0].property == prop.id  # type: ignore[union-attr]
    for term in registry.fuzzy_terms:
        data = _valid()
        data["fuzzy_defaults"] = [
            {
                "property": term.property,
                "term_id": term.term_id,
                "value": term.value,
                "unit": term.unit,
            }
        ]
        assert QuerySpec.model_validate(data).fuzzy_defaults[0].term_id == term.term_id


def test_a_non_oxide_generalisation_spec_validates_with_no_code_change() -> None:
    data = {
        "material_class": "wide_gap_semiconductor",
        "hard_filters": [
            {"kind": "property_range", "property": "band_gap", "minimum": 3.0, "unit": "eV"},
            {"kind": "element", "symbol": "Pb", "presence": "excluded"},
        ],
        "preferences": [
            {
                "property": "band_gap",
                "direction": "maximize",
                "weight": 0.6,
                "missing_rule": "penalize",
            },
            {
                "property": "energy_above_hull",
                "direction": "minimize",
                "weight": 0.4,
                "missing_rule": "penalize",
            },
        ],
        "fuzzy_defaults": [],
        "mode": "triage",
    }
    assert QuerySpec.model_validate(data).material_class == "wide_gap_semiconductor"
