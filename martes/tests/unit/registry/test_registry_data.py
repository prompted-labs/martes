"""The shipped C-20 registry: content, tree hash, and agreement with the contracts (S-33)."""

from __future__ import annotations

import ast
import hashlib
import json
import re
from pathlib import Path
from typing import Any

import pytest
from pydantic import TypeAdapter

import martes.registry as registry_pkg
from martes.contracts import QuerySpec
from martes.contracts._types import Unit
from martes.registry import REGISTRY_FILES, package_registry, registry_tree_sha256

REGISTRY_DIR = Path(registry_pkg.__file__).resolve().parent
DATA_DIR = REGISTRY_DIR / "data"
FIXTURE_01 = (
    Path(registry_pkg.__file__).resolve().parents[1]
    / "fixtures"
    / "contracts"
    / "query_spec"
    / "01.json"
)

# Recorded for S-59 (the freeze bundle). The registry is final for PT-10: any edit to any file
# under registry/data/ moves this value, which is the point. Update it only by a reviewed change.
REGISTRY_TREE_SHA256 = "3741f28a834a04175955223ef4245c788060d9fdf3b033beb533fc335b85de18"


def _independent_tree_hash() -> str:
    lines = ""
    for path in sorted(p for p in DATA_DIR.rglob("*") if p.is_file()):
        rel = path.relative_to(DATA_DIR).as_posix()
        lines += f"{rel}\t{hashlib.sha256(path.read_bytes()).hexdigest()}\n"
    return hashlib.sha256(lines.encode("utf-8")).hexdigest()


def test_tree_hash_follows_the_documented_algorithm() -> None:
    assert registry_tree_sha256() == _independent_tree_hash()
    assert package_registry().tree_sha256 == _independent_tree_hash()


def test_tree_hash_is_pinned() -> None:
    assert registry_tree_sha256() == REGISTRY_TREE_SHA256


def test_the_data_tree_is_exactly_the_five_files() -> None:
    names = sorted(p.relative_to(DATA_DIR).as_posix() for p in DATA_DIR.rglob("*") if p.is_file())
    assert names == sorted(REGISTRY_FILES)


def test_registry_never_imports_the_contracts() -> None:
    for source in REGISTRY_DIR.glob("*.py"):
        tree = ast.parse(source.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                module = ("." * node.level) + (node.module or "")
                assert "contracts" not in module, (source.name, module)
            elif isinstance(node, ast.Import):
                assert all("contracts" not in a.name for a in node.names), source.name


def test_version_is_a_semver_and_matches_the_meta_file() -> None:
    meta = json.loads((DATA_DIR / "registry.json").read_text("utf-8"))
    assert package_registry().registry_version == meta["registry_version"] == "1.0.0"


def test_every_m0_vocabulary_item_is_still_present_in_the_same_order() -> None:
    old: dict[str, Any] = json.loads(FIXTURE_01.read_text("utf-8"))["vocabulary"]
    new = package_registry().vocabulary()

    def in_order(small: list[Any], big: list[Any]) -> bool:
        it = iter(big)
        return all(item in it for item in small)

    assert in_order(old["material_classes"], new["material_classes"])
    assert in_order(old["properties"], new["properties"])
    assert in_order(old["fuzzy_terms"], new["fuzzy_terms"])
    assert new["fuzzy_terms"][: len(old["fuzzy_terms"])] == old["fuzzy_terms"]


def test_vocabulary_has_the_shape_the_interpret_prompt_expects() -> None:
    vocabulary = package_registry().vocabulary()
    assert set(vocabulary) == {"material_classes", "properties", "fuzzy_terms"}
    assert all(set(p) == {"id", "unit"} for p in vocabulary["properties"])
    assert all(
        set(t) == {"term_id", "property", "value", "unit", "bound"}
        for t in vocabulary["fuzzy_terms"]
    )
    json.dumps(vocabulary)


def test_the_unspecified_class_exists_and_is_last() -> None:
    assert package_registry().material_class_ids[-1] == "unspecified"


def test_the_oxide_dielectric_class_and_preset_exist() -> None:
    registry = package_registry()
    cls = registry.get_material_class("oxide_dielectric")
    preset = registry.get_preset("oxide_dielectric")
    assert cls is not None and preset is not None
    assert cls.oxide_class is True
    assert cls.default_preset == "oxide_dielectric"
    assert preset.material_class == "oxide_dielectric"
    assert preset.required_elements == ["O"]
    primary = {c.property for c in preset.criteria if c.role == "primary"}
    assert primary == {"dielectric_constant", "band_gap", "energy_above_hull"}
    assert "number_of_elements" in {c.property for c in preset.criteria}


def test_at_least_two_presets_differ_from_oxide_dielectric_in_a_primary_property() -> None:
    registry = package_registry()
    oxide = registry.get_preset("oxide_dielectric")
    assert oxide is not None
    oxide_primary = {c.property for c in oxide.criteria if c.role == "primary"}
    others = [p for p in registry.presets if p.id != "oxide_dielectric"]
    differing = [
        p
        for p in others
        if {c.property for c in p.criteria if c.role == "primary"} != oxide_primary
    ]
    assert len(differing) >= 2
    assert all(not registry.get_material_class(p.material_class).oxide_class for p in differing)  # type: ignore[union-attr]


def test_only_the_oxide_dielectric_class_is_oxide_specific() -> None:
    oxide = [c.id for c in package_registry().material_classes if c.oxide_class]
    assert oxide == ["oxide_dielectric"]


def test_every_preset_criterion_is_a_valid_query_spec_preference() -> None:
    for preset in package_registry().presets:
        spec = {
            "material_class": preset.material_class,
            "hard_filters": [
                {"kind": "element", "symbol": symbol, "presence": "required"}
                for symbol in preset.required_elements
            ],
            "preferences": [
                {
                    "property": c.property,
                    "direction": c.direction,
                    "weight": c.weight,
                    "missing_rule": c.missing_rule,
                }
                for c in preset.criteria
            ],
            "fuzzy_defaults": [],
            "mode": "triage",
        }
        assert len(QuerySpec.model_validate(spec).preferences) == len(preset.criteria)


def test_preset_weights_sum_to_one() -> None:
    for preset in package_registry().presets:
        assert sum(c.weight for c in preset.criteria) == pytest.approx(1.0, abs=1e-9)


def test_every_class_default_preset_belongs_to_that_class() -> None:
    registry = package_registry()
    for cls in registry.material_classes:
        if cls.default_preset is not None:
            preset = registry.get_preset(cls.default_preset)
            assert preset is not None and preset.material_class == cls.id


def test_properties_with_no_m1_database_source_are_exactly_these() -> None:
    """Known properties that no M1 database supplies are reported missing, never made up."""
    without = {p.id for p in package_registry().properties if not p.sources}
    assert without == {
        "specific_capacity",
        "average_voltage",
        "ionic_conductivity",
        "electrical_conductivity",
        "thermal_conductivity",
        "melting_point",
        "zt",
    }


def test_database_sources_name_a_provider_a_field_and_a_status() -> None:
    for prop in package_registry().properties:
        providers = [s.provider for s in prop.sources]
        assert len(providers) == len(set(providers)), prop.id
        for source in prop.sources:
            assert source.status in {"verified", "partly_verified", "unverified"}
            if source.provider == "materials_project":
                assert source.range_param is not None, prop.id
            else:
                assert source.status == "unverified", "OPTIMADE provider support is not verified"


def test_materials_project_range_names_match_the_rest_filters() -> None:
    # S-33r: the MP REST filter is `<response field>_min` / `_max`, so a range_param
    # that differs from the response field (formation_energy) would be pushed under a
    # name MP does not take. Units are those the MP OpenAPI states for the response fields.
    registry = package_registry()
    for property_id, unit in (("formation_energy", "eV/atom"), ("density", "g/cm^3")):
        registered = registry.get_property(property_id)
        assert registered is not None
        assert registered.unit == unit
        (source,) = [s for s in registered.sources if s.provider == "materials_project"]
        assert source.status == "verified"
        assert source.range_param == source.field


def test_optimade_sources_are_standard_fields_only() -> None:
    standard = {"nelements", "nsites", "elements"}
    for prop in package_registry().properties:
        for source in prop.sources:
            if source.provider == "optimade":
                assert source.field in standard
                assert not source.field.startswith("_")


def test_fu_m0_13_there_is_no_micro_unit_at_m1() -> None:
    """FU-M0-13: no registry unit uses a micro sign, so no normalisation is needed at M1."""
    registry = package_registry()
    units = {p.unit for p in registry.properties} | {t.unit for t in registry.fuzzy_terms}
    assert units
    for unit in units:
        assert "µ" not in unit and "μ" not in unit, unit
        assert unit == unit.strip()
        assert TypeAdapter(Unit).validate_python(unit) == unit


def test_every_fuzzy_term_matches_its_property_unit() -> None:
    registry = package_registry()
    for term in registry.fuzzy_terms:
        prop = registry.get_property(term.property)
        assert prop is not None and prop.unit == term.unit


def test_names_are_unambiguous_across_properties() -> None:
    names: list[str] = []
    for prop in package_registry().properties:
        names.extend([prop.title, *prop.synonyms])
    assert len(names) == len(set(names))


def test_helper_vocabulary_is_closed_lowercase_phrases() -> None:
    vocabulary = package_registry().helper_vocabulary()
    assert {"thin film", "dielectric spectroscopy", "band gap", "oxide dielectric"} & vocabulary
    assert all(re.fullmatch(r"[a-z0-9][a-z0-9 \-]{0,47}", phrase) for phrase in vocabulary)
    assert "thin film" in vocabulary


def test_lexicon_helper_terms_carry_no_operational_vocabulary() -> None:
    banned = ("synthesis", "weapon", "explosive", "precursor", "lethal", "toxic gas", "dose")
    for phrase in package_registry().helper_vocabulary():
        assert not any(word in phrase for word in banned), phrase


def test_registry_accessors_agree_with_the_data() -> None:
    registry = package_registry()
    assert registry.get_property("band_gap") is not None
    assert registry.get_property("nope") is None
    assert registry.get_material_class("nope") is None
    assert registry.get_preset("nope") is None
    assert registry.get_fuzzy_term("band_gap", "high") is not None
    assert registry.get_fuzzy_term("band_gap", "simple") is None
    assert registry.property_ids == tuple(p.id for p in registry.properties)
    assert registry.preset_ids == (
        "oxide_dielectric",
        "wide_gap_semiconductor",
        "stiff_light_structural",
    )
