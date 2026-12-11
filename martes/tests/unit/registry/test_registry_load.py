"""The registry loader fails closed, and an edit anywhere moves the tree hash (S-33)."""

from __future__ import annotations

import json
import shutil
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

import martes.registry as registry_pkg
from martes.registry import (
    REGISTRY_FILES,
    RegistryInvalid,
    load_registry,
    package_registry,
    registry_tree_sha256,
)

SHIPPED = Path(registry_pkg.__file__).resolve().parent / "data"


@pytest.fixture
def data_dir(tmp_path: Path) -> Path:
    target = tmp_path / "data"
    shutil.copytree(SHIPPED, target)
    return target


def _edit(data_dir: Path, name: str, change: Callable[[dict[str, Any]], None]) -> None:
    path = data_dir / name
    data = json.loads(path.read_text("utf-8"))
    change(data)
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")


def test_a_pristine_copy_loads_and_hashes_like_the_package(data_dir: Path) -> None:
    loaded = load_registry(data_dir)
    assert loaded.tree_sha256 == package_registry().tree_sha256
    assert loaded.property_ids == package_registry().property_ids


def test_package_registry_is_loaded_once() -> None:
    assert package_registry() is package_registry()


@pytest.mark.parametrize("name", REGISTRY_FILES)
def test_a_one_byte_edit_to_any_file_moves_the_tree_hash(data_dir: Path, name: str) -> None:
    before = registry_tree_sha256(data_dir)
    with (data_dir / name).open("ab") as handle:
        handle.write(b" ")
    assert registry_tree_sha256(data_dir) != before


def test_a_new_file_moves_the_tree_hash(data_dir: Path) -> None:
    before = registry_tree_sha256(data_dir)
    (data_dir / "extra.json").write_text("{}", encoding="utf-8")
    assert registry_tree_sha256(data_dir) != before


def test_a_renamed_file_moves_the_tree_hash(data_dir: Path) -> None:
    before = registry_tree_sha256(data_dir)
    (data_dir / "lexicon.json").rename(data_dir / "lexicon2.json")
    assert registry_tree_sha256(data_dir) != before


def test_an_empty_tree_is_invalid(tmp_path: Path) -> None:
    with pytest.raises(RegistryInvalid) as caught:
        registry_tree_sha256(tmp_path)
    assert caught.value.reason_code == "registry_empty"


@pytest.mark.parametrize("name", REGISTRY_FILES)
def test_a_missing_file_is_refused(data_dir: Path, name: str) -> None:
    (data_dir / name).unlink()
    with pytest.raises(RegistryInvalid) as caught:
        load_registry(data_dir)
    assert caught.value.reason_code == "registry_file_missing"


@pytest.mark.parametrize("name", REGISTRY_FILES)
def test_malformed_json_is_refused(data_dir: Path, name: str) -> None:
    (data_dir / name).write_text("{ not json", encoding="utf-8")
    with pytest.raises(RegistryInvalid) as caught:
        load_registry(data_dir)
    assert caught.value.reason_code == "registry_file_malformed"


def test_a_greek_mu_unit_is_refused_by_the_unit_shape(data_dir: Path) -> None:
    _edit(data_dir, "properties.json", _props(lambda p: p[0].update(unit="\u03bcm")))
    with pytest.raises(RegistryInvalid) as caught:
        load_registry(data_dir)
    assert caught.value.reason_code == "registry_file_invalid"


def test_non_utf8_is_refused(data_dir: Path) -> None:
    (data_dir / "properties.json").write_bytes(b"\xff\xfe\x00")
    with pytest.raises(RegistryInvalid) as caught:
        load_registry(data_dir)
    assert caught.value.reason_code == "registry_file_malformed"


def test_an_oversize_file_is_refused(data_dir: Path) -> None:
    (data_dir / "lexicon.json").write_bytes(b" " * 300_000)
    with pytest.raises(RegistryInvalid) as caught:
        load_registry(data_dir)
    assert caught.value.reason_code == "registry_file_too_large"


def test_a_duplicate_json_key_is_refused(data_dir: Path) -> None:
    text = (data_dir / "registry.json").read_text("utf-8")
    (data_dir / "registry.json").write_text(
        text.replace(
            '"registry_version": "1.0.0"',
            '"registry_version": "1.0.0", "registry_version": "9.9.9"',
        ),
        encoding="utf-8",
    )
    with pytest.raises(RegistryInvalid) as caught:
        load_registry(data_dir)
    assert caught.value.reason_code == "registry_file_malformed"


def test_an_unknown_key_or_wrong_schema_marker_is_refused(data_dir: Path) -> None:
    _edit(data_dir, "properties.json", lambda d: d.update(surprise=1))
    with pytest.raises(RegistryInvalid) as caught:
        load_registry(data_dir)
    assert caught.value.reason_code == "registry_file_invalid"


def test_a_wrong_schema_marker_is_refused(data_dir: Path) -> None:
    _edit(data_dir, "presets.json", lambda d: d.update(schema="martes.registry.presets/2"))
    with pytest.raises(RegistryInvalid) as caught:
        load_registry(data_dir)
    assert caught.value.reason_code == "registry_file_invalid"


def _props(change: Callable[[list[dict[str, Any]]], None]) -> Callable[[dict[str, Any]], None]:
    return lambda d: change(d["properties"])


def _presets(change: Callable[[list[dict[str, Any]]], None]) -> Callable[[dict[str, Any]], None]:
    return lambda d: change(d["presets"])


def _lex(change: Callable[[dict[str, Any]], None]) -> Callable[[dict[str, Any]], None]:
    return change


def _demote_all_criteria(presets: list[dict[str, Any]]) -> None:
    for criterion in presets[0]["criteria"]:
        criterion["role"] = "secondary"


CROSS_FILE: list[tuple[str, str, Callable[[dict[str, Any]], None], str]] = [
    (
        "properties.json",
        "dup property id",
        _props(lambda p: p.append(dict(p[0]))),
        "property_id_duplicate",
    ),
    (
        "properties.json",
        "micro sign unit",
        _props(lambda p: p[0].update(unit="µm")),
        "unit_micro_sign",
    ),
    (
        "properties.json",
        "ambiguous name",
        _props(lambda p: p[1].update(synonyms=p[0]["synonyms"][:1])),
        "property_name_ambiguous",
    ),
    (
        "properties.json",
        "dup synonym in one property",
        _props(lambda p: p[0].update(synonyms=["a1", "a1"])),
        "property_synonym_duplicate",
    ),
    (
        "lexicon.json",
        "unknown property",
        _lex(lambda d: d["fuzzy_terms"][0].update(property="coolness")),
        "fuzzy_term_unknown_property",
    ),
    (
        "lexicon.json",
        "unit mismatch",
        _lex(lambda d: d["fuzzy_terms"][0].update(unit="meV")),
        "fuzzy_term_unit_mismatch",
    ),
    (
        "lexicon.json",
        "dup term",
        _lex(lambda d: d["fuzzy_terms"].append(dict(d["fuzzy_terms"][0]))),
        "fuzzy_term_duplicate",
    ),
    (
        "lexicon.json",
        "dup helper term",
        _lex(lambda d: d["helper_terms"][0]["terms"].append(d["helper_terms"][1]["terms"][0])),
        "helper_term_duplicate",
    ),
    (
        "lexicon.json",
        "dup helper group",
        _lex(lambda d: d["helper_terms"][1].update(group=d["helper_terms"][0]["group"])),
        "helper_group_duplicate",
    ),
    (
        "presets.json",
        "unknown class",
        _presets(lambda p: p[0].update(material_class="coolness")),
        "preset_unknown_material_class",
    ),
    (
        "presets.json",
        "unknown element",
        _presets(lambda p: p[0].update(required_elements=["Xx"])),
        "preset_unknown_element",
    ),
    (
        "presets.json",
        "unknown property",
        _presets(lambda p: p[0]["criteria"][0].update(property="coolness")),
        "preset_unknown_property",
    ),
    (
        "presets.json",
        "weights not one",
        _presets(lambda p: p[0]["criteria"][0].update(weight=0.9)),
        "preset_weights_not_one",
    ),
    (
        "presets.json",
        "dup criterion",
        _presets(lambda p: p[0]["criteria"].append(dict(p[0]["criteria"][0]))),
        "preset_criterion_duplicate",
    ),
    (
        "presets.json",
        "no primary",
        _presets(_demote_all_criteria),
        "preset_no_primary",
    ),
    ("presets.json", "dup preset", _presets(lambda p: p.append(dict(p[0]))), "preset_id_duplicate"),
    (
        "material_classes.json",
        "dup class",
        lambda d: d["material_classes"].append(dict(d["material_classes"][0])),
        "material_class_duplicate",
    ),
    (
        "material_classes.json",
        "default preset of another class",
        lambda d: d["material_classes"][0].update(default_preset="oxide_dielectric"),
        "class_default_preset_invalid",
    ),
    (
        "material_classes.json",
        "unknown default preset",
        lambda d: d["material_classes"][0].update(default_preset="nope"),
        "class_default_preset_invalid",
    ),
]


@pytest.mark.parametrize(
    ("name", "change", "code"),
    [(n, c, k) for n, _, c, k in CROSS_FILE],
    ids=[f"{n}:{label}" for n, label, _, _ in CROSS_FILE],
)
def test_cross_file_inconsistencies_are_refused_with_a_fixed_code(
    data_dir: Path, name: str, change: Callable[[dict[str, Any]], None], code: str
) -> None:
    _edit(data_dir, name, change)
    with pytest.raises(RegistryInvalid) as caught:
        load_registry(data_dir)
    assert caught.value.reason_code == code
    assert str(caught.value) == code, "the error carries the code and nothing else"


@pytest.mark.parametrize(
    "value",
    ["Bad Id", "1abc", "", "a" * 65, "a-b", "A"],
)
def test_id_shapes_are_enforced(data_dir: Path, value: str) -> None:
    _edit(data_dir, "properties.json", _props(lambda p: p[0].update(id=value)))
    with pytest.raises(RegistryInvalid) as caught:
        load_registry(data_dir)
    assert caught.value.reason_code == "registry_file_invalid"


def test_the_error_text_never_quotes_file_content(data_dir: Path) -> None:
    marker = "zq7731 secret"
    _edit(data_dir, "properties.json", _props(lambda p: p[0].update(title=marker * 40)))
    with pytest.raises(RegistryInvalid) as caught:
        load_registry(data_dir)
    assert marker not in str(caught.value)
    assert marker not in repr(caught.value)
    assert caught.value.__cause__ is None
    assert caught.value.__context__ is None
