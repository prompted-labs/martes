"""Load, verify and hash the C-20 registry data (``registry/data/``).

The registry is shipped data, versioned with the package. Loading fails closed: a missing file,
an oversize file, malformed JSON, a duplicate key, a value outside its model, or a cross-file
inconsistency raises :class:`RegistryInvalid` carrying a fixed reason code and nothing else.

The **registry tree sha256** is the digest of every file under ``data/``: one line
``<posix path relative to data/> TAB <sha256 of the file bytes> LF`` per file, sorted by path,
hashed as UTF-8. It is recorded in the master result (``versions.registry``) and in the freeze
bundle, so any edit to any registry file changes it.
"""

from __future__ import annotations

import functools
import hashlib
import json
from collections.abc import Iterator
from dataclasses import dataclass
from importlib.resources import files
from importlib.resources.abc import Traversable
from typing import Any, Final

from pydantic import BaseModel, ValidationError

from ._elements import ELEMENT_SYMBOLS
from ._model import (
    FuzzyTerm,
    HelperGroup,
    LexiconFile,
    MaterialClass,
    MaterialClassesFile,
    Meta,
    Preset,
    PresetsFile,
    PropertiesFile,
    Property,
)

__all__ = [
    "REGISTRY_FILES",
    "Registry",
    "RegistryInvalid",
    "load_registry",
    "package_registry",
    "registry_tree_sha256",
]

DATA_DIR: Final = "data"
REGISTRY_FILES: Final = (
    "registry.json",
    "properties.json",
    "material_classes.json",
    "presets.json",
    "lexicon.json",
)
_MAX_FILE_BYTES: Final = 262_144
_WEIGHT_TOLERANCE: Final = 1e-9
_MICRO_SIGNS: Final = ("µ", "μ")


class RegistryInvalid(Exception):
    """The registry data is unusable. Carries a fixed reason code, never data."""

    def __init__(self, reason_code: str) -> None:
        super().__init__(reason_code)
        self.reason_code = reason_code


@dataclass(frozen=True, slots=True)
class Registry:
    """The verified registry: properties, material classes, presets and the lexicon."""

    registry_version: str
    tree_sha256: str
    properties: tuple[Property, ...]
    material_classes: tuple[MaterialClass, ...]
    presets: tuple[Preset, ...]
    fuzzy_terms: tuple[FuzzyTerm, ...]
    helper_groups: tuple[HelperGroup, ...]

    @property
    def property_ids(self) -> tuple[str, ...]:
        return tuple(p.id for p in self.properties)

    @property
    def material_class_ids(self) -> tuple[str, ...]:
        return tuple(c.id for c in self.material_classes)

    @property
    def preset_ids(self) -> tuple[str, ...]:
        return tuple(p.id for p in self.presets)

    @property
    def fuzzy_term_ids(self) -> tuple[str, ...]:
        return tuple(sorted({t.term_id for t in self.fuzzy_terms}))

    def get_property(self, property_id: str) -> Property | None:
        return next((p for p in self.properties if p.id == property_id), None)

    def get_material_class(self, class_id: str) -> MaterialClass | None:
        return next((c for c in self.material_classes if c.id == class_id), None)

    def get_preset(self, preset_id: str) -> Preset | None:
        return next((p for p in self.presets if p.id == preset_id), None)

    def get_fuzzy_term(self, property_id: str, term_id: str) -> FuzzyTerm | None:
        return next(
            (t for t in self.fuzzy_terms if t.property == property_id and t.term_id == term_id),
            None,
        )

    def vocabulary(self) -> dict[str, Any]:
        """The ``vocabulary`` object the interpret prompt receives: the only ids it may use."""
        return {
            "material_classes": list(self.material_class_ids),
            "properties": [{"id": p.id, "unit": p.unit} for p in self.properties],
            "fuzzy_terms": [
                {
                    "term_id": t.term_id,
                    "property": t.property,
                    "value": t.value,
                    "unit": t.unit,
                    "bound": t.bound,
                }
                for t in self.fuzzy_terms
            ],
        }

    def helper_vocabulary(self) -> frozenset[str]:
        """Every phrase a helper query may use: registry names, synonyms and the lexicon."""
        phrases: set[str] = set()
        for prop in self.properties:
            phrases.add(prop.title)
            phrases.update(prop.synonyms)
        for cls in self.material_classes:
            phrases.add(cls.title)
            phrases.update(cls.synonyms)
        for group in self.helper_groups:
            phrases.update(group.terms)
        return frozenset(phrases)


def _data_root(root: Traversable | None) -> Traversable:
    return files("martes.registry").joinpath(DATA_DIR) if root is None else root


def _walk(node: Traversable, prefix: str) -> Iterator[tuple[str, Traversable]]:
    for child in sorted(node.iterdir(), key=lambda c: c.name):
        if child.name == "__pycache__":
            continue
        path = f"{prefix}{child.name}"
        if child.is_dir():
            yield from _walk(child, f"{path}/")
        else:
            yield path, child


def registry_tree_sha256(root: Traversable | None = None) -> str:
    """The registry tree digest (see the module docstring); reads every file under ``data/``."""
    lines = [
        f"{path}\t{hashlib.sha256(node.read_bytes()).hexdigest()}\n"
        for path, node in _walk(_data_root(root), "")
    ]
    if not lines:
        raise RegistryInvalid("registry_empty")
    return hashlib.sha256("".join(lines).encode("utf-8")).hexdigest()


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    keys = [key for key, _ in pairs]
    if len(keys) != len(set(keys)):
        raise ValueError("duplicate key")
    return dict(pairs)


def _read_json(root: Traversable, name: str) -> object:
    node = root.joinpath(name)
    if not node.is_file():
        raise RegistryInvalid("registry_file_missing")
    data = node.read_bytes()
    if len(data) > _MAX_FILE_BYTES:
        raise RegistryInvalid("registry_file_too_large")
    try:
        return json.loads(data.decode("utf-8"), object_pairs_hook=_no_duplicates)
    except (UnicodeDecodeError, ValueError):
        raise RegistryInvalid("registry_file_malformed") from None


def _parse[M: BaseModel](model: type[M], root: Traversable, name: str) -> M:
    raw = _read_json(root, name)
    try:
        return model.model_validate(raw)
    except ValidationError:
        pass
    raise RegistryInvalid("registry_file_invalid")


def _unique(values: list[str], code: str) -> None:
    if len(values) != len(set(values)):
        raise RegistryInvalid(code)


def _check_properties(properties: list[Property]) -> dict[str, Property]:
    _unique([p.id for p in properties], "property_id_duplicate")
    names: list[str] = []
    for prop in properties:
        if any(sign in prop.unit for sign in _MICRO_SIGNS):
            raise RegistryInvalid("unit_micro_sign")
        names.extend([prop.title, *prop.synonyms])
        if len(prop.synonyms) != len(set(prop.synonyms)):
            raise RegistryInvalid("property_synonym_duplicate")
    # One property, two names is allowed; one name, two properties is not (I-27).
    _unique(names, "property_name_ambiguous")
    return {p.id: p for p in properties}


def _check_lexicon(lexicon: LexiconFile, by_id: dict[str, Property]) -> None:
    pairs = [f"{t.property}/{t.term_id}" for t in lexicon.fuzzy_terms]
    _unique(pairs, "fuzzy_term_duplicate")
    for term in lexicon.fuzzy_terms:
        prop = by_id.get(term.property)
        if prop is None:
            raise RegistryInvalid("fuzzy_term_unknown_property")
        if term.unit != prop.unit:
            raise RegistryInvalid("fuzzy_term_unit_mismatch")
    _unique([g.group for g in lexicon.helper_terms], "helper_group_duplicate")
    terms = [t for g in lexicon.helper_terms for t in g.terms]
    _unique(terms, "helper_term_duplicate")


def _check_presets(
    presets: list[Preset], classes: list[MaterialClass], by_id: dict[str, Property]
) -> None:
    _unique([p.id for p in presets], "preset_id_duplicate")
    class_ids = {c.id for c in classes}
    for preset in presets:
        if preset.material_class not in class_ids:
            raise RegistryInvalid("preset_unknown_material_class")
        if any(symbol not in ELEMENT_SYMBOLS for symbol in preset.required_elements):
            raise RegistryInvalid("preset_unknown_element")
        _unique([c.property for c in preset.criteria], "preset_criterion_duplicate")
        if any(c.property not in by_id for c in preset.criteria):
            raise RegistryInvalid("preset_unknown_property")
        if abs(sum(c.weight for c in preset.criteria) - 1.0) > _WEIGHT_TOLERANCE:
            raise RegistryInvalid("preset_weights_not_one")
        if not any(c.role == "primary" for c in preset.criteria):
            raise RegistryInvalid("preset_no_primary")
    by_preset = {p.id: p for p in presets}
    for cls in classes:
        if cls.default_preset is None:
            continue
        default = by_preset.get(cls.default_preset)
        if default is None or default.material_class != cls.id:
            raise RegistryInvalid("class_default_preset_invalid")


def load_registry(root: Traversable | None = None) -> Registry:
    """Read, validate and cross-check the registry under ``root`` (default: the package's)."""
    base = _data_root(root)
    meta = _parse(Meta, base, "registry.json")
    props = _parse(PropertiesFile, base, "properties.json")
    classes = _parse(MaterialClassesFile, base, "material_classes.json")
    presets = _parse(PresetsFile, base, "presets.json")
    lexicon = _parse(LexiconFile, base, "lexicon.json")
    _unique([c.id for c in classes.material_classes], "material_class_duplicate")
    by_id = _check_properties(props.properties)
    _check_lexicon(lexicon, by_id)
    _check_presets(presets.presets, classes.material_classes, by_id)
    return Registry(
        registry_version=meta.registry_version,
        tree_sha256=registry_tree_sha256(base),
        properties=tuple(props.properties),
        material_classes=tuple(classes.material_classes),
        presets=tuple(presets.presets),
        fuzzy_terms=tuple(lexicon.fuzzy_terms),
        helper_groups=tuple(lexicon.helper_terms),
    )


@functools.cache
def package_registry() -> Registry:
    """The registry shipped in this package (loaded once)."""
    return load_registry()
