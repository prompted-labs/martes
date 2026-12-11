"""The shipped M3 extraction profile and the limb-5d surface-form matcher (S10a, consumed by S11).

The profile is a **prompt asset owned by the prompt owner**
(``prompts/m3_extraction_profile.json``, ``martes.extraction_profile.m3/1`` at v1.2.0). This
module consumes it; it does not edit it. What it consumes:

* ``property_ids`` and ``sections`` — the profile's closed sets;
* ``surface_forms`` — per property, the spellings a sentence may use; the profile's own
  ``surface_form_semantics`` pins them as case-insensitive regular expressions applied to the
  normalised sentence text (``martes.extraction.normalise``), matched longest first within one
  property;
* ``surface_form_exclusions`` — per property, the contexts in which such a spelling does **not**
  state the property. An exclusion vetoes the property for that sentence even when a declared form
  also matches (the profile's ``exclusion_effect``: withheld fail-closed, never bound);
* ``unit_surface_equivalents`` — spelling → canonical unit, for the unit limb and for the conflict
  key's canonical unit.

**Limb 5d's two outcomes.** A property the profile declares a form for is mechanical: a matching
sentence passes, anything else is dropped. A property the profile declares **no** form for is
**attestation-grade** (design §B.4.1): the value is not dropped, it is labelled wherever
it is claimed — the stage reports the set of such property ids with its outcome.

The registry units are read from the C-20 property registry, which is the same source the
``extraction_profile`` prompt's ``properties`` list is built from; a profile that names a property
the registry does not hold fails at load (``profile_property_unknown``), never at run time.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from importlib.resources import files
from typing import Final

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from martes.extraction.errors import ExtractionError
from martes.extraction.normalise import canonical_unit, normalise
from martes.registry import Registry, package_registry

__all__ = ["PROFILE_FILE", "M3Profile", "SurfaceVerdict"]

PROFILE_FILE: Final = "m3_extraction_profile.json"
_PACKAGE: Final = "martes.prompts"
_UNIT: Final = re.compile(r"^[A-Za-z0-9µ°%/*^().\-]{1,32}$")


def _fail(reason_code: str) -> ExtractionError:
    return ExtractionError(reason_code)


class _Exclusion(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    id: str
    pattern: str
    reason: str


class _Document(BaseModel):
    """The profile file's consumed keys; descriptive siblings are ignored (the prompt owner's).

    ``extra="ignore"`` on purpose: the profile is another owner's asset and a descriptive key
    (``surface_form_semantics``, ``seeding``) may be added without breaking its consumer. The keys
    this module reads are required and typed, so a misspelt or missing one still fails closed.
    """

    model_config = ConfigDict(extra="ignore", frozen=True, strict=True, populate_by_name=True)

    schema_: str = Field(alias="schema")
    profile_version: str
    profile_id: str
    material_class: str
    property_ids: list[str]
    sections: list[str]
    surface_forms: dict[str, list[str]]
    surface_form_exclusions: dict[str, list[_Exclusion]]
    unit_surface_equivalents: dict[str, str]


@dataclass(frozen=True)
class SurfaceVerdict:
    """Limb 5d for one property in one sentence.

    ``declared`` is whether the profile declares any form for the property; ``excluded`` is
    whether an exclusion pattern fired; ``form`` is the longest matching declared form, if any.
    """

    declared: bool
    excluded: bool
    form: str | None

    @property
    def matches(self) -> bool:
        return self.form is not None


class M3Profile:
    """The shipped extraction profile, with its matchers compiled once at load."""

    __slots__ = (
        "_exclusion_rules",
        "_exclusions",
        "_forms",
        "_registry_units",
        "_spellings",
        "material_class",
        "profile_id",
        "profile_version",
        "property_ids",
        "sections",
        "unit_equivalents",
    )

    def __init__(self, document: _Document, registry: Registry) -> None:
        units = {prop.id: prop.unit for prop in registry.properties}
        for property_id in document.property_ids:
            if property_id not in units:
                raise _fail("profile_property_unknown")
        forms: dict[str, tuple[tuple[str, re.Pattern[str]], ...]] = {}
        spellings: dict[str, tuple[str, ...]] = {}
        for property_id, declared in document.surface_forms.items():
            if property_id not in document.property_ids:
                raise _fail("profile_surface_property_unknown")
            ordered = tuple(sorted(declared, key=lambda item: (-len(item), item)))
            forms[property_id] = tuple((form, _compile(form)) for form in ordered)
            spellings[property_id] = ordered
        exclusions: dict[str, tuple[re.Pattern[str], ...]] = {}
        rules: dict[str, tuple[dict[str, str], ...]] = {}
        for property_id, declared_rules in document.surface_form_exclusions.items():
            if property_id not in document.property_ids:
                raise _fail("profile_exclusion_property_unknown")
            exclusions[property_id] = tuple(_compile(rule.pattern) for rule in declared_rules)
            rules[property_id] = tuple(
                {"id": rule.id, "pattern": rule.pattern, "reason": rule.reason}
                for rule in declared_rules
            )
        for spelling, canonical in document.unit_surface_equivalents.items():
            # The key is a spelling ("mah g-1"), so it may carry spaces; the value is a canonical
            # unit and must satisfy the contract's ``Unit`` shape.
            if not 1 <= len(spelling) <= 32 or _UNIT.fullmatch(canonical) is None:
                raise _fail("profile_unit_invalid")
        self._forms = forms
        self._spellings = spellings
        self._exclusions = exclusions
        self._exclusion_rules = rules
        self._registry_units = units
        self.unit_equivalents = dict(document.unit_surface_equivalents)
        self.profile_id = document.profile_id
        self.profile_version = document.profile_version
        self.material_class = document.material_class
        self.property_ids = tuple(document.property_ids)
        self.sections = tuple(document.sections)

    @classmethod
    def from_package(cls, registry: Registry | None = None) -> M3Profile:
        """Load and validate the shipped profile against the C-20 property registry."""
        raw = files(_PACKAGE).joinpath(PROFILE_FILE).read_text("utf-8")
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            raise _fail("profile_invalid") from None
        return cls.from_mapping(data, registry=registry)

    @classmethod
    def from_mapping(cls, data: object, *, registry: Registry | None = None) -> M3Profile:
        """Validate one profile document and compile its matchers (the loaded form of the asset)."""
        try:
            document = _Document.model_validate(data)
        except ValidationError:
            raise _fail("profile_invalid") from None
        if document.schema_ != "martes.extraction_profile.m3/1":
            raise _fail("profile_schema_unknown")
        return cls(document, package_registry() if registry is None else registry)

    def registry_unit(self, property_id: str) -> str:
        """The property's canonical unit from the C-20 registry."""
        unit = self._registry_units.get(property_id)
        if unit is None:
            raise _fail("profile_property_unknown")
        return unit

    def properties(self) -> list[dict[str, str]]:
        """The prompt input's ``properties`` list: ``{id, unit}`` for every profile property."""
        return [
            {"id": property_id, "unit": self.registry_unit(property_id)}
            for property_id in self.property_ids
        ]

    def prompt_view(self) -> dict[str, object]:
        """The ``profile`` object the prompt input carries, in the shape the prompt documents."""
        return {
            "profile_id": self.profile_id,
            "material_class": self.material_class,
            "property_ids": list(self.property_ids),
            "sections": list(self.sections),
            "surface_forms": {
                property_id: list(forms) for property_id, forms in self._spellings.items()
            },
            "surface_form_exclusions": {
                property_id: [dict(rule) for rule in rules]
                for property_id, rules in self._exclusion_rules.items()
            },
        }

    def canonical_unit(self, unit: str) -> str:
        """A unit's canonical spelling under the profile's ``unit_surface_equivalents``.

        Delegates to the one shared fold (:func:`martes.extraction.normalise.canonical_unit`) so
        the claim gate and the ontology stage cannot disagree on unit identity.
        """
        return canonical_unit(unit, self.unit_equivalents)

    def equivalent_units(self, unit: str) -> tuple[str, ...]:
        """Every spelling that denotes the same unit as ``unit``, canonical form included.

        The profile's ``unit_surface_equivalents`` is a spelling -> canonical map
        (``mah g-1`` -> ``mah/g``). A limb that tested only ``unit`` and its canonical form would
        miss every other declared spelling of the same unit — the S9g defect, where a sentence
        stating ``mAh g−1`` was read as a *different* unit from a claimed ``mAh/g``. This returns
        the closed set of spellings sharing ``unit``'s canonical form so a caller tests them
        together instead of re-deriving the map.
        """
        canonical = self.canonical_unit(unit)
        wanted = normalise(canonical)
        spellings = {unit, canonical}
        for spelling, target in self.unit_equivalents.items():
            if normalise(target) == wanted:
                spellings.add(spelling)
                spellings.add(target)
        return tuple(sorted(spellings))

    def surface_verdict(self, property_id: str, sentence: str) -> SurfaceVerdict:
        """Limb 5d: the declared-surface-form verdict for one property in one sentence.

        Both the exclusions and the declared forms are matched against the pinned ``normalise()``
        output, as limbs 5a/5b/5c already are. A PDF text layer may fuse ``fi`` into ``U+FB01``;
        matching raw text would then miss a declared form the sentence genuinely states, so 5d
        reads the same normalised text as its siblings.
        """
        forms = self._forms.get(property_id, ())
        if not forms:
            return SurfaceVerdict(declared=False, excluded=False, form=None)
        folded = normalise(sentence)
        for pattern in self._exclusions.get(property_id, ()):
            if pattern.search(folded):
                return SurfaceVerdict(declared=True, excluded=True, form=None)
        for spelling, pattern in forms:
            if pattern.search(folded):
                return SurfaceVerdict(declared=True, excluded=False, form=spelling)
        return SurfaceVerdict(declared=True, excluded=False, form=None)


def _compile(pattern: str) -> re.Pattern[str]:
    try:
        return re.compile(pattern, re.IGNORECASE)
    except re.error:
        raise _fail("profile_pattern_invalid") from None
