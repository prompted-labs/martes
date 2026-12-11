"""Typed shape of the C-20 registry data files.

Every file is validated against one of these models before any value is used, and the loader
(``_load``) then cross-checks the files against each other. A model here describes *data the
package ships*, not request-derived input; errors still carry fixed codes only.
"""

from __future__ import annotations

from typing import Annotated, Final, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

ID_PATTERN: Final = r"^[a-z][a-z0-9_]{0,63}$"
UNIT_PATTERN: Final = r"^[A-Za-z0-9µ°%/*^().\-]{1,32}$"
PHRASE_PATTERN: Final = r"^[a-z0-9][a-z0-9 \-]{0,47}$"
FIELD_PATTERN: Final = r"^[a-z][a-z0-9_]{0,47}$"
TEXT_PATTERN: Final = r"^[^\x00-\x1f\x7f]{1,240}$"

Id = Annotated[str, StringConstraints(pattern=ID_PATTERN, min_length=1, max_length=64)]
Unit = Annotated[str, StringConstraints(pattern=UNIT_PATTERN, min_length=1, max_length=32)]
Phrase = Annotated[str, StringConstraints(pattern=PHRASE_PATTERN, min_length=1, max_length=48)]
Field_ = Annotated[str, StringConstraints(pattern=FIELD_PATTERN, min_length=1, max_length=48)]
Text = Annotated[str, StringConstraints(pattern=TEXT_PATTERN, min_length=1, max_length=240)]
ElementPattern = Annotated[str, StringConstraints(pattern=r"^[A-Z][a-z]?$")]

Direction = Literal["maximize", "minimize"]
MissingRule = Literal["exclude", "penalize", "ignore"]


class _Data(BaseModel):
    model_config = ConfigDict(
        extra="forbid", frozen=True, strict=True, allow_inf_nan=False, hide_input_in_errors=True
    )


class Meta(_Data):
    schema_id: Literal["martes.registry.meta/1"] = Field(alias="schema")
    registry_version: Annotated[str, StringConstraints(pattern=r"^\d+\.\d+\.\d+$")]
    note: Text


class PropertySource(_Data):
    """Where a database offers a property: a provider, its field name and how it is filtered."""

    provider: Literal["materials_project", "optimade"]
    field: Field_
    select: Field_ | None
    range_param: Field_ | None
    status: Literal["verified", "partly_verified", "unverified"]


class Property(_Data):
    id: Id
    title: Text
    unit: Unit
    synonyms: Annotated[list[Phrase], Field(max_length=8)]
    sources: Annotated[list[PropertySource], Field(max_length=4)]


class PropertiesFile(_Data):
    schema_id: Literal["martes.registry.properties/1"] = Field(alias="schema")
    properties: Annotated[list[Property], Field(min_length=1, max_length=128)]


class MaterialClass(_Data):
    id: Id
    title: Text
    synonyms: Annotated[list[Phrase], Field(max_length=8)]
    oxide_class: bool
    default_preset: Id | None


class MaterialClassesFile(_Data):
    schema_id: Literal["martes.registry.material_classes/1"] = Field(alias="schema")
    material_classes: Annotated[list[MaterialClass], Field(min_length=1, max_length=64)]


class Criterion(_Data):
    """One ranking criterion of a preset; the weights of a preset sum to 1."""

    property: Id
    direction: Direction
    weight: Annotated[float, Field(gt=0.0, le=1.0)]
    missing_rule: MissingRule
    role: Literal["primary", "secondary"]


class Preset(_Data):
    id: Id
    title: Text
    summary: Text
    material_class: Id
    required_elements: Annotated[list[ElementPattern], Field(max_length=8)]
    hazard_mode_default: Literal["caveat", "exclude"]
    criteria: Annotated[list[Criterion], Field(min_length=1, max_length=16)]


class PresetsFile(_Data):
    schema_id: Literal["martes.registry.presets/1"] = Field(alias="schema")
    presets: Annotated[list[Preset], Field(min_length=1, max_length=32)]


class FuzzyTerm(_Data):
    """The default value martes applies when a request uses a vague term for a property."""

    term_id: Id
    property: Id
    value: float
    unit: Unit
    bound: Literal["minimum", "maximum"]


class HelperGroup(_Data):
    group: Id
    terms: Annotated[list[Phrase], Field(min_length=1, max_length=32)]


class LexiconFile(_Data):
    schema_id: Literal["martes.registry.lexicon/1"] = Field(alias="schema")
    fuzzy_terms: Annotated[list[FuzzyTerm], Field(min_length=1, max_length=256)]
    helper_terms: Annotated[list[HelperGroup], Field(max_length=32)]
