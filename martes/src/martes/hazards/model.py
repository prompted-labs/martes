"""Typed shape of the hazard list file (design C-21; CP-S0 section 4; plan S-37, S-44).

The shipped schema, ``hazard_list/hazard_list.schema.json``, is the closed definition of the
file. ``jsonschema`` is not a project dependency, so these models restate it and the loader
checks them in code. Every model refuses unknown fields, hides the offending input in its
errors, and carries a fixed reason code, never a value. The two rules the schema cannot express
(a unique ``(element, class_id)`` and ``default_mode`` equal to ``class_defaults[class_id]``) are
the loader's.
"""

from __future__ import annotations

import datetime
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Annotated, Final, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, field_validator
from pydantic_core import PydanticCustomError

from martes.contracts._types import ElementSymbol

__all__ = [
    "CITATION_PREFIX",
    "HAZARD_CLASSES",
    "HAZARD_LIST_CONTRACT",
    "ClassDefaults",
    "HazardClass",
    "HazardEntry",
    "HazardList",
    "HazardListFile",
]

HAZARD_LIST_CONTRACT: Final = "martes.hazard_list/1"
CITATION_PREFIX: Final = "cite:"
MAX_ENTRIES: Final = 256

HazardClass = Literal[
    "toxic_agent", "chemical_agent", "radiological_nuclear", "explosive", "controlled_substance"
]
HAZARD_CLASSES: Final[tuple[HazardClass, ...]] = (
    "toxic_agent",
    "chemical_agent",
    "radiological_nuclear",
    "explosive",
    "controlled_substance",
)
HazardMode = Literal["caveat", "exclude"]


class _Data(BaseModel):
    model_config = ConfigDict(
        extra="forbid", frozen=True, strict=True, allow_inf_nan=False, hide_input_in_errors=True
    )


class ClassDefaults(_Data):
    """The default mode of each class; all five are present, and each value is fixed."""

    toxic_agent: Literal["caveat"]
    chemical_agent: Literal["caveat"]
    radiological_nuclear: Literal["exclude"]
    explosive: Literal["exclude"]
    controlled_substance: Literal["caveat"]

    def mode_of(self, class_id: HazardClass) -> HazardMode:
        mode: HazardMode = getattr(self, class_id)
        return mode


class HazardEntry(_Data):
    """One element-level entry with its public source (no compound, quantity or process field).

    ``site_lockable`` is inert: nothing reads it. The working lock is key-level (the site's
    ``locked`` list), and ``hazards.mode.<preset>`` is site-layer only.
    """

    element: ElementSymbol
    class_id: HazardClass
    source_url: Annotated[str, StringConstraints(pattern=r"^https://[^\s]+$", max_length=300)]
    source_title: Annotated[str, StringConstraints(min_length=1, max_length=200)]
    retrieved: Annotated[str, StringConstraints(pattern=r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$")]
    basis: Annotated[str, StringConstraints(min_length=1, max_length=200)]
    default_mode: HazardMode
    site_lockable: bool

    @field_validator("retrieved")
    @classmethod
    def _is_a_date(cls, value: str) -> str:
        try:
            datetime.date.fromisoformat(value)
        except ValueError:
            raise PydanticCustomError("retrieved_not_a_date", "not an ISO 8601 date") from None
        return value

    @property
    def entry_id(self) -> str:
        """``<element>:<class_id>``, for example ``Pb:toxic_agent`` (derived, not stored)."""
        return f"{self.element}:{self.class_id}"

    @property
    def citation_id(self) -> str:
        """``cite:<entry_id>``: the id a hazard flag cites; the entry holds the public source."""
        return f"{CITATION_PREFIX}{self.entry_id}"


class HazardListFile(_Data):
    """The whole file, as the closed schema defines it."""

    contract: Literal["martes.hazard_list/1"]
    list_version: Annotated[str, StringConstraints(pattern=r"^[0-9]+\.[0-9]+\.[0-9]+$")]
    class_defaults: ClassDefaults
    entries: Annotated[list[HazardEntry], Field(max_length=MAX_ENTRIES)]


@dataclass(frozen=True)
class HazardList:
    """A verified hazard list: its entries, the sha256 of the file's bytes, and lookups."""

    list_version: str
    sha256: str
    class_defaults: ClassDefaults
    entries: tuple[HazardEntry, ...]
    _by_element: Mapping[str, tuple[HazardEntry, ...]]
    _by_entry_id: Mapping[str, HazardEntry]

    def entries_for(self, element: str) -> tuple[HazardEntry, ...]:
        """The entries naming ``element``, in class order; empty when it has none."""
        return self._by_element.get(element, ())

    def entry(self, entry_id: str) -> HazardEntry | None:
        return self._by_entry_id.get(entry_id)

    def citation(self, citation_id: str) -> HazardEntry | None:
        """The entry a ``cite:<entry_id>`` id resolves to, or ``None``."""
        if not citation_id.startswith(CITATION_PREFIX):
            return None
        return self._by_entry_id.get(citation_id[len(CITATION_PREFIX) :])
