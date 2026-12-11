"""``martes.research_plan/1``: the research-loop planning output (design:628; plan S-88).

The research planning step produces this plan: exactly three ``angle_tasks`` per property,
matching the exactly-three registered research-role templates (D2's angle predicate). The
``focus`` and ``task`` sentences the helper children run under are martes-written — they
come from the registered template assets, and S-94 cross-checks the plan against them; the
model never mints the template's focus or task.

Every property is a registry-bound id, and a property or angle cannot appear twice.
Errors are fixed codes, never values (MF-4).
"""

from __future__ import annotations

from typing import Annotated, ClassVar, Final

from pydantic import Field, model_validator
from pydantic_core import PydanticCustomError

from ._base import ContractModel
from ._types import Identifier, Sentence
from .query_spec import PropertyId

CONTRACT_ID: Final = "martes.research_plan/1"


class AngleTask(ContractModel):
    """One of the three fixed angles for one property: which template, and its text."""

    angle: Identifier
    focus: Sentence
    task: Sentence


class PlannedProperty(ContractModel):
    """One researched property with its three angle tasks, in template order."""

    property: PropertyId
    angle_tasks: Annotated[list[AngleTask], Field(min_length=3, max_length=3)]


class ResearchPlan(ContractModel):
    """The run's research plan: one entry per researched property, three angles each."""

    contract_id: ClassVar[str] = CONTRACT_ID

    properties: Annotated[list[PlannedProperty], Field(min_length=1, max_length=64)]

    @model_validator(mode="after")
    def _consistent(self) -> ResearchPlan:
        properties = [entry.property for entry in self.properties]
        if len(properties) != len(set(properties)):
            raise PydanticCustomError("research_property_duplicate", "a property is planned once")
        for entry in self.properties:
            angles = [task.angle for task in entry.angle_tasks]
            if len(angles) != len(set(angles)):
                raise PydanticCustomError(
                    "research_angle_duplicate", "an angle appears once per property"
                )
        return self
