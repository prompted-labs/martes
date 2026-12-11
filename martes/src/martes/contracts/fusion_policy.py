"""``martes.fusion_policy/1``: the tolerances and source order the agreement rule reads (§4.5).

Data, not code: ``fusion/fusion_policy.json`` carries this document. A property absent from
``properties`` uses ``default_rel_tol`` and no absolute tolerance; a listed property's
``abs_tol`` is stated in that property's **registry unit**, so the value can be compared to the
database value without a unit guess. ``source_order`` is fixed: a database value outranks an
OPTIMADE one, and both outrank a paper value (``des:214``).

The document holds no DOI, value, formula or free text — only registry ids, a closed source
order and numbers.
"""

from __future__ import annotations

from typing import Annotated, ClassVar, Final, Literal

from pydantic import Field, model_validator
from pydantic_core import PydanticCustomError

from ._base import ContractModel
from ._types import Unit
from .query_spec import PropertyId, check_registry_unit

CONTRACT_ID: Final = "martes.fusion_policy/1"
# The document's own version key, checked by the loader (as the price table and retention data
# check theirs). It is not a model field: a field named ``schema`` would shadow ``BaseModel``'s.
SCHEMA_ID: Final = "martes.fusion_policy/1"

# ``mp`` is the Materials Project, M3's provider label ``materials_project``
# (``evidence/normalize.py:62``); the source order is fixed by ``des:214``.
FusionSource = Literal["mp", "optimade", "paper"]

SOURCE_ORDER: Final = ("mp", "optimade", "paper")


class PropertyTolerance(ContractModel):
    """One property's agreement tolerances, ``abs_tol`` in the registry's unit for it."""

    property_id: PropertyId
    unit: Unit
    rel_tol: Annotated[float, Field(gt=0.0, le=1.0, allow_inf_nan=False)]
    abs_tol: Annotated[float, Field(ge=0.0, allow_inf_nan=False)]

    @model_validator(mode="after")
    def _unit(self) -> PropertyTolerance:
        check_registry_unit(self.property_id, self.unit)
        return self


class FusionPolicy(ContractModel):
    """The ``fusion_policy.json`` body, without its ``schema`` key (``load_fusion_policy``)."""

    contract_id: ClassVar[str] = CONTRACT_ID

    default_rel_tol: Annotated[float, Field(gt=0.0, le=1.0, allow_inf_nan=False)] = 0.10
    source_order: Annotated[list[FusionSource], Field(min_length=3, max_length=3)]
    properties: Annotated[list[PropertyTolerance], Field(max_length=128)]

    @model_validator(mode="after")
    def _consistent(self) -> FusionPolicy:
        if tuple(self.source_order) != SOURCE_ORDER:
            raise PydanticCustomError("fusion_source_order", "the source order is fixed")
        ids = [entry.property_id for entry in self.properties]
        if len(ids) != len(set(ids)):
            raise PydanticCustomError("fusion_property_repeated", "a property appears once")
        return self


def load_fusion_policy(data: object) -> FusionPolicy:
    """Validate a parsed ``fusion_policy.json``; its ``schema`` key must be this contract id.

    A document of another schema is refused, never reinterpreted (the version is the disclosure);
    the key itself is not a model field, so it is checked here and dropped before validation.
    """
    if not isinstance(data, dict) or data.get("schema") != SCHEMA_ID:
        raise PydanticCustomError("fusion_policy_schema", "not a martes.fusion_policy/1 document")
    body = {key: value for key, value in data.items() if key != "schema"}
    return FusionPolicy.model_validate(body)
