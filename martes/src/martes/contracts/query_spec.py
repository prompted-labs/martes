"""``QuerySpec``: the typed interpretation of a request, with no free-text field.

Every string field is an identifier, element symbol, formula, unit or a closed enum, and every
registry-bound field is also a member of the C-20 registry: the material class and each
property id is a closed ``enum`` in the schema and is checked again in code; a unit must be the
unit the registry gives that property; a fuzzy default must be one the lexicon defines, with the
lexicon's value and unit. The request text itself never enters this model (a recorded decision).

Validators raise fixed codes, never the offending value (MF-4); parse untrusted data with
``QuerySpec.from_untrusted`` / ``from_untrusted_json``.

M4 adds ``QuerySpecV2`` (``martes.query_spec/2``) in this module: the ``/1`` shape plus typed
``ask_targets`` (a Formula or element-set selector) and a closed ``answer_kind``. ``/1`` remains
the registered contract until the registry step moves the interpret tool's pin.
"""

from __future__ import annotations

from typing import Annotated, ClassVar, Final, Literal

from pydantic import AfterValidator, BeforeValidator, Field, StringConstraints, model_validator
from pydantic_core import PydanticCustomError

from martes.registry import package_registry

from ._base import ContractModel
from ._types import ElementSymbol, Formula, Unit

CONTRACT_ID: Final = "martes.query_spec/1"

_REGISTRY: Final = package_registry()
_ID_PATTERN: Final = r"^[a-z][a-z0-9_]{0,63}$"

_Number = Annotated[float, Field(allow_inf_nan=False)]


def _is_property(value: str) -> str:
    if _REGISTRY.get_property(value) is None:
        raise PydanticCustomError("registry_property_unknown", "not a registry property")
    return value


def _is_material_class(value: str) -> str:
    if _REGISTRY.get_material_class(value) is None:
        raise PydanticCustomError("registry_material_class_unknown", "not a registry class")
    return value


def _is_term(value: str) -> str:
    if value not in _REGISTRY.fuzzy_term_ids:
        raise PydanticCustomError("registry_term_unknown", "not a registry term")
    return value


# Registry-bound identifiers: a closed enum in the schema, a membership check in code.
PropertyId = Annotated[
    str,
    StringConstraints(pattern=_ID_PATTERN, min_length=1, max_length=64),
    AfterValidator(_is_property),
    Field(json_schema_extra={"enum": list(_REGISTRY.property_ids)}),
]
MaterialClassId = Annotated[
    str,
    StringConstraints(pattern=_ID_PATTERN, min_length=1, max_length=64),
    AfterValidator(_is_material_class),
    Field(json_schema_extra={"enum": list(_REGISTRY.material_class_ids)}),
]
TermId = Annotated[
    str,
    StringConstraints(pattern=_ID_PATTERN, min_length=1, max_length=64),
    AfterValidator(_is_term),
    Field(json_schema_extra={"enum": list(_REGISTRY.fuzzy_term_ids)}),
]


def check_registry_unit(property_id: str, unit: str) -> None:
    registered = _REGISTRY.get_property(property_id)
    if registered is None or registered.unit != unit:
        raise PydanticCustomError("registry_unit_mismatch", "not the registry unit")


class PropertyRange(ContractModel):
    """Bound on one registry property; at least one of ``minimum``/``maximum``."""

    kind: Literal["property_range"] = "property_range"
    property: PropertyId
    minimum: _Number | None = None
    maximum: _Number | None = None
    unit: Unit

    @model_validator(mode="after")
    def _bounds(self) -> PropertyRange:
        if self.minimum is None and self.maximum is None:
            raise PydanticCustomError("range_unbounded", "a range needs a bound")
        if self.minimum is not None and self.maximum is not None and self.minimum > self.maximum:
            raise PydanticCustomError("range_inverted", "minimum exceeds maximum")
        check_registry_unit(self.property, self.unit)
        return self


class ElementFilter(ContractModel):
    """Require or exclude one element."""

    kind: Literal["element"] = "element"
    symbol: ElementSymbol
    presence: Literal["required", "excluded"]


class FormulaFilter(ContractModel):
    """Match a formula exactly or require it as a substructure of the candidate formula."""

    kind: Literal["formula"] = "formula"
    formula: Formula
    match: Literal["exact", "contains"]


_FILTER_KINDS: Final = frozenset({"property_range", "element", "formula"})


def _known_kind(value: object) -> object:
    """Refuse an unknown filter kind with a fixed error: pydantic's own would quote the tag."""
    kind = value.get("kind") if isinstance(value, dict) else getattr(value, "kind", None)
    if not isinstance(kind, str) or kind not in _FILTER_KINDS:
        raise PydanticCustomError("filter_kind_unknown", "not a known filter kind")
    return value


HardFilter = Annotated[
    PropertyRange | ElementFilter | FormulaFilter,
    Field(discriminator="kind"),
    BeforeValidator(_known_kind),
]


class Preference(ContractModel):
    """A ranked preference over one property."""

    property: PropertyId
    direction: Literal["maximize", "minimize"]
    weight: Annotated[float, Field(gt=0.0, le=1.0, allow_inf_nan=False)]
    missing_rule: Literal["exclude", "penalize", "ignore"]


class FuzzyDefault(ContractModel):
    """A registry default applied to a vague term (for example ``high``), recorded visibly."""

    property: PropertyId
    term_id: TermId
    value: _Number
    unit: Unit

    @model_validator(mode="after")
    def _is_the_registry_default(self) -> FuzzyDefault:
        term = _REGISTRY.get_fuzzy_term(self.property, self.term_id)
        if term is None:
            raise PydanticCustomError("registry_term_unknown", "not a registry term")
        if term.unit != self.unit or term.value != self.value:
            raise PydanticCustomError("registry_default_mismatch", "not the registry default")
        return self


class FormulaSelector(ContractModel):
    """An `ask` target named by a chemical formula (``LiFePO4``). The shipped ``Formula`` type
    (``_types.py``) bounds the alphabet, so no prose can pass as a formula (SEC-C1)."""

    kind: Literal["formula"] = "formula"
    formula: Formula


class ElementSetSelector(ContractModel):
    """An `ask` target named by the elements it must contain (``Li``, ``Fe``, ``P``, ``O``)."""

    kind: Literal["element_set"] = "element_set"
    elements: Annotated[list[ElementSymbol], Field(min_length=1, max_length=8)]


_SELECTOR_KINDS: Final = frozenset({"formula", "element_set"})


def _known_selector_kind(value: object) -> object:
    """Refuse an unknown selector kind with a fixed error: pydantic's own would quote the tag."""
    kind = value.get("kind") if isinstance(value, dict) else getattr(value, "kind", None)
    if not isinstance(kind, str) or kind not in _SELECTOR_KINDS:
        raise PydanticCustomError("selector_kind_unknown", "not a known selector kind")
    return value


# A typed target selector: a formula or an element set, never free text (SEC-C1).
TargetSelector = Annotated[
    FormulaSelector | ElementSetSelector,
    Field(discriminator="kind"),
    BeforeValidator(_known_selector_kind),
]


class AskTarget(ContractModel):
    """One thing an ``ask`` request asks about: a material selector and a registry property."""

    selector: TargetSelector
    property_id: PropertyId


AnswerKind = Literal["value", "range", "comparison", "list"]


class QuerySpec(ContractModel):
    """Typed request interpretation. Contains no free-text field."""

    contract_id: ClassVar[str] = CONTRACT_ID

    material_class: MaterialClassId
    hard_filters: Annotated[list[HardFilter], Field(max_length=32)]
    preferences: Annotated[list[Preference], Field(max_length=16)]
    fuzzy_defaults: Annotated[list[FuzzyDefault], Field(max_length=16)]
    mode: Literal["triage", "ask"]


CONTRACT_ID_V2: Final = "martes.query_spec/2"


class QuerySpecV2(QuerySpec):
    """``martes.query_spec/2``: ``/1`` plus typed ``ask_targets`` and a closed ``answer_kind``.

    ``/2`` is what the interpret tool emits (``tools/registry.py``) and what ``CONTRACTS``
    registers in place of ``/1``: a registry holds what a prompt can produce, and the prompt
    emits ``/2``. A triage spec carries ``None`` for both new fields; an ask spec must carry
    both. The run row stores a ``/2`` document (``state/runs.py``), and the reader parses this
    class so both versions read back.

    ``QuerySpec`` and its ``/1`` id stay in this module and stay importable from the package:
    reading an old document is a *reader* concern, and every ``/1`` field is identical here, so
    this class reads both versions. Nothing new produces ``/1``.
    """

    contract_id: ClassVar[str] = CONTRACT_ID_V2

    ask_targets: Annotated[list[AskTarget], Field(min_length=1, max_length=16)] | None = None
    answer_kind: AnswerKind | None = None

    @model_validator(mode="after")
    def _ask_shape(self) -> QuerySpecV2:
        asks = self.mode == "ask"
        shaped = self.ask_targets is not None and self.answer_kind is not None
        if asks and not shaped:
            raise PydanticCustomError("ask_fields_required", "an ask spec carries its targets")
        if not asks and (self.ask_targets is not None or self.answer_kind is not None):
            raise PydanticCustomError("ask_fields_triage", "a triage spec carries no ask fields")
        return self
