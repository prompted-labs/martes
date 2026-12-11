"""From a ``QuerySpec`` to what the sources are asked (design C-07; plan S-43).

``plan_fetch`` reads only the typed ``QuerySpec`` and the registry. It decides:

* the **required elements** every source query carries (``HAS ALL`` for OPTIMADE, ``elements``
  for the Materials Project): the spec's required element filters, the elements of a formula
  filter, and the elements the caller adds from the preset (``preset_required_elements``; the
  ``QuerySpec`` carries no preset reference, so the orchestrator resolves it);
* the **properties** to ask for: every registry property the spec filters or ranks on, mapped to
  each provider's field by the registry's ``sources``;
* the **element counts** an OPTIMADE query is run for (the thin client sends the two-filter
  query ``elements HAS ALL ... AND nelements=N``, so one query is run per ``N``).

* the **pushdown** (S-43p): the hard filters a source can apply itself, so its bounded page
  budget is spent on records that can pass.

  - *Excluded elements* go to every source (MP ``exclude_elements``; OPTIMADE
    ``NOT elements HAS ...``), minus any element the query also requires (a contradiction the
    ranker reports, rather than a query a source may refuse). The MP list is cut to the 60
    characters its API accepts.
  - *Property ranges* go to the Materials Project only, and only for a property whose registry
    source is ``status: verified`` and names a ``range_param``. Several ranges on one property
    are intersected; an integer property (element and site counts) is rounded inward; a range
    with no plain decimal form, or an empty intersection, is not pushed. OPTIMADE has no verified
    property range name in the registry, so the only OPTIMADE range pushed is the element count
    (the ``nelements=N`` the plan already asks for).
  - ``unpushed_ranges`` names the range-filtered properties no source filters; the ranker is the
    only place they are applied. The ranker still applies *every* hard filter, pushed or not, so
    pushdown narrows what is fetched and never what is allowed. A formula filter is never pushed.

A plan is built from a ``QuerySpec``, so it is tainted by that fact (A21) and carries the same
mark as a fetch body; its ``repr`` shows counts only.
"""

from __future__ import annotations

import math
import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import ClassVar, Final, Literal

from pydantic import TypeAdapter

from martes.contracts._types import ElementSymbol
from martes.contracts.query_spec import ElementFilter, FormulaFilter, PropertyRange, QuerySpec
from martes.egress.services import (
    MAX_RANGES,
    MP_ELEMENT_LIST_CHARS,
    PropertyBound,
    plain_decimal,
)
from martes.evidence.errors import EvidenceQueryUnderspecified
from martes.registry import package_registry

__all__ = [
    "DEFAULT_NELEMENTS_SPAN",
    "MAX_NELEMENTS_VALUES",
    "MAX_REQUIRED_ELEMENTS",
    "FetchPlan",
    "plan_fetch",
]

MAX_REQUIRED_ELEMENTS: Final = 16  # the service clients' bound
DEFAULT_NELEMENTS_SPAN: Final = 3  # N values asked for when the spec gives no upper bound
MAX_NELEMENTS_VALUES: Final = 6  # a hard cap on the N values asked for, whatever the spec says
_SYMBOL: Final = re.compile(r"[A-Z][a-z]?")
_NELEMENTS_PROPERTY: Final = "number_of_elements"
_ELEMENT: Final = TypeAdapter(ElementSymbol)
# Properties whose Materials Project range parameters take integers, not decimals.
_INTEGER_PROPERTIES: Final = frozenset({"number_of_elements", "number_of_sites"})


@dataclass(frozen=True, slots=True, repr=False)
class FetchPlan:
    """What the sources are asked. Tainted: built from a ``QuerySpec``."""

    elements: tuple[str, ...]
    properties: tuple[str, ...]
    nelements_values: tuple[int, ...]
    excluded_elements: tuple[str, ...] = ()
    mp_ranges: tuple[PropertyBound, ...] = ()
    unpushed_ranges: tuple[str, ...] = ()

    persist_text: ClassVar[Literal["never"]] = "never"
    payload_class: ClassVar[Literal["request_derived"]] = "request_derived"

    def __repr__(self) -> str:
        return f"FetchPlan(<tainted, {len(self.elements)} elements>)"

    def fields_for(
        self, provider_kind: Literal["materials_project", "optimade"]
    ) -> tuple[str, ...]:
        """The source field names the plan's properties map to for one provider kind (sorted)."""
        registry = package_registry()
        found: set[str] = set()
        for property_id in self.properties:
            registered = registry.get_property(property_id)
            if registered is None:
                continue
            found.update(s.field for s in registered.sources if s.provider == provider_kind)
        return tuple(sorted(found))

    @property
    def mp_excluded_elements(self) -> tuple[str, ...]:
        """The excluded elements the Materials Project accepts: the leading ones that fit."""
        kept: list[str] = []
        used = -1
        for symbol in self.excluded_elements:
            used += len(symbol) + 1
            if used > MP_ELEMENT_LIST_CHARS:
                break
            kept.append(symbol)
        return tuple(kept)


def _required_elements(spec: QuerySpec, preset_required: Sequence[str]) -> tuple[str, ...]:
    found: set[str] = {_ELEMENT.validate_python(symbol, strict=True) for symbol in preset_required}
    for hard in spec.hard_filters:
        if isinstance(hard, ElementFilter) and hard.presence == "required":
            found.add(hard.symbol)
        elif isinstance(hard, FormulaFilter):
            found.update(t for t in _SYMBOL.findall(hard.formula) if _valid_element(t))
    return tuple(sorted(found))


def _properties(spec: QuerySpec) -> tuple[str, ...]:
    names = {p.property for p in spec.preferences}
    names.update(h.property for h in spec.hard_filters if isinstance(h, PropertyRange))
    return tuple(sorted(names))


def _nelements_values(spec: QuerySpec, element_count: int, span: int) -> tuple[int, ...]:
    low, high = element_count, None
    for hard in spec.hard_filters:
        if isinstance(hard, PropertyRange) and hard.property == _NELEMENTS_PROPERTY:
            if hard.minimum is not None:
                low = max(low, math.ceil(hard.minimum))
            if hard.maximum is not None:
                high = (
                    math.floor(hard.maximum)
                    if high is None
                    else min(high, math.floor(hard.maximum))
                )
    upper = low + span - 1 if high is None else high
    upper = min(upper, low + MAX_NELEMENTS_VALUES - 1, 118)
    return tuple(range(max(low, 1), upper + 1))


def _valid_element(symbol: object) -> bool:
    try:
        _ELEMENT.validate_python(symbol, strict=True)
    except ValueError:
        return False
    return True


def _excluded_elements(spec: QuerySpec, required: Sequence[str]) -> tuple[str, ...]:
    """The excluded element symbols to push down: valid ones the query does not also require."""
    found = {
        hard.symbol
        for hard in spec.hard_filters
        if isinstance(hard, ElementFilter) and hard.presence == "excluded"
    }
    kept = (s for s in found if s not in required and _valid_element(s))
    return tuple(sorted(kept))[:MAX_REQUIRED_ELEMENTS]


def _bound_value(value: float | None, integer: bool, *, upper: bool) -> float | None:
    if value is None:
        return None
    if integer:
        return math.floor(value) if upper else math.ceil(value)
    return value


def _mp_ranges(spec: QuerySpec) -> tuple[tuple[PropertyBound, ...], tuple[str, ...]]:
    """The ranges the Materials Project filters, and the range-filtered properties it cannot."""
    registry = package_registry()
    merged: dict[str, tuple[float | None, float | None]] = {}
    for hard in spec.hard_filters:
        if not isinstance(hard, PropertyRange):
            continue
        low, high = merged.get(hard.property, (None, None))
        if hard.minimum is not None:
            low = hard.minimum if low is None else max(low, hard.minimum)
        if hard.maximum is not None:
            high = hard.maximum if high is None else min(high, hard.maximum)
        merged[hard.property] = (low, high)
    pushed: list[PropertyBound] = []
    unpushed: list[str] = []
    for property_id, (low, high) in sorted(merged.items()):
        registered = registry.get_property(property_id)
        sources = [] if registered is None else registered.sources
        name = next(
            (
                s.range_param
                for s in sources
                if s.provider == "materials_project"
                and s.status == "verified"
                and s.range_param is not None
            ),
            None,
        )
        integer = property_id in _INTEGER_PROPERTIES
        low, high = _bound_value(low, integer, upper=False), _bound_value(high, integer, upper=True)
        usable = (
            name is not None
            and len(pushed) < MAX_RANGES
            and (low is not None or high is not None)
            and (low is None or high is None or low <= high)
            and all(v is None or plain_decimal(v) is not None for v in (low, high))
        )
        if usable and name is not None:
            pushed.append(PropertyBound(name=name, minimum=low, maximum=high))
        else:
            unpushed.append(property_id)
    return tuple(pushed), tuple(unpushed)


def plan_fetch(
    spec: QuerySpec,
    *,
    preset_required_elements: Sequence[str] = (),
    nelements_span: int = DEFAULT_NELEMENTS_SPAN,
) -> FetchPlan:
    """Build the fetch plan for ``spec``; raise ``EvidenceQueryUnderspecified`` if it has no
    required element (a source cannot be asked for "everything")."""
    if not isinstance(spec, QuerySpec):
        raise TypeError("a fetch plan is built from a QuerySpec")
    if isinstance(nelements_span, bool) or not 1 <= nelements_span <= MAX_NELEMENTS_VALUES:
        raise ValueError(f"nelements_span is 1..{MAX_NELEMENTS_VALUES}")
    elements = _required_elements(spec, preset_required_elements)
    if not elements:
        raise EvidenceQueryUnderspecified("no_required_elements")
    if len(elements) > MAX_REQUIRED_ELEMENTS:
        raise EvidenceQueryUnderspecified("too_many_required_elements")
    ranges, unpushed = _mp_ranges(spec)
    return FetchPlan(
        elements=elements,
        properties=_properties(spec),
        nelements_values=_nelements_values(spec, len(elements), nelements_span),
        excluded_elements=_excluded_elements(spec, elements),
        mp_ranges=ranges,
        unpushed_ranges=unpushed,
    )
