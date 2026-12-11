"""The C-17 binding matcher (``des`` §4.11; ``amd`` §4; design C-18).

Version ``martes.binding_matcher/1``, recorded on the run (``result/3`` ``versions``).

D3's governing replacement (``amd:89-96``) pins one predicate: **every material and every
property a sentence *names* must be *bound* by at least one of that sentence's cited items.**

* **Names.** A sentence names a material when it carries a surface form of that material's
  formula, its reduced formula, or its entity identity; it names a property when it carries one
  of the registry's surface forms for that property (the property's title or a synonym). A
  registry property's surface form is read case-insensitively; a material's is read
  case-sensitively, because ``Co`` and ``CO`` are different things.
* **Binds.** A cited item binds a material when the item's entry carries that material's reduced
  composition key (or entity id); it binds a property when the item's ``property_id`` is that
  property. ``PaperIndexEntry`` is the only shape read, so there is one binding rule.
* **Longest match wins.** ``conductivity`` is a synonym of ``electrical_conductivity`` but also
  a substring of ``ionic conductivity``; the shorter form contained inside a longer match of a
  different property does not name that property, or the phrase would name two properties.

**The residual, disclosed and not claimed closed** (``amd:95``): an unsupported *qualitative*
clause attached to a correctly bound citation -- no number, no unbound material or property --
passes. This matcher is mechanical; it does not detect it, and no artifact may claim it does.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Final

from martes.registry import Registry, package_registry

from .paper_index import PaperIndex, PaperIndexEntry, identity_for_formula

if TYPE_CHECKING:
    from martes.contracts.query_spec import AskTarget

__all__ = ["BINDING_MATCHER_VERSION", "BindingMatcher"]

BINDING_MATCHER_VERSION: Final = "martes.binding_matcher/1"


def _pattern(surface: str) -> str:
    """``surface`` bounded so it cannot match inside a longer token, case per the caller."""
    return r"(?<![A-Za-z0-9])(?:" + re.escape(surface) + r")(?![A-Za-z0-9])"


def _matches(
    text: str, forms: Mapping[str, frozenset[str]], *, ignore_case: bool
) -> frozenset[str]:
    flags = re.IGNORECASE if ignore_case else 0
    hits: list[tuple[int, int, str]] = []
    for key, surfaces in forms.items():
        for surface in surfaces:
            if not surface:
                continue
            for match in re.compile(_pattern(surface), flags).finditer(text):
                hits.append((match.start(), match.end(), key))
    kept: set[str] = set()
    for start, end, key in hits:
        swallowed = any(
            other_start <= start
            and end <= other_end
            and (other_end - other_start) > (end - start)
            and other_key != key
            for other_start, other_end, other_key in hits
        )
        if not swallowed:
            kept.add(key)
    return frozenset(kept)


@dataclass(frozen=True, slots=True)
class BindingMatcher:
    """Which materials and properties a sentence names, and whether its citations bind them."""

    materials: Mapping[str, frozenset[str]]
    properties: Mapping[str, frozenset[str]]
    version: str = BINDING_MATCHER_VERSION

    @classmethod
    def from_index(
        cls,
        index: PaperIndex,
        *,
        targets: Sequence[AskTarget] = (),
        registry: Registry | None = None,
    ) -> BindingMatcher:
        """The matcher for one run: its evidence's materials, its targets, the whole registry."""
        loaded = package_registry() if registry is None else registry
        materials: dict[str, set[str]] = {
            key: set(forms) for key, forms in index.materials().items()
        }
        for target in targets:
            selector = target.selector
            if selector.kind == "formula":
                identity, surfaces = identity_for_formula(selector.formula)
                materials.setdefault(identity, set()).update(surfaces)
        properties = {
            prop.id: frozenset({prop.title, *prop.synonyms}) for prop in loaded.properties
        }
        return cls(
            materials={key: frozenset(forms) for key, forms in materials.items()},
            properties=properties,
        )

    def named_materials(self, text: str) -> frozenset[str]:
        """The material identities ``text`` names."""
        return _matches(text, self.materials, ignore_case=False)

    def named_properties(self, text: str) -> frozenset[str]:
        """The registry property ids ``text`` names."""
        return _matches(text, self.properties, ignore_case=True)

    def unbound(self, text: str, cited: Iterable[PaperIndexEntry]) -> tuple[str, ...]:
        """The named materials and properties no cited item binds (sorted; ids, never text)."""
        entries = tuple(cited)
        bound_materials: set[str] = set()
        bound_properties: set[str] = set()
        for entry in entries:
            bound_materials.update(entry.material_keys)
            if entry.property_id is not None:
                bound_properties.add(entry.property_id)
        missing = (self.named_materials(text) - bound_materials) | (
            self.named_properties(text) - bound_properties
        )
        return tuple(sorted(missing))

    def names_are_bound(self, text: str, cited: Iterable[PaperIndexEntry]) -> bool:
        """``True`` when every material and property ``text`` names is bound by a cited item."""
        return not self.unbound(text, cited)
