"""What the ranker is told besides the spec and the snapshot (design C-16, C-01, C-20; plan S-45).

``RankSettings`` carries the resolved ``rank.*`` configuration and the two facts the ranker
cannot see for itself:

* ``preset`` -- ``rank.preset`` (or ``--preset``): a registry preset whose criteria are the
  defaults for properties the request names no preference on;
* ``weights`` / ``missing_rules`` -- ``rank.weights.<property_id>`` and
  ``rank.missing_rule.<property_id>``: they replace the weight or the missing rule of a criterion
  that is already in play. They never add a criterion (a criterion needs a direction, and only a
  preset or a request gives one);
* ``truncated_providers`` -- providers whose fetch reported more records than it returned (C-07
  ``SourceStatus.truncated``). The ranker only reports this, honestly, in its outcome and its
  hash; it cannot recover records the fetch did not return.

**Effective criteria** (``resolve_criteria``): preset criteria first, then the request's own
preferences replace them property by property (the first preference on a property wins), then the
setting overrides. A criterion whose final weight is 0 is dropped. The weights of what remains
are normalised to sum to 1.
"""

from __future__ import annotations

import math
from collections.abc import Collection, Mapping
from dataclasses import dataclass, field
from typing import Final, Literal

from martes.contracts.query_spec import PropertyRange, QuerySpec
from martes.rank.errors import RankInputInvalid
from martes.registry import Registry

__all__ = [
    "MISSING_RULES",
    "AppliedCriterion",
    "RankSettings",
    "required_properties",
    "resolve_criteria",
]

Direction = Literal["maximize", "minimize"]
MissingRule = Literal["exclude", "penalize", "ignore"]
MISSING_RULES: Final = ("exclude", "penalize", "ignore")


@dataclass(frozen=True, slots=True)
class RankSettings:
    preset: str | None = None
    weights: Mapping[str, float] = field(default_factory=dict)
    missing_rules: Mapping[str, str] = field(default_factory=dict)
    truncated_providers: Collection[str] = ()


@dataclass(frozen=True, slots=True)
class AppliedCriterion:
    """One criterion as the ranker used it: ``weight`` is the normalised weight."""

    property: str
    direction: Direction
    weight: float
    missing_rule: MissingRule


def resolve_criteria(
    spec: QuerySpec, settings: RankSettings, registry: Registry
) -> tuple[AppliedCriterion, ...]:
    """The criteria the ranker applies, sorted by property id (see the module docstring)."""
    _check_settings(settings, registry)
    raw: dict[str, tuple[Direction, float, MissingRule]] = {}
    if settings.preset is not None:
        preset = registry.get_preset(settings.preset)
        if preset is None:
            raise RankInputInvalid("settings_preset_unknown")
        for criterion in preset.criteria:
            raw[criterion.property] = (
                criterion.direction,
                criterion.weight,
                criterion.missing_rule,
            )
    own: set[str] = set()
    for preference in spec.preferences:
        if preference.property in own:
            continue
        own.add(preference.property)
        raw[preference.property] = (
            preference.direction,
            preference.weight,
            preference.missing_rule,
        )
    kept: list[tuple[str, Direction, float, MissingRule]] = []
    for property_id in sorted(raw):
        direction, weight, rule = raw[property_id]
        weight = float(settings.weights.get(property_id, weight))
        rule = _rule(settings.missing_rules.get(property_id, rule))
        if weight > 0.0:
            kept.append((property_id, direction, weight, rule))
    total = math.fsum(weight for _, _, weight, _ in kept)
    return tuple(
        AppliedCriterion(property_id, direction, weight / total, rule)
        for property_id, direction, weight, rule in kept
    )


def _rule(value: str) -> MissingRule:
    if value == "exclude":
        return "exclude"
    if value == "penalize":
        return "penalize"
    if value == "ignore":
        return "ignore"
    raise RankInputInvalid("settings_missing_rule_invalid")


def _check_settings(settings: RankSettings, registry: Registry) -> None:
    known = set(registry.property_ids)
    for property_id, weight in settings.weights.items():
        if property_id not in known:
            raise RankInputInvalid("settings_property_unknown")
        if (
            isinstance(weight, bool)
            or not isinstance(weight, int | float)
            or not math.isfinite(weight)
            or not 0.0 <= weight <= 1.0
        ):
            raise RankInputInvalid("settings_weight_invalid")
    for property_id, rule in settings.missing_rules.items():
        if property_id not in known:
            raise RankInputInvalid("settings_property_unknown")
        if rule not in MISSING_RULES:
            raise RankInputInvalid("settings_missing_rule_invalid")


def required_properties(
    spec: QuerySpec, settings: RankSettings, registry: Registry
) -> tuple[str, ...]:
    """The properties the dossiers must be built for: every range filter and every criterion.

    ``requested_properties(spec)`` of the dossier stage names the spec's own filters and
    preferences only; a preset's criteria are added here, so the orchestrator builds the dossiers
    over this set and the ranker never finds a criterion the dossiers were not built for.
    """
    named = {c.property for c in resolve_criteria(spec, settings, registry)}
    named.update(h.property for h in spec.hard_filters if isinstance(h, PropertyRange))
    return tuple(sorted(named))
