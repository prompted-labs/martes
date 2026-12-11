"""What one triage run reads from configuration and flags (design T-4 "Configuration keys"; S-47).

``TriageSettings.from_config`` resolves everything a run needs **before** the run row is written or
any remote call is made, so a configuration error is exit 6 with nothing sent: the rank weights and
missing rules (``rank.*``), the render settings (``output.*``), the progress interval, the spend
cap and price table (``spend.*``), the hazard list (``hazards.list_path``) and the bind-check
profile and port. The effective configuration hash is the one C-01 computed.

``TriageOptions`` are the per-query flags the CLI passes (``--preset``, ``--budget-minutes``,
``--answer-on-spend-cap``). They are checked here too (a bad value is ``ConfigInvalid``, exit 6).

**The preset.** ``--preset`` (else ``rank.preset``) names the preset. When neither is set, the
preset is the registry's default preset of the interpreted material class, if it has one
(``resolve_preset``); a request with no preset still ranks on its own preferences.
"""

from __future__ import annotations

import math
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import Final

from martes.config import ConfigInvalid, LoadedConfig
from martes.contracts.query_spec import QuerySpec
from martes.hazards import HazardList, ModeSetting, hazard_list_from_config, mode_setting
from martes.orchestrate.spend import PriceTable, load_price_table
from martes.registry import Registry, package_registry
from martes.render import RenderSettings

__all__ = [
    "DEFAULT_PORT",
    "TriageOptions",
    "TriageSettings",
    "resolve_preset",
]

# The port of an endpoint URL that names none (``http``).
DEFAULT_PORT: Final = 80
_WEIGHT: Final = "rank.weights."
_MISSING: Final = "rank.missing_rule."


@dataclass(frozen=True)
class TriageOptions:
    """The per-query flags of ``martes triage`` that C-19 acts on."""

    preset: str | None = None
    budget_minutes: float | None = None
    answer_on_spend_cap: bool = False

    def check(self, registry: Registry) -> None:
        if self.preset is not None and registry.get_preset(self.preset) is None:
            raise ConfigInvalid("rank.preset", layer="per_query", reason_code="value_invalid")
        budget = self.budget_minutes
        if budget is not None and (
            isinstance(budget, bool) or not math.isfinite(budget) or budget <= 0
        ):
            raise ConfigInvalid(
                "cli.budget_minutes", layer="per_query", reason_code="value_invalid"
            )


@dataclass(frozen=True)
class TriageSettings:
    """One run's configuration, resolved. Holds no credential and no request value."""

    config_hash: str
    profile: str
    bind_port: int
    preset: str | None
    weights: Mapping[str, float]
    missing_rules: Mapping[str, str]
    render: RenderSettings
    progress_interval: float
    spend_cap: float
    prices: PriceTable
    hazards: HazardList
    hazard_modes: Mapping[str, ModeSetting]
    options: TriageOptions = field(default_factory=TriageOptions)

    def hazard_mode(self, preset_id: str | None) -> ModeSetting:
        """The hazard mode inputs for ``preset_id`` (nothing configured when it has no preset)."""
        return ModeSetting() if preset_id is None else self.hazard_modes[preset_id]

    @classmethod
    def from_config(
        cls, config: LoadedConfig, options: TriageOptions | None = None
    ) -> TriageSettings:
        registry = package_registry()
        chosen = options if options is not None else TriageOptions()
        chosen.check(registry)
        snapshot = config.snapshot
        weights: dict[str, float] = {}
        rules: dict[str, str] = {}
        for pid in registry.property_ids:
            if snapshot.entries[f"{_WEIGHT}{pid}"].value is not None:
                weights[pid] = snapshot.real(f"{_WEIGHT}{pid}")
            rule = snapshot.entries[f"{_MISSING}{pid}"].value
            if isinstance(rule, str):
                rules[pid] = rule
        configured_preset = snapshot.entries["rank.preset"].value
        table = snapshot.entries["spend.price_table"]
        return cls(
            config_hash=snapshot.config_hash,
            profile=config.profile,
            bind_port=config.endpoint.port if config.endpoint.port is not None else DEFAULT_PORT,
            preset=chosen.preset
            if chosen.preset is not None
            else (configured_preset if isinstance(configured_preset, str) else None),
            weights=MappingProxyType(weights),
            missing_rules=MappingProxyType(rules),
            render=RenderSettings.from_snapshot(snapshot),
            progress_interval=float(snapshot.number("progress.interval_seconds")),
            spend_cap=snapshot.real("spend.cap_per_run"),
            prices=load_price_table(
                Path(table.value) if isinstance(table.value, str) else None, layer=table.layer
            ),
            hazards=hazard_list_from_config(snapshot),
            hazard_modes=MappingProxyType(
                {pid: mode_setting(snapshot, pid) for pid in registry.preset_ids}
            ),
            options=chosen,
        )


def resolve_preset(spec: QuerySpec, explicit: str | None, registry: Registry) -> str | None:
    """The preset in force: the explicit one, else the material class's default preset."""
    if explicit is not None:
        return explicit
    material = registry.get_material_class(spec.material_class)
    return None if material is None else material.default_preset
