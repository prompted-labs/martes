"""The configuration keys M0 reads, their package values and which layers may set them (C-01).

Design T-4 "Configuration keys (B-8)" names the keys; T-3 C-01 the layers ("package defaults,
then site, then scientist, then per-query flags; a later layer wins only for keys it may set").
The keys here are those M0 and M1 read; the rest of the B-8 table (``telemetry.content_stages``,
``retention.*``) arrives with the milestones that read it. The protected set is in
``martes.config.protected``.

M1 adds: ``rank.*`` and ``output.*`` (the four adjustable aspects of ranking and output),
``hazards.list_path`` and ``hazards.mode.<preset>`` (both site layer only), ``alerts.*`` (pinned
by S-31's ``obs/schema/m1_alerts.json``, read here so the data stays the one source),
``progress.*``, ``spend.*``, ``daemon.keep_alive``, ``daemon.classifier_timeout_seconds`` and
``audit.key_file``; the boot probe's two keys (S-83): ``startup_probe.timeout_seconds`` and
``startup_probe.cold_load_reference_ms``, both site layer only and both unset in the package,
the probe itself defaulting them (the timeout to its chosen 90 s margin, the reference to
absent until measured).
The keyed families (``rank.weights.<property_id>``, ``rank.missing_rule.<property_id>``,
``hazards.mode.<preset>``) are generated from the C-20 registry, so a property or preset the
registry does not know is an unknown key (``ConfigInvalid``). The classifier call sends no
``options`` and no ``think``: the head ignores sampler options,
so there is no such key, and ``options.json`` is removed entirely.
The classifier's designation is ``models.classifier.tag`` plus its pinned digest
``models.classifier.digest`` (the 35b tag and its full digest).

M2 adds: the eight ``search.*`` keys. ``search.provider`` and
``search.api_version`` are pinned to the shipped values (``brave`` / ``v1``): a web-search
provider or API version is a seam decision, not a config choice. ``search.extra_snippets`` and
``search.text_decorations`` are pinned false: the request shape never widens, and
more provider text is more to drop whole. All eight are site layer only: the search surface is
provider-facing and spend-bearing, so neither the scientist nor a per-query flag may move it.

Two keys are not in the B-8 table, because the design fixes the profile and the data directory
without naming a key for them: ``deployment.profile`` and ``deployment.data_dir`` (site layer
only). They select C-23's log sink and the endpoint rule's host form.
"""

from __future__ import annotations

import ipaddress
import math
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from importlib.resources import files
from pathlib import Path
from types import MappingProxyType
from typing import Any, Final

from martes.obs.handlers import default_file_caps
from martes.obs.schema import load_decision, parse_json_strict
from martes.registry import package_registry

__all__ = [
    "KEYS",
    "LOCAL_ROLES",
    "REMOTE_ROLES",
    "ROLES",
    "SCIENTIST_LAYERS",
    "SITE_LAYER",
    "SITE_AND_SCIENTIST",
    "KeySpec",
    "Value",
    "default_audit_key_file",
    "default_data_dir",
]

Value = str | int | float | bool | None

SITE_LAYER: Final = frozenset({"site"})
SITE_AND_SCIENTIST: Final = frozenset({"site", "scientist"})
SCIENTIST_LAYERS: Final = frozenset({"site", "scientist", "per_query"})

# Roles of the one daemon (the role registry). C-06 owns the registry; these are the
# names its configuration keys use.
REMOTE_ROLES: Final = ("martes", "helpers", "ingestion")
LOCAL_ROLES: Final = ("embedding", "classifier")
ROLES: Final = REMOTE_ROLES + LOCAL_ROLES

_LOG_LEVELS: Final = ("debug", "info", "warning", "error")
_PROFILES: Final = ("bare_host", "container")
# A daemon tag the audit ``model_tag`` field can record: a lowercase name with no slash, and an
# optional ``:tag`` (the C-06 model layer's handoff; audit/kinds.py ``_MODEL_TAG``).
_TAG: Final = re.compile(r"[a-z0-9][a-z0-9._-]{0,127}(:[A-Za-z0-9._-]{1,64})?")
_TOKEN: Final = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:+-]{0,127}")
_CONTAINER_DATA_DIR: Final = Path("/var/lib/martes")
# The audit key file sits outside the chain's data directory. In the container
# profile it is the bind-mounted owner-only host file.
_CONTAINER_AUDIT_KEY_FILE: Final = Path("/run/secrets/martes_audit_key")
_OUTPUT_STYLES: Final = ("pi", "audit")
_OUTPUT_FORMATS: Final = ("html", "md", "terminal")
_OUTPUT_VERBOSITIES: Final = ("brief", "standard", "full")
_HAZARD_MODES: Final = ("caveat", "exclude")
_MISSING_RULES: Final = ("exclude", "penalize", "ignore")
# A registered terminology map name (the per-query layer takes a name only, never a path).
_NAME: Final = re.compile(r"[a-z][a-z0-9_-]{0,63}")
# A daemon keep-alive duration. Zero would unload the model, which is never allowed, so the
# leading digit is 1 to 9 and a negative or zero form does not match.
_DURATION: Final = re.compile(r"[1-9][0-9]{0,5}(s|m|h)")
# The classifier timeout is pinned at 60 s and never loosened, so the key may only tighten.
CLASSIFIER_TIMEOUT_SECONDS: Final = 60


def default_data_dir(profile: str) -> Path:
    """The package default of ``deployment.data_dir`` for a profile."""
    if profile == "container":
        return _CONTAINER_DATA_DIR
    return Path.home() / ".local" / "share" / "martes"


def default_audit_key_file(profile: str) -> Path:
    """The package default of ``audit.key_file`` for a profile (outside the data directory)."""
    if profile == "container":
        return _CONTAINER_AUDIT_KEY_FILE
    return Path.home() / ".config" / "martes" / "audit.key"


def _enum(choices: tuple[str, ...]) -> Callable[[object], Value]:
    def check(value: object) -> Value:
        if not isinstance(value, str) or value not in choices:
            raise ValueError("not one of the allowed values")
        return value

    return check


def _positive_int(minimum: int) -> Callable[[object], Value]:
    def check(value: object) -> Value:
        if not isinstance(value, int) or isinstance(value, bool) or value < minimum:
            raise ValueError("not an integer in range")
        return value

    return check


def _pattern(regex: re.Pattern[str]) -> Callable[[object], Value]:
    def check(value: object) -> Value:
        if not isinstance(value, str) or regex.fullmatch(value) is None:
            raise ValueError("not a value of the allowed shape")
        return value

    return check


def _absolute_path(value: object) -> Value:
    if not isinstance(value, str) or not value or len(value) > 1024:
        raise ValueError("not a path")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        raise ValueError("not a path")
    path = Path(value)
    if not path.is_absolute() or ".." in path.parts:
        raise ValueError("not an absolute path")
    return str(path)


def _number(
    minimum: float | None = None, maximum: float | None = None, *, integer: bool = False
) -> Callable[[object], Value]:
    """A finite number (or an integer) within ``minimum`` and ``maximum``; never a bool."""

    def check(value: object) -> Value:
        if isinstance(value, bool) or not isinstance(value, int | float):
            raise ValueError("not a number")
        if integer and not isinstance(value, int):
            raise ValueError("not an integer")
        if isinstance(value, float) and not math.isfinite(value):
            raise ValueError("not a finite number")
        if (minimum is not None and value < minimum) or (maximum is not None and value > maximum):
            raise ValueError("number out of range")
        return value if integer else float(value)

    return check


def _terminology(value: object) -> Value:
    """A registered name, or an absolute path (site and scientist layers only)."""
    if isinstance(value, str) and _NAME.fullmatch(value):
        return value
    return _absolute_path(value)


def _terminology_name(value: object) -> Value:
    """The per-query form: a registered name. A path would make the flag open a file."""
    if not isinstance(value, str) or _NAME.fullmatch(value) is None:
        raise ValueError("not a registered name")
    return value


def _boolean(value: object) -> Value:
    """A real boolean, true or false. A string, an integer (``0``, ``1``) or ``None`` is refused."""
    if not isinstance(value, bool):
        raise ValueError("not a boolean")
    return value


def _pinned_false(value: object) -> Value:
    """A boolean pinned ``false``: the site may restate false, never enable."""
    if value is not False:
        raise ValueError("the value is pinned false")
    return False


def _non_global_address(value: object) -> Value:
    if not isinstance(value, str):
        raise ValueError("not an address")
    address = ipaddress.ip_address(value)
    if address.is_global:
        raise ValueError("a global address")
    return str(address)


def _positive_seconds(value: object) -> Value:
    """A finite duration above zero, in seconds.

    No upper bound is pinned: raising the configured budget past the package default is the
    recorded operator decision the design names.
    """
    if isinstance(value, bool) or not isinstance(value, int | float) or not math.isfinite(value):
        raise ValueError("not a positive duration")
    number = float(value)
    if number <= 0:
        raise ValueError("not a positive duration")
    return number


@dataclass(frozen=True)
class KeySpec:
    """One non-protected key: its package value, its validator and the layers that may set it.

    ``default`` ``None`` means unset at package level. ``site_lockable`` keys are those the
    scientist or per-query layer may set, so a site ``locked`` entry can withhold them.

    ``protected`` marks a key in the protected set that only the site may set (``audit.key_file``):
    any other layer gets ``ConfigLocked`` with reason ``protected_key``. ``presence_only`` keys name
    a secret-bearing file, and ``config show`` reports only whether it is present.
    ``per_query_check`` replaces ``check`` for the per-query layer where it takes a narrower form.
    """

    name: str
    default: Value
    check: Callable[[object], Value]
    settable_by: frozenset[str]
    protected: bool = False
    presence_only: bool = False
    per_query_check: Callable[[object], Value] | None = None
    # An ``absent_unset`` key is one the package leaves unset and the reader itself defaults
    # (``startup_probe.*``, S-83): while no layer has set it the snapshot carries no entry at
    # all, so the reader's absence-default is what distinguishes unset from set.
    absent_unset: bool = False

    @property
    def site_lockable(self) -> bool:
        return bool(self.settable_by - SITE_LAYER)

    def validate(self, value: object, layer: str | None = None) -> Value:
        if layer == "per_query" and self.per_query_check is not None:
            return self.per_query_check(value)
        return self.check(value)


def _telemetry_targets() -> tuple[tuple[str, ...], str]:
    destination = load_decision("telemetry")["destination"]
    targets = tuple(str(row["target"]) for row in destination["targets"])
    return targets, str(destination["default_target"])


def _m1_alert_specs() -> list[KeySpec]:
    """The ``alerts.*`` keys, read from S-31's data (one source for defaults and domains).

    Site layer only: an alert threshold the scientist could raise would silence the alert.
    """
    text = files("martes.obs.schema").joinpath("m1_alerts.json").read_text(encoding="utf-8")
    document: dict[str, Any] = parse_json_strict(text)
    rows: list[tuple[str, Any, dict[str, Any]]] = [
        (document["window"]["key"], document["window"]["default"], document["window"]["domain"])
    ]
    rows.extend(
        (a["key"], a["default"], a["domain"]) for a in document["alerts"] if not a["absent"]
    )
    specs = []
    for key, default, domain in rows:
        check = _number(
            domain.get("minimum"), domain.get("maximum"), integer=domain["type"] == "integer"
        )
        specs.append(KeySpec(key, check(default), check, SITE_LAYER))
    return specs


def _m1_specs() -> list[KeySpec]:
    registry = package_registry()
    specs = [
        KeySpec("rank.preset", None, _enum(registry.preset_ids), SCIENTIST_LAYERS),
        KeySpec("output.style", "pi", _enum(_OUTPUT_STYLES), SCIENTIST_LAYERS),
        KeySpec("output.format", "terminal", _enum(_OUTPUT_FORMATS), SCIENTIST_LAYERS),
        KeySpec("output.verbosity", "standard", _enum(_OUTPUT_VERBOSITIES), SCIENTIST_LAYERS),
        KeySpec(
            "output.terminology_map",
            None,
            _terminology,
            SCIENTIST_LAYERS,
            per_query_check=_terminology_name,
        ),
        KeySpec("hazards.list_path", None, _absolute_path, SITE_LAYER),
        KeySpec(
            "progress.interval_seconds", 30, _number(1, 3600, integer=True), SITE_AND_SCIENTIST
        ),
        # Spend caps are in the units of the site price table (a site estimate: design T-8 cost
        # signals). Chosen defaults, finite so the cap is always a stop (exit 7); a site that
        # meters differently sets its own.
        KeySpec("spend.cap_per_run", 5.0, _number(0.0), SITE_LAYER),
        KeySpec("spend.cap_per_batch", 50.0, _number(0.0), SITE_LAYER),
        KeySpec("spend.price_table", None, _absolute_path, SITE_LAYER),
        KeySpec("daemon.keep_alive", "5m", _pattern(_DURATION), SITE_LAYER),
        KeySpec(
            "daemon.classifier_timeout_seconds",
            CLASSIFIER_TIMEOUT_SECONDS,
            _number(1, CLASSIFIER_TIMEOUT_SECONDS, integer=True),
            SITE_LAYER,
        ),
        KeySpec(
            "audit.key_file", None, _absolute_path, SITE_LAYER, protected=True, presence_only=True
        ),
    ]
    # The scientist and per-query layers set criteria weights and missing-value rules for the
    # run. The hazard mode is site layer only: a mode a
    # scientist could set would let the scientist downgrade an exclude-class candidate, and it
    # has no per-query flag. A site sets it directly, so there is nothing to lock, and a scientist
    # or per-query attempt is refused as ``layer_not_permitted`` (``ConfigLocked``, exit 6).
    specs.extend(
        KeySpec(f"rank.weights.{pid}", None, _number(0.0, 1.0), SITE_AND_SCIENTIST)
        for pid in registry.property_ids
    )
    specs.extend(
        KeySpec(f"rank.missing_rule.{pid}", None, _enum(_MISSING_RULES), SITE_AND_SCIENTIST)
        for pid in registry.property_ids
    )
    specs.extend(
        KeySpec(f"hazards.mode.{preset}", None, _enum(_HAZARD_MODES), SITE_LAYER)
        for preset in registry.preset_ids
    )
    specs.extend(_m1_alert_specs())
    return specs


def _keys() -> Mapping[str, KeySpec]:
    max_bytes, backups = default_file_caps()
    targets, default_target = _telemetry_targets()
    specs = [
        KeySpec("log_level", "info", _enum(_LOG_LEVELS), SCIENTIST_LAYERS),
        KeySpec("log.max_bytes", max_bytes, _positive_int(1), SITE_LAYER),
        KeySpec("log.backups", backups, _positive_int(1), SITE_LAYER),
        KeySpec("telemetry.target", default_target, _enum(targets), SITE_LAYER),
        KeySpec("deployment.profile", "bare_host", _enum(_PROFILES), SITE_LAYER),
        KeySpec("deployment.data_dir", None, _absolute_path, SITE_LAYER),
        KeySpec("daemon.gateway_address", None, _non_global_address, SITE_LAYER),
        KeySpec("daemon.expected_version", None, _pattern(_TOKEN), SITE_LAYER),
        # The boot probe's two keys (S-83).
        # Both are site layer only, and the package ships neither value: the probe defaults the
        # budget to its chosen 90 s margin and keeps the cold-load reference absent until it is
        # measured (the artifact then records "not_measured"), so both are ``absent_unset``.
        KeySpec(
            "startup_probe.timeout_seconds",
            None,
            _positive_seconds,
            SITE_LAYER,
            absent_unset=True,
        ),
        KeySpec(
            "startup_probe.cold_load_reference_ms",
            None,
            _number(0.0, integer=True),
            SITE_LAYER,
            absent_unset=True,
        ),
    ]
    # The M2 web-search keys: provider and API version pinned to the shipped
    # values, the two provider-text controls pinned false, the rest chosen
    # defaults. All eight site layer only; the credential itself is never a config key (it is
    # the MARTES_SEARCH_KEY environment variable, credentials.py).
    specs.extend(
        [
            KeySpec("search.provider", "brave", _enum(("brave",)), SITE_LAYER),
            KeySpec("search.api_version", "v1", _enum(("v1",)), SITE_LAYER),
            # The Search plan's documented capacity is 50 requests/second; the
            # package default 1 sits well under it and the key cannot exceed the ceiling.
            KeySpec("search.rate_limit_rps", 1, _number(1, 50, integer=True), SITE_LAYER),
            # The API's documented count bound is 20; the package default is 5.
            KeySpec("search.max_results", 5, _number(1, 20, integer=True), SITE_LAYER),
            KeySpec("search.extra_snippets", False, _pinned_false, SITE_LAYER),
            KeySpec("search.text_decorations", False, _pinned_false, SITE_LAYER),
            # Per helper child: provider queries it may issue and result pages it may page
            # through. Enforced in code, not in a prompt (the vocabulary/caps rule).
            KeySpec("search.max_queries_per_child", 8, _number(1, integer=True), SITE_LAYER),
            KeySpec("search.max_pages_per_child", 5, _number(1, integer=True), SITE_LAYER),
        ]
    )
    # Whether ``triage`` and ``ask`` may use the research arm (helper nomination, web search and
    # paper acquisition). On by default; ``false`` leaves a property that no database or graph
    # row answers as a gap with reason ``research_disabled``. Site layer only, like the other
    # spend- and egress-bearing keys: the scientist and per-query layers cannot switch it.
    specs.append(KeySpec("research.enabled", True, _boolean, SITE_LAYER))
    specs.extend(KeySpec(f"models.{role}.tag", None, _pattern(_TAG), SITE_LAYER) for role in ROLES)
    specs.extend(
        KeySpec(f"models.{role}.digest", None, _pattern(_TOKEN), SITE_LAYER) for role in LOCAL_ROLES
    )
    specs.extend(_m1_specs())
    return MappingProxyType({spec.name: spec for spec in specs})


KEYS: Final[Mapping[str, KeySpec]] = _keys()
