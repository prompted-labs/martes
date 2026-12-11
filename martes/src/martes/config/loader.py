"""Layer merge, validation and the effective-configuration snapshot (C-01; design T-3, T-5).

Layers, in merge order (T-5 "Config"):

1. **package** -- the package values (``martes.config.keys`` and ``martes.config.protected``);
2. **site** -- ``/etc/martes/site.toml`` (mounted read-only in the container profile);
3. **scientist** -- ``~/.config/martes/scientist.toml``;
4. **per-query** -- the command's flags.

A later layer wins only for keys it may set. A layer that sets a key outside its rights, a
protected member, or a key the site has ``locked`` gets ``ConfigLocked(key)``; an unknown key,
an invalid value or an unreadable layer gets ``ConfigInvalid(path)``. Both exit 6 and fail
closed. A missing site or scientist file is an absent layer.

``load_config`` is the engine-start sequence of C-01, in this order: credentials read and
registered for redaction; the environment refusal list; ``LOGFIRE_API_KEY`` cleared; the audit
key (and a set Qdrant key) checked against the key rule; the layers
read, validated and merged; the protected set resolved against the package policy files; the
endpoint's static check; the role-class name-form check; the audit key file's path check (it
lies outside the data directory; the file itself is never opened here). C-01 is the only module
that reads configuration sources. Credentials and the endpoint never enter the snapshot (T-5).
"""

from __future__ import annotations

import hashlib
import json
import os
import tomllib
from collections.abc import Mapping, MutableMapping
from dataclasses import dataclass, field
from importlib.resources.abc import Traversable
from pathlib import Path
from types import MappingProxyType
from typing import Any, Final, cast

from martes.config.credentials import Credentials, check_start_keys, read_credentials
from martes.config.environment import (
    ENDPOINT_VARIABLE,
    DaemonEndpoint,
    Profile,
    check_endpoint,
    clear_before_telemetry,
    refuse_environment,
)
from martes.config.errors import ConfigError, ConfigInvalid, ConfigLocked
from martes.config.keys import (
    KEYS,
    LOCAL_ROLES,
    Value,
    default_audit_key_file,
    default_data_dir,
)
from martes.config.protected import (
    PROTECTED,
    ProtectedValue,
    is_protected_name,
    policy_hash,
    read_package_policy,
    resolve_protected,
)
from martes.obs.redaction import SecretRegistry, secret_registry

__all__ = [
    "LOCKED_KEY",
    "SCIENTIST_LAYER_RELATIVE",
    "SITE_LAYER_PATH",
    "ConfigSources",
    "Entry",
    "LoadedConfig",
    "Snapshot",
    "StartupFacts",
    "load_config",
    "read_layer_file",
]

SITE_LAYER_PATH: Final = Path("/etc/martes/site.toml")
SCIENTIST_LAYER_RELATIVE: Final = Path(".config") / "martes" / "scientist.toml"
LOCKED_KEY: Final = "locked"
SNAPSHOT_FORMAT: Final = "martes.config.snapshot/1"
_MAX_LAYER_BYTES: Final = 1024 * 1024


@dataclass(frozen=True)
class ConfigSources:
    """Where one engine start reads its configuration from.

    ``ConfigSources()`` is the production set: the fixed site path, the scientist file under the
    user's home, the package policy files, the process environment and no per-query flags.
    """

    site_path: Path | None = SITE_LAYER_PATH
    scientist_path: Path | None = None
    per_query: Mapping[str, object] = field(default_factory=dict)
    environ: MutableMapping[str, str] = field(default_factory=lambda: os.environ)
    policy_root: Traversable | None = None
    registry: SecretRegistry = field(default_factory=secret_registry)

    def scientist_file(self) -> Path:
        if self.scientist_path is not None:
            return self.scientist_path
        return Path.home() / SCIENTIST_LAYER_RELATIVE


@dataclass(frozen=True)
class Entry:
    """One key in the effective configuration, with the layer its value came from."""

    key: str
    value: Value | tuple[str, ...]
    layer: str
    protected: bool = False
    site_may_extend: bool = False
    locked: bool = False
    source: str | None = None
    digest: str | None = None
    # For a key that names a secret-bearing file (``audit.key_file``): whether the file exists.
    # ``config show`` reports this and never the file's content (T-5). ``None`` for other keys.
    present: bool | None = None


@dataclass(frozen=True)
class Snapshot:
    """The effective configuration with per-key layer provenance. Holds no credential."""

    entries: Mapping[str, Entry]
    layers_present: tuple[str, ...]
    policy_hash: str
    package_policy_hash: str
    # The validated site additions per extendable protected member (only non-empty ones), and
    # the package policy files' SHA-256 digests the two hashes were computed from.
    site_additions: Mapping[str, tuple[str, ...]] = field(
        default_factory=lambda: MappingProxyType({})
    )
    policy_digests: Mapping[str, str] = field(default_factory=lambda: MappingProxyType({}))

    def additions(self, member: str) -> tuple[str, ...]:
        """The site's validated additions to ``member`` (empty when it added none)."""
        return self.site_additions.get(member, ())

    def value(self, key: str) -> Value | tuple[str, ...]:
        return self.entries[key].value

    def text(self, key: str) -> str:
        value = self.entries[key].value
        if not isinstance(value, str):
            raise TypeError(f"{key} is not a text key")
        return value

    def number(self, key: str) -> int:
        value = self.entries[key].value
        if not isinstance(value, int) or isinstance(value, bool):
            raise TypeError(f"{key} is not an integer key")
        return value

    def real(self, key: str) -> float:
        """A numeric key as a float (integer keys included)."""
        value = self.entries[key].value
        if isinstance(value, bool) or not isinstance(value, int | float):
            raise TypeError(f"{key} is not a numeric key")
        return float(value)

    @property
    def config_hash(self) -> str:
        """``effective_config_hash``: SHA-256 of every entry's key, value and layer."""
        document = {
            "format": SNAPSHOT_FORMAT,
            "entries": {
                key: {
                    "value": list(e.value) if isinstance(e.value, tuple) else e.value,
                    "layer": e.layer,
                    "digest": e.digest,
                }
                for key, e in sorted(self.entries.items())
            },
        }
        data = json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        return hashlib.sha256(data.encode()).hexdigest()


@dataclass(frozen=True)
class LoadedConfig:
    """What one engine start gets from C-01."""

    snapshot: Snapshot
    credentials: Credentials
    endpoint: DaemonEndpoint

    @property
    def profile(self) -> Profile:
        return cast(Profile, self.snapshot.text("deployment.profile"))

    @property
    def data_dir(self) -> Path:
        return Path(self.snapshot.text("deployment.data_dir"))

    @property
    def data_dir_is_home_default(self) -> bool:
        """True for the bare-host package default data directory (under ``HOME``)."""
        entry = self.snapshot.entries["deployment.data_dir"]
        return self.profile == "bare_host" and entry.layer == "package"


def _flatten(table: Mapping[str, Any], prefix: str = "") -> dict[str, object]:
    flat: dict[str, object] = {}
    for name, value in table.items():
        key = f"{prefix}{name}"
        if isinstance(value, dict):
            flat.update(_flatten(value, f"{key}."))
        else:
            flat[key] = value
    return flat


def read_layer_file(path: Path, layer: str) -> dict[str, object] | None:
    """A layer file as flat dotted keys, or ``None`` when the file does not exist."""
    try:
        if not path.is_file():
            if path.exists() or path.is_symlink():
                raise ConfigInvalid(layer, layer=layer, reason_code="layer_not_a_file")
            return None
        if path.stat().st_size > _MAX_LAYER_BYTES:
            raise ConfigInvalid(layer, layer=layer, reason_code="layer_too_large")
        data = path.read_bytes()
    except OSError:
        raise ConfigInvalid(layer, layer=layer, reason_code="layer_unreadable") from None
    try:
        table = tomllib.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError):
        raise ConfigInvalid(layer, layer=layer, reason_code="layer_not_toml") from None
    return _flatten(table)


def _locked_keys(site: Mapping[str, object]) -> frozenset[str]:
    raw = site.get(LOCKED_KEY, [])
    if not isinstance(raw, list) or not all(isinstance(k, str) for k in raw):
        raise ConfigInvalid(LOCKED_KEY, layer="site", reason_code="locked_invalid")
    for key in raw:
        spec = KEYS.get(key)
        if spec is None or not spec.site_lockable:
            raise ConfigInvalid(key, layer="site", reason_code="locked_key_not_lockable")
    return frozenset(raw)


def _site_additions(key: str, value: object) -> tuple[str, ...]:
    member = PROTECTED[key]
    if member.extend_item is None:
        raise ConfigLocked(key, layer="site", reason_code="protected_key")
    if not isinstance(value, list):
        raise ConfigLocked(key, layer="site", reason_code="protected_extend_only")
    try:
        return tuple(member.extend_item(item) for item in value)
    except ValueError:
        raise ConfigInvalid(key, layer="site", reason_code="value_invalid") from None


@dataclass
class _Merge:
    values: dict[str, tuple[Value, str]]
    additions: dict[str, tuple[str, ...]]
    locked: frozenset[str] = frozenset()

    def apply(self, layer: str, settings: Mapping[str, object]) -> None:
        for key, value in settings.items():
            if layer == "site" and key == LOCKED_KEY:
                continue
            if key == LOCKED_KEY or is_protected_name(key):
                if layer == "site" and key in PROTECTED:
                    self.additions[key] = _site_additions(key, value)
                    continue
                raise ConfigLocked(key, layer=layer, reason_code="protected_key")
            spec = KEYS.get(key)
            if spec is None:
                raise ConfigInvalid(key, layer=layer, reason_code="key_unknown")
            if layer not in spec.settable_by:
                reason = "protected_key" if spec.protected else "layer_not_permitted"
                raise ConfigLocked(key, layer=layer, reason_code=reason)
            if layer != "site" and key in self.locked:
                raise ConfigLocked(key, layer=layer, reason_code="site_locked")
            try:
                self.values[key] = (spec.validate(value, layer), layer)
            except ValueError:
                raise ConfigInvalid(key, layer=layer, reason_code="value_invalid") from None


def _merge(
    site: Mapping[str, object] | None,
    scientist: Mapping[str, object] | None,
    per_query: Mapping[str, object],
) -> _Merge:
    merge = _Merge({key: (spec.default, "package") for key, spec in KEYS.items()}, {})
    if site is not None:
        merge.locked = _locked_keys(site)
        merge.apply("site", site)
    if scientist is not None:
        merge.apply("scientist", scientist)
    merge.apply("per_query", dict(per_query))
    profile = str(merge.values["deployment.profile"][0])
    if merge.values["deployment.data_dir"][0] is None:
        merge.values["deployment.data_dir"] = (str(default_data_dir(profile)), "package")
    if merge.values["audit.key_file"][0] is None:
        merge.values["audit.key_file"] = (str(default_audit_key_file(profile)), "package")
    # An ``absent_unset`` key (``startup_probe.*``, S-83: the reader itself defaults what no
    # layer set) carries no snapshot entry while it is unset. A layer cannot write a None here:
    # every check refuses it, so a None left after the merge is the package's unset only.
    for key in [k for k in merge.values if merge.values[k][0] is None and KEYS[k].absent_unset]:
        del merge.values[key]
    return merge


def _protected_entry(key: str, resolved: ProtectedValue) -> Entry:
    value = resolved.value
    return Entry(
        key,
        value if isinstance(value, tuple) else resolved.member.source,
        resolved.layer,
        protected=True,
        site_may_extend=resolved.member.site_may_extend,
        source=resolved.member.source,
        digest=resolved.digest,
    )


def _remote_form(tag: str, suffixes: tuple[str, ...]) -> bool:
    """The tag as given, without ``:latest``, and its name part alone (as C-06 tests it)."""
    low = tag.lower()
    forms = {low, low.removesuffix(":latest"), low.rsplit(":", 1)[0]}
    return any(form.endswith(suffixes) for form in forms if form)


def _check_role_names(snapshot: Snapshot) -> None:
    suffixes = snapshot.value("role_class.remote_name_suffixes")
    if not isinstance(suffixes, tuple):
        raise TypeError("role_class.remote_name_suffixes is a list member")
    for role in LOCAL_ROLES:
        key = f"models.{role}.tag"
        tag = snapshot.value(key)
        if isinstance(tag, str) and _remote_form(tag, suffixes):
            layer = snapshot.entries[key].layer
            raise ConfigLocked(f"models.{role}", layer=layer, reason_code="remote_name_form")


def _is_file(path: str) -> bool:
    """Whether ``path`` exists as a file. Only existence is asked; the file is never opened."""
    try:
        return Path(path).is_file()
    except OSError:
        return False


def _entry(key: str, value: Value, layer: str, locked: bool) -> Entry:
    spec = KEYS[key]
    present = _is_file(str(value)) if spec.presence_only and value is not None else None
    return Entry(key, value, layer, protected=spec.protected, locked=locked, present=present)


def _check_key_file(snapshot: Snapshot) -> None:
    """The audit key file must lie outside the chain's data directory (A10; NQ-7)."""
    key_file = os.path.realpath(snapshot.text("audit.key_file"))
    data_dir = os.path.realpath(snapshot.text("deployment.data_dir"))
    if os.path.commonpath([key_file, data_dir]) == data_dir:
        layer = snapshot.entries["audit.key_file"].layer
        raise ConfigLocked("audit.key_file", layer=layer, reason_code="key_file_in_data_dir")


@dataclass(frozen=True)
class StartupFacts:
    """What a refused start still knows, for the protected-key-violation audit row.

    ``profile`` and ``data_dir`` come from the site layer's two ``deployment`` keys alone (or
    their package values); either is ``None`` when the site layer cannot tell it.
    ``audit_key_file`` is the site layer's ``audit.key_file`` (the only layer that may set it)
    when it is a valid path, else ``None``: the violation row is then signed under the profile's
    package-default key file. Values of other keys and the credentials' values never appear here.
    """

    credentials: Credentials | None
    profile: Profile | None
    data_dir: Path | None
    data_dir_default: bool = False
    audit_key_file: Path | None = None


def _deployment(src: ConfigSources) -> tuple[Profile | None, Path | None, bool, Path | None]:
    """The site layer's profile, data directory, default-directory flag and audit key file."""
    try:
        site = None if src.site_path is None else read_layer_file(src.site_path, "site")
    except ConfigError:
        return None, None, False, None
    site = site or {}
    try:
        profile = KEYS["deployment.profile"].validate(site.get("deployment.profile", "bare_host"))
        raw_dir = site.get("deployment.data_dir")
        data_dir = None if raw_dir is None else KEYS["deployment.data_dir"].validate(raw_dir)
    except (TypeError, ValueError):
        return None, None, False, None
    key_file: Path | None = None
    raw_key_file = site.get("audit.key_file")
    if raw_key_file is not None:
        try:
            key_file = Path(str(KEYS["audit.key_file"].validate(raw_key_file)))
        except (TypeError, ValueError):
            key_file = None
    chosen = cast(Profile, profile)
    if data_dir is None:
        return chosen, default_data_dir(chosen), True, key_file
    return chosen, Path(str(data_dir)), False, key_file


def load_config(sources: ConfigSources | None = None) -> LoadedConfig:
    """Run C-01's engine-start sequence and return the effective configuration.

    A ``ConfigError`` raised here carries ``startup`` (``StartupFacts``): the credentials if
    they were read, and the deployment profile and data directory as far as the site layer
    tells them.
    """
    src = ConfigSources() if sources is None else sources
    credentials: Credentials | None = None
    try:
        credentials = read_credentials(src.environ, src.registry)
        return _load(src, credentials)
    except ConfigError as error:
        profile, data_dir, default, key_file = _deployment(src)
        error.startup = StartupFacts(credentials, profile, data_dir, default, key_file)
        raise


def _load(src: ConfigSources, credentials: Credentials) -> LoadedConfig:
    environ = src.environ
    refuse_environment(list(environ))
    clear_before_telemetry(environ)
    check_start_keys(credentials)
    site = None if src.site_path is None else read_layer_file(src.site_path, "site")
    scientist = read_layer_file(src.scientist_file(), "scientist")
    merge = _merge(site, scientist, src.per_query)
    policy = read_package_policy(src.policy_root)
    resolved = resolve_protected(policy, merge.additions)
    entries: dict[str, Entry] = {
        key: _entry(key, value, layer, key in merge.locked)
        for key, (value, layer) in merge.values.items()
    }
    entries.update({key: _protected_entry(key, value) for key, value in resolved.items()})
    hashed = {k: v.additions for k, v in resolved.items() if v.member.in_policy_hash}
    present = ["package"]
    if site is not None:
        present.append("site")
    if scientist is not None:
        present.append("scientist")
    if src.per_query:
        present.append("per_query")
    snapshot = Snapshot(
        entries=MappingProxyType(dict(sorted(entries.items()))),
        layers_present=tuple(present),
        policy_hash=policy_hash(policy.digests, hashed),
        package_policy_hash=policy_hash(policy.digests, {k: () for k in hashed}),
        site_additions=MappingProxyType(
            {k: v.additions for k, v in sorted(resolved.items()) if v.additions}
        ),
        policy_digests=MappingProxyType(dict(sorted(policy.digests.items()))),
    )
    profile = cast(Profile, snapshot.text("deployment.profile"))
    endpoint = check_endpoint(environ.get(ENDPOINT_VARIABLE), profile)
    _check_role_names(snapshot)
    _check_key_file(snapshot)
    return LoadedConfig(snapshot=snapshot, credentials=credentials, endpoint=endpoint)
