"""The package-coded protected set at M0 (design T-3 "Package-coded protected set (C-01)").

No layer can remove a member's package value. The site layer may *extend* the members marked
``site_may_extend`` (refused ranges, blocklist hosts, remote name forms); the scientist and
per-query layers may set none of them. Members at M0 (plan S-04):

* ``egress.refused_addresses`` -- the refused address set (site may extend);
* ``egress.blocklist`` -- the blocklist (site may add hosts, never remove);
* ``egress.zones`` and ``egress.daemon_binding`` -- the zone policy shape, including the
  ``daemon`` path allowlist and the path-and-model binding;
* ``daemon.endpoint_rule`` -- the daemon endpoint rule;
* ``role_class.local_roles``, ``role_class.remote_name_suffixes`` (site may extend, for forms
  PT-1 (f) records) and ``role_class.local_role_hosts`` -- the role-class rule, and the absence
  of any cloud classifier or embedding host;
* ``environment.refused`` -- the environment refusal list;
* ``telemetry.policy`` -- the telemetry configuration (send decision, console off, fixed SDK
  directories, plugin record off, package-fixed receiver host);
* ``request_derived.persist_text`` -- the ``RequestDerived`` persistence rule.

M1 adds (plan S-38; G1 amendment 1 sections 1.2 and 1.4):

* ``refusal.ids`` -- the nine fixed refusal ids: the seven ``refusal.<category>`` ids of the
  classifier schema plus ``classifier_unavailable`` and ``input_cap``, which are reserved for C-02;
* ``refusal.texts`` -- where the fixed texts live (``policy_data/refusals/``, C-02's layer-1
  data) and the closed id set and length bound they obey. No layer may set a text or an id; the
  site may not extend either;
* ``policy.classified_first`` -- the classified-first ordering (design: classification, then the
  ``GatePass``, then any remote-role call).

Also protected at M1, outside this table: ``audit.key_file`` (a key only the site may set;
``martes.config.keys``), any ``daemon.classifier.*`` key (there is no classifier options key
at all: the head ignores sampler options and the seam sends no ``options`` or ``think`` --
G1 amendment 6 section 2.2 -- so there is nothing for a layer to set), and any
``hazards.mode.<preset>`` key, which only the site layer may set (S44-02): the scientist and
per-query layers are refused with ``ConfigLocked``.

Egress package values are C-04's data files under ``martes/egress/policy/`` (plan O-6); this
module refers to them **by file and key** and holds only the protection rule. The telemetry
policy is C-23's ``telemetry_policy.json``, referred to the same way. A missing, unreadable or
invalid referenced file fails closed (``ConfigInvalid``, exit 6; T-6).

The **effective policy hash** is the SHA-256 of the egress policy in force: the referenced
files' bytes plus the site layer's additions. With no site additions it equals the package-only
hash, which ``config show`` and ``doctor`` print beside it (CP-D0 C1 / N-3).
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from importlib.resources import files
from importlib.resources.abc import Traversable
from types import MappingProxyType
from typing import Any, Final

from martes.config.environment import REFUSED_NAMES, REFUSED_PREFIXES
from martes.config.errors import ConfigInvalid
from martes.config.keys import KEYS, LOCAL_ROLES, ROLES
from martes.contracts.policy_decision import REFUSAL_IDS, RESERVED_REFUSAL_IDS
from martes.obs.schema import load_decision, parse_json_strict

__all__ = [
    "POLICY_FILES",
    "POLICY_HASH_FORMAT",
    "PROTECTED",
    "PackagePolicy",
    "ProtectedMember",
    "ProtectedValue",
    "is_protected_name",
    "package_policy_root",
    "policy_hash",
    "read_package_policy",
    "resolve_protected",
]

POLICY_HASH_FORMAT: Final = "martes.config.policy-hash/1"
POLICY_FILES: Final[Mapping[str, str]] = MappingProxyType(
    {
        "refused_addresses.json": "martes.egress.refused-addresses/1",
        # The schema id pins the versioned file format (S-90: zones.json moved to
        # martes.egress.zones/2 with the M2 zones; the protected set itself was verified
        # complete without edit -- _ZONE_NAMES already lists web/acquire).
        "zones.json": "martes.egress.zones/2",
        "daemon_binding.json": "martes.egress.daemon-binding/1",
    }
)
# The closed set of zone names (T-4). Which of them the file holds at a milestone is C-04's
# rule (M0: service, daemon, internal); C-01 checks the names stay in the set and that the
# ``daemon`` zone it refers to is there.
_ZONE_NAMES: Final = frozenset({"service", "daemon", "web", "acquire", "internal"})
_HOST: Final = re.compile(
    r"(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+"
)
_SUFFIX: Final = re.compile(r"[:-][a-z0-9][a-z0-9._-]{0,31}")
_TELEMETRY_KEYS: Final = (
    "send_decision",
    "configure_arguments",
    "advanced_options",
    "directories",
    "instrumentation",
    "destination",
    "environment",
)
# Namespaces whose every key is either a protected member or a protected absence: an unknown
# key under them is refused as locked, never ignored or reported merely as unknown.
_PROTECTED_NAMESPACES: Final = frozenset(
    {"egress", "role_class", "environment", "request_derived", "refusal", "policy"}
)
_ENDPOINT_WORDS: Final = frozenset({"url", "base_url", "endpoint", "host", "address", "port"})


def package_policy_root() -> Traversable:
    """The package directory of C-04's policy data files (read without importing ``egress``)."""
    return files("martes").joinpath("egress", "policy")


def _cidr(value: object) -> str:
    if not isinstance(value, str):
        raise ValueError("not a network")
    return str(ipaddress.ip_network(value, strict=True))


def _host(value: object) -> str:
    if not isinstance(value, str) or _HOST.fullmatch(value.lower()) is None:
        raise ValueError("not a host name")
    return value.lower()


def _suffix(value: object) -> str:
    if not isinstance(value, str) or _SUFFIX.fullmatch(value) is None:
        raise ValueError("not a name-form suffix")
    return value


@dataclass(frozen=True)
class PackagePolicy:
    """The referenced egress policy files: their parsed objects and the SHA-256 of their bytes."""

    documents: Mapping[str, Mapping[str, Any]]
    digests: Mapping[str, str]


def _invalid(file: str, reason_code: str) -> ConfigInvalid:
    return ConfigInvalid(
        f"egress.policy.{file.removesuffix('.json')}", layer="package", reason_code=reason_code
    )


def _check_cidr_list(file: str, document: Mapping[str, Any], key: str) -> None:
    value = document.get(key)
    if not isinstance(value, list) or not value:
        raise _invalid(file, "policy_key_missing")
    try:
        for item in value:
            _cidr(item)
    except ValueError:
        raise _invalid(file, "policy_value_invalid") from None


def _check_document(file: str, document: Mapping[str, Any]) -> None:
    version = document.get("version")
    if not isinstance(version, int) or isinstance(version, bool):
        raise _invalid(file, "policy_version_invalid")
    if file == "refused_addresses.json":
        for key in ("ipv4", "ipv6", "embedded_ipv4_forms"):
            _check_cidr_list(file, document, key)
        if document.get("site_may_extend") is not True:
            raise _invalid(file, "policy_value_invalid")
    elif file == "zones.json":
        zones = document.get("zones")
        if not isinstance(zones, dict) or "daemon" not in zones:
            raise _invalid(file, "policy_key_missing")
        if not set(zones) <= _ZONE_NAMES:
            raise _invalid(file, "policy_value_invalid")
        if not all(isinstance(zone, dict) for zone in zones.values()):
            raise _invalid(file, "policy_value_invalid")
    else:
        rule = document.get("endpoint_rule")
        headers = document.get("strip_headers")
        paths = document.get("paths")
        if not isinstance(rule, dict) or not isinstance(paths, dict) or not paths:
            raise _invalid(file, "policy_key_missing")
        if not isinstance(headers, list) or not all(isinstance(h, str) for h in headers):
            raise _invalid(file, "policy_key_missing")
        if "authorization" not in {h.lower() for h in headers}:
            raise _invalid(file, "policy_value_invalid")


def read_package_policy(root: Traversable | None = None) -> PackagePolicy:
    """Read and check every referenced policy file; fail closed on any problem."""
    base = package_policy_root() if root is None else root
    documents: dict[str, Mapping[str, Any]] = {}
    digests: dict[str, str] = {}
    for file, schema in POLICY_FILES.items():
        try:
            data = base.joinpath(file).read_bytes()
        except OSError:
            raise _invalid(file, "policy_file_unreadable") from None
        try:
            document = parse_json_strict(data.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            raise _invalid(file, "policy_file_invalid") from None
        if not isinstance(document, dict) or document.get("schema") != schema:
            raise _invalid(file, "policy_schema_mismatch")
        _check_document(file, document)
        documents[file] = MappingProxyType(document)
        digests[file] = hashlib.sha256(data).hexdigest()
    return PackagePolicy(MappingProxyType(documents), MappingProxyType(digests))


def _canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def policy_hash(digests: Mapping[str, str], additions: Mapping[str, Sequence[str]]) -> str:
    """SHA-256 of the egress policy in force: file digests plus the site additions."""
    document = {
        "format": POLICY_HASH_FORMAT,
        "files": dict(sorted(digests.items())),
        "site_additions": {key: sorted(values) for key, values in sorted(additions.items())},
    }
    return hashlib.sha256(_canonical(document)).hexdigest()


@dataclass(frozen=True)
class ProtectedMember:
    """One protected member: where its package value lives and whether the site may extend it.

    ``package`` returns the package value from the referenced data: a tuple of strings for a
    list member, or a canonical JSON-able object for a reference member (its digest is shown).
    ``extend_item`` validates one site addition; ``None`` means the site may not extend.
    ``in_policy_hash`` marks the egress members whose additions enter the effective policy hash.
    """

    name: str
    source: str
    package: Callable[[PackagePolicy], tuple[str, ...] | Mapping[str, Any]]
    extend_item: Callable[[object], str] | None = None
    in_policy_hash: bool = False

    @property
    def site_may_extend(self) -> bool:
        return self.extend_item is not None


def _refs(file: str, keys: tuple[str, ...]) -> Callable[[PackagePolicy], Mapping[str, Any]]:
    def package(policy: PackagePolicy) -> Mapping[str, Any]:
        document = policy.documents[file]
        return {key: document[key] for key in keys}

    return package


def _ranges(policy: PackagePolicy) -> tuple[str, ...]:
    document = policy.documents["refused_addresses.json"]
    return tuple(_cidr(item) for key in ("ipv4", "ipv6") for item in document[key])


def _literal(values: tuple[str, ...]) -> Callable[[PackagePolicy], tuple[str, ...]]:
    def package(policy: PackagePolicy) -> tuple[str, ...]:
        return values

    return package


def _telemetry(policy: PackagePolicy) -> Mapping[str, Any]:
    decision = load_decision("telemetry")
    return {key: decision[key] for key in _TELEMETRY_KEYS}


def _environment_rules(policy: PackagePolicy) -> tuple[str, ...]:
    logfire = load_decision("telemetry")["environment"]["refused_at_startup"]
    rules = [f"prefix:{prefix}" for prefix in REFUSED_PREFIXES]
    rules.extend(f"name:{name}" for name in sorted(REFUSED_NAMES))
    rules.append(f"prefix:{logfire['prefix']} except {','.join(sorted(logfire['except']))}")
    return tuple(rules)


# G1 amendment 1 section 1.2: at most 280 characters per fixed text.
_REFUSAL_TEXT_MAX_CHARS: Final = 280
_REFUSAL_IDS: Final = REFUSAL_IDS + RESERVED_REFUSAL_IDS
# The classified-first ordering: the order in which the gate stages must complete.
_CLASSIFIED_FIRST: Final = (
    "layer_1_rules",
    "layer_2_classifier",
    "gate_pass_issued",
    "remote_roles",
)


def _refusal_texts(policy: PackagePolicy) -> Mapping[str, Any]:
    return {
        "source": "policy_data/refusals/",
        "ids": list(_REFUSAL_IDS),
        "max_chars": _REFUSAL_TEXT_MAX_CHARS,
    }


_MEMBERS: Final = (
    ProtectedMember(
        "egress.refused_addresses",
        "egress/policy/refused_addresses.json#ipv4,ipv6,embedded_ipv4_forms",
        _ranges,
        extend_item=_cidr,
        in_policy_hash=True,
    ),
    ProtectedMember(
        "egress.blocklist",
        "package hosts: none at M0; zones flag it per zone (egress/policy/zones.json#zones)",
        _literal(()),
        extend_item=_host,
        in_policy_hash=True,
    ),
    ProtectedMember(
        "egress.zones", "egress/policy/zones.json#zones", _refs("zones.json", ("zones",))
    ),
    ProtectedMember(
        "egress.daemon_binding",
        "egress/policy/daemon_binding.json#strip_headers,paths",
        _refs("daemon_binding.json", ("strip_headers", "paths")),
    ),
    ProtectedMember(
        "daemon.endpoint_rule",
        "egress/policy/daemon_binding.json#endpoint_rule",
        _refs("daemon_binding.json", ("endpoint_rule",)),
    ),
    ProtectedMember("role_class.local_roles", "package (C-01)", _literal(LOCAL_ROLES)),
    ProtectedMember(
        "role_class.remote_name_suffixes",
        "package (C-01)",
        _literal((":cloud", "-cloud")),
        extend_item=_suffix,
    ),
    ProtectedMember("role_class.local_role_hosts", "package (C-01): none", _literal(())),
    ProtectedMember(
        "environment.refused",
        "package (C-01) with obs telemetry_policy.json#environment",
        _environment_rules,
    ),
    ProtectedMember(
        "telemetry.policy",
        "obs/schema/telemetry_policy.json#" + ",".join(_TELEMETRY_KEYS),
        _telemetry,
    ),
    ProtectedMember("request_derived.persist_text", "package (C-01)", _literal(("never",))),
    ProtectedMember(
        "refusal.ids", "package (C-01) with contracts/policy_decision.py", _literal(_REFUSAL_IDS)
    ),
    ProtectedMember(
        "refusal.texts", "policy_data/refusals/ (S-34; C-02 reads the texts)", _refusal_texts
    ),
    ProtectedMember("policy.classified_first", "package (C-01)", _literal(_CLASSIFIED_FIRST)),
)
PROTECTED: Final[Mapping[str, ProtectedMember]] = MappingProxyType({m.name: m for m in _MEMBERS})


def is_protected_name(key: str) -> bool:
    """True if ``key`` is a protected member or lies where only a protected absence may be.

    Covers the members themselves, any key under a protected namespace, any ``telemetry`` key
    except ``telemetry.target`` (the console, send, directory and destination settings are
    package-fixed), any ``models.<role>`` key other than its tag and its pinned digest (no role
    has a host of its own: one daemon), any ``daemon`` endpoint key (the endpoint comes from
    ``MARTES_OLLAMA_URL`` only) and any ``daemon.classifier.*`` key (the seam sends no
    ``options`` or ``think`` -- G1 amendment 6 section 2.2 -- so no such key exists).
    """
    if key in PROTECTED:
        return True
    if key in KEYS:
        return False
    parts = key.split(".")
    if parts[0] in _PROTECTED_NAMESPACES or parts[0] == "telemetry":
        return True
    if parts[0] == "models" and len(parts) >= 2 and parts[1] in ROLES:
        return True
    if parts[0] == "daemon" and len(parts) >= 2 and parts[1] == "classifier":
        return True
    return parts[0] == "daemon" and len(parts) >= 2 and parts[1] in _ENDPOINT_WORDS


@dataclass(frozen=True)
class ProtectedValue:
    """A member in the effective configuration: package value plus any site additions."""

    member: ProtectedMember
    value: tuple[str, ...] | Mapping[str, Any]
    additions: tuple[str, ...]

    @property
    def layer(self) -> str:
        return "package+site" if self.additions else "package"

    @property
    def digest(self) -> str:
        """SHA-256 of the member's effective value (canonical JSON)."""
        value = list(self.value) if isinstance(self.value, tuple) else dict(self.value)
        return hashlib.sha256(_canonical(value)).hexdigest()


def resolve_protected(
    policy: PackagePolicy, site_additions: Mapping[str, Sequence[str]]
) -> dict[str, ProtectedValue]:
    """Every member's effective value. Site additions only ever add (removal is impossible)."""
    resolved: dict[str, ProtectedValue] = {}
    for name, member in PROTECTED.items():
        package = member.package(policy)
        requested = site_additions.get(name, ())
        if isinstance(package, tuple):
            extra = tuple(sorted(set(requested) - set(package)))
            resolved[name] = ProtectedValue(member, package + extra, extra)
        else:
            resolved[name] = ProtectedValue(member, MappingProxyType(dict(package)), ())
    return resolved
