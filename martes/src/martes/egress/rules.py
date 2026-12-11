"""The C-04 policy: typed values, built from the ``egress/policy/`` data files (plan O-6).

``EgressPolicy`` is what every ``EgressTransport`` takes as its ``policy=`` constructor input
(the only policy route, CP-D0 N-3). The engine passes the policy built from the package data
files (``load_package_policy``), or the configuration component's effective policy, which a
site layer may extend but never loosen. No environment variable, file path or flag selects a
policy inside this package.

**The product data path refuses test hosts.** ``policy_from_documents`` refuses any service host
whose name, or any parent domain of it, has a SHA-256 digest in ``_REFUSED_HOST_DIGESTS``: the
public echo services the proving runner uses (CP-D0 section 1, mechanism 1). The product tree
holds only those digests, never the names, so no product file names the echo host (N3-2). A
test-constructed policy value reaches a transport only as its ``policy=`` input, never through
this loader.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field, replace
from datetime import date
from importlib import resources
from types import MappingProxyType
from typing import Any, Final, Literal, cast, get_args

from martes.egress.addresses import IPAddress, RefusedAddressSet
from martes.egress.errors import EgressPolicyInvalid

__all__ = [
    "DATA_FILES",
    "RATE_BUDGETS_FILE",
    "DaemonPathRule",
    "DaemonZonePolicy",
    "EgressPolicy",
    "HostRule",
    "InternalZonePolicy",
    "RateBudget",
    "RateBudgets",
    "RoleClass",
    "ServiceZonePolicy",
    "ZoneLimits",
    "ZoneName",
    "load_package_documents",
    "load_package_policy",
    "load_package_rate_budgets",
    "normalize_host",
    "policy_from_documents",
    "rate_budgets_from_document",
]

ZoneName = Literal["service", "daemon", "internal", "web", "acquire"]
RoleClass = Literal["remote", "classifier", "embedding"]

ZONE_NAMES: Final = frozenset(get_args(ZoneName))
ROLE_CLASSES: Final = frozenset(get_args(RoleClass))
HTTP_METHODS: Final = frozenset({"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"})

DATA_FILES: Final = {
    "refused_addresses": ("refused_addresses.json", "martes.egress.refused-addresses/1"),
    "zones": ("zones.json", "martes.egress.zones/2"),
    "daemon_binding": ("daemon_binding.json", "martes.egress.daemon-binding/1"),
}
# The rate-budget document (plan S-92; robots ruling § 3): loaded beside the policy, not part
# of it -- the effective egress policy value (``EgressPolicy``, its ``describe`` and its
# ``digest``) is unchanged by a machine budget, so no site-layer or compose pin moves.
RATE_BUDGETS_FILE: Final = ("rate_budgets.json", "martes.egress.rate-budgets/1")

# SHA-256 of the public echo-service names the proving runner may use (PT-0 echo leg). A product
# host equal to one of them, or under one of them, is refused (CP-D0 N-3 mechanism 1).
_REFUSED_HOST_DIGESTS: Final = frozenset(
    {
        "917ed0899683ad618c54995d164ccb3f34738f1304dc2f4f2472e7e30e6a5838",
        "0b0036244aaae641947878420fa8bc82db2970c2ff334023494f19b2a7bb7f05",
    }
)

_LABEL: Final = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?")
_SERVICE_ID: Final = re.compile(r"[a-z][a-z0-9]*(-[a-z0-9]+)*")
_PATH: Final = re.compile(r"/[A-Za-z0-9._~!$&'()*+,;=:@%/-]*")
_HEADER_NAME: Final = re.compile(r"[A-Za-z0-9-]+")


def normalize_host(text: str) -> str:
    """A lowercase ASCII DNS name with at least two labels. Raises ``ValueError`` otherwise.

    IP literals, a trailing dot, userinfo, ports, wildcards and non-ASCII names are refused:
    policy hosts are exact names.
    """
    if not isinstance(text, str) or not text.isascii():
        raise ValueError("a host is an ASCII DNS name")
    host = text.lower()
    if len(host) > 253 or host != text.strip().lower():
        raise ValueError("a host is an exact DNS name")
    labels = host.split(".")
    if len(labels) < 2 or any(_LABEL.fullmatch(label) is None for label in labels):
        raise ValueError("a host is an exact DNS name")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return host
    raise ValueError("a policy host is a name, never an IP literal")


def _host_refused_by_digest(host: str) -> bool:
    labels = host.split(".")
    for start in range(len(labels) - 1):
        suffix = ".".join(labels[start:])
        if hashlib.sha256(suffix.encode("ascii")).hexdigest() in _REFUSED_HOST_DIGESTS:
            return True
    return False


@dataclass(frozen=True)
class ZoneLimits:
    """Size and time caps, and the per-host rate limit (``None``: no per-host limit)."""

    max_response_bytes: int
    timeout_seconds: float
    rate_limit_per_host_per_minute: int | None

    def __post_init__(self) -> None:
        if isinstance(self.max_response_bytes, bool) or not 1 <= self.max_response_bytes:
            raise ValueError("max_response_bytes must be a positive integer")
        if isinstance(self.timeout_seconds, bool) or not 0 < self.timeout_seconds <= 3600:
            raise ValueError("timeout_seconds must be in (0, 3600]")
        rate = self.rate_limit_per_host_per_minute
        if rate is not None and (isinstance(rate, bool) or not 1 <= rate <= 100_000):
            raise ValueError("rate_limit_per_host_per_minute must be a positive integer or None")


@dataclass(frozen=True)
class RateBudget:
    """One machine-scoped fetch budget keyed by **service identity** (plan S-92; robots
    ruling § 3): ``min_interval_seconds`` measured completion → start, one request in flight
    at a time (the loader admits exactly one), every host in the group drawing on one budget
    across zones and processes. The budget state lives in a lock-guarded file under the 0700
    data directory, so the claim holds per machine across processes.

    **Disclosed, not claimed:** the ToU that motivates the shipped ``arxiv`` budget counts
    every machine the operator controls. Neither this package nor ``doctor`` can observe
    another host, so running two martes instances on different machines against the same
    service concurrently breaches that ToU, and is the operator's to avoid (amendment 1
    § 2.4: a residual, disclosed).
    """

    service: str
    hosts: frozenset[str]
    min_interval_seconds: float
    max_concurrency: int

    def covers(self, host: str) -> bool:
        """Whether ``host`` draws on this budget (exact lower-cased name membership)."""
        return host.lower() in self.hosts


@dataclass(frozen=True)
class RateBudgets:
    """The machine-scoped budgets, keyed by service id; one group owns each host."""

    budgets: Mapping[str, RateBudget]

    def __post_init__(self) -> None:
        object.__setattr__(self, "budgets", MappingProxyType(dict(self.budgets)))

    def budget_for_host(self, host: str) -> RateBudget | None:
        """The budget ``host`` draws on, or ``None`` when it is under no machine budget."""
        for budget in self.budgets.values():
            if budget.covers(host):
                return budget
        return None

    def budget_for_service(self, service: str) -> RateBudget | None:
        return self.budgets.get(service)


@dataclass(frozen=True)
class HostRule:
    """One admitted ``service``-zone host: ``https`` on ``port``, the listed methods.

    ``paths`` is ``None`` (any path on the host) or the exact paths admitted. ``pinned_address``
    is ``None`` (resolve at first use, check every answer, pin one) or an address fixed when the
    rule was built; it is checked against the refused set when a transport is built.
    """

    host: str
    port: int = 443
    methods: frozenset[str] = frozenset({"GET"})
    paths: frozenset[str] | None = None
    pinned_address: IPAddress | None = None

    def __post_init__(self) -> None:
        if normalize_host(self.host) != self.host:
            raise ValueError("a host rule's host must be normalised")
        if isinstance(self.port, bool) or not 1 <= self.port <= 65535:
            raise ValueError("port must be 1..65535")
        if not self.methods or not self.methods <= HTTP_METHODS:
            raise ValueError("methods must be a non-empty set of upper-case HTTP methods")
        if self.paths is not None and (
            not self.paths or any(_PATH.fullmatch(p) is None for p in self.paths)
        ):
            raise ValueError("paths are absolute URL paths with no query or fragment")
        if self.pinned_address is not None and not isinstance(
            self.pinned_address, ipaddress.IPv4Address | ipaddress.IPv6Address
        ):
            raise ValueError("pinned_address must be an IP address")


@dataclass(frozen=True)
class ServiceZonePolicy:
    """The ``service`` zone: fixed hosts per service, same-host redirects, listed credentials."""

    services: Mapping[str, tuple[HostRule, ...]]
    limits: ZoneLimits

    def __post_init__(self) -> None:
        if not self.services:
            raise ValueError("the service zone lists at least one service")
        for service_id, rules in self.services.items():
            if _SERVICE_ID.fullmatch(service_id) is None or len(service_id) > 64:
                raise ValueError("service ids are lowercase words joined by '-'")
            if not rules or len({(r.host, r.port) for r in rules}) != len(rules):
                raise ValueError("each service lists distinct hosts")
        object.__setattr__(self, "services", MappingProxyType(dict(self.services)))

    def rules_for(self, service_id: str) -> tuple[HostRule, ...]:
        rules = self.services.get(service_id)
        if rules is None:
            raise EgressPolicyInvalid("service_not_in_policy")
        return rules


@dataclass(frozen=True)
class DaemonPathRule:
    """One bound ``daemon``-zone path (design T-4 "Daemon zone: path-and-model binding")."""

    role_classes: frozenset[RoleClass]
    body_allowed: bool
    pass_required: bool

    @property
    def method(self) -> str:
        """A path with a body admits ``POST`` only; a path without one admits ``GET`` only."""
        return "POST" if self.body_allowed else "GET"

    def __post_init__(self) -> None:
        if not self.role_classes <= ROLE_CLASSES:
            raise ValueError("unknown role class")
        if bool(self.role_classes) != self.body_allowed:
            raise ValueError("a path carries a model exactly when it carries a body")
        if self.pass_required and self.role_classes != frozenset({"remote"}):
            raise ValueError("only the remote-role path requires a pass")


@dataclass(frozen=True)
class DaemonZonePolicy:
    """The ``daemon`` zone: the bound paths, the stripped headers, the caps."""

    paths: Mapping[str, DaemonPathRule]
    strip_headers: frozenset[str]
    limits: ZoneLimits

    def __post_init__(self) -> None:
        if not self.paths or any(_PATH.fullmatch(p) is None for p in self.paths):
            raise ValueError("daemon paths are absolute URL paths")
        names = self.strip_headers
        if "authorization" not in names or any(
            n != n.lower() or _HEADER_NAME.fullmatch(n) is None for n in names
        ):
            raise ValueError("strip_headers are lower-case names and include authorization")
        object.__setattr__(self, "paths", MappingProxyType(dict(self.paths)))


@dataclass(frozen=True)
class InternalZonePolicy:
    """The ``internal`` zone: one pinned internal endpoint (Qdrant), no redirects."""

    limits: ZoneLimits


@dataclass(frozen=True)
class EgressPolicy:
    """The whole C-04 policy. Built once; every transport takes it as ``policy=``.

    ``blocked_hosts`` is the blocklist (C-01's ``egress.blocklist``; package hosts: none): the
    ``web`` and ``acquire`` zones refuse any hop whose host is on it (``zones.json`` flags
    ``blocklist`` for those two only). It enters only as package value plus site additions
    (``extend_policy``), never read from a path by this package.
    """

    refused: RefusedAddressSet
    service: ServiceZonePolicy
    daemon: DaemonZonePolicy
    internal: InternalZonePolicy
    web: ZoneLimits
    acquire: ZoneLimits
    blocked_hosts: tuple[str, ...] = ()
    iana_checked_on: str = field(default="")

    def __post_init__(self) -> None:
        for host in self.blocked_hosts:
            ok = False
            if isinstance(host, str):
                try:
                    ok = normalize_host(host) == host
                except ValueError:
                    ok = False
            if not ok:
                raise EgressPolicyInvalid("blocked_host_invalid")

    def describe(self) -> dict[str, Any]:
        """A canonical, JSON-ready description of every value the transports enforce,
        the ``web``/``acquire`` limits and the blocklist included."""

        def limits(z: ZoneLimits) -> dict[str, Any]:
            return {
                "max_response_bytes": z.max_response_bytes,
                "timeout_seconds": z.timeout_seconds,
                "rate_limit_per_host_per_minute": z.rate_limit_per_host_per_minute,
            }

        def host_rule(r: HostRule) -> dict[str, Any]:
            return {
                "host": r.host,
                "port": r.port,
                "methods": sorted(r.methods),
                "paths": None if r.paths is None else sorted(r.paths),
                "pinned_address": None if r.pinned_address is None else str(r.pinned_address),
            }

        return {
            "iana_checked_on": self.iana_checked_on,
            "refused": {
                "ipv4": sorted(str(n) for n in self.refused.ipv4),
                "ipv6": sorted(str(n) for n in self.refused.ipv6),
                "embedded_ipv4_forms": sorted(str(n) for n in self.refused.embedded_ipv4_forms),
            },
            "service": {
                "services": {
                    sid: sorted((host_rule(r) for r in rules), key=lambda d: (d["host"], d["port"]))
                    for sid, rules in sorted(self.service.services.items())
                },
                "limits": limits(self.service.limits),
            },
            "daemon": {
                "paths": {
                    p: {
                        "role_classes": sorted(r.role_classes),
                        "body_allowed": r.body_allowed,
                        "pass_required": r.pass_required,
                    }
                    for p, r in sorted(self.daemon.paths.items())
                },
                "strip_headers": sorted(self.daemon.strip_headers),
                "limits": limits(self.daemon.limits),
            },
            "internal": {"limits": limits(self.internal.limits)},
            "web": {"limits": limits(self.web)},
            "acquire": {"limits": limits(self.acquire)},
            "blocked_hosts": sorted(self.blocked_hosts),
        }

    def digest(self) -> str:
        """SHA-256 of the canonical description: the effective egress policy hash."""
        text = json.dumps(self.describe(), sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(text.encode("ascii")).hexdigest()


# --------------------------------------------------------------------------------------------
# Documents -> policy. Closed keys, exact types; anything else fails closed.
# --------------------------------------------------------------------------------------------


def _fail(reason: str) -> EgressPolicyInvalid:
    return EgressPolicyInvalid(reason)


def _strict_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise _fail("policy_duplicate_key")
        out[key] = value
    return out


def _refuse_constant(_: str) -> Any:
    raise _fail("policy_non_finite_number")


def _parse(text: str) -> Any:
    try:
        return json.loads(text, object_pairs_hook=_strict_pairs, parse_constant=_refuse_constant)
    except ValueError:
        raise _fail("policy_not_json") from None


def _obj(value: Any, keys: frozenset[str], reason: str) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != keys:
        raise _fail(reason)
    return value


def _header(doc: Any, name: str, keys: frozenset[str]) -> dict[str, Any]:
    schema = DATA_FILES[name][1]
    body = _obj(doc, keys | {"schema", "version"}, f"{name}_keys_invalid")
    version = body["version"]
    if body["schema"] != schema:
        raise _fail(f"{name}_schema_invalid")
    if isinstance(version, bool) or not isinstance(version, int) or version < 1:
        raise _fail(f"{name}_version_invalid")
    return body


def _str_list(value: Any, reason: str) -> list[str]:
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise _fail(reason)
    if len(set(value)) != len(value):
        raise _fail(reason)
    return cast(list[str], value)


def _refused_from(doc: Any) -> tuple[RefusedAddressSet, str]:
    keys = frozenset(
        {"iana_checked_on", "sources", "ipv4", "ipv6", "embedded_ipv4_forms", "site_may_extend"}
    )
    body = _header(doc, "refused_addresses", keys)
    checked = body["iana_checked_on"]
    try:
        if not isinstance(checked, str) or date.fromisoformat(checked).isoformat() != checked:
            raise ValueError
    except ValueError:
        raise _fail("refused_addresses_check_date_invalid") from None
    sources = body["sources"]
    if not isinstance(sources, list) or not sources:
        raise _fail("refused_addresses_sources_invalid")
    for source in sources:
        src = _obj(source, frozenset({"label", "url", "date"}), "refused_addresses_sources_invalid")
        if not all(isinstance(src[k], str) and src[k] for k in src) or not src["url"].startswith(
            "https://"
        ):
            raise _fail("refused_addresses_sources_invalid")
    if body["site_may_extend"] is not True:
        raise _fail("refused_addresses_site_may_extend_invalid")
    try:
        v4 = tuple(ipaddress.IPv4Network(c) for c in _str_list(body["ipv4"], "ipv4_invalid"))
        v6 = tuple(ipaddress.IPv6Network(c) for c in _str_list(body["ipv6"], "ipv6_invalid"))
        forms = tuple(
            ipaddress.IPv6Network(c)
            for c in _str_list(body["embedded_ipv4_forms"], "embedded_forms_invalid")
        )
        return RefusedAddressSet(ipv4=v4, ipv6=v6, embedded_ipv4_forms=forms), checked
    except ValueError:
        raise _fail("refused_addresses_ranges_invalid") from None


_ZONE_KEYS: Final = frozenset(
    {
        "credentials",
        "hosts",
        "url_source",
        "redirects",
        "dns_check",
        "blocklist",
        "max_response_bytes",
        "timeout_seconds",
        "rate_limit_per_host_per_minute",
        "robots",
    }
)
# The semantics each zone's code implements. A document that asks for anything else asks for
# behaviour this package does not have, so it is refused rather than half-honoured. The M0
# zones came with S-05; the two M2 zones (S-90, robots ruling § 0/§ 1) refuse on any value but
# ``robots: true``, ``credentials: none``, ``dns_check: true``, ``blocklist: true``,
# ``rechecked_per_hop`` and their own ``url_source``; the transports behind them (S-91) refuse
# a request whose provenance does not come from the same run (``url_source``), so a document
# asking for different behaviour stays refused and the code never half-honours one.
_ZONE_SEMANTICS: Final[Mapping[str, Mapping[str, Any]]] = {
    "service": {
        "credentials": "host_listed",
        "url_source": "fixed",
        "redirects": "same_host_only",
        "dns_check": True,
        "blocklist": False,
        "robots": False,
    },
    "daemon": {
        "credentials": "none",
        "url_source": "pinned_daemon",
        "redirects": "refused",
        "dns_check": False,
        "blocklist": False,
        "robots": False,
        "hosts": None,
    },
    "internal": {
        "credentials": "host_listed",
        "url_source": "pinned_internal",
        "redirects": "refused",
        "dns_check": True,
        "blocklist": False,
        "robots": False,
        "hosts": None,
    },
    "web": {
        "credentials": "none",
        "url_source": "search_provider_same_run",
        "redirects": "rechecked_per_hop",
        "dns_check": True,
        "blocklist": True,
        "robots": True,
        "hosts": None,
    },
    "acquire": {
        "credentials": "none",
        "url_source": "resolver_for_doi",
        "redirects": "rechecked_per_hop",
        "dns_check": True,
        "blocklist": True,
        "robots": True,
        "hosts": None,
    },
}


def _limits_from(zone: dict[str, Any], name: str) -> ZoneLimits:
    size, timeout = zone["max_response_bytes"], zone["timeout_seconds"]
    rate = zone["rate_limit_per_host_per_minute"]
    if any(isinstance(v, bool) for v in (size, timeout, rate)):
        raise _fail(f"zone_{name}_limits_invalid")
    if not isinstance(size, int) or not isinstance(timeout, int | float):
        raise _fail(f"zone_{name}_limits_invalid")
    if rate is not None and not isinstance(rate, int):
        raise _fail(f"zone_{name}_limits_invalid")
    try:
        return ZoneLimits(size, float(timeout), rate)
    except ValueError:
        raise _fail(f"zone_{name}_limits_invalid") from None


def _services_from(hosts: Any) -> dict[str, tuple[HostRule, ...]]:
    if not isinstance(hosts, dict) or not hosts:
        raise _fail("zone_service_hosts_invalid")
    services: dict[str, tuple[HostRule, ...]] = {}
    for service_id, names in hosts.items():
        listed = _str_list(names, "zone_service_hosts_invalid")
        rules: list[HostRule] = []
        for name in listed:
            try:
                host = normalize_host(name)
            except ValueError:
                raise _fail("zone_service_host_invalid") from None
            if host != name:
                raise _fail("zone_service_host_invalid")
            if _host_refused_by_digest(host):
                raise _fail("zone_service_host_refused")
            rules.append(HostRule(host=host))
        services[service_id] = tuple(rules)
    return services


def _zones_from(
    doc: Any,
) -> tuple[ServiceZonePolicy, ZoneLimits, ZoneLimits, ZoneLimits, ZoneLimits]:
    body = _header(doc, "zones", frozenset({"zones"}))
    zones = _obj(body["zones"], ZONE_NAMES, "zones_names_invalid")
    for name, semantics in _ZONE_SEMANTICS.items():
        zone = _obj(zones[name], _ZONE_KEYS, f"zone_{name}_keys_invalid")
        for key, expected in semantics.items():
            if type(zone[key]) is not type(expected) or zone[key] != expected:
                raise _fail(f"zone_{name}_{key}_unsupported")
    try:
        service = ServiceZonePolicy(
            services=_services_from(zones["service"]["hosts"]),
            limits=_limits_from(zones["service"], "service"),
        )
    except ValueError:
        raise _fail("zone_service_invalid") from None
    daemon = _limits_from(zones["daemon"], "daemon")
    return (
        service,
        daemon,
        _limits_from(zones["internal"], "internal"),
        # The two M2 zones' limits are enforced values: the loader refuses invalid ones exactly
        # as it refuses invalid ``service`` limits (fail closed; plan S-91).
        _limits_from(zones["web"], "web"),
        _limits_from(zones["acquire"], "acquire"),
    )


def rate_budgets_from_document(document: Any) -> RateBudgets:
    """Build the machine-scoped budgets from the parsed ``rate_budgets.json`` document.

    Closed keys, exact types; anything else fails closed: an unknown ``scope`` or a
    ``max_concurrency`` the machine protocol does not implement (the protocol admits exactly
    one request in flight, so it refuses any other value even though the shape admits ``>= 1``)
    is a refusal, never half-honoured. A host in two groups cannot be accounted honestly from
    one file, so it is refused rather than split.
    """
    body = document if isinstance(document, dict) else None
    if (
        body is None
        or set(body) != {"schema", "version", "budgets"}
        or body["schema"] != RATE_BUDGETS_FILE[1]
        or isinstance(body["version"], bool)
        or not isinstance(body["version"], int)
        or body["version"] < 1
    ):
        raise _fail("rate_budgets_header_invalid")
    budgets_doc = body["budgets"]
    if not isinstance(budgets_doc, dict):
        raise _fail("rate_budgets_budgets_invalid")
    budgets: dict[str, RateBudget] = {}
    owned: dict[str, str] = {}
    for service, entry in budgets_doc.items():
        if (
            not isinstance(service, str)
            or _SERVICE_ID.fullmatch(service) is None
            or len(service) > 64
        ):
            raise _fail("rate_budgets_service_invalid")
        entry = _obj(
            entry,
            frozenset({"hosts", "min_interval_seconds", "max_concurrency", "scope"}),
            "rate_budgets_keys_invalid",
        )
        if entry["scope"] != "machine":
            raise _fail("rate_budgets_scope_unsupported")
        concurrency = entry["max_concurrency"]
        if isinstance(concurrency, bool) or not isinstance(concurrency, int) or concurrency != 1:
            raise _fail("rate_budgets_max_concurrency_unsupported")
        interval = entry["min_interval_seconds"]
        if (
            isinstance(interval, bool)
            or not isinstance(interval, int | float)
            or not 0 < interval <= 3600
        ):
            raise _fail("rate_budgets_interval_invalid")
        hosts = _str_list(entry["hosts"], "rate_budgets_hosts_invalid")
        if not hosts:
            raise _fail("rate_budgets_hosts_invalid")
        names: set[str] = set()
        for name in hosts:
            try:
                host = normalize_host(name)
            except ValueError:
                raise _fail("rate_budgets_host_invalid") from None
            if host != name:
                raise _fail("rate_budgets_host_invalid")
            if host in owned and owned[host] != service:
                raise _fail("rate_budgets_host_ambiguous")
            owned[host] = service
            names.add(host)
        budgets[service] = RateBudget(
            service=service,
            hosts=frozenset(names),
            min_interval_seconds=float(interval),
            max_concurrency=1,
        )
    return RateBudgets(budgets=budgets)


def load_package_rate_budgets() -> RateBudgets:
    """The package-only machine budgets: the one ``rate_budgets.json`` file, nothing else.

    A missing or unreadable file fails closed, exactly like the policy documents.
    """
    folder = resources.files("martes.egress").joinpath("policy")
    try:
        text = folder.joinpath(RATE_BUDGETS_FILE[0]).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        raise _fail("rate_budgets_file_unreadable") from None
    return rate_budgets_from_document(_parse(text))


_ENDPOINT_RULE: Final = {
    "bare_host": "loopback",
    "container_profile": "host_gateway_pinned",
    "never": "global_address",
}
_PATH_KEYS: Final = frozenset({"role_classes", "body_allowed", "pass_required"})
# The labels a ``pass_required`` value may take. M3 adds the render pass kind and the document
# pass kind, so the remote chat path names four kinds; the older two- and three-kind labels stay
# valid (an older site layer, or a test document, still loads) and all mean "a pass of a designed
# kind must be bound". The four-kind label, ``PASS_KINDS`` and ``daemon_binding.json`` land
# atomically: an unknown label fails the whole daemon policy closed at load
# (``daemon_path_invalid``).
_PASS_VALUES: Final = {
    "GatePass_or_StructuredInputPass_or_RenderPass_or_DocumentPass": True,
    "GatePass_or_StructuredInputPass_or_RenderPass": True,
    "GatePass_or_StructuredInputPass": True,
    "none": False,
}


def _binding_from(doc: Any, limits: ZoneLimits) -> DaemonZonePolicy:
    body = _header(doc, "daemon_binding", frozenset({"endpoint_rule", "strip_headers", "paths"}))
    if body["endpoint_rule"] != _ENDPOINT_RULE:
        raise _fail("daemon_endpoint_rule_unsupported")
    strip = frozenset(n.lower() for n in _str_list(body["strip_headers"], "strip_headers_invalid"))
    paths_doc = body["paths"]
    if not isinstance(paths_doc, dict) or not paths_doc:
        raise _fail("daemon_paths_invalid")
    paths: dict[str, DaemonPathRule] = {}
    for path, entry in paths_doc.items():
        rule = _obj(entry, _PATH_KEYS, "daemon_path_invalid")
        classes = _str_list(rule["role_classes"], "daemon_path_invalid")
        if not isinstance(rule["body_allowed"], bool) or rule["pass_required"] not in _PASS_VALUES:
            raise _fail("daemon_path_invalid")
        if not set(classes) <= ROLE_CLASSES:
            raise _fail("daemon_path_invalid")
        try:
            paths[path] = DaemonPathRule(
                role_classes=frozenset(cast(list[RoleClass], classes)),
                body_allowed=rule["body_allowed"],
                pass_required=_PASS_VALUES[rule["pass_required"]],
            )
        except ValueError:
            raise _fail("daemon_path_invalid") from None
    try:
        return DaemonZonePolicy(paths=paths, strip_headers=strip, limits=limits)
    except ValueError:
        raise _fail("daemon_binding_invalid") from None


def policy_from_documents(
    *, refused_addresses: Any, zones: Any, daemon_binding: Any
) -> EgressPolicy:
    """Build the policy from the three parsed data documents. Raises ``EgressPolicyInvalid``.

    This is the product-data path (package files, extended by the configuration component's
    site layer): it refuses the echo-service hosts by digest.
    """
    refused, checked = _refused_from(refused_addresses)
    service, daemon_limits, internal_limits, web_limits, acquire_limits = _zones_from(zones)
    daemon = _binding_from(daemon_binding, daemon_limits)
    return EgressPolicy(
        refused=refused,
        service=service,
        daemon=daemon,
        internal=InternalZonePolicy(limits=internal_limits),
        web=web_limits,
        acquire=acquire_limits,
        iana_checked_on=checked,
    )


def extend_policy(
    policy: EgressPolicy, *, refused_networks: Iterable[str] = (), blocked_hosts: Iterable[str] = ()
) -> EgressPolicy:
    """``policy`` with site-added refused ranges and blocked hosts: additions only, never a
    removal.

    The configuration component validates the site layer's additions to
    ``egress.refused_addresses`` and ``egress.blocklist`` (``policy/README.md``: "the site layer
    may add ranges / hosts, never remove them"); this applies them. Every range and host
    ``policy`` refuses stays refused. A malformed value raises ``EgressPolicyInvalid`` rather
    than being dropped.
    """
    v4 = list(policy.refused.ipv4)
    v6 = list(policy.refused.ipv6)
    for text in refused_networks:
        try:
            network = ipaddress.ip_network(text, strict=True) if isinstance(text, str) else None
        except ValueError:
            network = None
        if network is None:
            raise _fail("site_refused_range_invalid")
        if isinstance(network, ipaddress.IPv4Network):
            if network not in v4:
                v4.append(network)
        elif network not in v6:
            v6.append(network)
    refused = RefusedAddressSet(
        ipv4=tuple(v4), ipv6=tuple(v6), embedded_ipv4_forms=policy.refused.embedded_ipv4_forms
    )
    blocked = list(policy.blocked_hosts)
    for text in blocked_hosts:
        try:
            host = normalize_host(text)
        except (ValueError, TypeError):
            raise _fail("site_blocked_host_invalid") from None
        # Exact hosts, stored normalized (C-01 ``_host`` lowercases the same way).
        if host not in blocked:
            blocked.append(host)
    return replace(policy, refused=refused, blocked_hosts=tuple(blocked))


def load_package_documents() -> dict[str, Any]:
    """The three package data documents, parsed strictly. A missing file fails closed."""
    folder = resources.files("martes.egress").joinpath("policy")
    documents: dict[str, Any] = {}
    for name, (filename, _) in DATA_FILES.items():
        try:
            text = folder.joinpath(filename).read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            raise _fail("policy_file_unreadable") from None
        documents[name] = _parse(text)
    return documents


def load_package_policy() -> EgressPolicy:
    """The package-only policy: the three data files, nothing else."""
    return policy_from_documents(**load_package_documents())
