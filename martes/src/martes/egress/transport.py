"""The C-04 transport: one ``httpx2`` transport, with zones (design T-3 C-04; T-4; plan A5).

Every product HTTP call goes through ``EgressTransport`` (K-03). It is an
``httpx2.AsyncBaseTransport``, so a client built by ``egress_client`` can be handed to the
provider as its ``http_client``. Each transport serves exactly one zone binding:

* ``ServiceZone(service_id)`` -- fixed hosts per service, ``https`` only. Every DNS answer is
  checked against the refused address set and one is pinned for the transport's lifetime.
  Redirects are followed here, hop by hop, to the same host only, and credential headers are
  stripped on every redirect. Per-host rate limit. A credential header can only ever reach a host
  in that service's list, because no other host is admitted.
* ``DaemonZone(endpoint, role_tags)`` -- the one pinned daemon endpoint; only the bound paths;
  the path-and-model binding; the pass check (``martes.egress.passes``); the credential headers
  stripped; no query strings; no redirects; counters per path and model.
* ``InternalZone(endpoint)`` -- the one pinned internal endpoint (Qdrant); no redirects.
* ``WebZone(provider_results, robots)`` -- the helper zone (plan S-91; robots ruling § 2): any
  ``https`` host, but a URL is admitted only if this run's search provider returned it
  (``provider_results`` is in-run state, never persisted). Every redirect hop is re-checked and
  its provenance carried; a hop fails closed on the refused set, the blocklist, the caps or the
  robots decision.
* ``AcquireZone(resolver_urls, robots)`` -- only a URL a resolver returned, in this run, for the
  DOI the request names (``ACQUIRE_DOI_EXTENSION``); every hop re-checked under that same DOI's
  provenance.

**Provenance (plan S-91).** The ``web``/``acquire`` zones' ``url_source`` is an admission rule,
not a host list: the first hop must carry same-run provenance (a provider-result URL, or a
resolver-returned URL for the named DOI), and each redirect hop inherits it from the chain it is
reached from. A request with no provenance, or a redirect with no carried provenance, is refused
before any connect; provenance is never persisted and never re-checked against a store.

**Open-zone headers.** Every ``web``/``acquire`` request carries ``MARTES_USER_AGENT``
(``martes.egress.useragent``) and nothing credential-shaped: a credential, cookie, ``Referer``
or ``X-Forwarded-*`` header is refused, never stripped-and-sent, and the caller's ``User-Agent``
is replaced, never sent. ``Host`` is the ordinary header ``_exchange`` builds.

**The robots hook.** The zones carry ``robots``, the robots decision (S-92's ``robots.py``): the
transport awaits it on every hop, before the target request. It receives a ``RobotsFetch`` --
the one zone-governed fetch for the ``robots.txt`` request (refused set, blocklist, rate budget,
caps, the same per-run pin as the target) with no robots hook of its own, since the robots fetch
is never itself robots-gated. A refusal the hook raises is recorded here as the hop's denial.

**Policy enters only through the constructor** (``policy=``), as an ``EgressPolicy`` value (N-3).

**Refusals** happen before any byte of the refused request leaves the process. Each one raises
``EgressRefused`` (``GatePassMissing`` for a missing pass), is counted, is logged as an
``egress_denied`` error event (``error_type`` and ``reason_code``; no URL, query or header), and
is written to C-22 as an ``egress_denied`` row ``{zone, host_or_endpoint_id, reason_code}``
through the product audit writer.

**Caps.** The zone's time cap covers the whole exchange, redirects and body included. The
response body is read here, decoded, and refused once it passes the size cap.

**Where a time cap ran out** (S-26 egress ruling). Each exchange keeps a per-call state, made in
``handle_async_request`` and never held on the transport: its stage (martes's own ``resolve`` and
``rate_limit_wait``, or the wire), the redirects followed so far, and the current hop's trace.
Each ``service``-zone hop gets a fresh passive tracer, installed as httpcore2's ``trace``
extension on the wire request ``_exchange`` builds (a caller's request extensions are never
forwarded). The tracer records event names from a closed set only and drops the event's
``info`` unseen (it holds the request and its headers). The ``daemon`` and ``internal`` zones
install none, so their timeouts are ``unknown``. A timeout raises
``DependencyUnavailable.timed_out`` with the closed ``timeout_phase``, ``tls_verified``
(``start_tls`` completed in that same hop) and ``hops``. The phase is the last trace phase
started and not completed; a hop with no ``connect_tcp`` in its trace (a reused connection), a
trace that failed, or a stage between these is ``unknown``. A ``service``-, ``web``- or
``acquire``-zone response carries ``REDIRECT_HOPS_EXTENSION``, the redirects followed before it,
for callers that must know the hop count (ruling § 4: only the count, never the chain).
Nothing here adds I/O or changes a timeout.

**Log lines** (C-04's own format inside ``martes.log/1``). One ``info`` line per exchange, the
event ``egress_<method>_<status>`` (for example ``egress_post_200``), with ``endpoint_id`` and
``duration_ms``; ``daemon``-zone lines also carry ``path`` and ``model_tag``. ``web``/``acquire``
lines carry ``endpoint_id`` (the target host) and ``reason_code`` only (M2 registry ``egress``):
the ``path`` field is a daemon-only field, so ``_loggable_path`` is never applied there. No line
carries a query string, a header or a body.
"""

from __future__ import annotations

import asyncio
import json
import re
import time
from collections.abc import Awaitable, Callable, Iterable, Mapping
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Final, NoReturn

import httpx2

from martes.audit import AuditError, AuditWriter, HostField
from martes.egress.addresses import IPAddress
from martes.egress.endpoints import DaemonEndpoint, InternalEndpoint, resolve
from martes.egress.errors import (
    DependencyUnavailable,
    EgressError,
    EgressPolicyInvalid,
    EgressRefused,
    GatePassMissing,
)
from martes.egress.passes import current_pass
from martes.egress.ratelimit import HostRateLimiter
from martes.egress.rules import EgressPolicy, HostRule, RoleClass, ZoneLimits
from martes.egress.useragent import MARTES_USER_AGENT
from martes.obs import counter, get_logger, span

__all__ = [
    "ACQUIRE_DOI_EXTENSION",
    "CREDENTIAL_HEADERS",
    "MAX_REDIRECTS",
    "REDIRECT_HOPS_EXTENSION",
    "AcquireZone",
    "DaemonZone",
    "EgressTransport",
    "InternalZone",
    "LiveProviderResults",
    "RobotsFetch",
    "RobotsHook",
    "ServiceZone",
    "WebZone",
    "egress_client",
    "redirect_target",
]

MAX_REDIRECTS: Final = 5
REDIRECT_STATUSES: Final = frozenset({301, 302, 303, 307, 308})
# The request extension naming the DOI an ``acquire``-zone request is for (plan S-91). The
# caller sets it on the request; the transport reads it; a URL the run's resolver did not
# return for that DOI is refused. Transport-owned name, like ``REDIRECT_HOPS_EXTENSION``.
ACQUIRE_DOI_EXTENSION: Final = "martes_acquire_doi"
# The methods an open-zone (``web``/``acquire``) request may use: machine fetches of pages and
# PDFs, never a form submission or an API POST.
_OPEN_METHODS: Final = frozenset({"GET", "HEAD"})
_FINGERPRINT_PREFIX: Final = "x-forwarded-"
# Header names that carry a credential (the C-23 header denylist names, plus the proxy forms).
CREDENTIAL_HEADERS: Final = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "x-api-key",
        "api-key",
        "x-auth-token",
        "x-access-token",
        "x-subscription-token",
    }
)
_ROBOTS_PATH: Final = "/robots.txt"
_DROPPED_RESPONSE_HEADERS: Final = frozenset(
    {"content-encoding", "content-length", "transfer-encoding"}
)
# Header names a ``web``/``acquire`` request must never carry -- refused, never stripped and
# sent: a credential or a ``Referer`` on an open-web fetch is a policy breach, so the request
# is refused rather than cleaned up (plan S-91: a credential accidentally attached must refuse
# the request, never warn and continue).
_OPEN_REFUSED_HEADERS: Final = CREDENTIAL_HEADERS | frozenset({"referer"})
_INTERNAL_METHODS: Final = frozenset({"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"})
_UNPARSEABLE_HOST: Final = "unparseable_host"
_ENDPOINT_ID_HOST: Final = HostField()

# The response extension a ``service``-zone response carries: the redirects followed before it
# (an int). Transport-owned: ``_exchange`` builds every response, so no server or caller sets it.
REDIRECT_HOPS_EXTENSION: Final = "martes_redirect_hops"
_EGRESS_TIMEOUT: Final = "egress_timeout"

_log = get_logger("martes.egress")

# httpcore2's trace events on the HTTP/1.1 path (``<prefix>.<name>.<edge>``), each mapped to the
# timeout phase it stands for. This is the closed set the tracer records.
_TRACE_PHASES: Final[Mapping[str, str]] = MappingProxyType(
    {
        "connection.connect_tcp": "connect",
        "connection.start_tls": "tls",
        "http11.send_request_headers": "request_send",
        "http11.send_request_body": "request_send",
        "http11.receive_response_headers": "awaiting_response",
        "http11.receive_response_body": "reading_body",
    }
)
_TRACE_EDGES: Final = ("started", "complete", "failed")
_TRACE_EVENTS: Final[Mapping[str, tuple[str, str]]] = MappingProxyType(
    {
        f"{name}.{edge}": (phase, edge)
        for name, phase in _TRACE_PHASES.items()
        for edge in _TRACE_EDGES
    }
)
# Events that carry no phase. Any event in neither set leaves the hop ``unknown``.
_TRACE_IGNORED: Final = frozenset(
    f"{name}.{edge}"
    for name in ("http11.response_closed", "connection.close")
    for edge in _TRACE_EDGES
)


class _HopTrace:
    """One hop's passive trace: httpcore2's ``trace`` extension (an ``async`` callable).

    It keeps three facts and nothing else: the phase last started and not completed, whether
    ``connect_tcp`` started in this hop, and whether ``start_tls`` completed in it. It never
    keeps, copies or logs ``info``; it never raises and never awaits. Any surprise (an event
    outside the closed set, an internal error) marks the hop ``unknown``.
    """

    __slots__ = ("_broken", "_connected", "_open", "_tls_verified")

    def __init__(self) -> None:
        self._open: str | None = None
        self._connected = False
        self._tls_verified = False
        self._broken = False

    async def __call__(self, name: object, info: object) -> None:
        del info  # the request, its headers, streams, TLS objects: never kept, never looked at
        try:
            self._see(name)
        except Exception:
            self._broken = True

    def _see(self, name: object) -> None:
        event = _TRACE_EVENTS.get(name) if type(name) is str else None
        if event is None:
            if not (type(name) is str and name in _TRACE_IGNORED):
                self._broken = True
            return
        phase, edge = event
        if edge == "started":
            self._open = phase
            if phase == "connect":
                self._connected = True
        elif edge == "complete":
            if self._open == phase:
                self._open = None
            if phase == "tls":
                self._tls_verified = True
        # ``failed``: the phase stays open; it is where this hop stopped.

    def evidence(self) -> tuple[str, bool]:
        """``(timeout_phase, tls_verified)`` for a time cap that ran out during this hop."""
        if self._broken or not self._connected:
            return "unknown", False
        return (self._open or "unknown"), self._tls_verified


class _CallState:
    """One ``handle_async_request`` call: its stage, redirects followed, and the current hop."""

    __slots__ = ("hop", "hops", "stage")

    def __init__(self) -> None:
        self.stage: str | None = None
        self.hops = 0
        self.hop: _HopTrace | None = None

    def evidence(self) -> tuple[str, bool]:
        if self.stage in ("resolve", "rate_limit_wait"):
            return self.stage, False
        if self.stage == "wire" and self.hop is not None:
            return self.hop.evidence()
        return "unknown", False


@dataclass(frozen=True)
class ServiceZone:
    """Bind a transport to one service of the ``service`` zone."""

    service_id: str


@dataclass(frozen=True)
class DaemonZone:
    """Bind a transport to the pinned daemon endpoint. ``role_tags`` maps tag to role class."""

    endpoint: DaemonEndpoint
    role_tags: Mapping[str, RoleClass] = field(default_factory=dict)


@dataclass(frozen=True)
class InternalZone:
    """Bind a transport to the pinned internal endpoint."""

    endpoint: InternalEndpoint


class RobotsFetch:
    """The zone-governed robots fetch the robots decision is given (plan S-91; S-92 ships the
    decision that uses it).

    ``fetch(url)`` requests one URL through the same zone rules -- the refused set, the
    blocklist, the per-host rate budget, the size and time caps and the per-run pin the target
    fetch shares -- with **no robots hook of its own** (the ``/robots.txt`` fetch is the
    implicitly allowed target and is never robots-gated). Its contract with the hook:

    * a failure ``fetch`` raises is **not recorded** -- an ``EgressRefused`` for a check the
      derived fetch did not pass, or a ``DependencyUnavailable`` for a network failure; the
      robots ruling's branch table (S-92) maps every such outcome to the refusal the ruling
      names (``robots_unreachable`` and friends) and raises that;
    * a refusal the **hook raises** must carry ``zone=fetch.zone`` and **is recorded here**:
      the transport logs, counts and writes the C-22 denial row for it.
    """

    __slots__ = ("_transport", "zone")

    def __init__(self, zone: str, transport: EgressTransport) -> None:
        self.zone = zone
        self._transport = transport

    async def fetch(self, url: str) -> httpx2.Response:
        return await self._transport._robots_fetch(url)


# The robots decision for the ``web``/``acquire`` zones: awaited once per admitted URL and
# again per redirect hop, always before the target request; it raises ``EgressRefused``
# (``zone=fetch.zone``) to refuse the hop. S-92's ``robots.py`` implements the robots ruling's
# branch table.
type RobotsHook = Callable[[RobotsFetch, httpx2.URL], Awaitable[None]]


class LiveProviderResults:
    """The ``web`` zone's admitted-URL set, held **live** (plan S-94; the driver's rule (a)
    adjudication: the growth itself is provenance-checked).

    A run may keep one ``web``-zone transport for its whole life -- the S-91 host pinning
    and the per-host rate budget stay meaningful across the run -- while the admitted set is
    consulted per request, so a URL returned by a later search is admitted without
    rebuilding the zone. Nothing else can grow it: there is no set handed out, only
    ``admit`` (fed by the search client's own returned results and called by the one narrow
    helper-side method) and the read-only views. Failures are the same fail-closed shape a
    static set fails at transport construction: a value that is not an absolute URL with a
    host is a policy error, never a silently dropped member.
    """

    __slots__ = ("_keys", "_urls")

    def __init__(self) -> None:
        self._urls: set[str] = set()
        self._keys: set[str] = set()

    def admit(self, url: str) -> None:
        """Admit one provider-returned URL in its raw form. A non-URL value fails closed."""
        if not isinstance(url, str) or not url:
            raise EgressPolicyInvalid("web_provenance_invalid")
        self._urls.add(url)
        self._keys.update(_open_url_keys((url,), "web_provenance_invalid"))

    @property
    def urls(self) -> frozenset[str]:
        """The admitted URLs, raw, exactly as admitted (the helper layer's own exact-string
        admission reads these)."""
        return frozenset(self._urls)

    @property
    def keys(self) -> frozenset[str]:
        """The admitted URLs' provenance keys -- what the transport's membership check reads."""
        return frozenset(self._keys)

    def __contains__(self, text: object) -> bool:
        return isinstance(text, str) and text in self._urls


@dataclass(frozen=True)
class WebZone:
    """Bind a transport to the ``web`` zone for one run (plan S-91; robots ruling § 2).

    ``provider_results`` is this run's search-provider result URL set -- in-run state, never
    persisted; a request is admitted only for a URL in it (the ``url_source`` admission
    rule). It is either the S-91 static set (snapshot keys, fixed at transport construction)
    or a ``LiveProviderResults`` (S-94: a run-durable transport whose set grows only through
    provider results). ``robots`` is the robots decision (S-92).
    """

    provider_results: frozenset[str] | LiveProviderResults
    robots: RobotsHook


@dataclass(frozen=True)
class AcquireZone:
    """Bind a transport to the ``acquire`` zone for one run (plan S-91; robots ruling § 2).

    ``resolver_urls`` maps each DOI of this run to the URL set a resolver returned for it --
    in-run state, never persisted; a request is admitted only when its
    ``ACQUIRE_DOI_EXTENSION`` names one of these DOIs and its URL is in that DOI's set.
    ``robots`` is the robots decision (S-92).
    """

    resolver_urls: Mapping[str, frozenset[str]]
    robots: RobotsHook

    def __post_init__(self) -> None:
        object.__setattr__(self, "resolver_urls", MappingProxyType(dict(self.resolver_urls)))


ZoneBinding = ServiceZone | DaemonZone | InternalZone | WebZone | AcquireZone


@dataclass(frozen=True)
class _Outbound:
    """One admitted hop: where it goes and what it carries."""

    method: str
    url: httpx2.URL
    headers: httpx2.Headers
    body: bytes
    address: IPAddress
    sni: str | None
    pool_key: str
    call: _CallState = field(default_factory=_CallState, compare=False, repr=False)


def redirect_target(current: httpx2.URL, location: str) -> httpx2.URL | None:
    """The absolute URL a ``Location`` value names, if it stays on the same scheme, host and
    port as ``current``; otherwise ``None``. Pure: the ``service`` zone's same-host rule."""
    try:
        target = current.join(location)
    except (httpx2.InvalidURL, TypeError, ValueError):
        return None
    same = (
        target.scheme == current.scheme
        and (target.host or "").lower() == (current.host or "").lower()
        and _port(target) == _port(current)
        and not target.userinfo
    )
    return target.copy_with(fragment=None) if same else None


def _open_redirect_target(current: httpx2.URL, location: str) -> httpx2.URL | None:
    """The absolute URL a ``Location`` value names for a ``web``/``acquire`` hop: ``https``
    still, a host present, no userinfo, fragment stripped, any host allowed -- the hop's own
    checks re-decide it. Anything else, including an unparseable value, is ``None``
    (the caller refuses). Pure."""
    try:
        target = current.join(location)
    except (httpx2.InvalidURL, TypeError, ValueError):
        return None
    ok = target.scheme == "https" and target.host is not None and not target.userinfo
    return target.copy_with(fragment=None) if ok else None


def _agent_headers() -> httpx2.Headers:
    """The derived-request header set (the robots fetch): the package User-Agent and nothing
    else -- no credential, no ``Referer``, no fingerprint header."""
    return httpx2.Headers([("User-Agent", MARTES_USER_AGENT)])


def _host_of(url: httpx2.URL) -> str:
    """The URL's lower-cased host, or ``""`` when it has none."""
    return (url.host or "").lower()


def _port(url: httpx2.URL) -> int:
    if url.port is not None:
        return url.port
    return 443 if url.scheme == "https" else 80


def _url_key(url: httpx2.URL) -> str:
    """The URL's provenance key: its normalized form with the fragment dropped (both the
    stored provenance and the request URL go through the one normalization, so membership is
    a strict comparison, never a fuzzy one)."""
    return str(url.copy_with(fragment=None))


def _open_url_keys(texts: Iterable[str], reason: str) -> frozenset[str]:
    """The provenance keys of a same-run URL set. Every entry must be a string that parses as
    an absolute URL with a host (the zones refuse non-``https`` requests anyway); one that
    does not is a constructor failure (fail closed), never a silently dropped member."""
    keys: set[str] = set()
    for text in texts:
        if not isinstance(text, str) or not text:
            raise EgressPolicyInvalid(reason)
        try:
            parsed = httpx2.URL(text)
        except (httpx2.InvalidURL, TypeError, ValueError):
            raise EgressPolicyInvalid(reason) from None
        if not parsed.host:
            raise EgressPolicyInvalid(reason)
        keys.add(_url_key(parsed))
    return frozenset(keys)


def _strip(headers: httpx2.Headers, names: frozenset[str]) -> httpx2.Headers:
    return httpx2.Headers([(k, v) for k, v in headers.multi_items() if k.lower() not in names])


def _audit_host(text: str | None) -> str:
    if not text:
        return _UNPARSEABLE_HOST
    try:
        return _ENDPOINT_ID_HOST.check(text.lower())
    except (TypeError, ValueError):
        return _UNPARSEABLE_HOST


class EgressTransport(httpx2.AsyncBaseTransport):
    """The C-04 transport for one zone binding. See the module docstring for the rules."""

    def __init__(self, *, policy: EgressPolicy, zone: ZoneBinding, audit: AuditWriter) -> None:
        if not isinstance(policy, EgressPolicy):
            raise EgressPolicyInvalid("policy_not_an_egress_policy")
        if not isinstance(audit, AuditWriter):
            raise EgressPolicyInvalid("audit_writer_required")
        self._policy = policy
        self._zone = zone
        self._audit = audit
        self._inner: dict[str, httpx2.AsyncHTTPTransport] = {}
        self._pins: dict[tuple[str, int], IPAddress] = {}
        self._limiter: HostRateLimiter | None = None
        self._rules: dict[tuple[str, int], HostRule] = {}
        if isinstance(zone, ServiceZone):
            self.zone_name = "service"
            self.service = zone.service_id
            self._limits = policy.service.limits
            for rule in policy.service.rules_for(zone.service_id):
                if rule.pinned_address is not None and policy.refused.is_refused(
                    rule.pinned_address
                ):
                    raise EgressPolicyInvalid("pinned_address_refused")
                self._rules[(rule.host, rule.port)] = rule
            rate = self._limits.rate_limit_per_host_per_minute
            if rate is not None:
                self._limiter = HostRateLimiter(
                    rate, service=zone.service_id, max_wait_seconds=self._limits.timeout_seconds
                )
        elif isinstance(zone, DaemonZone):
            self.zone_name = "daemon"
            self.service = "ollama-daemon"
            self._limits = policy.daemon.limits
            if policy.refused.refusal_reason(zone.endpoint.address) is None:
                raise EgressPolicyInvalid("daemon_endpoint_global")
            for tag, role_class in zone.role_tags.items():
                if (
                    not isinstance(tag, str)
                    or not tag
                    or role_class
                    not in (
                        "remote",
                        "classifier",
                        "embedding",
                    )
                ):
                    raise EgressPolicyInvalid("role_tags_invalid")
        elif isinstance(zone, InternalZone):
            self.zone_name = "internal"
            self.service = zone.endpoint.endpoint_id
            self._limits = policy.internal.limits
            if policy.refused.refusal_reason(zone.endpoint.address) is None:
                raise EgressPolicyInvalid("internal_endpoint_global")
        elif isinstance(zone, WebZone):
            self.zone_name = "web"
            self.service = "web"
            self._limits = policy.web
            self._robots = zone.robots
            self._blocked = policy.blocked_hosts
            if isinstance(zone.provider_results, LiveProviderResults):
                # The S-94 run-durable binding: the admitted keys are consulted per request,
                # so a later search's URL is admitted without rebuilding the zone.
                self._open_results: frozenset[str] = frozenset()
                self._open_live: LiveProviderResults | None = zone.provider_results
            else:
                self._open_live = None
                self._open_results = _open_url_keys(zone.provider_results, "web_provenance_invalid")
            rate = self._limits.rate_limit_per_host_per_minute
            if rate is not None:
                self._limiter = HostRateLimiter(
                    rate, service=self.zone_name, max_wait_seconds=self._limits.timeout_seconds
                )
        elif isinstance(zone, AcquireZone):
            self.zone_name = "acquire"
            self.service = "acquire"
            self._limits = policy.acquire
            self._robots = zone.robots
            self._blocked = policy.blocked_hosts
            self._acquire_urls: dict[str, frozenset[str]] = {}
            for doi, urls in zone.resolver_urls.items():
                if not isinstance(doi, str) or not doi.strip() or doi != doi.strip():
                    raise EgressPolicyInvalid("acquire_provenance_invalid")
                self._acquire_urls[doi] = _open_url_keys(urls, "acquire_provenance_invalid")
            rate = self._limits.rate_limit_per_host_per_minute
            if rate is not None:
                self._limiter = HostRateLimiter(
                    rate, service=self.zone_name, max_wait_seconds=self._limits.timeout_seconds
                )
        else:
            raise EgressPolicyInvalid("zone_binding_unknown")

    @property
    def policy(self) -> EgressPolicy:
        return self._policy

    @property
    def limits(self) -> ZoneLimits:
        return self._limits

    # ---------------------------------------------------------------- refusal bookkeeping

    def _refuse(
        self,
        reason: str,
        host: str | None,
        *,
        path: str | None = None,
        error: EgressRefused | None = None,
    ) -> NoReturn:
        self._fail(True, reason, host, path=path, error=error)

    def _fail(
        self,
        record: bool,
        reason: str,
        host: str | None,
        *,
        path: str | None = None,
        error: EgressRefused | None = None,
    ) -> NoReturn:
        """Refuse the request (``record=False``: raise unrecorded -- the derived robots fetch
        only). Each refusal is counted, logged as an ``egress_denied`` error event and written
        as a C-22 denial row."""
        refusal = error if error is not None else EgressRefused(reason, zone=self.zone_name)
        if not record:
            raise refusal
        counter("egress_denied_count").add(zone=self.zone_name, reason_code=refusal.reason_code)
        fields: dict[str, str] = {"endpoint_id": self._endpoint_id(host)}
        if self.zone_name == "daemon" and path is not None and _loggable_path(path):
            fields["path"] = path
        _log.exception_event("egress_denied", refusal, reason_code=refusal.reason_code, **fields)
        try:
            self._audit.append(
                "egress_denied",
                zone=self.zone_name,
                host_or_endpoint_id=self._audit_id(host),
                reason_code=refusal.reason_code,
            )
        except AuditError as audit_error:
            counter("egress_denials_unrecorded_count").add(zone=self.zone_name)
            _log.exception_event(
                "egress_denial_unrecorded", audit_error, reason_code=audit_error.reason_code
            )
        raise refusal

    def _endpoint_id(self, host: str | None) -> str:
        if isinstance(self._zone, DaemonZone | InternalZone):
            return self._zone.endpoint.endpoint_id
        if isinstance(self._zone, WebZone | AcquireZone):
            return _audit_host(host)
        return self.service

    def _span_endpoint(self) -> str:
        """The ``endpoint_id`` the request span opens with: the stable zone label for the open
        zones (their host is known only per hop), the service id otherwise."""
        if isinstance(self._zone, WebZone | AcquireZone):
            return self.zone_name
        return self._endpoint_id(None)

    def _line_endpoint(self, call: _CallState, open_host: str | None = None) -> str:
        """The ``endpoint_id`` the exchange's ``info`` line carries: the target host for the
        open zones (the ruling's line shape), the service id otherwise."""
        if isinstance(self._zone, WebZone | AcquireZone):
            return _audit_host(open_host)
        return self._endpoint_id(None)

    def _audit_id(self, host: str | None) -> str:
        if isinstance(self._zone, DaemonZone | InternalZone):
            return self._zone.endpoint.endpoint_id
        return _audit_host(host)

    # ---------------------------------------------------------------- the transport entry

    async def handle_async_request(self, request: httpx2.Request) -> httpx2.Response:
        started = time.monotonic()
        body = await request.aread()
        model_tag: str | None = None
        open_host: str | None = None
        path = request.url.path if self.zone_name == "daemon" else None
        call = _CallState()
        with span("egress_request", endpoint_id=self._span_endpoint()) as handle:
            try:
                async with asyncio.timeout(self._limits.timeout_seconds):
                    if isinstance(self._zone, ServiceZone):
                        response = await self._service_exchange(request, body, call)
                    elif isinstance(self._zone, DaemonZone):
                        response, model_tag = await self._daemon_exchange(
                            request, body, self._zone, call
                        )
                    elif isinstance(self._zone, InternalZone):
                        response = await self._internal_exchange(request, body, self._zone, call)
                    elif isinstance(self._zone, WebZone | AcquireZone):
                        response, open_host = await self._open_exchange(
                            request, body, self._zone, call
                        )
                    else:
                        raise EgressPolicyInvalid("zone_binding_unknown")
            except TimeoutError:
                raise self._timed_out(call) from None
            attributes: dict[str, object] = {"status_code": response.status_code}
            if path is not None and _loggable_path(path):
                attributes["path"] = path
            if model_tag is not None:
                attributes["model_tag"] = model_tag
            handle.set_attributes(attributes)
        fields: dict[str, object] = {
            "endpoint_id": self._line_endpoint(call, open_host),
            "duration_ms": round((time.monotonic() - started) * 1000.0, 3),
        }
        if path is not None and _loggable_path(path):
            fields["path"] = path
        if model_tag is not None:
            fields["model_tag"] = model_tag
        _log.info(f"egress_{request.method.lower()}_{response.status_code}", **fields)
        return response

    def _unavailable(
        self, reason: str, error: DependencyUnavailable | None = None
    ) -> DependencyUnavailable:
        if error is None:
            error = DependencyUnavailable(self.service, reason)
        counter("egress_dependency_unavailable_count").add(zone=self.zone_name, reason_code=reason)
        _log.exception_event(
            "egress_dependency_unavailable",
            error,
            reason_code=reason,
            endpoint_id=self._endpoint_id(None),
        )
        return error

    def _timed_out(self, call: _CallState) -> DependencyUnavailable:
        """The ``egress_timeout`` error, with the closed-code evidence of where it ran out."""
        phase, tls_verified = call.evidence()
        error = DependencyUnavailable.timed_out(
            self.service, timeout_phase=phase, tls_verified=tls_verified, hops=call.hops
        )
        return self._unavailable(_EGRESS_TIMEOUT, error)

    # ---------------------------------------------------------------- the service zone

    def _service_rule(self, method: str, url: httpx2.URL) -> HostRule:
        host = (url.host or "").lower()
        if url.scheme != "https":
            self._refuse("scheme_not_allowed", host)
        if url.userinfo:
            self._refuse("userinfo_not_allowed", host)
        rule = self._rules.get((host, _port(url)))
        if rule is None:
            self._refuse("host_not_listed", host)
        if method not in rule.methods:
            self._refuse("method_not_allowed", host)
        if rule.paths is not None and url.path not in rule.paths:
            self._refuse("path_not_listed", host)
        return rule

    async def _service_pin(self, rule: HostRule) -> IPAddress:
        if rule.pinned_address is not None:
            return rule.pinned_address
        key = (rule.host, rule.port)
        pinned = self._pins.get(key)
        if pinned is not None:
            return pinned
        answers = await resolve(rule.host, rule.port, service=self.service)
        reason = self._policy.refused.first_refusal(answers)
        if reason is not None:
            self._refuse(reason, rule.host)
        self._pins[key] = answers[0]
        return answers[0]

    async def _service_exchange(
        self, request: httpx2.Request, body: bytes, call: _CallState
    ) -> httpx2.Response:
        method, url = request.method, request.url
        headers = request.headers
        while True:
            call.hop = None
            rule = self._service_rule(method, url)
            if self._limiter is not None:
                call.stage = "rate_limit_wait"
                await self._limiter.acquire(rule.host)
                call.stage = None
            call.stage = "resolve"
            address = await self._service_pin(rule)
            call.stage = None
            outbound = _Outbound(
                method=method,
                url=url,
                headers=headers,
                body=body,
                address=address,
                sni=rule.host,
                pool_key=f"{rule.host}:{rule.port}",
                call=call,
            )
            response = await self._exchange(outbound)
            location = response.headers.get("location")
            if response.status_code not in REDIRECT_STATUSES or location is None:
                response.extensions[REDIRECT_HOPS_EXTENSION] = call.hops
                return response
            call.hops += 1
            if call.hops > MAX_REDIRECTS:
                self._refuse("redirect_limit", rule.host)
            target = redirect_target(url, location)
            if target is None:
                self._refuse("redirect_off_host", rule.host)
            headers = _strip(headers, CREDENTIAL_HEADERS)
            if response.status_code == 303 or (
                response.status_code in (301, 302) and method == "POST"
            ):
                method, body = "GET", b""
                headers = _strip(headers, frozenset({"content-type", "content-length"}))
            url = target

    # ---------------------------------------------------------------- the daemon zone

    async def _daemon_exchange(
        self, request: httpx2.Request, body: bytes, zone: DaemonZone, call: _CallState
    ) -> tuple[httpx2.Response, str | None]:
        endpoint, url = zone.endpoint, request.url
        host, path = (url.host or "").lower(), url.path
        if url.scheme != endpoint.scheme or host != endpoint.host or _port(url) != endpoint.port:
            self._refuse("endpoint_not_pinned", host, path=path)
        if url.userinfo:
            self._refuse("userinfo_not_allowed", host, path=path)
        if url.query:
            self._refuse("query_not_allowed", host, path=path)
        rule = self._policy.daemon.paths.get(path)
        if rule is None:
            self._refuse("path_not_bound", host, path=path)
        if request.method != rule.method:
            self._refuse("method_not_allowed", host, path=path)
        model_tag: str | None = None
        if not rule.body_allowed:
            if body:
                self._refuse("body_not_allowed", host, path=path)
        else:
            model_tag = _model_of(body)
            if model_tag is None:
                self._refuse("body_invalid", host, path=path)
            role_class = zone.role_tags.get(model_tag)
            if role_class is None:
                self._refuse("model_not_registered", host, path=path)
            if role_class not in rule.role_classes:
                self._refuse("model_not_bound", host, path=path)
        if rule.pass_required and current_pass() is None:
            self._refuse("gate_pass_missing", host, path=path, error=GatePassMissing())
        tag_label = model_tag or "none"
        counter("egress_daemon_admitted_count").add(1, path=path, model_tag=tag_label)
        outbound = _Outbound(
            method=request.method,
            url=url,
            headers=_strip(request.headers, self._policy.daemon.strip_headers),
            body=body,
            address=endpoint.address,
            sni=None,
            pool_key=endpoint.endpoint_id,
            call=call,
        )
        response = await self._exchange(outbound)
        counter("egress_daemon_responses_count").add(
            1, path=path, model_tag=tag_label, status_code=response.status_code
        )
        if 300 <= response.status_code < 400:
            self._refuse("redirect_refused", host, path=path)
        return response, model_tag

    # ---------------------------------------------------------------- the internal zone

    async def _internal_exchange(
        self, request: httpx2.Request, body: bytes, zone: InternalZone, call: _CallState
    ) -> httpx2.Response:
        endpoint, url = zone.endpoint, request.url
        host = (url.host or "").lower()
        if url.scheme != endpoint.scheme or host != endpoint.host or _port(url) != endpoint.port:
            self._refuse("endpoint_not_pinned", host)
        if url.userinfo:
            self._refuse("userinfo_not_allowed", host)
        if request.method not in _INTERNAL_METHODS:
            self._refuse("method_not_allowed", host)
        outbound = _Outbound(
            method=request.method,
            url=url,
            headers=request.headers,
            body=body,
            address=endpoint.address,
            sni=endpoint.host if endpoint.scheme == "https" else None,
            pool_key=endpoint.endpoint_id,
            call=call,
        )
        response = await self._exchange(outbound)
        if 300 <= response.status_code < 400:
            self._refuse("redirect_refused", host)
        return response

    # ---------------------------------------------------------------- the open zones

    def _open_rule(self, method: str, url: httpx2.URL) -> None:
        """The checks every ``web``/``acquire`` hop must pass before anything is resolved or
        connected. Each one is a refusal, never a warning and never a fallback (plan S-91:
        fail closed; robots ruling § 5)."""
        host = _host_of(url)
        if url.scheme != "https":
            self._refuse("scheme_not_allowed", host)
        if url.userinfo:
            self._refuse("userinfo_not_allowed", host)
        if method not in _OPEN_METHODS:
            self._refuse("method_not_allowed", host)
        if url.path == _ROBOTS_PATH:
            self._refuse("robots_path_not_fetched", host)
        if host in self._blocked:
            self._refuse("host_on_blocklist", host)

    def _open_headers(self, url: httpx2.URL, request: httpx2.Request) -> httpx2.Headers:
        """The outbound headers of an open-zone request: the caller's headers with ``Host``
        excluded, any credential or ``Referer`` or ``X-Forwarded-*`` header refused, the
        caller's ``User-Agent`` dropped, and the package UA forced onto every request."""
        for name, _ in request.headers.multi_items():
            lowered = name.lower()
            if lowered == "user-agent":
                continue  # replaced below: every open-zone request carries the package UA
            if lowered in _OPEN_REFUSED_HEADERS or lowered.startswith(_FINGERPRINT_PREFIX):
                self._refuse("header_not_allowed", _host_of(url))
        kept = ("host", "user-agent")
        headers = httpx2.Headers(
            [(k, v) for k, v in request.headers.multi_items() if k.lower() not in kept]
        )
        headers["User-Agent"] = MARTES_USER_AGENT
        return headers

    def _open_provenance(
        self, request: httpx2.Request, zone: WebZone | AcquireZone, url: httpx2.URL
    ) -> str | None:
        """The same-run provenance the first hop must carry: for ``web``, the URL itself must
        be in this run's provider-result set; for ``acquire``, the request must name a DOI the
        run asked a resolver about and the URL must be from that DOI's resolver answer. A
        request with none is refused before any resolve or connect."""
        host = _host_of(url)
        if isinstance(zone, WebZone):
            if _url_key(url) not in self._web_admitted_keys():
                self._refuse("url_not_provider_returned", host)
            return None
        doi = request.extensions.get(ACQUIRE_DOI_EXTENSION)
        resolved = self._acquire_urls.get(doi) if isinstance(doi, str) else None
        if resolved is None:
            self._refuse("acquire_provenance_missing", host)
        if _url_key(url) not in (resolved or frozenset()):
            self._refuse("url_not_resolver_returned", host)
        return doi if isinstance(doi, str) else None

    def _web_admitted_keys(self) -> frozenset[str]:
        """The URL keys the ``web`` provenance check reads: a ``LiveProviderResults`` set's
        incremental keys (consulted per request -- a later search's URL is admitted by the
        same bound zone), or a static set's construction-time keys (S-91)."""
        live = self._open_live
        if live is not None:
            return live.keys
        return self._open_results

    async def _open_pin(self, host: str, port: int) -> IPAddress:
        """The host's pinned address: resolved once per transport (the run's worth of fetches)
        and reused, so the robots fetch and the target fetch can never be served different
        answers by a rebinding resolver (robots ruling § 1)."""
        key = (host, port)
        pinned = self._pins.get(key)
        if pinned is not None:
            return pinned
        answers = await resolve(host, port, service=self.service)
        reason = self._policy.refused.first_refusal(answers)
        if reason is not None:
            self._refuse(reason, host)
        self._pins[key] = answers[0]
        return answers[0]

    async def _await_robots(self, zone: WebZone | AcquireZone, url: httpx2.URL, host: str) -> None:
        """The robots decision, awaited before the target request on every hop (plan S-91;
        the decision itself is S-92's). A refusal the hook raises is recorded here as the
        hop's denial (the ruling's reason codes; M2 registry ``egress``)."""
        try:
            await zone.robots(RobotsFetch(self.zone_name, self), url)
        except EgressRefused as refusal:
            normalized = (
                refusal
                if refusal.zone == self.zone_name
                else EgressRefused(refusal.reason_code, zone=self.zone_name)
            )
            self._refuse(normalized.reason_code, host, error=normalized)

    async def _robots_fetch(self, url_text: str) -> httpx2.Response:
        """The derived robots fetch behind ``RobotsFetch.fetch`` (plan S-91; S-92 consumes it).

        Zone-governed like every open fetch -- refused set, blocklist, rate budget, size and
        time caps, the shared per-run pin -- but never robots-gated itself, and **raising
        unrecorded** refusals: every check it fails, and every ``EgressRefused`` or
        ``DependencyUnavailable`` its exchange raises, reaches the robots decision unrecorded,
        which maps it to the ruling's reason code (``robots_unreachable`` and friends) and
        raises; this transport records the hook's refusal once, in ``_await_robots``.
        """
        try:
            url = httpx2.URL(url_text)
        except (httpx2.InvalidURL, TypeError, ValueError):
            raise EgressRefused("robots_unreachable", zone=self.zone_name) from None
        host, port = _host_of(url), _port(url)
        call = _CallState()
        if (
            url.scheme != "https"
            or url.userinfo
            or not host
            or url.path != _ROBOTS_PATH
            or host in self._blocked
        ):
            raise EgressRefused("robots_unreachable", zone=self.zone_name)
        if self._limiter is not None:
            await self._limiter.acquire(host)
        # The shared per-run pin: an address already pinned for this (host, port) -- by a
        # target hop or an earlier robots fetch -- is reused without a fresh lookup, so a
        # rebinding resolver cannot serve the robots fetch and the target different answers.
        address = self._pins.get((host, port))
        if address is None:
            answers = await resolve(host, port, service=self.service)
            reason = self._policy.refused.first_refusal(answers)
            if reason is not None:
                raise EgressRefused(reason, zone=self.zone_name)
            address = self._pins.setdefault((host, port), answers[0])
        outbound = _Outbound(
            method="GET",
            url=url.copy_with(fragment=None),
            headers=_agent_headers(),
            body=b"",
            address=address,
            sni=host,
            pool_key=f"{host}:{port}",
            call=call,
        )
        return await self._exchange(outbound, record=False)

    async def _open_exchange(
        self, request: httpx2.Request, body: bytes, zone: WebZone | AcquireZone, call: _CallState
    ) -> tuple[httpx2.Response, str]:
        """Run one ``web``/``acquire`` exchange; return the response and the host of the hop
        that produced it (the log line's ``endpoint_id``, never a zone label)."""
        method, url = request.method, request.url
        headers = self._open_headers(url, request)
        if body:
            # A GET/HEAD with a body is not a page fetch; open zones refuse it out of hand.
            self._refuse("body_not_allowed", _host_of(url))
        self._open_rule(method, url)
        self._open_provenance(request, zone, url)
        while True:
            call.hop = None
            host = _host_of(url)
            if self._limiter is not None:
                call.stage = "rate_limit_wait"
                await self._limiter.acquire(host)
                call.stage = None
            call.stage = "resolve"
            address = await self._open_pin(host, _port(url))
            call.stage = None
            await self._await_robots(zone, url, host)
            outbound = _Outbound(
                method=method,
                url=url,
                headers=headers,
                body=body,
                address=address,
                sni=host,
                pool_key=f"{host}:{_port(url)}",
                call=call,
            )
            response = await self._exchange(outbound)
            location = response.headers.get("location")
            if response.status_code not in REDIRECT_STATUSES or location is None:
                response.extensions[REDIRECT_HOPS_EXTENSION] = call.hops
                return response, host
            call.hops += 1
            if call.hops > MAX_REDIRECTS:
                self._refuse("redirect_limit", host)
            target = _open_redirect_target(url, location)
            if target is None:
                self._refuse("redirect_off_host", host)
            # The hop inherits the chain's provenance (the DOI, or the provider-result origin
            # the chain started from); it is never re-checked against a store (plan S-91).
            url = target
            self._open_rule(method, url)

    # ---------------------------------------------------------------- one hop on the wire

    def _inner_for(self, key: str) -> httpx2.AsyncHTTPTransport:
        inner = self._inner.get(key)
        if inner is None:
            context = httpx2.create_ssl_context(verify=True, trust_env=False)
            inner = httpx2.AsyncHTTPTransport(verify=context, trust_env=False, retries=0)
            self._inner[key] = inner
        return inner

    async def _exchange(self, out: _Outbound, *, record: bool = True) -> httpx2.Response:
        """Send one admitted hop to its pinned address and read the capped, decoded body.

        ``record`` is ``False`` only for the derived robots fetch: its refusals raise
        **unrecorded** (the robots decision maps them to the ruling's reason code and raises;
        ``_await_robots`` records that refusal once). Every other path records.
        """
        netloc = out.url.netloc.decode("ascii")
        headers = httpx2.Headers(
            [(k, v) for k, v in out.headers.multi_items() if k.lower() != "host"]
        )
        headers["Host"] = netloc
        extensions: dict[str, object] = {
            "timeout": dict.fromkeys(
                ("connect", "read", "write", "pool"), self._limits.timeout_seconds
            )
        }
        if out.sni is not None:
            extensions["sni_hostname"] = out.sni
        # A fresh tracer for this hop, on the wire request built here and nowhere else; the
        # ``service`` zone only (S-26 egress ruling, condition 6).
        if self.zone_name == "service":
            tracer = _HopTrace()
            extensions["trace"] = tracer
            out.call.hop = tracer
        out.call.stage = "wire"
        wire = httpx2.Request(
            out.method,
            out.url.copy_with(host=str(out.address)),
            headers=headers,
            content=out.body,
            extensions=extensions,
        )
        cap = self._limits.max_response_bytes
        try:
            upstream = await self._inner_for(out.pool_key).handle_async_request(wire)
            try:
                declared = upstream.headers.get("content-length")
                if declared is not None and declared.isdigit() and int(declared) > cap:
                    self._fail(record, "response_too_large", out.url.host, path=out.url.path)
                chunks: list[bytes] = []
                total = 0
                async for chunk in upstream.aiter_bytes():
                    total += len(chunk)
                    if total > cap:
                        self._fail(record, "response_too_large", out.url.host, path=out.url.path)
                    chunks.append(chunk)
            finally:
                await upstream.aclose()
        except EgressError:
            raise
        except httpx2.TimeoutException:
            raise self._timed_out(out.call) from None
        except (httpx2.HTTPError, OSError):
            raise self._unavailable("egress_transport_error") from None
        out.call.stage = None
        kept = [
            (k, v)
            for k, v in upstream.headers.multi_items()
            if k.lower() not in _DROPPED_RESPONSE_HEADERS
        ]
        return httpx2.Response(
            upstream.status_code,
            headers=kept,
            content=b"".join(chunks),
            extensions={"http_version": upstream.extensions.get("http_version", b"HTTP/1.1")},
        )

    async def aclose(self) -> None:
        inner, self._inner = self._inner, {}
        for transport in inner.values():
            await transport.aclose()


def _model_of(body: bytes) -> str | None:
    """The ``model`` field of a JSON request body, or ``None``."""
    try:
        parsed = json.loads(body)
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(parsed, dict):
        return None
    model = parsed.get("model")
    return model if isinstance(model, str) and model else None


_LOG_PATH: Final = re.compile(r"/[A-Za-z0-9._~!$&'()*+,;=:@%/-]*")


def _loggable_path(path: str) -> bool:
    """``path`` fits the ``martes.log/1`` ``path`` field (otherwise it is left off the line)."""
    return len(path) <= 256 and _LOG_PATH.fullmatch(path) is not None


def egress_client(transport: EgressTransport, *, base_url: str = "") -> httpx2.AsyncClient:
    """An ``httpx2.AsyncClient`` whose every request goes through ``transport``.

    The client reads no environment (no proxy, no ``.netrc``, no certificate variables) and
    never follows redirects itself: the transport owns the redirect rule.
    """
    if not isinstance(transport, EgressTransport):
        raise EgressPolicyInvalid("transport_not_an_egress_transport")
    return httpx2.AsyncClient(
        transport=transport,
        base_url=base_url,
        trust_env=False,
        follow_redirects=False,
    )
