"""Resolution and endpoint pinning for C-04 (design T-4: the single-daemon floor, check 2; zones).

* ``resolve`` -- every address a name resolves to, through the system resolver, once.
* ``pin_daemon_endpoint`` -- the ``daemon`` zone's one endpoint, checked against the endpoint
  rule in ``daemon_binding.json`` (bare host: loopback; container profile: the single non-global
  address ``host.docker.internal`` resolves to, equal to the gateway address when one is set;
  never a global address) and pinned to that address.
* ``pin_internal_endpoint`` -- the ``internal`` zone's one endpoint (Qdrant), resolved once; every
  answer must be an internal (non-global) address; pinned.

A refusal raises ``EgressRefused`` before any byte is sent. The configuration and llm components
map a refused daemon endpoint to ``ConfigLocked("daemon.endpoint")``.
"""

from __future__ import annotations

import asyncio
import ipaddress
import socket
from dataclasses import dataclass
from typing import Final, Literal

import httpx2

from martes.egress.addresses import IPAddress, RefusedAddressSet, parse_address
from martes.egress.errors import DependencyUnavailable, EgressRefused
from martes.obs import counter, get_logger

__all__ = [
    "DAEMON_ENDPOINT_ID",
    "DaemonEndpoint",
    "DaemonProfile",
    "InternalEndpoint",
    "pin_daemon_endpoint",
    "pin_internal_endpoint",
    "resolve",
]

DaemonProfile = Literal["bare_host", "container_profile"]

DAEMON_ENDPOINT_ID: Final = "daemon"
CONTAINER_GATEWAY_NAME: Final = "host.docker.internal"
_LOOPBACK_NAME: Final = "localhost"
_LOOPBACK_V4: Final = ipaddress.IPv4Network("127.0.0.0/8")
_LOOPBACK_V6: Final = ipaddress.IPv6Address("::1")

_log = get_logger("martes.egress")


@dataclass(frozen=True)
class DaemonEndpoint:
    """The pinned daemon endpoint: requests go to ``address`` with ``Host: host:port``."""

    host: str
    port: int
    address: IPAddress
    scheme: str = "http"
    endpoint_id: str = DAEMON_ENDPOINT_ID

    @property
    def origin(self) -> str:
        """The configured origin (``http://host:port``), as callers address it."""
        return f"{self.scheme}://{_netloc(self.host, self.port)}"


@dataclass(frozen=True)
class InternalEndpoint:
    """The pinned internal endpoint (Qdrant)."""

    host: str
    port: int
    address: IPAddress
    scheme: str
    endpoint_id: str = "qdrant"

    @property
    def origin(self) -> str:
        return f"{self.scheme}://{_netloc(self.host, self.port)}"

    @property
    def pinned_origin(self) -> str:
        """The origin with the host replaced by the pinned address (for the Qdrant client's own
        HTTP stack, a declared K-03 exception; ``http`` only, where no certificate name applies)."""
        return f"{self.scheme}://{_netloc(str(self.address), self.port)}"


def _netloc(host: str, port: int) -> str:
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def _ip_or_none(text: str) -> IPAddress | None:
    try:
        return parse_address(text)
    except ValueError:
        return None


async def resolve(host: str, port: int, *, service: str) -> tuple[IPAddress, ...]:
    """Every distinct address ``host`` resolves to (system resolver), in resolver order.

    An IP literal resolves to itself without a lookup. A failed lookup or an empty answer raises
    ``DependencyUnavailable(service)``.
    """
    literal = _ip_or_none(host)
    if literal is not None:
        return (literal,)
    loop = asyncio.get_running_loop()
    try:
        infos = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        counter("egress_dns_failures_count").add(service=service)
        raise DependencyUnavailable(service, "dns_lookup_failed") from None
    found: list[IPAddress] = []
    for _family, _type, _proto, _canon, sockaddr in infos:
        address = _ip_or_none(str(sockaddr[0]).split("%", 1)[0])
        if address is not None and address not in found:
            found.append(address)
    if not found:
        raise DependencyUnavailable(service, "dns_no_answer")
    return tuple(found)


def _parse_origin(url: str, *, zone: str, schemes: frozenset[str]) -> tuple[str, str, int]:
    """``(scheme, host, port)`` of an origin-only URL; anything else is refused."""
    try:
        parsed = httpx2.URL(url)
    except (httpx2.InvalidURL, TypeError):
        raise EgressRefused("endpoint_url_invalid", zone=zone) from None
    if (
        parsed.scheme not in schemes
        or not parsed.host
        or parsed.userinfo
        or parsed.query
        or parsed.fragment
        or parsed.path not in ("", "/")
    ):
        raise EgressRefused("endpoint_url_invalid", zone=zone)
    port = parsed.port if parsed.port is not None else (443 if parsed.scheme == "https" else 80)
    return parsed.scheme, parsed.host.lower(), port


def _is_loopback(address: IPAddress) -> bool:
    if isinstance(address, ipaddress.IPv4Address):
        return address in _LOOPBACK_V4
    return ipaddress.IPv6Address(int(address)) == _LOOPBACK_V6


def _refuse(reason: str, zone: str) -> EgressRefused:
    refusal = EgressRefused(reason, zone=zone)
    counter("egress_endpoint_refused_count").add(zone=zone, reason_code=reason)
    _log.exception_event("egress_endpoint_refused", refusal, reason_code=reason)
    return refusal


async def pin_daemon_endpoint(
    url: str,
    *,
    profile: DaemonProfile,
    refused: RefusedAddressSet,
    gateway_address: str | None = None,
) -> DaemonEndpoint:
    """Check ``url`` against the daemon endpoint rule and pin it. Raises ``EgressRefused``.

    * the URL is ``http`` with an origin only (no userinfo, path, query or fragment);
    * ``bare_host``: the host is ``localhost`` or a literal loopback address, and every address
      it resolves to is in 127.0.0.0/8 or is ::1;
    * ``container_profile``: the host is ``host.docker.internal``, it resolves to exactly one
      address, that address is not global, and it equals ``gateway_address`` when one is set;
    * a global address is never admitted.
    """
    try:
        _, host, port = _parse_origin(url, zone="daemon", schemes=frozenset({"http"}))
    except EgressRefused as refusal:
        raise _refuse(refusal.reason_code, "daemon") from None
    if profile == "bare_host":
        if host != _LOOPBACK_NAME and _ip_or_none(host) is None:
            raise _refuse("daemon_endpoint_not_local", "daemon")
        answers = await resolve(host, port, service="ollama-daemon")
        if not all(_is_loopback(a) for a in answers):
            raise _refuse("daemon_endpoint_not_local", "daemon")
    elif profile == "container_profile":
        if host != CONTAINER_GATEWAY_NAME:
            raise _refuse("daemon_endpoint_not_local", "daemon")
        answers = await resolve(host, port, service="ollama-daemon")
        if len(answers) != 1 or not refused.is_refused(answers[0]):
            raise _refuse("daemon_endpoint_not_local", "daemon")
        if gateway_address is not None:
            gateway = _ip_or_none(gateway_address)
            if gateway is None or gateway != answers[0]:
                raise _refuse("daemon_endpoint_not_gateway", "daemon")
    else:
        raise _refuse("daemon_profile_unknown", "daemon")
    return DaemonEndpoint(host=host, port=port, address=answers[0])


async def pin_internal_endpoint(
    url: str, *, refused: RefusedAddressSet, endpoint_id: str = "qdrant"
) -> InternalEndpoint:
    """Resolve the internal endpoint once and pin it. Every answer must be non-global."""
    try:
        scheme, host, port = _parse_origin(
            url, zone="internal", schemes=frozenset({"http", "https"})
        )
    except EgressRefused as refusal:
        raise _refuse(refusal.reason_code, "internal") from None
    answers = await resolve(host, port, service=endpoint_id)
    if not all(refused.is_refused(a) for a in answers):
        raise _refuse("internal_endpoint_global", "internal")
    return InternalEndpoint(
        host=host, port=port, address=answers[0], scheme=scheme, endpoint_id=endpoint_id
    )
