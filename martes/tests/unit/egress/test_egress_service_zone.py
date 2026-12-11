"""The ``service`` zone: refusal before connect, the policy= route, and the redirect rule.

No admitted ``service``-zone request is sent here: every admitted host is public, and these
tests are offline. Every refusal below happens before resolution and before any connect, and
the capture listener proves that no byte left.
"""

from __future__ import annotations

import asyncio
import dataclasses
import ipaddress
from collections.abc import Awaitable, Callable

import httpx2
import pytest
from egress_support import CaptureListener, denials

from martes.audit import AuditWriter
from martes.egress import (
    EgressPolicy,
    EgressPolicyInvalid,
    EgressRefused,
    EgressTransport,
    HostRule,
    ServiceZone,
    ServiceZonePolicy,
    egress_client,
)
from martes.egress.transport import redirect_target
from martes.state import Database

# A test-constructed overlay in the shape the overlay rules allow (one host, https on 443, one
# exact path, GET and POST, an address pinned when the overlay is built). The address is a
# global literal standing in for a resolved public address (a pinned address must pass the
# refused set); every request these tests send to the overlay is refused before connect.
OVERLAY_HOST = "echo.example.net"


def _overlay(policy: EgressPolicy, address: str = "203.0.114.7") -> EgressPolicy:
    rule = HostRule(
        host=OVERLAY_HOST,
        methods=frozenset({"GET", "POST"}),
        paths=frozenset({"/anything"}),
        pinned_address=ipaddress.ip_address(address),
    )
    return dataclasses.replace(
        policy,
        service=ServiceZonePolicy(services={"echo": (rule,)}, limits=policy.service.limits),
    )


Scenario = Callable[[httpx2.AsyncClient, int], Awaitable[None]]


def _run(
    policy: EgressPolicy, audit: AuditWriter, service_id: str, scenario: Scenario
) -> CaptureListener:
    async def main() -> CaptureListener:
        async with CaptureListener() as listener:
            transport = EgressTransport(policy=policy, zone=ServiceZone(service_id), audit=audit)
            async with egress_client(transport) as client:
                await scenario(client, listener.port)
            await asyncio.sleep(0.05)
            return listener

    return asyncio.run(main())


@pytest.mark.parametrize(
    ("url", "reason"),
    [
        ("http://api.materialsproject.org/materials/summary/", "scheme_not_allowed"),
        ("https://127.0.0.1:{port}/materials/summary/", "host_not_listed"),
        ("https://[::1]:{port}/", "host_not_listed"),
        ("https://localhost:{port}/", "host_not_listed"),
        ("https://api.materialsproject.org:{port}/", "host_not_listed"),
        ("https://materialsproject.org/", "host_not_listed"),
        ("https://api.materialsproject.org.evil.example/", "host_not_listed"),
        ("https://oqmd.org/optimade/v1/info", "host_not_listed"),
        ("https://user:pw@api.materialsproject.org/", "userinfo_not_allowed"),
    ],
)
def test_service_refusals_happen_before_any_byte(
    policy: EgressPolicy, audit: AuditWriter, database: Database, run: str, url: str, reason: str
) -> None:
    async def scenario(client: httpx2.AsyncClient, port: int) -> None:
        with pytest.raises(EgressRefused) as caught:
            await client.get(url.format(port=port), headers={"x-api-key": "k1"})
        assert caught.value.reason_code == reason

    listener = _run(policy, audit, "materials-project", scenario)
    assert listener.connections == 0
    rows = denials(database)
    assert len(rows) == 1
    assert rows[0]["zone"] == "service" and rows[0]["reason_code"] == reason


def test_a_method_the_host_rule_does_not_admit_is_refused(
    policy: EgressPolicy, audit: AuditWriter, database: Database, run: str
) -> None:
    async def scenario(client: httpx2.AsyncClient, port: int) -> None:
        with pytest.raises(EgressRefused) as caught:
            await client.post("https://api.materialsproject.org/materials/summary/", content=b"{}")
        assert caught.value.reason_code == "method_not_allowed"

    assert _run(policy, audit, "materials-project", scenario).connections == 0
    assert denials(database)[0]["host_or_endpoint_id"] == "api.materialsproject.org"


@pytest.mark.parametrize(
    ("method", "url", "reason"),
    [
        ("GET", f"https://www.{OVERLAY_HOST}/anything", "host_not_listed"),
        ("GET", "https://example.net/anything", "host_not_listed"),
        ("GET", f"https://{OVERLAY_HOST}/anything/more", "path_not_listed"),
        ("GET", f"https://{OVERLAY_HOST}/anything/", "path_not_listed"),
        ("GET", f"https://{OVERLAY_HOST}/", "path_not_listed"),
        ("GET", f"http://{OVERLAY_HOST}/anything", "scheme_not_allowed"),
        ("GET", f"https://{OVERLAY_HOST}:8443/anything", "host_not_listed"),
        ("PUT", f"https://{OVERLAY_HOST}/anything", "method_not_allowed"),
        ("GET", "https://api.materialsproject.org/materials/summary/", "host_not_listed"),
    ],
)
def test_an_overlay_given_as_policy_admits_only_its_host_and_path(
    policy: EgressPolicy,
    audit: AuditWriter,
    database: Database,
    run: str,
    method: str,
    url: str,
    reason: str,
) -> None:
    async def scenario(client: httpx2.AsyncClient, port: int) -> None:
        with pytest.raises(EgressRefused) as caught:
            await client.request(method, url)
        assert caught.value.reason_code == reason

    assert _run(_overlay(policy), audit, "echo", scenario).connections == 0
    assert denials(database)[0]["reason_code"] == reason


@pytest.mark.parametrize("address", ["127.0.0.1", "10.0.0.5", "169.254.169.254", "::ffff:10.0.0.1"])
def test_a_pinned_address_in_the_refused_set_cannot_be_bound(
    policy: EgressPolicy, audit: AuditWriter, address: str
) -> None:
    with pytest.raises(EgressPolicyInvalid):
        EgressTransport(policy=_overlay(policy, address), zone=ServiceZone("echo"), audit=audit)


def test_a_service_not_in_the_policy_cannot_be_bound(
    policy: EgressPolicy, audit: AuditWriter
) -> None:
    with pytest.raises(EgressPolicyInvalid):
        EgressTransport(policy=policy, zone=ServiceZone("echo"), audit=audit)


def test_the_transport_takes_policy_only_as_a_constructor_input() -> None:
    import inspect

    params = inspect.signature(EgressTransport.__init__).parameters
    assert list(params) == ["self", "policy", "zone", "audit"]
    assert all(p.kind is inspect.Parameter.KEYWORD_ONLY for n, p in params.items() if n != "self")
    assert all(p.default is inspect.Parameter.empty for n, p in params.items() if n != "self")


@pytest.mark.parametrize(
    ("location", "expected"),
    [
        ("/next", "https://api.example.org/next"),
        ("next?x=1", "https://api.example.org/a/next?x=1"),
        ("https://api.example.org/z#frag", "https://api.example.org/z"),
        ("https://API.example.org/z", "https://api.example.org/z"),
        ("https://api.example.org:443/z", "https://api.example.org/z"),
        ("https://other.example.org/z", None),
        ("https://example.org/z", None),
        ("http://api.example.org/z", None),
        ("https://api.example.org:8443/z", None),
        ("https://user@api.example.org/z", None),
        ("//evil.example/z", None),
    ],
)
def test_redirects_stay_on_the_same_host(location: str, expected: str | None) -> None:
    current = httpx2.URL("https://api.example.org/a/b")
    target = redirect_target(current, location)
    if expected is None:
        assert target is None
    else:
        assert target is not None and str(target).lower() == expected.lower()


def _range_members(policy: EgressPolicy) -> list[str]:
    members: list[str] = []
    nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = [
        *policy.refused.ipv4,
        *policy.refused.ipv6,
    ]
    for net in nets:
        first, last = int(net.network_address), int(net.broadcast_address)
        cls = ipaddress.IPv4Address if net.version == 4 else ipaddress.IPv6Address
        members += [str(cls(first)), str(cls(first + (last - first) // 2)), str(cls(last))]
    # Every embedded form, each carrying a refused IPv4 address.
    members += [
        "::ffff:127.0.0.1",
        "64:ff9b::a00:1",
        "64:ff9b:1:7f00:0:100::",
        "2002:a9fe:a9fe::",
        "2001:0:808:808::80ff:fffe",
    ]
    return members


def test_every_refused_range_member_and_embedded_form_is_refused_before_any_byte(
    policy: EgressPolicy, audit: AuditWriter
) -> None:
    members = _range_members(policy)

    async def main() -> CaptureListener:
        async with CaptureListener() as listener:
            for member in members:
                with pytest.raises(EgressPolicyInvalid):
                    EgressTransport(
                        policy=_overlay(policy, member), zone=ServiceZone("echo"), audit=audit
                    )
            await asyncio.sleep(0.05)
            return listener

    listener = asyncio.run(main())
    assert len(members) == 3 * (len(policy.refused.ipv4) + len(policy.refused.ipv6)) + 5
    assert listener.connections == 0
