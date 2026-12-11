"""The ``service`` zone through the transport: the DNS-answer check, the pin, the redirect cap.

Findings V14-01 and V14-02 (pre-PT-0 review round 1). Two test doubles, both here under tests/
and neither reachable from product code:

* ``ResolverStub`` replaces ``martes.egress.transport.resolve`` (the resolver boundary) and
  returns fixed answers, so no name is looked up;
* ``WireStub`` replaces the transport's one-hop ``_exchange`` and records every hop it would
  have sent, so nothing is connected. It answers only where a test needs a hop to complete.

Nothing here touches the ``daemon`` zone (S28-13: content binding lives in C-06, not C-04).
"""

from __future__ import annotations

import asyncio
import ipaddress
from collections.abc import Callable

import httpx2
import pytest
from egress_support import denials

from martes.audit import AuditWriter
from martes.egress import (
    EgressPolicy,
    EgressRefused,
    EgressTransport,
    ServiceZone,
    egress_client,
)
from martes.egress import transport as transport_module
from martes.egress.addresses import IPAddress
from martes.egress.transport import MAX_REDIRECTS, _Outbound
from martes.state import Database

SERVICE = "materials-project"
HOST = "api.materialsproject.org"
URL = f"https://{HOST}/materials/summary/"


class ResolverStub:
    """Fixed answers for every name; records each lookup."""

    def __init__(self, answers: list[str]) -> None:
        self.answers = tuple(ipaddress.ip_address(a) for a in answers)
        self.calls: list[tuple[str, int, str]] = []

    async def __call__(self, host: str, port: int, *, service: str) -> tuple[IPAddress, ...]:
        self.calls.append((host, port, service))
        return self.answers


class WireStub:
    """Records each hop the transport would send; ``reply`` builds the hop's response."""

    def __init__(self, reply: Callable[[int, _Outbound], httpx2.Response]) -> None:
        self.reply = reply
        self.hops: list[_Outbound] = []

    async def __call__(self, out: _Outbound) -> httpx2.Response:
        self.hops.append(out)
        return self.reply(len(self.hops), out)


def _ok(_: int, __: _Outbound) -> httpx2.Response:
    return httpx2.Response(200, content=b"{}")


def _transport(
    policy: EgressPolicy,
    audit: AuditWriter,
    monkeypatch: pytest.MonkeyPatch,
    resolver: ResolverStub,
    wire: WireStub,
) -> EgressTransport:
    monkeypatch.setattr(transport_module, "resolve", resolver)
    transport = EgressTransport(policy=policy, zone=ServiceZone(SERVICE), audit=audit)
    monkeypatch.setattr(transport, "_exchange", wire)
    return transport


def _get(transport: EgressTransport, times: int = 1, **kw: object) -> list[httpx2.Response]:
    async def main() -> list[httpx2.Response]:
        async with egress_client(transport) as client:
            return [await client.get(URL, **kw) for _ in range(times)]  # type: ignore[arg-type]

    return asyncio.run(main())


# --------------------------------------------------------------------------- V14-01


@pytest.mark.parametrize(
    ("answers", "reason"),
    [
        (["10.0.0.5"], "address_in_refused_range"),
        (["127.0.0.1"], "address_in_refused_range"),
        (["169.254.169.254"], "address_in_refused_range"),
        (["fd00::1"], "address_in_refused_range"),
        (["::ffff:10.0.0.1"], "embedded_ipv4_refused"),
        (["::ffff:127.0.0.1"], "embedded_ipv4_refused"),
        (["64:ff9b::a9fe:a9fe"], "embedded_ipv4_refused"),
        # Mixed answer sets: one refused answer refuses the name, in either order.
        (["8.8.8.8", "10.0.0.5"], "address_in_refused_range"),
        (["10.0.0.5", "8.8.8.8"], "address_in_refused_range"),
        (["2606:4700:4700::1111", "::ffff:192.168.1.1"], "embedded_ipv4_refused"),
        (["1.1.1.1", "8.8.4.4", "fe80::1"], "address_in_refused_range"),
    ],
)
def test_a_refused_dns_answer_refuses_the_name_before_any_hop(
    policy: EgressPolicy,
    audit: AuditWriter,
    database: Database,
    run: str,
    monkeypatch: pytest.MonkeyPatch,
    answers: list[str],
    reason: str,
) -> None:
    resolver, wire = ResolverStub(answers), WireStub(_ok)
    transport = _transport(policy, audit, monkeypatch, resolver, wire)
    with pytest.raises(EgressRefused) as caught:
        _get(transport, headers={"x-api-key": "k1"})
    assert caught.value.reason_code == reason
    assert caught.value.zone == "service"
    assert resolver.calls == [(HOST, 443, SERVICE)]
    assert wire.hops == []  # nothing was sent
    assert denials(database) == [
        {"zone": "service", "host_or_endpoint_id": HOST, "reason_code": reason}
    ]


def test_a_refused_name_is_not_pinned_and_is_checked_again(
    policy: EgressPolicy,
    audit: AuditWriter,
    database: Database,
    run: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    resolver, wire = ResolverStub(["8.8.8.8", "10.0.0.5"]), WireStub(_ok)
    transport = _transport(policy, audit, monkeypatch, resolver, wire)
    for _ in range(2):
        with pytest.raises(EgressRefused):
            _get(transport)
    assert len(resolver.calls) == 2
    assert wire.hops == []
    assert len(denials(database)) == 2


def test_an_all_public_answer_set_pins_the_first_answer_for_the_transport_lifetime(
    policy: EgressPolicy,
    audit: AuditWriter,
    database: Database,
    run: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    resolver = ResolverStub(["8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"])
    wire = WireStub(_ok)
    transport = _transport(policy, audit, monkeypatch, resolver, wire)
    responses = _get(transport, times=3)
    assert [r.status_code for r in responses] == [200, 200, 200]
    assert len(resolver.calls) == 1  # resolved once, then pinned
    assert [hop.address for hop in wire.hops] == [ipaddress.ip_address("8.8.8.8")] * 3
    assert all(hop.sni == HOST and hop.url.host == HOST for hop in wire.hops)
    assert denials(database) == []


# --------------------------------------------------------------------------- V14-02


def _redirect_to(location: str, status: int = 302) -> Callable[[int, _Outbound], httpx2.Response]:
    def reply(_: int, __: _Outbound) -> httpx2.Response:
        return httpx2.Response(status, headers={"location": location})

    return reply


def test_a_redirect_loop_stops_at_the_hop_cap(
    policy: EgressPolicy,
    audit: AuditWriter,
    database: Database,
    run: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    resolver, wire = ResolverStub(["8.8.8.8"]), WireStub(_redirect_to("/materials/summary/"))
    transport = _transport(policy, audit, monkeypatch, resolver, wire)
    with pytest.raises(EgressRefused) as caught:
        _get(transport, headers={"x-api-key": "k1"})
    assert caught.value.reason_code == "redirect_limit"
    assert len(wire.hops) == MAX_REDIRECTS + 1  # the first request plus MAX_REDIRECTS hops
    # Credential headers are stripped on every redirect hop.
    assert wire.hops[0].headers.get("x-api-key") == "k1"
    assert all("x-api-key" not in hop.headers for hop in wire.hops[1:])
    assert denials(database) == [
        {"zone": "service", "host_or_endpoint_id": HOST, "reason_code": "redirect_limit"}
    ]


def test_redirects_up_to_the_cap_are_followed(
    policy: EgressPolicy,
    audit: AuditWriter,
    database: Database,
    run: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def reply(n: int, out: _Outbound) -> httpx2.Response:
        if n <= MAX_REDIRECTS:
            return httpx2.Response(307, headers={"location": f"/materials/summary/?hop={n}"})
        return httpx2.Response(200, content=b"{}")

    resolver, wire = ResolverStub(["8.8.8.8"]), WireStub(reply)
    transport = _transport(policy, audit, monkeypatch, resolver, wire)
    (response,) = _get(transport)
    assert response.status_code == 200
    assert len(wire.hops) == MAX_REDIRECTS + 1
    assert len(resolver.calls) == 1
    assert denials(database) == []


def test_an_off_host_redirect_is_refused_before_the_next_hop(
    policy: EgressPolicy,
    audit: AuditWriter,
    database: Database,
    run: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    resolver = ResolverStub(["8.8.8.8"])
    wire = WireStub(_redirect_to("https://other.example.org/materials/summary/"))
    transport = _transport(policy, audit, monkeypatch, resolver, wire)
    with pytest.raises(EgressRefused) as caught:
        _get(transport)
    assert caught.value.reason_code == "redirect_off_host"
    assert len(wire.hops) == 1
    assert denials(database)[0]["reason_code"] == "redirect_off_host"
