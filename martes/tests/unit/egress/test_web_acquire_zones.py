"""The ``web``/``acquire`` zone transports on the wire (plan S-91; robots ruling § 2).

Loopback only, through the ``egress_tls`` seam (one ``route_wire`` per test): the zones' hosts
are runtime names, so the test pins its own resolver answers for two ``.test`` names and maps
their global literal addresses to a scripted server. Provenance and the robots hook seam have
their own file (``test_egress_provenance.py``); this one carries the zone rules a hop must
pass and the line/row shapes.
"""

from __future__ import annotations

import asyncio
import dataclasses
import ipaddress
import json
import logging
from typing import Any

import httpx2
import pytest
from egress_support import denials
from egress_tls import (
    ADDRESS,
    ALT_ADDRESS,
    ALT_HOST,
    HOST,
    Answer,
    StubServer,
    make_certificate,
    route_wire,
)

from martes.audit import AuditWriter
from martes.egress import (
    REDIRECT_HOPS_EXTENSION,
    DependencyUnavailable,
    EgressPolicy,
    EgressRefused,
    EgressTransport,
    WebZone,
    egress_client,
)
from martes.egress.useragent import MARTES_USER_AGENT
from martes.obs.handlers import MartesFormatter
from martes.obs.schema import validate_log_record
from martes.state import Database


async def _allow(_fetch: Any, _url: httpx2.URL) -> None:
    """A permissive robots decision; the seam's own tests live in the provenance file."""


_ADDRESSES: dict[str, str] = {HOST: ADDRESS, ALT_HOST: ALT_ADDRESS}


def _resolver(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Pin the two ``.test`` hosts to their global literals; record every lookup."""
    calls: list[str] = []

    async def resolve(host: str, port: int, *, service: str) -> tuple[Any, ...]:
        calls.append(host)
        address = _ADDRESSES.get(host)
        if address is None:
            raise DependencyUnavailable(service, "dns_lookup_failed")
        return (ipaddress.ip_address(address),)

    monkeypatch.setattr("martes.egress.transport.resolve", resolve)
    return calls


def _short(policy: EgressPolicy, *, blocked: tuple[str, ...] = ()) -> EgressPolicy:
    web = dataclasses.replace(policy.web, timeout_seconds=0.6)
    return dataclasses.replace(
        policy,
        web=web,
        acquire=dataclasses.replace(policy.acquire, timeout_seconds=0.6),
        blocked_hosts=blocked,
    )


def _web(
    audit: AuditWriter,
    policy: EgressPolicy,
    results: set[str],
    blocked: tuple[str, ...] = (),
) -> EgressTransport:
    return EgressTransport(
        policy=_short(policy, blocked=blocked),
        zone=WebZone(frozenset(results), _allow),
        audit=audit,
    )


async def _expect_refused(
    transport: EgressTransport, url: str, *, method: str = "GET"
) -> EgressRefused:
    try:
        async with egress_client(transport) as client:
            await client.request(method, url)
    except EgressRefused as error:
        return error
    raise AssertionError("expected a refusal")


def _lines(caplog: pytest.LogCaptureFixture) -> list[dict[str, object]]:
    out: list[dict[str, object]] = []
    for record in caplog.records:
        if not record.name.startswith("martes.egress"):
            continue
        line = MartesFormatter().format(record)
        parsed = json.loads(line)
        assert validate_log_record(parsed) == [], parsed
        out.append(parsed)
    return out


def _head_value(head: bytes, name: bytes) -> str:
    for entry in head.split(b"\r\n"):
        found, _, value = entry.partition(b":")
        if found.strip().lower() == name:
            return value.strip().decode("latin-1")
    raise AssertionError(f"no {name!r} header in the request head")


@pytest.fixture(scope="module")
def certificate(tmp_path_factory: pytest.TempPathFactory) -> tuple[Any, ...]:
    return make_certificate(tmp_path_factory.mktemp("egress_tls_open"), [HOST, ALT_HOST])


# ------------------------------------------------------------------ admission


def test_a_web_url_without_provider_results_is_refused_before_any_connect(
    database: Database,
    run: str,
    audit: AuditWriter,
    policy: EgressPolicy,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Any, ...],
) -> None:
    async def main() -> tuple[EgressRefused, list[dict[str, object]], int, int]:
        _resolver(monkeypatch)
        async with StubServer([Answer(200, b"ok")], certificate=certificate) as server:
            route_wire(
                monkeypatch,
                {(ADDRESS, 443): server.port, (ALT_ADDRESS, 443): server.port},
                trust=certificate[2],
            )
            transport = _web(audit, policy, set())
            refused = await _expect_refused(transport, f"https://{HOST}/p")
            rows, served = denials(database), server.connections
            await transport.aclose()
            return refused, rows, served, len(server.requests)

    refused, rows, served, heads = asyncio.run(main())
    assert refused.reason_code == "url_not_provider_returned" and refused.zone == "web"
    assert served == 0 and heads == 0  # denied before any connect
    assert rows[-1] == {
        "zone": "web",
        "host_or_endpoint_id": HOST,
        "reason_code": "url_not_provider_returned",
    }


def test_a_web_url_from_this_run_results_is_fetched_with_the_package_ua(
    audit: AuditWriter,
    policy: EgressPolicy,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Any, ...],
) -> None:
    async def main() -> tuple[int, bytes]:
        _resolver(monkeypatch)
        async with StubServer([Answer(200, b"ok")], certificate=certificate) as server:
            route_wire(monkeypatch, {(ADDRESS, 443): server.port}, trust=certificate[2])
            transport = _web(audit, policy, {f"https://{HOST}/p"})
            async with egress_client(transport) as client:
                response = await client.get(f"https://{HOST}/p")
            await transport.aclose()
            return response.status_code, server.requests[0]

    status, head = asyncio.run(main())
    assert status == 200
    assert _head_value(head, b"user-agent") == MARTES_USER_AGENT
    lowered = head.lower()
    assert b"cookie" not in lowered and b"authorization" not in lowered
    assert b"referer" not in lowered and b"@" not in head  # no contact address on the wire


@pytest.mark.parametrize(
    "headers",
    [
        {"Authorization": "Bearer k1"},
        {"Cookie": "k=k1"},
        {"Referer": "https://elsewhere.example/x"},
        {"X-Forwarded-For": "203.0.113.9"},
    ],
)
def test_a_credential_referer_or_forwarded_header_is_refused_never_sent(
    audit: AuditWriter,
    policy: EgressPolicy,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Any, ...],
    headers: dict[str, str],
) -> None:
    async def main() -> tuple[EgressRefused, int]:
        _resolver(monkeypatch)
        async with StubServer([Answer(200, b"ok")], certificate=certificate) as server:
            route_wire(monkeypatch, {(ADDRESS, 443): server.port}, trust=certificate[2])
            transport = _web(audit, policy, {f"https://{HOST}/p"})
            async with egress_client(transport) as client:
                with pytest.raises(EgressRefused) as caught:
                    await client.get(f"https://{HOST}/p", headers=headers)
            await transport.aclose()
            return caught.value, server.connections

    refused, served = asyncio.run(main())
    assert refused.reason_code == "header_not_allowed" and refused.zone == "web"
    assert served == 0  # refused, never stripped and sent


def test_the_caller_user_agent_never_reaches_the_open_wire(
    audit: AuditWriter,
    policy: EgressPolicy,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Any, ...],
) -> None:
    async def main() -> bytes:
        _resolver(monkeypatch)
        async with StubServer([Answer(200, b"ok")], certificate=certificate) as server:
            route_wire(monkeypatch, {(ADDRESS, 443): server.port}, trust=certificate[2])
            transport = _web(audit, policy, {f"https://{HOST}/p"})
            async with egress_client(transport) as client:
                await client.get(
                    f"https://{HOST}/p", headers={"User-Agent": "spider/1.0 (+x) evil"}
                )
            await transport.aclose()
            return server.requests[0]

    head = asyncio.run(main())
    assert _head_value(head, b"user-agent") == MARTES_USER_AGENT
    assert b"spider" not in head


@pytest.mark.parametrize(
    ("method", "url", "reason"),
    [
        ("POST", f"https://{HOST}/p", "method_not_allowed"),
        ("GET", f"http://{HOST}/p", "scheme_not_allowed"),
        # URL-embedded credentials surface on the wire as an Authorization header, so the
        # credential refusal is the one that fires; the userinfo rule still guards hops.
        ("GET", f"https://u@{HOST}/p", "header_not_allowed"),
        ("GET", f"https://{HOST}/robots.txt", "robots_path_not_fetched"),
    ],
)
def test_a_non_page_request_shape_is_refused_before_any_connect(
    audit: AuditWriter,
    policy: EgressPolicy,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Any, ...],
    method: str,
    url: str,
    reason: str,
) -> None:
    async def main() -> tuple[str, str, int]:
        _resolver(monkeypatch)
        async with StubServer([Answer(200, b"ok")], certificate=certificate) as server:
            route_wire(monkeypatch, {(ADDRESS, 443): server.port}, trust=certificate[2])
            # ``/robots.txt`` is refused even when the provider returned it (never fetched).
            transport = _web(audit, policy, {f"https://{HOST}/p", url})
            refused = await _expect_refused(transport, url, method=method)
            served = server.connections
            await transport.aclose()
            return refused.reason_code, refused.zone, served

    assert asyncio.run(main()) == (reason, "web", 0)


# ------------------------------------------------------------------ the redirect chain


def test_a_cross_host_redirect_is_rechecked_and_carries_its_provenance(
    audit: AuditWriter,
    policy: EgressPolicy,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Any, ...],
) -> None:
    target = f"https://{ALT_HOST}/q"

    async def main() -> tuple[httpx2.Response, list[bytes], list[str]]:
        resolver = _resolver(monkeypatch)
        async with StubServer(
            [Answer(302, headers=(("Location", target),)), Answer(200, b"moved")],
            certificate=certificate,
        ) as server:
            route_wire(
                monkeypatch,
                {(ADDRESS, 443): server.port, (ALT_ADDRESS, 443): server.port},
                trust=certificate[2],
            )
            transport = _web(audit, policy, {f"https://{HOST}/p"})
            async with egress_client(transport) as client:
                response = await client.get(f"https://{HOST}/p")
            heads, lookups = list(server.requests), resolver
            await transport.aclose()
            return response, heads, lookups

    response, heads, lookups = asyncio.run(main())
    assert response.status_code == 200  # the cross-host hop was followed
    assert response.extensions[REDIRECT_HOPS_EXTENSION] == 1
    # Every hop was re-resolved (``resolver`` saw both names), and the hop was admitted on the
    # chain's carried provenance: alt.optimade.test is not in the provider-result set.
    assert lookups == [HOST, ALT_HOST]
    assert b"Host: alt.optimade.test" in heads[1]
    assert b"GET /q" in heads[1]


def test_a_blocklisted_host_is_refused_and_a_blocklisted_hop_is_refused(
    audit: AuditWriter,
    policy: EgressPolicy,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Any, ...],
) -> None:
    blocked: tuple[str, ...] = (ALT_HOST,)

    async def main() -> tuple[EgressRefused, EgressRefused, int]:
        _resolver(monkeypatch)
        async with StubServer(
            [Answer(302, headers=(("Location", f"https://{ALT_HOST}/q"),)), Answer(200, b"")],
            certificate=certificate,
        ) as server:
            route_wire(
                monkeypatch,
                {(ADDRESS, 443): server.port, (ALT_ADDRESS, 443): server.port},
                trust=certificate[2],
            )
            direct = _web(audit, policy, {f"https://{ALT_HOST}/p"}, blocked)
            chain = _web(audit, policy, {f"https://{HOST}/p"}, blocked)
            first = await _expect_refused(direct, f"https://{ALT_HOST}/p")
            chained = await _expect_refused(chain, f"https://{HOST}/p")
            served = server.connections
            await direct.aclose()
            await chain.aclose()
            return first, chained, served

    directly, chained, served = asyncio.run(main())
    assert directly.reason_code == "host_on_blocklist"
    assert chained.reason_code == "host_on_blocklist"
    assert served == 1  # the first hop ran; the blocked one was refused


def test_the_chain_is_bounded_at_five_hops(
    audit: AuditWriter,
    policy: EgressPolicy,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Any, ...],
) -> None:
    _resolver(monkeypatch)

    async def main() -> tuple[EgressRefused, int]:
        async with StubServer(
            [Answer(302, headers=(("Location", f"https://{HOST}/p"),))],
            certificate=certificate,
        ) as server:
            route_wire(monkeypatch, {(ADDRESS, 443): server.port}, trust=certificate[2])
            transport = _web(audit, policy, {f"https://{HOST}/p"})
            refused = await _expect_refused(transport, f"https://{HOST}/p")
            served = len(server.requests)
            await transport.aclose()
            return refused, served

    refused, served = asyncio.run(main())
    assert refused.reason_code == "redirect_limit"
    assert served == 6  # one initial request plus five redirected hops, then refusal


@pytest.mark.parametrize(
    "location",
    [f"http://{ALT_HOST}/down", "https://[::1"],
)
def test_off_scheme_and_unparseable_redirects_are_refused(
    audit: AuditWriter,
    policy: EgressPolicy,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Any, ...],
    location: str,
) -> None:
    async def main() -> tuple[EgressRefused, int]:
        _resolver(monkeypatch)
        async with StubServer(
            [Answer(302, headers=(("Location", location),)), Answer(200, b"")],
            certificate=certificate,
        ) as server:
            route_wire(
                monkeypatch,
                {(ADDRESS, 443): server.port, (ALT_ADDRESS, 443): server.port},
                trust=certificate[2],
            )
            transport = _web(audit, policy, {f"https://{HOST}/p"})
            refused = await _expect_refused(transport, f"https://{HOST}/p")
            served = server.connections
            await transport.aclose()
            return refused, served

    refused, served = asyncio.run(main())
    assert refused.reason_code == "redirect_off_host"
    assert served == 1  # only the first hop ran


def test_a_redirect_onto_robots_txt_is_refused_at_the_hop(
    audit: AuditWriter,
    policy: EgressPolicy,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Any, ...],
) -> None:
    async def main() -> tuple[EgressRefused, int]:
        _resolver(monkeypatch)
        async with StubServer(
            [Answer(302, headers=(("Location", "/robots.txt"),)), Answer(200, b"")],
            certificate=certificate,
        ) as server:
            route_wire(monkeypatch, {(ADDRESS, 443): server.port}, trust=certificate[2])
            transport = _web(audit, policy, {f"https://{HOST}/p"})
            refused = await _expect_refused(transport, f"https://{HOST}/p")
            served = server.connections
            await transport.aclose()
            return refused, served

    refused, served = asyncio.run(main())
    assert served == 1  # the first hop ran; the /robots.txt hop was refused
    assert refused.reason_code == "robots_path_not_fetched"


def test_the_web_size_cap_refuses_and_records(
    database: Database,
    run: str,
    audit: AuditWriter,
    policy: EgressPolicy,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Any, ...],
) -> None:
    async def main() -> tuple[EgressRefused, list[dict[str, object]]]:
        _resolver(monkeypatch)
        async with StubServer([Answer(200, b"1234567890")], certificate=certificate) as server:
            route_wire(monkeypatch, {(ADDRESS, 443): server.port}, trust=certificate[2])
            short = _short(policy)
            capped = dataclasses.replace(
                short, web=dataclasses.replace(short.web, max_response_bytes=4)
            )
            transport = EgressTransport(
                policy=capped,
                zone=WebZone(frozenset({f"https://{HOST}/p"}), _allow),
                audit=audit,
            )
            refused = await _expect_refused(transport, f"https://{HOST}/p")
            rows = denials(database)
            await transport.aclose()
            del server
            return refused, rows

    refused, rows = asyncio.run(main())
    assert refused.reason_code == "response_too_large"
    assert rows[-1] == {
        "zone": "web",
        "host_or_endpoint_id": HOST,
        "reason_code": "response_too_large",
    }


# ------------------------------------------------------------------ lines and rows


def test_the_web_lines_carry_the_host_reason_code_and_never_a_path(
    database: Database,
    audit: AuditWriter,
    policy: EgressPolicy,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Any, ...],
    run: str,
    caplog: pytest.LogCaptureFixture,
) -> None:
    async def main() -> None:
        _resolver(monkeypatch)
        async with StubServer([Answer(200, b"ok")], certificate=certificate) as server:
            route_wire(monkeypatch, {(ADDRESS, 443): server.port}, trust=certificate[2])
            transport = _web(audit, policy, {f"https://{HOST}/p"})
            async with egress_client(transport) as client:
                await client.get(f"https://{HOST}/p")
                with pytest.raises(EgressRefused):
                    await client.get(f"https://{ALT_HOST}/p")  # not in the provider set
            await transport.aclose()
            del server

    with caplog.at_level(logging.DEBUG, logger="martes.egress"):
        asyncio.run(main())

    lines = _lines(caplog)
    assert all(line["run_id"] == run for line in lines)
    ok = [line for line in lines if line["event"] == "egress_get_200"]
    assert ok and ok[0]["endpoint_id"] == HOST  # the host, never a zone label or a bare id
    denied = [line for line in lines if line["event"] == "egress_denied"]
    assert denied[0]["endpoint_id"] == ALT_HOST
    assert denied[0]["reason_code"] == "url_not_provider_returned"
    assert all("path" not in line for line in lines)  # no ``web`` line ever carries a path
    rows = denials(database)
    assert rows[-1] == {
        "zone": "web",
        "host_or_endpoint_id": ALT_HOST,
        "reason_code": "url_not_provider_returned",
    }


def test_an_open_zone_transport_carries_its_zone_limits(
    audit: AuditWriter,
    policy: EgressPolicy,
) -> None:
    transport = _web(audit, policy, {f"https://{HOST}/p"})
    try:
        assert transport.limits.max_response_bytes == policy.web.max_response_bytes
        assert transport.limits.rate_limit_per_host_per_minute == (
            policy.web.rate_limit_per_host_per_minute
        )
        assert transport.zone_name == "web" and transport.service == "web"
    finally:
        asyncio.run(transport.aclose())
