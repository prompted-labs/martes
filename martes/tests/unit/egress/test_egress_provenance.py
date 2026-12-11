"""``web``/``acquire`` provenance admission and the robots hook seam (plan S-91).

The two open zones' ``url_source`` is an admission rule: a ``web`` URL must come from this
run's provider-result set and an ``acquire`` URL from a resolver answer for the requested DOI,
both only as in-run state, and every redirect hop inherits the chain's provenance. This file
also pins the ``RobotsFetch`` seam contract that the S-92 robots decision implements against:
the decision is awaited before every target hop, a refusal it raises is recorded once here,
and the derived ``robots.txt`` fetch it may issue is zone-governed, unrecorded, and never
itself robots-gated.
"""

from __future__ import annotations

import asyncio
import dataclasses
import ipaddress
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
    ACQUIRE_DOI_EXTENSION,
    AcquireZone,
    DependencyUnavailable,
    EgressPolicy,
    EgressPolicyInvalid,
    EgressRefused,
    EgressTransport,
    RobotsFetch,
    WebZone,
    egress_client,
)
from martes.egress.transport import RobotsHook
from martes.state import Database

DOI: str = "10.12345/martes.test"
OTHER_DOI: str = "10.67890/other.test"
ROBOTS_BODY: bytes = b"User-agent: *\nAllow: /\n"

_ADDRESSES: dict[str, str] = {HOST: ADDRESS, ALT_HOST: ALT_ADDRESS}


async def _allow(_fetch: Any, _url: httpx2.URL) -> None:
    """A permissive robots decision: the seam's behaviour tests live further down."""


def _recording(seen: list[str]) -> RobotsHook:
    """A decision that records every URL it was consulted about, and allows."""

    async def hook(_fetch: RobotsFetch, url: httpx2.URL) -> None:
        seen.append(str(url))

    return hook


def _raising(reason: str, zone: str) -> RobotsHook:
    """A decision that refuses every hop with the ruling-shaped refusal."""

    async def hook(_fetch: RobotsFetch, _url: httpx2.URL) -> None:
        raise EgressRefused(reason, zone=zone)

    return hook


def _probing_robots(probe: str, seen: list[str]) -> RobotsHook:
    """A decision that first issues the derived ``robots.txt`` fetch, then allows.

    Any failure the probe raises -- a zone refusal or a network failure, both unrecorded by
    contract -- the decision maps to the ruling's ``robots_unreachable`` and raises; this is
    exactly S-92's branch-table shape, exercised here to pin the seam.
    """

    async def hook(fetch: RobotsFetch, _url: httpx2.URL) -> None:
        try:
            response = await fetch.fetch(probe)
        except (EgressRefused, DependencyUnavailable):
            raise EgressRefused("robots_unreachable", zone=fetch.zone) from None
        seen.append(f"{response.status_code}:{len(response.content)}")

    return hook


def _resolver(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    calls: list[str] = []

    async def resolve(host: str, port: int, *, service: str) -> tuple[Any, ...]:
        calls.append(host)
        address = _ADDRESSES.get(host)
        if address is None:
            raise DependencyUnavailable(service, "dns_lookup_failed")
        return (ipaddress.ip_address(address),)

    monkeypatch.setattr("martes.egress.transport.resolve", resolve)
    return calls


def _short(policy: EgressPolicy) -> EgressPolicy:
    return dataclasses.replace(
        policy,
        web=dataclasses.replace(policy.web, timeout_seconds=0.6),
        acquire=dataclasses.replace(policy.acquire, timeout_seconds=0.6),
    )


def _acquire(
    audit: AuditWriter,
    policy: EgressPolicy,
    resolver_urls: dict[str, set[str]],
    robots: RobotsHook,
) -> EgressTransport:
    return EgressTransport(
        policy=_short(policy),
        zone=AcquireZone({doi: frozenset(urls) for doi, urls in resolver_urls.items()}, robots),
        audit=audit,
    )


async def _get(transport: EgressTransport, url: str, doi: str | None = None) -> httpx2.Response:
    request = httpx2.Request("GET", url)
    if doi is not None:
        request.extensions[ACQUIRE_DOI_EXTENSION] = doi
    async with egress_client(transport) as client:
        return await client.send(request)


async def _expect_refused(
    transport: EgressTransport, url: str, doi: str | None = None
) -> EgressRefused:
    try:
        await _get(transport, url, doi)
    except EgressRefused as error:
        return error
    raise AssertionError("expected a refusal")


@pytest.fixture(scope="module")
def certificate(tmp_path_factory: pytest.TempPathFactory) -> tuple[Any, ...]:
    return make_certificate(tmp_path_factory.mktemp("egress_tls_provenance"), [HOST, ALT_HOST])


# ------------------------------------------------------------------ provenance state


def test_the_provenance_state_fails_closed_at_transport_construction(
    audit: AuditWriter,
    policy: EgressPolicy,
) -> None:
    with pytest.raises(EgressPolicyInvalid) as caught:
        EgressTransport(
            policy=_short(policy), zone=WebZone(frozenset({"not a url"}), _allow), audit=audit
        )
    assert caught.value.reason_code == "web_provenance_invalid"
    # A non-https entry parses and is simply never admitted (the zone rule refuses the
    # request), but an entry with no host is a constructor failure.
    with pytest.raises(EgressPolicyInvalid) as caught:
        _acquire(audit, policy, {DOI: {"https:///no-host"}}, _allow)
    assert caught.value.reason_code == "acquire_provenance_invalid"
    with pytest.raises(EgressPolicyInvalid) as caught:
        _acquire(audit, policy, {DOI: {"no url"}}, _allow)
    assert caught.value.reason_code == "acquire_provenance_invalid"
    with pytest.raises(EgressPolicyInvalid) as caught:
        _acquire(audit, policy, {"  ": {f"https://{HOST}/p"}}, _allow)
    assert caught.value.reason_code == "acquire_provenance_invalid"


def test_an_acquire_url_for_its_own_doi_is_admitted_and_the_others_refused(
    audit: AuditWriter,
    policy: EgressPolicy,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Any, ...],
) -> None:
    async def main() -> tuple[int, str, str, str, int]:
        _resolver(monkeypatch)
        async with StubServer([Answer(200, b"ok")], certificate=certificate) as server:
            route_wire(
                monkeypatch,
                {(ADDRESS, 443): server.port, (ALT_ADDRESS, 443): server.port},
                trust=certificate[2],
            )
            base = f"https://{HOST}/p"
            transport = _acquire(
                audit, policy, {DOI: {base}, OTHER_DOI: {f"https://{ALT_HOST}/q"}}, _allow
            )
            admitted = (await _get(transport, base, DOI)).status_code
            other_doi = (await _expect_refused(transport, base, OTHER_DOI)).reason_code
            unnamed_doi = (
                await _expect_refused(transport, base, "10.99999/never.test")
            ).reason_code
            no_doi = (await _expect_refused(transport, base)).reason_code
            served = server.connections
            await transport.aclose()
            del server
            return admitted, other_doi, unnamed_doi, no_doi, served

    assert asyncio.run(main()) == (
        200,
        "url_not_resolver_returned",
        "acquire_provenance_missing",
        "acquire_provenance_missing",
        1,  # only the admitted request ever connected
    )


def test_the_doi_provenance_is_carried_through_the_redirect_chain(
    database: Database,
    run: str,
    audit: AuditWriter,
    policy: EgressPolicy,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Any, ...],
) -> None:
    async def main() -> tuple[httpx2.Response, bool, list[dict[str, object]]]:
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
            transport = _acquire(audit, policy, {DOI: {f"https://{HOST}/p"}}, _allow)
            response = await _get(transport, f"https://{HOST}/p", DOI)
            rows = denials(database)
            head = server.requests[1]
            await transport.aclose()
            del server
            return response, b"Host: alt.optimade.test" in head, rows

    response, cross_host_ran, rows = asyncio.run(main())
    assert response.status_code == 200 and response.extensions["martes_redirect_hops"] == 1
    assert cross_host_ran is True  # the cross-host hop ran
    assert rows == []  # nothing was refused: the chain carried its DOI provenance throughout


# ------------------------------------------------------------------ the robots hook seam


def test_the_robots_decision_is_awaited_before_every_target_hop(
    audit: AuditWriter,
    policy: EgressPolicy,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Any, ...],
) -> None:
    async def main() -> tuple[list[str], int]:
        seen: list[str] = []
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
            transport = _acquire(audit, policy, {DOI: {f"https://{HOST}/p"}}, _recording(seen))
            await _get(transport, f"https://{HOST}/p", DOI)
            hops = server.connections
            await transport.aclose()
            del server
            return seen, hops

    seen, hops = asyncio.run(main())
    assert seen == [f"https://{HOST}/p", f"https://{ALT_HOST}/q"]  # one decision per hop
    assert hops == 2  # both hops ran: the permissive decision never blocked one


def test_a_robots_refusal_refuses_the_hop_and_is_recorded_once(
    database: Database,
    run: str,
    audit: AuditWriter,
    policy: EgressPolicy,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Any, ...],
) -> None:
    async def main() -> tuple[EgressRefused, list[dict[str, object]], int]:
        _resolver(monkeypatch)
        async with StubServer([Answer(200, b"ok")], certificate=certificate) as server:
            route_wire(monkeypatch, {(ADDRESS, 443): server.port}, trust=certificate[2])
            transport = _acquire(
                audit,
                policy,
                {DOI: {f"https://{HOST}/p"}},
                _raising("robots_disallowed", "acquire"),
            )
            refused = await _expect_refused(transport, f"https://{HOST}/p", DOI)
            rows, served = denials(database), server.connections
            await transport.aclose()
            del server
            return refused, rows, served

    refused, rows, served = asyncio.run(main())
    assert refused.reason_code == "robots_disallowed"
    assert rows == [
        {"zone": "acquire", "host_or_endpoint_id": HOST, "reason_code": "robots_disallowed"}
    ]
    assert served == 0  # refused before any connect, recorded once


def test_a_robots_refusal_with_a_foreign_zone_label_is_recorded_for_this_zone(
    database: Database,
    run: str,
    audit: AuditWriter,
    policy: EgressPolicy,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Any, ...],
) -> None:
    async def main() -> list[dict[str, object]]:
        _resolver(monkeypatch)
        async with StubServer([Answer(200, b"ok")], certificate=certificate) as server:
            route_wire(monkeypatch, {(ADDRESS, 443): server.port}, trust=certificate[2])
            transport = _acquire(
                audit,
                policy,
                {DOI: {f"https://{HOST}/p"}},
                _raising("robots_disallowed", "web"),
            )
            await _expect_refused(transport, f"https://{HOST}/p", DOI)
            rows = denials(database)
            await transport.aclose()
            del server
            return rows

    assert asyncio.run(main()) == [
        {"zone": "acquire", "host_or_endpoint_id": HOST, "reason_code": "robots_disallowed"}
    ]


def test_the_robots_fetch_context_serves_robots_txt_through_the_zone(
    audit: AuditWriter,
    policy: EgressPolicy,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Any, ...],
) -> None:
    seen: list[str] = []

    async def main() -> tuple[list[str], list[bytes], list[str]]:
        resolver = _resolver(monkeypatch)
        async with StubServer(
            [Answer(200, ROBOTS_BODY), Answer(200, b"page")], certificate=certificate
        ) as server:
            route_wire(monkeypatch, {(ADDRESS, 443): server.port}, trust=certificate[2])
            transport = _acquire(
                audit,
                policy,
                {DOI: {f"https://{HOST}/p"}},
                _probing_robots(f"https://{HOST}/robots.txt", seen),
            )
            await _get(transport, f"https://{HOST}/p", DOI)
            heads, lookups = list(server.requests), resolver
            await transport.aclose()
            del server
            return seen, heads, lookups

    fetched, heads, lookups = asyncio.run(main())
    assert fetched == [f"200:{len(ROBOTS_BODY)}"]  # the derived fetch returned the body
    assert b"GET /robots.txt" in heads[0]
    assert b"user-agent: martes/" in heads[0].lower()
    assert b"GET /p" in heads[1]  # the target request followed the derived one
    assert lookups == [HOST]  # one pin serves both the robots fetch and the target fetch


def test_derived_robots_fetch_failures_raise_unrecorded_and_map_once(
    database: Database,
    run: str,
    audit: AuditWriter,
    policy: EgressPolicy,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Any, ...],
) -> None:
    async def main() -> tuple[list[dict[str, object]], int]:
        _resolver(monkeypatch)
        async with StubServer([Answer(200, b"ok")], certificate=certificate) as server:
            route_wire(monkeypatch, {(ADDRESS, 443): server.port}, trust=certificate[2])
            blocked = dataclasses.replace(_short(policy), blocked_hosts=("blocked.test",))
            transport = EgressTransport(
                policy=blocked,
                zone=AcquireZone(
                    {DOI: frozenset({f"https://{HOST}/p"})},
                    _probing_robots("https://blocked.test/robots.txt", []),
                ),
                audit=audit,
            )
            await _expect_refused(transport, f"https://{HOST}/p", DOI)
            rows, served = denials(database), server.connections
            await transport.aclose()
            del server
            return rows, served

    # The derived fetch's own blocklist refusal is unrecorded by contract; only the decision's
    # mapped ``robots_unreachable`` lands -- exactly one row, and no connect to the target.
    rows, served = asyncio.run(main())
    assert rows == [
        {"zone": "acquire", "host_or_endpoint_id": HOST, "reason_code": "robots_unreachable"}
    ]
    assert served == 0


def test_a_derived_robots_fetch_off_the_robots_path_is_refused(
    database: Database,
    run: str,
    audit: AuditWriter,
    policy: EgressPolicy,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Any, ...],
) -> None:
    async def main() -> tuple[EgressRefused, list[dict[str, object]]]:
        _resolver(monkeypatch)
        async with StubServer([Answer(200, b"ok")], certificate=certificate) as server:
            route_wire(monkeypatch, {(ADDRESS, 443): server.port}, trust=certificate[2])
            transport = _acquire(
                audit,
                policy,
                {DOI: {f"https://{HOST}/p"}},
                _probing_robots(f"https://{HOST}/other.txt", []),
            )
            refused = await _expect_refused(transport, f"https://{HOST}/p", DOI)
            rows = denials(database)
            await transport.aclose()
            del server
            return refused, rows

    # The only derived fetch the seam admits is ``/robots.txt`` (never itself robots-gated);
    # anything else is unreachable, so the decision cannot point it at a page. The probe's
    # own refusal is unrecorded; the mapped one is the single row.
    refused, rows = asyncio.run(main())
    assert refused.reason_code == "robots_unreachable"
    assert rows == [
        {"zone": "acquire", "host_or_endpoint_id": HOST, "reason_code": "robots_unreachable"}
    ]
