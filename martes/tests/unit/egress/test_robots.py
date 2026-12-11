"""The robots decision on the wire (plan S-92; robots ruling § 1, § 6 limb set).

Every branch in the ruling's table has a test here: 200 with rules (disallowed and allowed,
the most-specific rule regardless of file order, a tie admits), 200 with no parseable rules
(``info`` only, no audit row), malformed lines skipped, a body beyond 500 KiB truncated and
parsed, a body refused by the zone cap, 401/403, 429, other 4xx, 5xx, a transport failure,
redirects (a followed chain, one past five, one off the robots path or off ``https``), the
crawl-delay values inside and outside the cap (including unparseable and ambiguous), and the
machine-budget limbs: the robots fetch admitted per flight, the target admission paced
completion → start across both arXiv hosts on one budget, the outer-lease reuse, and the
wait past the caller's cap. The fail-closed direction is the point: every refusal names its
code, is recorded once in the C-22 row shape, and the target request the refusal protects
never connects.
"""

from __future__ import annotations

import asyncio
import dataclasses
import ipaddress
import json
import logging
import socket
from typing import Any, Final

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
    AcquireZone,
    DependencyUnavailable,
    EgressPolicy,
    EgressRefused,
    EgressTransport,
    MachineRateBudget,
    RobotsDecision,
    WebZone,
    egress_client,
)
from martes.egress.robots import ROBOTS_STATUS_CLASSES, _matches_token
from martes.egress.useragent import MARTES_USER_AGENT
from martes.obs.handlers import MartesFormatter
from martes.obs.schema import validate_log_record
from martes.state import Database

DOI: str = "10.12345/martes.test"
ACQUIRE_DOI: Final = "martes_acquire_doi"  # transport-owned request extension (plan S-91)

_ADDRESSES: dict[str, str] = {HOST: ADDRESS, ALT_HOST: ALT_ADDRESS}

_PRIVATE_BODY: bytes = b"User-agent: *\nDisallow: /private/\n"
_ALLOW_ALL: bytes = b"User-agent: *\nAllow: /\n"


def _closed_port() -> int:
    """A loopback port with nothing listening: connects are refused, not hung."""
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = int(sock.getsockname()[1])
    sock.close()
    return port


class _Clock:
    """An injected clock whose sleep advances it (shared by a budget and its decision)."""

    def __init__(self) -> None:
        self.now = 10_000_000.0
        self.sleeps: list[float] = []

    def __call__(self) -> float:
        return self.now

    async def sleep(self, seconds: float) -> None:
        if seconds < 0:
            raise AssertionError("pacing must never sleep a negative wait")
        self.sleeps.append(seconds)
        self.now += seconds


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


def _web_transport(
    audit: AuditWriter, policy: EgressPolicy, decision: RobotsDecision, results: set[str]
) -> EgressTransport:
    return EgressTransport(
        policy=_short(policy), zone=WebZone(frozenset(results), decision), audit=audit
    )


def _capped_transport(
    audit: AuditWriter, policy: EgressPolicy, decision: RobotsDecision, results: set[str], cap: int
) -> EgressTransport:
    web = dataclasses.replace(policy.web, max_response_bytes=cap)
    return EgressTransport(
        policy=dataclasses.replace(_short(policy), web=web),
        zone=WebZone(frozenset(results), decision),
        audit=audit,
    )


def _acquire_transport(
    audit: AuditWriter, policy: EgressPolicy, decision: RobotsDecision, urls: set[str]
) -> EgressTransport:
    return EgressTransport(
        policy=_short(policy),
        zone=AcquireZone({DOI: frozenset(urls)}, decision),
        audit=audit,
    )


async def _get(transport: EgressTransport, url: str, doi: str | None = None) -> httpx2.Response:
    request = httpx2.Request("GET", url)
    if doi is not None:
        request.extensions[ACQUIRE_DOI] = doi
    async with egress_client(transport) as client:
        return await client.send(request)


async def _expect_refused(
    transport: EgressTransport, url: str, doi: str | None = None
) -> EgressRefused:
    try:
        await _get(transport, url, doi)
    except EgressRefused as error:
        return error
    raise AssertionError("expected the hop to be refused")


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


def _head_check(head: bytes) -> None:
    """The robots fetch's own wire head: the package UA and nothing credential-shaped."""
    assert _head_value(head, b"user-agent") == MARTES_USER_AGENT
    lowered = head.lower()
    assert b"cookie" not in lowered and b"authorization" not in lowered
    assert b"referer" not in lowered and b"x-forwarded" not in lowered
    assert b"@" not in head  # no contact address on the wire


@pytest.fixture(scope="module")
def certificate(tmp_path_factory: pytest.TempPathFactory) -> tuple[Any, ...]:
    return make_certificate(tmp_path_factory.mktemp("egress_tls_robots"), [HOST, ALT_HOST])


# ------------------------------------------------------------------ the 200 branches


def test_a_disallowed_path_is_refused_recorded_and_its_sibling_is_fetched(
    database: Database,
    run: str,
    audit: AuditWriter,
    policy: EgressPolicy,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Any, ...],
) -> None:
    """Limb a: zero requests to the disallowed path, one ``robots_disallowed`` row."""
    decision = RobotsDecision(max_wait_seconds=30.0)

    async def main() -> tuple[EgressRefused, httpx2.Response, list[bytes], list[dict[str, object]]]:
        _resolver(monkeypatch)
        async with StubServer(
            [Answer(200, _PRIVATE_BODY), Answer(200, b"page")], certificate=certificate
        ) as server:
            route_wire(monkeypatch, {(ADDRESS, 443): server.port}, trust=certificate[2])
            transport = _web_transport(
                audit, policy, decision, {f"https://{HOST}/private/x", f"https://{HOST}/public/ok"}
            )
            refused = await _expect_refused(transport, f"https://{HOST}/private/x")
            allowed = await _get(transport, f"https://{HOST}/public/ok")
            heads, rows = list(server.requests), denials(database)
            await transport.aclose()
            del server
            return refused, allowed, heads, rows

    refused, allowed, heads, rows = asyncio.run(main())
    assert refused.reason_code == "robots_disallowed" and refused.zone == "web"
    assert allowed.status_code == 200  # the per-path verdict, not a host ban
    assert b"GET /robots.txt" in heads[0] and b"GET /public/ok" in heads[1]
    _head_check(heads[0])
    assert rows == [  # exactly one refusal row; the allowed fetch wrote none
        {"zone": "web", "host_or_endpoint_id": HOST, "reason_code": "robots_disallowed"}
    ]


def test_the_most_specific_rule_wins_regardless_of_file_order(
    audit: AuditWriter,
    policy: EgressPolicy,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Any, ...],
) -> None:
    """Limb b (RFC 9309 § 2.2.2): a longer ``Allow`` beats an earlier shorter ``Disallow``."""
    decision = RobotsDecision(max_wait_seconds=30.0)

    async def main() -> tuple[httpx2.Response, EgressRefused, EgressRefused, int]:
        _resolver(monkeypatch)
        async with StubServer(
            [
                Answer(200, b"User-agent: *\nDisallow: /plop\nAllow: /plop/gruik\n"),
                Answer(200, b"page"),
            ],
            certificate=certificate,
        ) as server:
            route_wire(monkeypatch, {(ADDRESS, 443): server.port}, trust=certificate[2])
            transport = _web_transport(
                audit,
                policy,
                decision,
                {
                    f"https://{HOST}/plop/gruik",
                    f"https://{HOST}/plop",
                    f"https://{HOST}/plop/elsewhere",
                },
            )
            allowed = await _get(transport, f"https://{HOST}/plop/gruik")
            shorter = await _expect_refused(transport, f"https://{HOST}/plop")
            elsewhere = await _expect_refused(transport, f"https://{HOST}/plop/elsewhere")
            made = len(server.requests)
            await transport.aclose()
            del server
            return allowed, shorter, elsewhere, made

    allowed, shorter, elsewhere, made = asyncio.run(main())
    assert allowed.status_code == 200
    assert shorter.reason_code == elsewhere.reason_code == "robots_disallowed"
    assert made == 2  # one robots fetch; only the permitted target ever sent a request
    # The stdlib's can_fetch decides by file order on the runtime's Python 3.12 and would
    # have disallowed the permitted path here: the RFC selection layer is what holds.


def test_a_tie_between_allow_and_disallow_admits(
    audit: AuditWriter,
    policy: EgressPolicy,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Any, ...],
) -> None:
    decision = RobotsDecision(max_wait_seconds=30.0)

    async def main() -> tuple[httpx2.Response, int]:
        _resolver(monkeypatch)
        async with StubServer(
            [Answer(200, b"User-agent: *\nDisallow: /x\nAllow: /x\n"), Answer(200, b"page")],
            certificate=certificate,
        ) as server:
            route_wire(monkeypatch, {(ADDRESS, 443): server.port}, trust=certificate[2])
            transport = _web_transport(audit, policy, decision, {f"https://{HOST}/x"})
            response = await _get(transport, f"https://{HOST}/x")
            made = len(server.requests)
            await transport.aclose()
            del server
            return response, made

    response, made = asyncio.run(main())
    assert response.status_code == 200  # RFC § 2.2.2: a tie admits
    assert made == 2


def test_the_product_group_is_matched_by_token_and_the_star_group_falls_back(
    audit: AuditWriter,
    policy: EgressPolicy,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Any, ...],
) -> None:
    decision = RobotsDecision(max_wait_seconds=30.0)
    body = b"User-agent: martes\nDisallow: /m/\n\nUser-agent: *\nDisallow: /a/\n"

    async def main() -> tuple[EgressRefused, httpx2.Response]:
        _resolver(monkeypatch)
        async with StubServer(
            [Answer(200, body), Answer(200, b"page")], certificate=certificate
        ) as server:
            route_wire(monkeypatch, {(ADDRESS, 443): server.port}, trust=certificate[2])
            transport = _web_transport(
                audit, policy, decision, {f"https://{HOST}/m/one", f"https://{HOST}/a/two"}
            )
            refused = await _expect_refused(transport, f"https://{HOST}/m/one")
            allowed = await _get(transport, f"https://{HOST}/a/two")
            await transport.aclose()
            return refused, allowed

    refused, allowed = asyncio.run(main())
    assert refused.reason_code == "robots_disallowed"
    assert allowed.status_code == 200  # the ``*`` group applies only when no group matches


@pytest.mark.parametrize("body", [b"", b"# only a comment\n", b"Sitemap: /s.xml\n"])
def test_a_document_with_no_rules_is_fetched_and_logged_info_only(
    database: Database,
    run: str,
    audit: AuditWriter,
    policy: EgressPolicy,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Any, ...],
    caplog: pytest.LogCaptureFixture,
    body: bytes,
) -> None:
    decision = RobotsDecision(max_wait_seconds=30.0)

    async def main() -> tuple[httpx2.Response, int]:
        _resolver(monkeypatch)
        async with StubServer(
            [Answer(200, body), Answer(200, b"page")], certificate=certificate
        ) as server:
            route_wire(monkeypatch, {(ADDRESS, 443): server.port}, trust=certificate[2])
            transport = _web_transport(audit, policy, decision, {f"https://{HOST}/p"})
            response = await _get(transport, f"https://{HOST}/p")
            made = len(server.requests)
            await transport.aclose()
            del server
            return response, made

    with caplog.at_level(logging.DEBUG, logger="martes.egress"):
        response, made = asyncio.run(main())
    assert response.status_code == 200  # RFC § 2.3.1.5: no rules apply ⇒ fetch
    assert made == 2  # the robots fetch and the target, nothing else
    assert denials(database) == []  # ``info`` only, no audit row
    notes = [line for line in _lines(caplog) if line["event"] == "robots_no_rules"]
    assert notes and notes[0]["endpoint_id"] == HOST
    assert all("path" not in line for line in _lines(caplog))


def test_malformed_lines_are_skipped_and_the_parseable_rest_applies(
    audit: AuditWriter,
    policy: EgressPolicy,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Any, ...],
) -> None:
    decision = RobotsDecision(max_wait_seconds=30.0)
    body = b"garbage line\nanother one\nUser-agent: *\nDisallow: /private/\n"

    async def main() -> tuple[EgressRefused, httpx2.Response]:
        _resolver(monkeypatch)
        async with StubServer(
            [Answer(200, body), Answer(200, b"page")], certificate=certificate
        ) as server:
            route_wire(monkeypatch, {(ADDRESS, 443): server.port}, trust=certificate[2])
            transport = _web_transport(
                audit, policy, decision, {f"https://{HOST}/private/x", f"https://{HOST}/ok"}
            )
            refused = await _expect_refused(transport, f"https://{HOST}/private/x")
            allowed = await _get(transport, f"https://{HOST}/ok")
            await transport.aclose()
            return refused, allowed

    refused, allowed = asyncio.run(main())
    assert refused.reason_code == "robots_disallowed"
    assert allowed.status_code == 200  # RFC § 2.3.1.5: skip the lines, apply the rest


def test_a_body_beyond_500kib_is_truncated_and_parsed(
    audit: AuditWriter,
    policy: EgressPolicy,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Any, ...],
) -> None:
    decision = RobotsDecision(max_wait_seconds=30.0)
    rule_head = b"User-agent: *\nDisallow: /early/\n"
    rule_tail = b"User-agent: *\nDisallow: /late/\n"
    body = rule_head + b"#" * (512 * 1024 - len(rule_head) + 1) + rule_tail

    async def main() -> tuple[EgressRefused, httpx2.Response, int]:
        _resolver(monkeypatch)
        async with StubServer(
            [Answer(200, body), Answer(200, b"page")], certificate=certificate
        ) as server:
            route_wire(monkeypatch, {(ADDRESS, 443): server.port}, trust=certificate[2])
            transport = _web_transport(
                audit, policy, decision, {f"https://{HOST}/early/x", f"https://{HOST}/late/y"}
            )
            refused = await _expect_refused(transport, f"https://{HOST}/early/x")
            allowed = await _get(transport, f"https://{HOST}/late/y")  # truncated away ⇒ fetch
            made = len(server.requests)
            await transport.aclose()
            del server
            return refused, allowed, made

    refused, allowed, made = asyncio.run(main())
    assert refused.reason_code == "robots_disallowed"
    assert allowed.status_code == 200  # the tail rule was beyond the 500 KiB the parse keeps
    assert made == 2


def test_a_body_refused_by_the_zone_cap_refuses_robots_unreachable(
    database: Database,
    run: str,
    audit: AuditWriter,
    policy: EgressPolicy,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Any, ...],
) -> None:
    decision = RobotsDecision(max_wait_seconds=30.0)

    async def main() -> tuple[EgressRefused, list[dict[str, object]], int]:
        _resolver(monkeypatch)
        async with StubServer(
            [Answer(200, _PRIVATE_BODY), Answer(200, b"page")], certificate=certificate
        ) as server:
            route_wire(monkeypatch, {(ADDRESS, 443): server.port}, trust=certificate[2])
            transport = _capped_transport(audit, policy, decision, {f"https://{HOST}/p"}, cap=4)
            refused = await _expect_refused(transport, f"https://{HOST}/p")
            rows, served = denials(database), server.connections
            await transport.aclose()
            del server
            return refused, rows, served

    refused, rows, served = asyncio.run(main())
    assert refused.reason_code == "robots_unreachable"  # the ruling's cap row, fail closed
    assert served == 1  # only the robots fetch connected; the target never did
    assert rows == [
        {"zone": "web", "host_or_endpoint_id": HOST, "reason_code": "robots_unreachable"}
    ]


# --------- wildcard, anchoring and group-merging conformance (S-92a; amendment 1 limbs j-n)


@pytest.mark.parametrize(
    ("robots_body", "target"),
    [
        (b"User-agent: *\nDisallow: /*.pdf\n", "/doc.pdf"),  # limb j
        (b"User-agent: *\nDisallow: /private/*\n", "/private/secret.pdf"),  # limb k
        (b"User-agent: *\nDisallow: *\n", "/document"),  # limb l: the whole site
        (b"User-agent: *\nDisallow: *.gif$\n", "/a.gif"),  # RFC 9309 § 5.1's own example
    ],
)
def test_a_wildcard_disallow_refuses_its_target_and_records_the_row(
    database: Database,
    run: str,
    audit: AuditWriter,
    policy: EgressPolicy,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Any, ...],
    robots_body: bytes,
    target: str,
) -> None:
    """RFC 9309 § 2.2.3 is a MUST: ``*`` matches any sequence, ``$`` anchors the end.

    The stdlib parser on the runtime's Python 3.12 percent-encodes both wildcard
    characters and matches with a bare ``startswith``, so the rule is inert and each
    of these fetched before the correction (finding S-1, verified on the wire): the
    assertions fail on that shipped behaviour.
    """
    decision = RobotsDecision(max_wait_seconds=30.0)

    async def main() -> tuple[EgressRefused, int, list[dict[str, object]]]:
        _resolver(monkeypatch)
        async with StubServer([Answer(200, robots_body)], certificate=certificate) as server:
            route_wire(monkeypatch, {(ADDRESS, 443): server.port}, trust=certificate[2])
            transport = _web_transport(audit, policy, decision, {f"https://{HOST}{target}"})
            refused = await _expect_refused(transport, f"https://{HOST}{target}")
            made, rows = len(server.requests), denials(database)
            await transport.aclose()
            del server
            return refused, made, rows

    refused, made, rows = asyncio.run(main())
    assert refused.reason_code == "robots_disallowed" and refused.zone == "web"
    assert made == 1  # only /robots.txt was ever requested; the target never was
    assert rows == [
        {"zone": "web", "host_or_endpoint_id": HOST, "reason_code": "robots_disallowed"}
    ]


def test_a_dollar_anchor_refuses_the_exact_path_and_allows_its_extension(
    audit: AuditWriter,
    policy: EgressPolicy,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Any, ...],
) -> None:
    """Amendment 1 limb m (§ 2.2.3 ``$``): ``Disallow: /x$`` governs ``/x`` only."""
    decision = RobotsDecision(max_wait_seconds=30.0)

    async def main() -> tuple[EgressRefused, httpx2.Response, int]:
        _resolver(monkeypatch)
        async with StubServer(
            [Answer(200, b"User-agent: *\nDisallow: /x$\n"), Answer(200, b"page")],
            certificate=certificate,
        ) as server:
            route_wire(monkeypatch, {(ADDRESS, 443): server.port}, trust=certificate[2])
            transport = _web_transport(
                audit, policy, decision, {f"https://{HOST}/x", f"https://{HOST}/x.html"}
            )
            refused = await _expect_refused(transport, f"https://{HOST}/x")
            allowed = await _get(transport, f"https://{HOST}/x.html")
            made = len(server.requests)
            await transport.aclose()
            del server
            return refused, allowed, made

    refused, allowed, made = asyncio.run(main())
    assert refused.reason_code == "robots_disallowed"
    assert allowed.status_code == 200  # the anchored rule does not swallow /x.html
    assert made == 2  # the robots fetch and the allowed fetch; /x itself never requested


# ------------------------------------- the fragment is not part of the request target (F1)


def test_a_fragment_cannot_defeat_a_dollar_anchored_rule(
    database: Database,
    run: str,
    audit: AuditWriter,
    policy: EgressPolicy,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Any, ...],
) -> None:
    """Finding S-99i F1: ``Disallow: /private$`` governs ``/private#x``.

    The wire never carries the fragment (RFC 9112 § 3.2.1), so the rule must be
    evaluated against ``/private``; before the fix the appended ``#x`` defeated the
    anchor and the disallowed path was fetched silently, with no denial row.
    """
    decision = RobotsDecision(max_wait_seconds=30.0)
    target = f"https://{HOST}/private#x"

    async def main() -> tuple[EgressRefused, list[bytes], list[dict[str, object]]]:
        _resolver(monkeypatch)
        async with StubServer(
            [Answer(200, b"User-agent: *\nDisallow: /private$\n")], certificate=certificate
        ) as server:
            route_wire(monkeypatch, {(ADDRESS, 443): server.port}, trust=certificate[2])
            transport = _web_transport(audit, policy, decision, {target})
            refused = await _expect_refused(transport, target)
            heads, rows = list(server.requests), denials(database)
            await transport.aclose()
            del server
            return refused, heads, rows

    refused, heads, rows = asyncio.run(main())
    assert refused.reason_code == "robots_disallowed" and refused.zone == "web"
    assert len(heads) == 1 and b"GET /robots.txt" in heads[0]  # the target never connects
    assert rows == [
        {"zone": "web", "host_or_endpoint_id": HOST, "reason_code": "robots_disallowed"}
    ]


def test_a_fragment_cannot_defeat_an_anchored_wildcard_rule(
    database: Database,
    run: str,
    audit: AuditWriter,
    policy: EgressPolicy,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Any, ...],
) -> None:
    """Finding S-99i F1: ``Disallow: /*.pdf$`` governs ``/doc.pdf#page=2``."""
    decision = RobotsDecision(max_wait_seconds=30.0)
    target = f"https://{HOST}/doc.pdf#page=2"

    async def main() -> tuple[EgressRefused, list[bytes], list[dict[str, object]]]:
        _resolver(monkeypatch)
        async with StubServer(
            [Answer(200, b"User-agent: *\nDisallow: /*.pdf$\n")], certificate=certificate
        ) as server:
            route_wire(monkeypatch, {(ADDRESS, 443): server.port}, trust=certificate[2])
            transport = _web_transport(audit, policy, decision, {target})
            refused = await _expect_refused(transport, target)
            heads, rows = list(server.requests), denials(database)
            await transport.aclose()
            del server
            return refused, heads, rows

    refused, heads, rows = asyncio.run(main())
    assert refused.reason_code == "robots_disallowed" and refused.zone == "web"
    assert len(heads) == 1 and b"GET /robots.txt" in heads[0]  # the target never connects
    assert rows == [
        {"zone": "web", "host_or_endpoint_id": HOST, "reason_code": "robots_disallowed"}
    ]


def test_a_query_rule_matches_with_or_without_a_fragment(
    database: Database,
    run: str,
    audit: AuditWriter,
    policy: EgressPolicy,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Any, ...],
) -> None:
    """The query stays in the match target: only it distinguishes the refused URLs.

    ``/list?sort=desc`` and ``/list?sort=desc#top`` are both disallowed by the same
    anchored query rule; ``/list?sort=asc#top`` is fetched, so the fragment is not the
    discriminator.
    """
    decision = RobotsDecision(max_wait_seconds=30.0)
    blocked = f"https://{HOST}/list?sort=desc"
    blocked_fragmented = f"https://{HOST}/list?sort=desc#top"
    allowed = f"https://{HOST}/list?sort=asc#top"

    async def main() -> tuple[
        EgressRefused, EgressRefused, httpx2.Response, int, list[dict[str, object]]
    ]:
        _resolver(monkeypatch)
        async with StubServer(
            [Answer(200, b"User-agent: *\nDisallow: /list?sort=desc$\n"), Answer(200, b"page")],
            certificate=certificate,
        ) as server:
            route_wire(monkeypatch, {(ADDRESS, 443): server.port}, trust=certificate[2])
            transport = _web_transport(
                audit, policy, decision, {blocked, blocked_fragmented, allowed}
            )
            first = await _expect_refused(transport, blocked)
            second = await _expect_refused(transport, blocked_fragmented)
            fetched = await _get(transport, allowed)
            made, rows = len(server.requests), denials(database)
            await transport.aclose()
            del server
            return first, second, fetched, made, rows

    first, second, fetched, made, rows = asyncio.run(main())
    assert first.reason_code == second.reason_code == "robots_disallowed"
    assert fetched.status_code == 200  # the query, not the fragment, is the discriminator
    assert made == 2  # one robots fetch and the one allowed target fetch
    assert rows == [
        {"zone": "web", "host_or_endpoint_id": HOST, "reason_code": "robots_disallowed"},
        {"zone": "web", "host_or_endpoint_id": HOST, "reason_code": "robots_disallowed"},
    ]


def test_the_fragment_free_control_is_still_refused(
    database: Database,
    run: str,
    audit: AuditWriter,
    policy: EgressPolicy,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Any, ...],
) -> None:
    """The F1 control: the fix must not change the fragment-free matching of ``/private$``."""
    decision = RobotsDecision(max_wait_seconds=30.0)
    target = f"https://{HOST}/private"

    async def main() -> tuple[EgressRefused, list[bytes], list[dict[str, object]]]:
        _resolver(monkeypatch)
        async with StubServer(
            [Answer(200, b"User-agent: *\nDisallow: /private$\n")], certificate=certificate
        ) as server:
            route_wire(monkeypatch, {(ADDRESS, 443): server.port}, trust=certificate[2])
            transport = _web_transport(audit, policy, decision, {target})
            refused = await _expect_refused(transport, target)
            heads, rows = list(server.requests), denials(database)
            await transport.aclose()
            del server
            return refused, heads, rows

    refused, heads, rows = asyncio.run(main())
    assert refused.reason_code == "robots_disallowed"
    assert len(heads) == 1 and b"GET /robots.txt" in heads[0]
    assert rows == [
        {"zone": "web", "host_or_endpoint_id": HOST, "reason_code": "robots_disallowed"}
    ]


def test_an_unanchored_prefix_rule_is_unaffected_by_a_fragment(
    database: Database,
    run: str,
    audit: AuditWriter,
    policy: EgressPolicy,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Any, ...],
) -> None:
    """An unanchored prefix rule matches with or without the fragment (both before and after)."""
    decision = RobotsDecision(max_wait_seconds=30.0)
    target = f"https://{HOST}/private#x"

    async def main() -> tuple[EgressRefused, list[bytes], list[dict[str, object]]]:
        _resolver(monkeypatch)
        async with StubServer(
            [Answer(200, b"User-agent: *\nDisallow: /private\n")], certificate=certificate
        ) as server:
            route_wire(monkeypatch, {(ADDRESS, 443): server.port}, trust=certificate[2])
            transport = _web_transport(audit, policy, decision, {target})
            refused = await _expect_refused(transport, target)
            heads, rows = list(server.requests), denials(database)
            await transport.aclose()
            del server
            return refused, heads, rows

    refused, heads, rows = asyncio.run(main())
    assert refused.reason_code == "robots_disallowed"
    assert len(heads) == 1 and b"GET /robots.txt" in heads[0]
    assert rows == [
        {"zone": "web", "host_or_endpoint_id": HOST, "reason_code": "robots_disallowed"}
    ]


@pytest.mark.parametrize("token", [b"martes", b"*"])
def test_two_groups_naming_one_agent_are_combined(
    audit: AuditWriter,
    policy: EgressPolicy,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Any, ...],
    token: bytes,
) -> None:
    """Amendment 1 limb n (§ 2.2.1 combine MUST): the second group's ``Disallow`` governs.

    The shipped selection takes the first matching group and drops the rest (finding
    S-2); a second ``User-agent: *`` group is dropped wholesale by the stdlib parser.
    """
    decision = RobotsDecision(max_wait_seconds=30.0)
    body = (
        b"User-agent: " + token + b"\nDisallow: /a/\n\n"
        b"User-agent: " + token + b"\nDisallow: /private/\n"
    )

    async def main() -> tuple[EgressRefused, httpx2.Response]:
        _resolver(monkeypatch)
        async with StubServer(
            [Answer(200, body), Answer(200, b"page")], certificate=certificate
        ) as server:
            route_wire(monkeypatch, {(ADDRESS, 443): server.port}, trust=certificate[2])
            transport = _web_transport(
                audit, policy, decision, {f"https://{HOST}/private/x", f"https://{HOST}/ok"}
            )
            refused = await _expect_refused(transport, f"https://{HOST}/private/x")
            allowed = await _get(transport, f"https://{HOST}/ok")
            await transport.aclose()
            del server
            return refused, allowed

    refused, allowed = asyncio.run(main())
    assert refused.reason_code == "robots_disallowed"
    assert allowed.status_code == 200  # the merge adds the rule; it does not ban the host


def test_a_crawl_delay_in_a_second_group_naming_the_token_is_combined(
    audit: AuditWriter,
    policy: EgressPolicy,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Any, ...],
) -> None:
    """Finding S-5: the crawl-delay partitioner must agree with the rule selection.

    The delay sits in the second of two ``martes`` groups, so the shipped first-wins
    partitioner saw none; the group selection is one shared decision.
    """
    decision = RobotsDecision(max_wait_seconds=30.0, clock=(clock := _Clock()), sleep=clock.sleep)
    body = b"User-agent: martes\nDisallow: /a/\n\nUser-agent: martes\nCrawl-delay: 2\nAllow: /\n"

    async def main() -> list[httpx2.Response]:
        _resolver(monkeypatch)
        async with StubServer(
            [Answer(200, body), Answer(200, b"page")], certificate=certificate
        ) as server:
            route_wire(monkeypatch, {(ADDRESS, 443): server.port}, trust=certificate[2])
            transport = _web_transport(audit, policy, decision, {f"https://{HOST}/p"})
            responses = [
                await _get(transport, f"https://{HOST}/p"),
                await _get(transport, f"https://{HOST}/p"),
                await _get(transport, f"https://{HOST}/p"),
            ]
            await transport.aclose()
            del server
            return responses

    responses = asyncio.run(main())
    assert all(response.status_code == 200 for response in responses)
    assert clock.sleeps == [2.0, 2.0]  # start-to-start spacing from the second group


def test_an_empty_disallow_value_allows_all(
    audit: AuditWriter,
    policy: EgressPolicy,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Any, ...],
) -> None:
    """§ 2.2.2: an empty ``Disallow`` value is an allow-all, never a universal refusal."""
    decision = RobotsDecision(max_wait_seconds=30.0)
    body = b"User-agent: *\nDisallow:\nDisallow: /private/\n"

    async def main() -> tuple[httpx2.Response, EgressRefused]:
        _resolver(monkeypatch)
        async with StubServer(
            [Answer(200, body), Answer(200, b"page")], certificate=certificate
        ) as server:
            route_wire(monkeypatch, {(ADDRESS, 443): server.port}, trust=certificate[2])
            transport = _web_transport(
                audit, policy, decision, {f"https://{HOST}/ok", f"https://{HOST}/private/one"}
            )
            allowed = await _get(transport, f"https://{HOST}/ok")
            refused = await _expect_refused(transport, f"https://{HOST}/private/one")
            await transport.aclose()
            del server
            return allowed, refused

    allowed, refused = asyncio.run(main())
    assert allowed.status_code == 200
    assert refused.reason_code == "robots_disallowed"  # the real rule still governs


def test_a_document_naming_only_another_agent_allows_the_fetch(
    audit: AuditWriter,
    policy: EgressPolicy,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Any, ...],
) -> None:
    """§ 2.2.2: no applicable group (none names the token, no ``*`` group) admits."""
    decision = RobotsDecision(max_wait_seconds=30.0)
    body = b"User-agent: otherbot\nDisallow: /\n"

    async def main() -> tuple[httpx2.Response, int]:
        _resolver(monkeypatch)
        async with StubServer(
            [Answer(200, body), Answer(200, b"page")], certificate=certificate
        ) as server:
            route_wire(monkeypatch, {(ADDRESS, 443): server.port}, trust=certificate[2])
            transport = _web_transport(audit, policy, decision, {f"https://{HOST}/p"})
            response = await _get(transport, f"https://{HOST}/p")
            made = len(server.requests)
            await transport.aclose()
            del server
            return response, made

    response, made = asyncio.run(main())
    assert response.status_code == 200
    assert made == 2


def test_a_whole_site_block_refuses_and_is_never_silently_allowed(
    database: Database,
    run: str,
    audit: AuditWriter,
    policy: EgressPolicy,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Any, ...],
) -> None:
    """Finding S-3's shape: ``Disallow: /`` refuses whatever grouping produced it.

    The prior correction layer derived its verdicts over the stdlib parser's private
    internals, whose ``*``-group shape changed across CPython versions and let a
    whole-site block fall through `entry is None` to an allow; the repo's own parse
    places every group, so this fixture pins the refuse direction permanently.
    """
    decision = RobotsDecision(max_wait_seconds=30.0)

    async def main() -> tuple[EgressRefused, list[dict[str, object]], int]:
        _resolver(monkeypatch)
        async with StubServer(
            [Answer(200, b"User-agent: *\nDisallow: /\n")], certificate=certificate
        ) as server:
            route_wire(monkeypatch, {(ADDRESS, 443): server.port}, trust=certificate[2])
            transport = _web_transport(audit, policy, decision, {f"https://{HOST}/p"})
            refused = await _expect_refused(transport, f"https://{HOST}/p")
            rows, made = denials(database), len(server.requests)
            await transport.aclose()
            del server
            return refused, rows, made

    refused, rows, made = asyncio.run(main())
    assert refused.reason_code == "robots_disallowed"
    assert made == 1  # nothing past the robots fetch
    assert rows == [
        {"zone": "web", "host_or_endpoint_id": HOST, "reason_code": "robots_disallowed"}
    ]


# --------- percent-encoding and group-boundary conformance (S-92b; verifier cases E/G)


@pytest.mark.parametrize(
    "robots_body",
    [b"User-agent: *\nDisallow: /path/foo-%24\n"],
    ids=["disallow-literal-dollar"],
)
@pytest.mark.parametrize("target", ["/path/foo-$", "/path/foo-%24"], ids=["E03", "E18"])
def test_a_percent_encoded_dollar_in_a_rule_matches_its_own_character(
    audit: AuditWriter,
    policy: EgressPolicy,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Any, ...],
    robots_body: bytes,
    target: str,
) -> None:
    """Cases E03 and E18 (verifier finding D-1): ``%24`` in a pattern is a literal ``$``.

    The first § 2.2.3 implementation percent-decoded the rule value before compiling
    the pattern, so ``%24`` was promoted to a live end anchor and the publisher's
    ``Disallow`` of a literal-``$`` path silently expired (a false allow, verified on
    the wire). The metacharacters are read from the pattern as written and each literal
    segment is percent-decoded for the comparison, so ``%24`` matches only that
    character.
    """
    decision = RobotsDecision(max_wait_seconds=30.0)

    async def main() -> tuple[EgressRefused, int]:
        _resolver(monkeypatch)
        async with StubServer([Answer(200, robots_body)], certificate=certificate) as server:
            route_wire(monkeypatch, {(ADDRESS, 443): server.port}, trust=certificate[2])
            transport = _web_transport(audit, policy, decision, {f"https://{HOST}{target}"})
            refused = await _expect_refused(transport, f"https://{HOST}{target}")
            made = len(server.requests)
            await transport.aclose()
            del server
            return refused, made

    refused, made = asyncio.run(main())
    assert refused.reason_code == "robots_disallowed"
    assert made == 1  # the publisher's rule is enforced; the target was never requested


@pytest.mark.parametrize("target", ["/path/foo-%24"], ids=["E15"])
def test_a_percent_encoded_dollar_in_the_url_matches_the_encoded_rule(
    audit: AuditWriter,
    policy: EgressPolicy,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Any, ...],
    target: str,
) -> None:
    """Case E15 (verifier finding D-1): rule ``/path/foo-%24`` vs path ``/path/foo-%24``.

    Both sides carry the encoded form and both decode to the literal ``$`` path, so the
    rule holds; with the rule decoded into a live anchor before compiling this was a
    false allow.
    """
    decision = RobotsDecision(max_wait_seconds=30.0)

    async def main() -> tuple[EgressRefused, int]:
        _resolver(monkeypatch)
        async with StubServer(
            [Answer(200, b"User-agent: *\nDisallow: /path/foo-%24\n")], certificate=certificate
        ) as server:
            route_wire(monkeypatch, {(ADDRESS, 443): server.port}, trust=certificate[2])
            transport = _web_transport(audit, policy, decision, {f"https://{HOST}{target}"})
            refused = await _expect_refused(transport, f"https://{HOST}{target}")
            made = len(server.requests)
            await transport.aclose()
            return refused, made

    refused, made = asyncio.run(main())
    assert refused.reason_code == "robots_disallowed"
    assert made == 1


@pytest.mark.parametrize(
    ("robots_body", "target"),
    [
        pytest.param(
            b"User-agent: *\nDisallow: /path/file-with-a-%2A.html\n",
            "/path/file-with-a-OTHER.html",
            id="E02",
        ),
        pytest.param(
            b"User-agent: *\nDisallow: /path/file-with-a-%2A.html\n",
            "/path/file-with-a-OTHER.html",
            id="E17",
        ),
        pytest.param(b"User-agent: *\nDisallow: /path/foo-%24\n", "/path/foo-", id="E04"),
    ],
)
def test_a_percent_encoded_metacharacter_never_widens_a_literal_rule(
    audit: AuditWriter,
    policy: EgressPolicy,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Any, ...],
    robots_body: bytes,
    target: str,
) -> None:
    """Cases E02, E17 and E04 (verifier finding D-1): the encoded character is a literal.

    With the whole rule value decoded before compiling, ``%2A`` became a live wildcard
    and one file name's ``Disallow`` swallowed unrelated siblings (a false refuse), and
    ``%24`` refused a shorter prefix of itself. A character that arrived via
    percent-encoding is always a literal; the encoded rule lets these targets through.
    """
    decision = RobotsDecision(max_wait_seconds=30.0)

    async def main() -> tuple[httpx2.Response, int]:
        _resolver(monkeypatch)
        async with StubServer(
            [Answer(200, robots_body), Answer(200, b"page")], certificate=certificate
        ) as server:
            route_wire(monkeypatch, {(ADDRESS, 443): server.port}, trust=certificate[2])
            transport = _web_transport(audit, policy, decision, {f"https://{HOST}{target}"})
            response = await _get(transport, f"https://{HOST}{target}")
            made = len(server.requests)
            await transport.aclose()
            del server
            return response, made

    response, made = asyncio.run(main())
    assert response.status_code == 200  # the rule names one encoded character, nothing more
    assert made == 2  # the robots fetch and the allowed target


@pytest.mark.parametrize(
    ("robots_body", "target"),
    [
        pytest.param(b"User-agent: *\nDisallow: /a/\n\nDisallow: /b/\n", "/b/x", id="G01"),
        pytest.param(b"User-agent: *\n\nDisallow: /private/\n", "/private/x", id="G02"),
        pytest.param(
            b"User-agent: *\n\nDisallow: /private/\nDisallow: /secret/\n",
            "/secret/x",
            id="G03",
        ),
    ],
)
def test_a_blank_line_inside_a_group_terminates_nothing(
    audit: AuditWriter,
    policy: EgressPolicy,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Any, ...],
    robots_body: bytes,
    target: str,
) -> None:
    """Cases G01-G03 (verifier finding D-2, RFC 9309 § 2.1/§ 2.2.1): a blank line ends
    no group.

    Only a ``User-agent`` line and end of file terminate a group; the parse took
    ``urllib.robotparser`` 3.12's blank-line boundary instead, so every rule after a
    blank line inside its group was silently discarded (a false allow — the same shape
    as finding S-1: a publisher's ``Disallow`` ignored, the path fetched).
    """
    decision = RobotsDecision(max_wait_seconds=30.0)

    async def main() -> tuple[EgressRefused, int]:
        _resolver(monkeypatch)
        async with StubServer([Answer(200, robots_body)], certificate=certificate) as server:
            route_wire(monkeypatch, {(ADDRESS, 443): server.port}, trust=certificate[2])
            transport = _web_transport(audit, policy, decision, {f"https://{HOST}{target}"})
            refused = await _expect_refused(transport, f"https://{HOST}{target}")
            made = len(server.requests)
            await transport.aclose()
            del server
            return refused, made

    refused, made = asyncio.run(main())
    assert refused.reason_code == "robots_disallowed"
    assert made == 1  # the rule after the blank line is enforced


def test_a_ruleless_named_group_governs_and_implicitly_allows(
    audit: AuditWriter,
    policy: EgressPolicy,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Any, ...],
) -> None:
    """Case G05 (verifier finding D-3, RFC 9309 § 2.1/§ 2.2.1) — the safe direction.

    A group naming the product token with no rules governs alone and implicitly allows
    everything; the parse dropped such a group and let the ``*`` group's
    ``Disallow: /a/`` take over a file that had named ``martes`` (a false refuse —
    over-blocking, fixed so the token-named file's decision is the token's own).
    """
    decision = RobotsDecision(max_wait_seconds=30.0)
    body = b"User-agent: *\nDisallow: /a/\n\nUser-agent: martes\n"

    async def main() -> tuple[httpx2.Response, int]:
        _resolver(monkeypatch)
        async with StubServer(
            [Answer(200, body), Answer(200, b"page")], certificate=certificate
        ) as server:
            route_wire(monkeypatch, {(ADDRESS, 443): server.port}, trust=certificate[2])
            transport = _web_transport(audit, policy, decision, {f"https://{HOST}/a/x"})
            response = await _get(transport, f"https://{HOST}/a/x")
            made = len(server.requests)
            await transport.aclose()
            del server
            return response, made

    response, made = asyncio.run(main())
    assert response.status_code == 200  # the empty ``martes`` group permits /a/x
    assert made == 2


# ------------------------- product-token matching (S-99n; finding S-99h-1)


def test_a_stray_substring_group_cannot_shadow_the_star_disallow(
    database: Database,
    run: str,
    audit: AuditWriter,
    policy: EgressPolicy,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Any, ...],
) -> None:
    """S-99h-1 / RFC 9309 § 2.2.1: the product token matches by full-token equality.

    ``a`` is a substring of ``martes``; under the parent's substring match the ``a``
    group governed alone and its empty ``Disallow:`` allowed everything, so the ``*``
    group's ``Disallow: /`` was never consulted and the target was fetched (fail-open).
    Only an exact ``User-agent`` token may govern, so the ``*`` group refuses the path.
    """
    decision = RobotsDecision(max_wait_seconds=30.0)
    body = b"User-agent: a\nDisallow:\n\nUser-agent: *\nDisallow: /\n"

    async def main() -> tuple[EgressRefused, list[bytes], list[dict[str, object]]]:
        _resolver(monkeypatch)
        async with StubServer([Answer(200, body)], certificate=certificate) as server:
            route_wire(monkeypatch, {(ADDRESS, 443): server.port}, trust=certificate[2])
            transport = _web_transport(audit, policy, decision, {f"https://{HOST}/p"})
            refused = await _expect_refused(transport, f"https://{HOST}/p")
            heads, rows = list(server.requests), denials(database)
            await transport.aclose()
            del server
            return refused, heads, rows

    refused, heads, rows = asyncio.run(main())
    assert refused.reason_code == "robots_disallowed"
    assert len(heads) == 1  # exactly one robots fetch; the target never goes on the wire
    assert b"GET /robots.txt" in heads[0]
    assert rows == [
        {"zone": "web", "host_or_endpoint_id": HOST, "reason_code": "robots_disallowed"}
    ]


def test_a_mart_named_group_does_not_govern_the_star_disallow(
    audit: AuditWriter,
    policy: EgressPolicy,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Any, ...],
) -> None:
    """S-99h-1: ``mart`` is a substring of the token, not the token; ``*`` governs."""
    decision = RobotsDecision(max_wait_seconds=30.0)
    body = b"User-agent: mart\nDisallow:\n\nUser-agent: *\nDisallow: /\n"

    async def main() -> tuple[EgressRefused, int]:
        _resolver(monkeypatch)
        async with StubServer([Answer(200, body)], certificate=certificate) as server:
            route_wire(monkeypatch, {(ADDRESS, 443): server.port}, trust=certificate[2])
            transport = _web_transport(audit, policy, decision, {f"https://{HOST}/p"})
            refused = await _expect_refused(transport, f"https://{HOST}/p")
            made = len(server.requests)
            await transport.aclose()
            del server
            return refused, made

    refused, made = asyncio.run(main())
    assert refused.reason_code == "robots_disallowed"
    assert made == 1


def test_the_exact_token_governs_while_a_substring_does_not(
    audit: AuditWriter,
    policy: EgressPolicy,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Any, ...],
) -> None:
    """S-99h-1: ``MARTES`` (case-insensitive equality) governs; ``mart`` does not.

    On the parent both groups matched, so ``mart``'s ``Disallow: /`` refused a path the
    exact-token group allows. After the fix only ``MARTES`` governs and its empty
    ``Disallow:`` allows — the one direction an allow may grow (a false over-refusal
    removed, not a widening of what the site permits).
    """
    decision = RobotsDecision(max_wait_seconds=30.0)
    body = b"User-agent: mart\nDisallow: /\n\nUser-agent: MARTES\nDisallow:\n"

    async def main() -> tuple[httpx2.Response, int]:
        _resolver(monkeypatch)
        async with StubServer(
            [Answer(200, body), Answer(200, b"page")], certificate=certificate
        ) as server:
            route_wire(monkeypatch, {(ADDRESS, 443): server.port}, trust=certificate[2])
            transport = _web_transport(audit, policy, decision, {f"https://{HOST}/p"})
            response = await _get(transport, f"https://{HOST}/p")
            made = len(server.requests)
            await transport.aclose()
            del server
            return response, made

    response, made = asyncio.run(main())
    assert response.status_code == 200  # the exact-token group's empty Disallow allows
    assert made == 2


@pytest.mark.parametrize(
    ("agents", "expected"),
    [
        pytest.param(("martes",), True, id="exact"),
        pytest.param(("MARTES",), True, id="upper"),
        pytest.param(("Martes",), True, id="title"),
        pytest.param(("mart",), False, id="prefix"),
        pytest.param(("art",), False, id="suffix"),
        pytest.param(("a",), False, id="single-letter"),
        pytest.param(("otherbot",), False, id="other-agent"),
        pytest.param(("",), False, id="empty-token"),
    ],
)
def test_the_token_matcher_matches_only_a_full_token(
    agents: tuple[str, ...], expected: bool
) -> None:
    """S-99h-1: the predicate is full-token equality, case-insensitive; ``*`` is separate."""
    assert _matches_token(agents) is expected


@pytest.mark.parametrize("token", ["MARTES", "Martes"])
def test_a_case_variant_of_the_token_still_governs(
    audit: AuditWriter,
    policy: EgressPolicy,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Any, ...],
    token: str,
) -> None:
    """RFC 9309 § 2.2.1: the product-token comparison is case-insensitive."""
    decision = RobotsDecision(max_wait_seconds=30.0)
    body = f"User-agent: {token}\nDisallow: /\n\nUser-agent: *\nAllow: /\n".encode("ascii")

    async def main() -> tuple[EgressRefused, int]:
        _resolver(monkeypatch)
        async with StubServer([Answer(200, body)], certificate=certificate) as server:
            route_wire(monkeypatch, {(ADDRESS, 443): server.port}, trust=certificate[2])
            transport = _web_transport(audit, policy, decision, {f"https://{HOST}/p"})
            refused = await _expect_refused(transport, f"https://{HOST}/p")
            made = len(server.requests)
            await transport.aclose()
            del server
            return refused, made

    refused, made = asyncio.run(main())
    assert refused.reason_code == "robots_disallowed"
    assert made == 1  # the ``*`` group's Allow never takes over a token-named file


def test_an_otherbot_group_does_not_govern_and_the_star_group_falls_back(
    audit: AuditWriter,
    policy: EgressPolicy,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Any, ...],
) -> None:
    """RFC 9309 § 2.2.1: no group names the token, so the ``*`` group falls back.

    Extends ``test_a_document_naming_only_another_agent_allows_the_fetch`` (the
    no-``*``-group shape at ``:650``) with the fallback itself.
    """
    decision = RobotsDecision(max_wait_seconds=30.0)
    body = b"User-agent: otherbot\nDisallow: /\n\nUser-agent: *\nDisallow: /private/\n"

    async def main() -> tuple[EgressRefused, int]:
        _resolver(monkeypatch)
        async with StubServer([Answer(200, body)], certificate=certificate) as server:
            route_wire(monkeypatch, {(ADDRESS, 443): server.port}, trust=certificate[2])
            transport = _web_transport(audit, policy, decision, {f"https://{HOST}/private/x"})
            refused = await _expect_refused(transport, f"https://{HOST}/private/x")
            made = len(server.requests)
            await transport.aclose()
            del server
            return refused, made

    refused, made = asyncio.run(main())
    assert refused.reason_code == "robots_disallowed"
    assert made == 1


@pytest.mark.parametrize(
    ("rule", "target"),
    [
        pytest.param(b"Disallow: /a?b\n", "/a%3Fb", id="E11"),
        pytest.param(b"Disallow: /a%3Fb\n", "/a?b", id="E12"),
    ],
)
def test_a_reserved_question_mark_is_structure_never_a_decoded_octet(
    audit: AuditWriter,
    policy: EgressPolicy,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Any, ...],
    rule: bytes,
    target: str,
) -> None:
    """Cases E11 and E12 (verifier finding D-1, round two): ``?`` is reserved.

    RFC 3986 § 2.2 names ``?`` a reserved character, and § 2.2.2 keeps reserved octets
    percent-encoded for comparison: the raw ``?`` is path/query structure on both
    sides and an encoded ``%3F`` is a path octet, never a separator. Decoding the
    whole URL before parsing turned an encoded ``%3F`` into a live query separator
    and the rule's raw ``?`` into a decoded one, refusing paths the publisher allowed
    (a false refuse, both directions of the channel). The URL is therefore parsed
    raw and path and query normalise separately.
    """
    decision = RobotsDecision(max_wait_seconds=30.0)
    body = b"User-agent: *\n" + rule

    async def main() -> tuple[httpx2.Response, int]:
        _resolver(monkeypatch)
        async with StubServer(
            [Answer(200, body), Answer(200, b"page")], certificate=certificate
        ) as server:
            route_wire(monkeypatch, {(ADDRESS, 443): server.port}, trust=certificate[2])
            transport = _web_transport(audit, policy, decision, {f"https://{HOST}{target}"})
            response = await _get(transport, f"https://{HOST}{target}")
            made = len(server.requests)
            await transport.aclose()
            del server
            return response, made

    response, made = asyncio.run(main())
    assert response.status_code == 200  # the encoded and raw forms are not the same octet
    assert made == 2


def test_an_encoded_metacharacter_governs_both_of_its_forms_and_is_not_a_wildcard(
    audit: AuditWriter,
    policy: EgressPolicy,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Any, ...],
) -> None:
    """Cases E01 and E16 (verifier must-stay guards, sitting beside E02): the encoded
    ``%2A`` matches both its percent-encoded and its literal form and is not a
    wildcard.

    E01 holds before and after the normalisation change; E16 is the case the lead
    named as the overcorrection guard -- if rule or URL normalisation goes one step
    too far either way, one of these two flips.
    """
    decision = RobotsDecision(max_wait_seconds=30.0)
    body = b"User-agent: *\nDisallow: /path/file-with-a-%2A.html\n"

    async def main() -> tuple[EgressRefused, EgressRefused, int]:
        _resolver(monkeypatch)
        async with StubServer([Answer(200, body)], certificate=certificate) as server:
            route_wire(monkeypatch, {(ADDRESS, 443): server.port}, trust=certificate[2])
            transport = _web_transport(
                audit,
                policy,
                decision,
                {
                    f"https://{HOST}/path/file-with-a-*.html",
                    f"https://{HOST}/path/file-with-a-%2A.html",
                },
            )
            literal_url = f"https://{HOST}/path/file-with-a-*.html"
            encoded_url = f"https://{HOST}/path/file-with-a-%2A.html"
            literal = await _expect_refused(transport, literal_url)
            encoded = await _expect_refused(transport, encoded_url)
            made = len(server.requests)
            await transport.aclose()
            del server
            return literal, encoded, made

    literal, encoded, made = asyncio.run(main())
    assert literal.reason_code == encoded.reason_code == "robots_disallowed"
    assert made == 1  # only /robots.txt was requested; neither target was


# ------------------------------------------------------------------ the statuses


@pytest.mark.parametrize(
    ("status", "reason"),
    [
        (401, "robots_auth_denied"),
        (403, "robots_auth_denied"),
        (429, "robots_rate_limited"),
        (500, "robots_unreachable"),
        (503, "robots_unreachable"),
        (204, "robots_unreachable"),  # a status the table does not resolve: refuse
    ],
)
def test_a_status_outside_the_fetch_branches_refuses_its_named_code(
    database: Database,
    run: str,
    audit: AuditWriter,
    policy: EgressPolicy,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Any, ...],
    status: int,
    reason: str,
) -> None:
    decision = RobotsDecision(max_wait_seconds=30.0)

    async def main() -> tuple[EgressRefused, list[dict[str, object]], int]:
        _resolver(monkeypatch)
        async with StubServer([Answer(status, b"")], certificate=certificate) as server:
            route_wire(monkeypatch, {(ADDRESS, 443): server.port}, trust=certificate[2])
            transport = _web_transport(audit, policy, decision, {f"https://{HOST}/p"})
            refused = await _expect_refused(transport, f"https://{HOST}/p")
            rows, served = denials(database), server.connections
            await transport.aclose()
            del server
            return refused, rows, served

    refused, rows, served = asyncio.run(main())
    assert refused.reason_code == reason
    assert served == 1  # only the robots fetch connected; the target never did
    assert rows == [{"zone": "web", "host_or_endpoint_id": HOST, "reason_code": reason}]


@pytest.mark.parametrize("status", [400, 402, 404, 410, 451])
def test_an_other_4xx_status_allows_the_fetch(
    audit: AuditWriter,
    policy: EgressPolicy,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Any, ...],
    status: int,
) -> None:
    """Limb d (RFC § 2.3.1.3 "unavailable"): the fetch is made."""
    decision = RobotsDecision(max_wait_seconds=30.0)

    async def main() -> tuple[httpx2.Response, int]:
        _resolver(monkeypatch)
        async with StubServer(
            [Answer(status, b""), Answer(200, b"page")], certificate=certificate
        ) as server:
            route_wire(monkeypatch, {(ADDRESS, 443): server.port}, trust=certificate[2])
            transport = _web_transport(audit, policy, decision, {f"https://{HOST}/p"})
            response = await _get(transport, f"https://{HOST}/p")
            made = len(server.requests)
            await transport.aclose()
            del server
            return response, made

    response, made = asyncio.run(main())
    assert response.status_code == 200
    assert made == 2


def test_a_transport_failure_of_the_robots_fetch_refuses_robots_unreachable(
    database: Database,
    run: str,
    audit: AuditWriter,
    policy: EgressPolicy,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    decision = RobotsDecision(max_wait_seconds=30.0)

    async def main() -> tuple[EgressRefused, list[dict[str, object]], int, int]:
        _resolver(monkeypatch)
        # A pinned address that refuses the connect: the robots fetch's network failure
        # raises inside the derived fetch, and the decision maps it to the ruling's refusal.
        wire = route_wire(monkeypatch, {(ADDRESS, 443): _closed_port()}, trust=None)
        transport = _web_transport(audit, policy, decision, {f"https://{HOST}/p"})
        refused = await _expect_refused(transport, f"https://{HOST}/p")
        rows = denials(database)
        connects = len(wire.connects)
        await transport.aclose()
        return refused, rows, connects

    refused, rows, connects = asyncio.run(main())
    assert refused.reason_code == "robots_unreachable"  # network failure ⇒ complete disallow
    assert connects == 1  # the robots fetch attempted the pinned address; nothing followed
    assert rows == [
        {"zone": "web", "host_or_endpoint_id": HOST, "reason_code": "robots_unreachable"}
    ]


# ------------------------------------------------------------------ robots redirects


def test_a_robots_redirect_chain_is_followed_and_the_last_document_governs(
    audit: AuditWriter,
    policy: EgressPolicy,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Any, ...],
) -> None:
    decision = RobotsDecision(max_wait_seconds=30.0)

    async def main() -> tuple[EgressRefused, httpx2.Response, list[bytes], int]:
        _resolver(monkeypatch)
        async with StubServer(
            [
                Answer(302, headers=(("Location", "/robots.txt"),)),
                Answer(302, headers=(("Location", "/robots.txt"),)),
                Answer(200, _PRIVATE_BODY),
                Answer(200, b"page"),
            ],
            certificate=certificate,
        ) as server:
            route_wire(monkeypatch, {(ADDRESS, 443): server.port}, trust=certificate[2])
            transport = _web_transport(
                audit, policy, decision, {f"https://{HOST}/private/x", f"https://{HOST}/ok"}
            )
            refused = await _expect_refused(transport, f"https://{HOST}/private/x")
            allowed = await _get(transport, f"https://{HOST}/ok")  # the cached parser allows
            heads = list(server.requests)
            made = len(server.requests)
            await transport.aclose()
            del server
            return refused, allowed, heads, made

    refused, allowed, heads, made = asyncio.run(main())
    assert refused.reason_code == "robots_disallowed"
    assert allowed.status_code == 200
    assert made == 4  # two redirect hops, the final document's fetch, and the target
    assert b"GET /robots.txt" in heads[0]
    _head_check(heads[0])


def test_more_than_five_robots_redirects_refuse_robots_unreachable(
    database: Database,
    run: str,
    audit: AuditWriter,
    policy: EgressPolicy,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Any, ...],
) -> None:
    decision = RobotsDecision(max_wait_seconds=30.0)

    async def main() -> tuple[EgressRefused, list[dict[str, object]], int]:
        _resolver(monkeypatch)
        async with StubServer(
            [Answer(302, headers=(("Location", "/robots.txt"),))], certificate=certificate
        ) as server:
            route_wire(monkeypatch, {(ADDRESS, 443): server.port}, trust=certificate[2])
            transport = _web_transport(audit, policy, decision, {f"https://{HOST}/p"})
            refused = await _expect_refused(transport, f"https://{HOST}/p")
            rows, made = denials(database), len(server.requests)
            await transport.aclose()
            del server
            return refused, rows, made

    refused, rows, made = asyncio.run(main())
    assert refused.reason_code == "robots_unreachable"  # stricter than the RFC's MAY
    assert made == 6  # the initial fetch plus the five redirects it followed
    assert rows == [
        {"zone": "web", "host_or_endpoint_id": HOST, "reason_code": "robots_unreachable"}
    ]


@pytest.mark.parametrize(
    ("location", "requests_seen"),
    [("/other.txt", 1), (f"http://{HOST}/robots.txt", 1), ("/p", 1)],
)
def test_a_robots_redirect_off_the_robots_path_or_scheme_refuses_robots_unreachable(
    audit: AuditWriter,
    policy: EgressPolicy,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Any, ...],
    location: str,
    requests_seen: int,
) -> None:
    decision = RobotsDecision(max_wait_seconds=30.0)

    async def main() -> tuple[EgressRefused, int]:
        _resolver(monkeypatch)
        async with StubServer(
            [Answer(302, headers=(("Location", location),))], certificate=certificate
        ) as server:
            route_wire(monkeypatch, {(ADDRESS, 443): server.port}, trust=certificate[2])
            transport = _web_transport(audit, policy, decision, {f"https://{HOST}/p"})
            refused = await _expect_refused(transport, f"https://{HOST}/p")
            served = server.connections
            await transport.aclose()
            del server
            return refused, served

    refused, served = asyncio.run(main())
    assert refused.reason_code == "robots_unreachable"
    assert served == requests_seen  # the redirect it followed to; never the target


# ------------------------------------------------------------------ crawl delay


@pytest.mark.parametrize(
    ("delay", "reason"),
    [
        ("30", "robots_crawl_delay_too_long"),
        ("abc", "robots_crawl_delay_too_long"),
        ("1.5.5", "robots_crawl_delay_too_long"),
    ],
)
def test_a_crawl_delay_outside_the_cap_refuses_robots_crawl_delay_too_long(
    database: Database,
    run: str,
    audit: AuditWriter,
    policy: EgressPolicy,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Any, ...],
    delay: str,
    reason: str,
) -> None:
    """Limb e: a delay above the cap, or an unparseable one, refuses (never sleep unbounded)."""
    decision = RobotsDecision(max_wait_seconds=30.0)
    body = f"User-agent: *\nCrawl-delay: {delay}\nAllow: /\n".encode("ascii")

    async def main() -> tuple[EgressRefused, list[dict[str, object]], int]:
        _resolver(monkeypatch)
        async with StubServer([Answer(200, body)], certificate=certificate) as server:
            route_wire(monkeypatch, {(ADDRESS, 443): server.port}, trust=certificate[2])
            transport = _web_transport(audit, policy, decision, {f"https://{HOST}/p"})
            refused = await _expect_refused(transport, f"https://{HOST}/p")
            rows, served = denials(database), server.connections
            await transport.aclose()
            del server
            return refused, rows, served

    refused, rows, served = asyncio.run(main())
    assert refused.reason_code == reason
    assert served == 1
    assert rows == [{"zone": "web", "host_or_endpoint_id": HOST, "reason_code": reason}]


def test_a_crawl_delay_with_two_values_cannot_be_determined_and_refuses(
    audit: AuditWriter,
    policy: EgressPolicy,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Any, ...],
) -> None:
    decision = RobotsDecision(max_wait_seconds=30.0)
    body = b"User-agent: *\nCrawl-delay: 2\nCrawl-delay: 5\nAllow: /\n"

    async def main() -> EgressRefused:
        _resolver(monkeypatch)
        async with StubServer([Answer(200, body)], certificate=certificate) as server:
            route_wire(monkeypatch, {(ADDRESS, 443): server.port}, trust=certificate[2])
            transport = _web_transport(audit, policy, decision, {f"https://{HOST}/p"})
            refused = await _expect_refused(transport, f"https://{HOST}/p")
            await transport.aclose()
            return refused

    assert asyncio.run(main()).reason_code == "robots_crawl_delay_too_long"


@pytest.mark.parametrize("delay", ["2", "2.5", "10"])
def test_a_crawl_delay_up_to_ten_seconds_paces_the_host(
    audit: AuditWriter,
    policy: EgressPolicy,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Any, ...],
    delay: str,
) -> None:
    decision = RobotsDecision(max_wait_seconds=30.0, clock=(clock := _Clock()), sleep=clock.sleep)
    body = f"User-agent: *\nCrawl-delay: {delay}\nAllow: /\n".encode("ascii")

    async def main() -> list[httpx2.Response]:
        _resolver(monkeypatch)
        async with StubServer(
            [Answer(200, body), Answer(200, b"page")], certificate=certificate
        ) as server:
            route_wire(monkeypatch, {(ADDRESS, 443): server.port}, trust=certificate[2])
            transport = _web_transport(audit, policy, decision, {f"https://{HOST}/p"})
            responses = [
                await _get(transport, f"https://{HOST}/p"),
                await _get(transport, f"https://{HOST}/p"),
                await _get(transport, f"https://{HOST}/p"),
            ]
            await transport.aclose()
            del server
            return responses

    responses = asyncio.run(main())
    assert all(response.status_code == 200 for response in responses)
    # Start-to-start spacing of ``delay`` seconds between the host's requests (the first
    # request needs no wait; each later one waits the remainder on the injected clock), the
    # zone's own per-host limiter already spacing every request one second apart.
    seconds = float(delay)
    assert clock.sleeps == [seconds, seconds]


# ------------------------------------------------------------------ the machine budget


def _budget(tmp_path: Any, clock: _Clock, hosts: set[str]) -> MachineRateBudget:
    return MachineRateBudget(
        service="arxiv",
        state_path=tmp_path / "arxiv.rate",
        hosts=hosts,
        min_interval_seconds=3.0,
        clock=clock,
        sleep=clock.sleep,
    )


def test_the_arxiv_budget_admits_its_flights_and_paces_both_hosts_on_one_budget(
    tmp_path: Any,
    audit: AuditWriter,
    policy: EgressPolicy,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Any, ...],
) -> None:
    """Two arXiv hosts draw one budget: robots flights and target admissions all spaced."""
    clock = _Clock()
    budget = _budget(tmp_path, clock, {HOST, ALT_HOST})
    decision = RobotsDecision(
        machine_budget=budget, max_wait_seconds=30.0, clock=clock, sleep=clock.sleep
    )

    async def main() -> list[float]:
        _resolver(monkeypatch)
        async with StubServer(
            [Answer(200, _ALLOW_ALL), Answer(200, b"page")], certificate=certificate
        ) as server:
            route_wire(
                monkeypatch,
                {(ADDRESS, 443): server.port, (ALT_ADDRESS, 443): server.port},
                trust=certificate[2],
            )
            first = _web_transport(audit, policy, decision, {f"https://{HOST}/p"})
            second = _web_transport(audit, policy, decision, {f"https://{ALT_HOST}/q"})
            await _get(first, f"https://{HOST}/p")
            await _get(second, f"https://{ALT_HOST}/q")
            waits, final_completion = list(clock.sleeps), budget.last_completion()
            await first.aclose()
            await second.aclose()
            del server
            return waits + [final_completion or 0.0, clock.now]

    waits_and_times = asyncio.run(main())
    # robots flight (immediate) → completion t0; target admission waits 3.0 from it → its
    # recorded completion is t0+3; the second host's robots flight waits another 3.0, and so
    # does its target admission: every recorded interval is the full interval, from the
    # *completion* of one admission to the next, on one shared state file.
    assert waits_and_times[:3] == [3.0, 3.0, 3.0]
    assert waits_and_times[-2] == waits_and_times[-1]  # the last completion == the clock
    assert waits_and_times[-1] == 10_000_009.0  # four admissions on one budget, spaced 3.0


def test_an_outer_budget_lease_covers_the_exchange_without_a_second_wait(
    tmp_path: Any,
    audit: AuditWriter,
    policy: EgressPolicy,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Any, ...],
) -> None:
    clock = _Clock()
    budget = _budget(tmp_path, clock, {HOST})
    decision = RobotsDecision(
        machine_budget=budget, max_wait_seconds=30.0, clock=clock, sleep=clock.sleep
    )

    async def main() -> tuple[httpx2.Response, list[float], int]:
        _resolver(monkeypatch)
        async with StubServer(
            [Answer(200, _ALLOW_ALL), Answer(200, b"page")], certificate=certificate
        ) as server:
            route_wire(monkeypatch, {(ADDRESS, 443): server.port}, trust=certificate[2])
            transport = _web_transport(audit, policy, decision, {f"https://{HOST}/p"})
            outer = await budget.acquire(max_wait_seconds=30.0)
            assert budget.flight_held()
            response = await _get(transport, f"https://{HOST}/p")
            waits = list(clock.sleeps)
            made = len(server.requests)
            outer.complete()
            await transport.aclose()
            del server
            return response, waits, made

    response, waits, made = asyncio.run(main())
    assert response.status_code == 200
    assert waits == []  # the decision added no wait of its own inside the outer flight
    assert made == 2  # the robots fetch and the target, both inside the outer flight
    assert not budget.flight_held()


def test_a_budget_wait_past_the_callers_cap_refuses_robots_unreachable(
    tmp_path: Any,
    audit: AuditWriter,
    policy: EgressPolicy,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Any, ...],
) -> None:
    clock = _Clock()
    budget = _budget(tmp_path, clock, {HOST})
    decision = RobotsDecision(
        machine_budget=budget, max_wait_seconds=30.0, clock=clock, sleep=clock.sleep
    )

    async def main() -> tuple[EgressRefused, int]:
        _resolver(monkeypatch)
        (tmp_path / "arxiv.rate").write_text(f"{clock.now + 10_000_000.0:.6f}", encoding="ascii")
        async with StubServer([Answer(200, _ALLOW_ALL)], certificate=certificate) as server:
            route_wire(monkeypatch, {(ADDRESS, 443): server.port}, trust=certificate[2])
            transport = _web_transport(audit, policy, decision, {f"https://{HOST}/p"})
            refused = await _expect_refused(transport, f"https://{HOST}/p")
            served = server.connections
            await transport.aclose()
            del server
            return refused, served

    refused, served = asyncio.run(main())
    assert refused.reason_code == "robots_unreachable"  # cannot obtain the document: refuse
    assert served == 0  # nothing connected: the budget refused before the derived fetch


def test_status_classes_are_the_ruling_s_closed_set() -> None:
    assert ROBOTS_STATUS_CLASSES == frozenset(
        {"200", "4xx", "401/403", "429", "5xx", "timeout", "too_large", "redirects"}
    )
