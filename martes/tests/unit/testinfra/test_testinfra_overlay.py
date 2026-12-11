"""S-12b offline tests: the test-only ``ServiceOverlay`` (CP-D0 § 1; N3-4 offline half; N3-6).

The overlay is passed to the **real** C-04 ``EgressTransport`` as its ``policy=`` input. Only the
last wire hop is answered in process (``WireLog``), so every admission and refusal below is
C-04's own. No DNS lookup is made: the resolver is an in-process function returning the address
"pinned at run start".
"""

from __future__ import annotations

import asyncio
import ipaddress
from collections.abc import Callable

import httpx2
import pytest
from testinfra_helpers import PUBLIC_IP, WireLog, install_wire

from martes.audit import AuditKindRefused, AuditWriter, read_rows
from martes.egress import (
    EgressPolicy,
    EgressRefused,
    IPAddress,
    egress_client,
    load_package_policy,
)
from martes.state import Database
from proving.overlay import (
    ECHO_HOST,
    ECHO_PATH,
    ECHO_SERVICE_ID,
    TEST_OVERLAY_ACTIVE_KIND,
    ServiceOverlay,
)
from proving.runner import CanaryEnvironment, RunnerRefused


async def fake_resolver(host: str, port: int) -> tuple[IPAddress, ...]:
    assert (host, port) == (ECHO_HOST, 443)
    return (ipaddress.ip_address(PUBLIC_IP),)


def build(audit: AuditWriter, canary: CanaryEnvironment) -> ServiceOverlay:
    return asyncio.run(
        ServiceOverlay.pin(audit=audit, resolver=fake_resolver, environ=canary.as_environment())
    )


def ok(_request: httpx2.Request) -> httpx2.Response:
    return httpx2.Response(200, json={"echo": True})


def send(
    overlay: ServiceOverlay,
    audit: AuditWriter,
    monkeypatch: pytest.MonkeyPatch,
    method: str,
    url: str,
    respond: Callable[[httpx2.Request], httpx2.Response] = ok,
) -> tuple[httpx2.Response | EgressRefused, WireLog]:
    transport = overlay.transport(audit)
    wire = WireLog(respond)
    install_wire(monkeypatch, transport, wire)

    async def main() -> httpx2.Response | EgressRefused:
        async with egress_client(transport) as client:
            try:
                return await client.request(method, url, headers={"x-api-key": "CANARY-x" * 5})
            except EgressRefused as refused:
                return refused

    return asyncio.run(main()), wire


def test_overlay_holds_exactly_one_host_and_path(
    audit: AuditWriter, canary: CanaryEnvironment, run: str
) -> None:
    overlay = build(audit, canary)
    package = load_package_policy()
    services = overlay.policy.service.services
    assert list(services) == [ECHO_SERVICE_ID]
    (rule,) = services[ECHO_SERVICE_ID]
    assert (rule.host, rule.port, rule.paths) == (ECHO_HOST, 443, frozenset({ECHO_PATH}))
    assert rule.methods == frozenset({"GET", "POST"})
    assert str(rule.pinned_address) == PUBLIC_IP
    assert overlay.policy.refused == package.refused
    assert overlay.policy.daemon == package.daemon
    assert overlay.policy.internal == package.internal
    assert isinstance(overlay.policy, EgressPolicy)
    assert overlay.policy.digest() != package.digest()
    assert load_package_policy().digest() == package.digest()  # the product policy is untouched
    assert overlay.describe()["address"] == PUBLIC_IP


@pytest.mark.parametrize("method", ["GET", "POST"])
def test_exact_host_and_path_admitted(
    audit: AuditWriter,
    canary: CanaryEnvironment,
    run: str,
    monkeypatch: pytest.MonkeyPatch,
    method: str,
) -> None:
    overlay = build(audit, canary)
    result, wire = send(overlay, audit, monkeypatch, method, f"https://{ECHO_HOST}{ECHO_PATH}")
    assert isinstance(result, httpx2.Response) and result.status_code == 200
    (hop,) = wire.requests
    assert hop.url.host == PUBLIC_IP  # sent to the address pinned at run start
    assert hop.headers["host"] == ECHO_HOST
    assert hop.extensions["sni_hostname"] == ECHO_HOST  # TLS verified against the name


@pytest.mark.parametrize(
    ("method", "url", "reason"),
    [
        ("GET", f"https://eu.{ECHO_HOST}{ECHO_PATH}", "host_not_listed"),  # sibling host
        ("GET", f"https://{ECHO_HOST}.example.org{ECHO_PATH}", "host_not_listed"),
        ("GET", f"https://{ECHO_HOST}{ECHO_PATH}/sub", "path_not_listed"),  # sub-path
        ("GET", f"https://{ECHO_HOST}/get", "path_not_listed"),
        ("GET", f"http://{ECHO_HOST}{ECHO_PATH}", "scheme_not_allowed"),  # http
        ("GET", f"https://{ECHO_HOST}:8443{ECHO_PATH}", "host_not_listed"),
        ("PUT", f"https://{ECHO_HOST}{ECHO_PATH}", "method_not_allowed"),
    ],
)
def test_everything_else_refused_before_the_wire(
    audit: AuditWriter,
    database: Database,
    canary: CanaryEnvironment,
    run: str,
    monkeypatch: pytest.MonkeyPatch,
    method: str,
    url: str,
    reason: str,
) -> None:
    overlay = build(audit, canary)
    result, wire = send(overlay, audit, monkeypatch, method, url)
    assert isinstance(result, EgressRefused) and result.reason_code == reason
    assert wire.requests == []
    denied = read_rows(database, canary.audit_key(), kind="egress_denied")
    assert [r.fields["reason_code"] for r in denied] == [reason]
    assert set(denied[0].fields) == {"zone", "host_or_endpoint_id", "reason_code"}


def test_off_host_redirect_refused(
    audit: AuditWriter, canary: CanaryEnvironment, run: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    overlay = build(audit, canary)

    def redirect(_r: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(302, headers={"location": "https://example.org/anything"})

    result, wire = send(overlay, audit, monkeypatch, "GET", overlay.url, redirect)
    assert isinstance(result, EgressRefused) and result.reason_code == "redirect_off_host"
    assert len(wire.requests) == 1


def test_same_host_redirect_followed_without_credentials(
    audit: AuditWriter, canary: CanaryEnvironment, run: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    overlay = build(audit, canary)
    seen: list[int] = []

    def once(request: httpx2.Request) -> httpx2.Response:
        seen.append(1)
        if len(seen) == 1:
            return httpx2.Response(302, headers={"location": ECHO_PATH})
        return httpx2.Response(200, json={})

    result, wire = send(overlay, audit, monkeypatch, "GET", overlay.url, once)
    assert isinstance(result, httpx2.Response) and result.status_code == 200
    assert len(wire.requests) == 2
    assert "x-api-key" in wire.requests[0].headers
    assert "x-api-key" not in wire.requests[1].headers


def test_same_host_redirect_to_another_path_refused(
    audit: AuditWriter, canary: CanaryEnvironment, run: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    overlay = build(audit, canary)

    def redirect(_r: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(302, headers={"location": "/get"})

    result, _wire = send(overlay, audit, monkeypatch, "GET", overlay.url, redirect)
    assert isinstance(result, EgressRefused) and result.reason_code == "path_not_listed"


def test_construction_writes_the_test_overlay_row(
    database: Database, audit: AuditWriter, canary: CanaryEnvironment, run: str
) -> None:
    build(audit, canary)
    (row,) = read_rows(database, canary.audit_key(), kind=TEST_OVERLAY_ACTIVE_KIND)
    assert dict(row.fields) == {"host": ECHO_HOST, "zone": "service", "reason_code": "test_fixture"}
    assert row.run_id == run


def test_product_writer_refuses_the_kind_without_the_test_hook(
    database: Database, canary: CanaryEnvironment, run: str
) -> None:
    plain = AuditWriter(database, canary.audit_key())
    with pytest.raises(AuditKindRefused):
        plain.append(
            TEST_OVERLAY_ACTIVE_KIND, host=ECHO_HOST, zone="service", reason_code="test_fixture"
        )


def test_overlay_refused_with_a_real_credential_in_the_environment(
    audit: AuditWriter, canary: CanaryEnvironment, run: str
) -> None:
    """N3-6: the overlay cannot exist in a process holding a non-canary credential."""
    env = canary.as_environment() | {"MARTES_MP_KEY": "real-0123456789abcdefghijklmnopqrstu"}
    with pytest.raises(RunnerRefused) as caught:
        asyncio.run(ServiceOverlay.pin(audit=audit, resolver=fake_resolver, environ=env))
    assert caught.value.reason_code == "credential_not_canary"


def test_overlay_refuses_a_refused_answer(
    audit: AuditWriter, canary: CanaryEnvironment, run: str
) -> None:
    async def loopback(host: str, port: int) -> tuple[IPAddress, ...]:
        return (ipaddress.ip_address(PUBLIC_IP), ipaddress.ip_address("127.0.0.1"))

    with pytest.raises(RunnerRefused) as caught:
        asyncio.run(
            ServiceOverlay.pin(audit=audit, resolver=loopback, environ=canary.as_environment())
        )
    assert caught.value.reason_code == "overlay_address_refused"


def test_product_loader_still_refuses_the_echo_host() -> None:
    """The overlay is the only route: the package loader refuses the echo host by digest."""
    from martes.egress import EgressPolicyInvalid, load_package_documents, policy_from_documents

    docs = load_package_documents()
    zones = docs["zones"]
    service = next(iter(zones["zones"]["service"]["hosts"]))
    zones["zones"]["service"]["hosts"][service] = [ECHO_HOST]
    with pytest.raises(EgressPolicyInvalid):
        policy_from_documents(**docs)
