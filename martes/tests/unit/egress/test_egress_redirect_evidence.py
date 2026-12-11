"""Redirect evidence on a 5xx, the ``/v1/info`` probe classification, and the unchanged policy.

The transport puts
``REDIRECT_HOPS_EXTENSION`` (the redirects followed) on every ``service``-zone response it
builds; ``check_status`` turns it into ``redirect_followed`` on a 5xx, failing closed;
``info_probe_degraded`` / ``OptimadeClient.probe`` are the only route to ``degraded``. The
loopback seam is the one in ``egress_tls``.
"""

from __future__ import annotations

import asyncio
import hashlib
from importlib import resources
from pathlib import Path
from typing import Any

import httpx2
import pytest
from egress_tls import (
    ADDRESS,
    BODY_STALL,
    HOLD,
    HOST,
    PROVIDER,
    SERVICE,
    SILENT,
    STALL,
    Answer,
    StubServer,
    make_certificate,
    overlay,
    route_wire,
)

from martes.audit import AuditWriter
from martes.egress import (
    DEGRADED_TIMEOUT_PHASES,
    REDIRECT_HOPS_EXTENSION,
    TIMEOUT_PHASES,
    DependencyAuthFailed,
    DependencyRateLimited,
    DependencyUnavailable,
    EgressPolicy,
    EgressRefused,
    EgressTransport,
    MaterialsProjectClient,
    OptimadeClient,
    ServiceZone,
    egress_client,
    info_probe_degraded,
    load_package_policy,
)
from martes.egress import services as services_module
from martes.egress.services import check_status, redirect_followed

INFO = b'{"meta": {"api_version": "1.1.0"}}'
BASE = f"https://{HOST}/optimade"
REDIRECT = Answer(302, headers=(("Location", "/optimade/v1/other"),))


@pytest.fixture(scope="module")
def certificate(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, Path, Path]:
    return make_certificate(tmp_path_factory.mktemp("egress_tls_evidence"), [HOST])


def _client(policy: EgressPolicy, audit: AuditWriter) -> OptimadeClient:
    return OptimadeClient(provider_id=PROVIDER, base_url=BASE, policy=overlay(policy), audit=audit)


def _probe(
    policy: EgressPolicy,
    audit: AuditWriter,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Path, Path, Path],
    actions: list[Any],
    *,
    tls: bool = True,
    stall_connect: bool = False,
) -> tuple[services_module.InfoProbe, StubServer]:
    async def main() -> tuple[services_module.InfoProbe, StubServer]:
        async with StubServer(actions, certificate=certificate if tls else None) as server:
            target: Any = STALL if stall_connect else server.port
            route_wire(monkeypatch, {(ADDRESS, 443): target}, trust=certificate[2])
            client = _client(policy, audit)
            try:
                return await client.probe(), server
            finally:
                await client.aclose()

    return asyncio.run(main())


# ------------------------------------------------------------------ the response extension


def test_every_service_response_carries_its_redirect_count(
    policy: EgressPolicy,
    audit: AuditWriter,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Path, Path, Path],
) -> None:
    async def main() -> list[httpx2.Response]:
        async with StubServer(
            [Answer(200, INFO), REDIRECT, Answer(200, INFO)], certificate=certificate
        ) as server:
            route_wire(monkeypatch, {(ADDRESS, 443): server.port}, trust=certificate[2])
            transport = EgressTransport(
                policy=overlay(policy), zone=ServiceZone(SERVICE), audit=audit
            )
            async with egress_client(transport) as client:
                return [await client.get(f"{BASE}/v1/info"), await client.get(f"{BASE}/v1/info")]

    direct, redirected = asyncio.run(main())
    assert direct.extensions[REDIRECT_HOPS_EXTENSION] == 0
    assert redirected.extensions[REDIRECT_HOPS_EXTENSION] == 1
    assert type(direct.extensions[REDIRECT_HOPS_EXTENSION]) is int


def test_a_5xx_with_no_redirect_proves_redirect_followed_false_and_is_degraded_evidence(
    policy: EgressPolicy,
    audit: AuditWriter,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Path, Path, Path],
) -> None:
    probe, server = _probe(policy, audit, monkeypatch, certificate, [Answer(503, b"{}")])
    error = probe.error
    assert type(error) is DependencyUnavailable and error.reason_code == "dependency_server_error"
    assert error.redirect_followed is False
    assert probe.degraded is True and probe.api_version is None
    assert len(server.requests) == 1


def test_a_5xx_after_a_same_host_redirect_has_redirect_followed_true_and_is_hard(
    policy: EgressPolicy,
    audit: AuditWriter,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Path, Path, Path],
) -> None:
    probe, server = _probe(policy, audit, monkeypatch, certificate, [REDIRECT, Answer(503)])
    error = probe.error
    assert type(error) is DependencyUnavailable and error.reason_code == "dependency_server_error"
    assert error.redirect_followed is True
    assert probe.degraded is False
    assert len(server.requests) == 2


def test_a_5xx_whose_extension_is_removed_reads_as_redirected(
    policy: EgressPolicy,
    audit: AuditWriter,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Path, Path, Path],
) -> None:
    async def main() -> httpx2.Response:
        async with StubServer([Answer(503, b"{}")], certificate=certificate) as server:
            route_wire(monkeypatch, {(ADDRESS, 443): server.port}, trust=certificate[2])
            transport = EgressTransport(
                policy=overlay(policy), zone=ServiceZone(SERVICE), audit=audit
            )
            async with egress_client(transport) as client:
                return await client.get(f"{BASE}/v1/info")

    response = asyncio.run(main())
    assert response.extensions.pop(REDIRECT_HOPS_EXTENSION) == 0
    with pytest.raises(DependencyUnavailable) as caught:
        services_module._json_object(SERVICE, response)
    assert caught.value.redirect_followed is True
    assert info_probe_degraded(caught.value, service=SERVICE) is False


@pytest.mark.parametrize("hops", [0, None, 1, 5, -1, True, False, "0", 0.0, [0]])
def test_check_status_reads_redirect_evidence_fail_closed(hops: Any) -> None:
    proven = type(hops) is int and hops == 0  # the int 0 is the one proof of "no redirect"
    assert redirect_followed(hops) is (not proven)
    with pytest.raises(DependencyUnavailable) as caught:
        check_status(SERVICE, 503, redirect_hops=hops)
    assert caught.value.reason_code == "dependency_server_error"
    assert caught.value.redirect_followed is (not proven)


def test_with_no_evidence_a_5xx_reads_as_redirected() -> None:
    with pytest.raises(DependencyUnavailable) as caught:
        check_status(SERVICE, 500)
    assert caught.value.redirect_followed is True
    assert DependencyUnavailable(SERVICE, "dependency_server_error").redirect_followed is True


@pytest.mark.parametrize("value", [0, 0.0, None, "", "false", (), [], {}, b""])
def test_only_the_bool_false_proves_redirect_free_a_falsy_stand_in_does_not(value: Any) -> None:
    """R13-4 E06: ``redirect_followed`` is read as proven redirect-free only for ``False``.

    A falsy non-bool (``0``, ``None``, ``""`` ...) is not a proof; it reads as followed, and a
    5xx that carries it is never ``degraded``.
    """
    error = DependencyUnavailable(SERVICE, "dependency_server_error", redirect_followed=value)
    assert error.redirect_followed is True
    assert info_probe_degraded(error, service=SERVICE) is False
    proven = DependencyUnavailable(SERVICE, "dependency_server_error", redirect_followed=False)
    assert proven.redirect_followed is False
    assert info_probe_degraded(proven, service=SERVICE) is True


# ------------------------------------------------------------------ the probe, end to end


@pytest.mark.parametrize(
    ("actions", "tls", "stall_connect", "phase", "degraded"),
    [
        ([SILENT], True, False, "awaiting_response", True),
        ([BODY_STALL], True, False, "reading_body", True),
        ([SILENT], True, True, "connect", False),
        ([HOLD], False, False, "tls", False),
        ([REDIRECT, SILENT], True, False, "unknown", False),  # reused connection, hops 1
    ],
)
def test_the_info_probe_is_degraded_only_for_a_post_tls_read_timeout_with_no_redirect(
    policy: EgressPolicy,
    audit: AuditWriter,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Path, Path, Path],
    actions: list[Any],
    tls: bool,
    stall_connect: bool,
    phase: str,
    degraded: bool,
) -> None:
    probe, _ = _probe(
        policy, audit, monkeypatch, certificate, actions, tls=tls, stall_connect=stall_connect
    )
    error = probe.error
    assert isinstance(error, DependencyUnavailable) and error.reason_code == "egress_timeout"
    assert error.timeout_phase == phase
    assert probe.degraded is degraded


def test_the_info_probe_answers_ok_and_asks_only_for_v1_info(
    policy: EgressPolicy,
    audit: AuditWriter,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Path, Path, Path],
) -> None:
    probe, server = _probe(policy, audit, monkeypatch, certificate, [Answer(200, INFO)])
    assert (probe.api_version, probe.error, probe.degraded) == ("1.1.0", None, False)
    [head] = server.requests
    assert head.startswith(b"GET /optimade/v1/info HTTP/1.1\r\n")


@pytest.mark.parametrize(
    ("actions", "reason"),
    [
        ([Answer(401)], "dependency_auth_failed"),
        ([Answer(403)], "dependency_auth_failed"),
        ([Answer(429)], "dependency_rate_limited"),
        ([Answer(404)], "dependency_unexpected_status"),
        ([Answer(200, b"[]")], "dependency_response_invalid"),
        ([Answer(302, headers=(("Location", "https://elsewhere.test/x"),))], "redirect_off_host"),
        ([REDIRECT], "redirect_limit"),
    ],
)
def test_every_other_probe_failure_is_hard(
    policy: EgressPolicy,
    audit: AuditWriter,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Path, Path, Path],
    actions: list[Any],
    reason: str,
) -> None:
    probe, _ = _probe(policy, audit, monkeypatch, certificate, actions)
    assert probe.error is not None and probe.error.reason_code == reason
    assert probe.degraded is False


# ------------------------------------------------------------------ the classification itself


def _timeout(phase: str = "awaiting_response", *, tls: bool = True, hops: int = 0,
             service: str = SERVICE) -> DependencyUnavailable:  # fmt: skip
    return DependencyUnavailable.timed_out(
        service, timeout_phase=phase, tls_verified=tls, hops=hops
    )


@pytest.mark.parametrize("phase", sorted(TIMEOUT_PHASES))
@pytest.mark.parametrize("tls", [True, False])
@pytest.mark.parametrize("hops", [0, 1, 3])
def test_only_a_verified_read_phase_with_no_redirect_is_degraded(
    phase: str, tls: bool, hops: int
) -> None:
    expected = phase in {"awaiting_response", "reading_body"} and tls and hops == 0
    assert info_probe_degraded(_timeout(phase, tls=tls, hops=hops), service=SERVICE) is expected


def test_the_degraded_phases_are_exactly_the_two_read_phases() -> None:
    assert frozenset({"awaiting_response", "reading_body"}) == DEGRADED_TIMEOUT_PHASES


class _Lying(DependencyUnavailable):
    """Its text names a degraded phase; its closed code does not."""

    def __str__(self) -> str:
        return "awaiting_response reading_body tls_verified=True hops=0"


def test_the_phase_is_read_from_the_code_never_from_message_text() -> None:
    lying = _Lying.timed_out(SERVICE, timeout_phase="unknown", tls_verified=True, hops=0)
    assert "awaiting_response" in str(lying)
    assert info_probe_degraded(lying, service=SERVICE) is False
    assert info_probe_degraded(_timeout(), service=SERVICE) is True


@pytest.mark.parametrize(
    "error",
    [
        DependencyUnavailable(SERVICE, "egress_timeout"),  # no evidence: never timed_out
        DependencyUnavailable(SERVICE, "egress_transport_error"),
        DependencyUnavailable(SERVICE, "dependency_unavailable"),
        DependencyUnavailable(SERVICE, "dependency_server_error"),  # redirect not proven
        DependencyUnavailable(SERVICE, "dependency_response_invalid", redirect_followed=False),
        DependencyAuthFailed(SERVICE),
        DependencyRateLimited(SERVICE),
        EgressRefused("redirect_limit", zone="service"),
        TimeoutError(),
        ValueError("awaiting_response"),
    ],
)
def test_every_other_error_is_hard(error: BaseException) -> None:
    assert info_probe_degraded(error, service=SERVICE) is False


@pytest.mark.parametrize(
    "service",
    ["materials-project", "ollama-daemon", "qdrant", "optimade-", "optimade-Bad", "optimadeoqmd",
     "unpaywall", ""],
)  # fmt: skip
def test_degraded_is_unreachable_for_any_non_optimade_service(service: str) -> None:
    perfect = _timeout(service=service)
    assert info_probe_degraded(perfect, service=service) is False
    server_error = DependencyUnavailable(
        service, "dependency_server_error", redirect_followed=False
    )
    assert info_probe_degraded(server_error, service=service) is False


def test_the_evidence_must_belong_to_the_service_asked_about() -> None:
    assert info_probe_degraded(_timeout(service="optimade-oqmd"), service="optimade-cod") is False
    assert info_probe_degraded(_timeout(service="optimade-oqmd"), service="optimade-oqmd") is True


def test_only_the_optimade_client_has_a_probe() -> None:
    assert not hasattr(MaterialsProjectClient, "probe")
    assert hasattr(OptimadeClient, "probe")


# ------------------------------------------------------------------ the policy is unchanged

# The package-only policy hash and the shipped zones.json bytes at 647007a/778d66a. Any change
# to a timeout, a host, a limit, the refused set or the daemon binding moves one; S-85's
# binding delta (v2: /v1/systemone in, /api/chat out) moved the hash deliberately;
# S-90's zone policy delta (martes.egress.zones/2: the `web` and `acquire`
# zones land with the loader's closed set, and the M2 service ids join the `service` hosts)
# moved both in the same class of deliberate move; S-91's transport delta (the `web`/`acquire`
# limits and the blocked-host set become enforced policy values inside describe()) moved the
# hash again, zones.json staying byte-identical. Raising the `daemon` zone wall from 300 s to
# 600 s (2026-12-11) was a deliberate policy change that moves both pins.
PACKAGE_POLICY_HASH = "bcd718a244ae0480210455f393648a5a960c7a77fae0403f8ee46055798d854c"
ZONES_JSON_SHA256 = "3d4b4a0b21c81b5848612e11a3beb6120956bf565d1e098fc46a43c43ae40f97"


def test_the_package_policy_hash_and_the_zone_timeouts_are_unchanged() -> None:
    policy = load_package_policy()
    assert policy.digest() == PACKAGE_POLICY_HASH
    zones = resources.files("martes.egress").joinpath("policy", "zones.json").read_bytes()
    assert hashlib.sha256(zones).hexdigest() == ZONES_JSON_SHA256
    assert policy.service.limits.timeout_seconds == 30.0
    assert policy.daemon.limits.timeout_seconds == 600.0
    assert policy.internal.limits.timeout_seconds == 30.0
