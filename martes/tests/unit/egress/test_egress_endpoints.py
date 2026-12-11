"""Endpoint pinning (floor check 2) and the ``internal`` zone against a capture listener.

Every lookup here is of a loopback literal or ``localhost``: no public name is resolved.
"""

from __future__ import annotations

import asyncio
import ipaddress

import httpx2
import pytest
from egress_support import CaptureListener, denials

from martes.audit import AuditWriter
from martes.egress import (
    DependencyUnavailable,
    EgressPolicy,
    EgressPolicyInvalid,
    EgressRefused,
    EgressTransport,
    InternalZone,
    egress_client,
    pin_daemon_endpoint,
    pin_internal_endpoint,
)
from martes.egress.endpoints import InternalEndpoint
from martes.state import Database


def _pin_daemon(policy: EgressPolicy, url: str, profile: str = "bare_host", **kw: str) -> object:
    return asyncio.run(
        pin_daemon_endpoint(url, profile=profile, refused=policy.refused, **kw)  # type: ignore[arg-type]
    )


@pytest.mark.parametrize(
    ("url", "address"),
    [
        ("http://127.0.0.1:11434", "127.0.0.1"),
        ("http://127.0.0.1:11434/", "127.0.0.1"),
        ("http://[::1]:11434", "::1"),
        ("http://127.1.2.3:11434", "127.1.2.3"),
    ],
)
def test_bare_host_loopback_endpoints_are_pinned(
    policy: EgressPolicy, url: str, address: str
) -> None:
    endpoint = _pin_daemon(policy, url)
    assert endpoint.address == ipaddress.ip_address(address)  # type: ignore[attr-defined]
    assert endpoint.port == 11434  # type: ignore[attr-defined]


def test_localhost_resolves_to_loopback_only(policy: EgressPolicy) -> None:
    endpoint = _pin_daemon(policy, "http://localhost:11434")
    assert endpoint.address.is_loopback  # type: ignore[attr-defined]


@pytest.mark.parametrize(
    ("url", "profile", "reason"),
    [
        ("https://ollama.com/v1", "bare_host", "endpoint_url_invalid"),
        ("https://127.0.0.1:11434", "bare_host", "endpoint_url_invalid"),
        ("http://127.0.0.1:11434/v1", "bare_host", "endpoint_url_invalid"),
        ("http://127.0.0.1:11434/?x=1", "bare_host", "endpoint_url_invalid"),
        ("http://u:p@127.0.0.1:11434", "bare_host", "endpoint_url_invalid"),
        ("http://ollama.com:11434", "bare_host", "daemon_endpoint_not_local"),
        ("http://8.8.8.8:11434", "bare_host", "daemon_endpoint_not_local"),
        ("http://192.168.1.20:11434", "bare_host", "daemon_endpoint_not_local"),
        ("http://10.0.0.2:11434", "bare_host", "daemon_endpoint_not_local"),
        ("http://0.0.0.0:11434", "bare_host", "daemon_endpoint_not_local"),
        ("http://host.docker.internal:11434", "bare_host", "daemon_endpoint_not_local"),
        ("http://127.0.0.1:11434", "container_profile", "daemon_endpoint_not_local"),
        ("http://localhost:11434", "container_profile", "daemon_endpoint_not_local"),
        ("http://192.168.65.254:11434", "container_profile", "daemon_endpoint_not_local"),
        ("http://127.0.0.1:11434", "cloud", "daemon_profile_unknown"),
    ],
)
def test_non_local_daemon_endpoints_are_refused(
    policy: EgressPolicy, url: str, profile: str, reason: str
) -> None:
    with pytest.raises(EgressRefused) as caught:
        _pin_daemon(policy, url, profile)
    assert caught.value.reason_code == reason
    assert caught.value.zone == "daemon"


def test_internal_endpoints_must_be_internal(policy: EgressPolicy) -> None:
    endpoint = asyncio.run(pin_internal_endpoint("http://127.0.0.1:6333", refused=policy.refused))
    assert endpoint.pinned_origin == "http://127.0.0.1:6333"
    for url, reason in [
        ("http://8.8.8.8:6333", "internal_endpoint_global"),
        ("http://127.0.0.1:6333/collections", "endpoint_url_invalid"),
        ("ftp://127.0.0.1:6333", "endpoint_url_invalid"),
    ]:
        with pytest.raises(EgressRefused) as caught:
            asyncio.run(pin_internal_endpoint(url, refused=policy.refused))
        assert caught.value.reason_code == reason


def test_a_global_internal_address_cannot_be_bound(
    policy: EgressPolicy, audit: AuditWriter
) -> None:
    endpoint = InternalEndpoint(
        host="qdrant", port=6333, address=ipaddress.ip_address("8.8.8.8"), scheme="http"
    )
    with pytest.raises(EgressPolicyInvalid):
        EgressTransport(policy=policy, zone=InternalZone(endpoint), audit=audit)


def test_the_internal_zone_admits_only_its_pinned_endpoint(
    policy: EgressPolicy, audit: AuditWriter, database: Database, run: str
) -> None:
    async def main() -> CaptureListener:
        async with CaptureListener() as listener:
            endpoint = await pin_internal_endpoint(
                f"http://127.0.0.1:{listener.port}", refused=policy.refused
            )
            transport = EgressTransport(policy=policy, zone=InternalZone(endpoint), audit=audit)
            async with egress_client(transport) as client:
                for url in (
                    f"http://localhost:{listener.port}/collections",
                    f"http://127.0.0.1:{listener.port + 1}/collections",
                    f"https://127.0.0.1:{listener.port}/collections",
                    f"http://u:p@127.0.0.1:{listener.port}/collections",
                ):
                    with pytest.raises(EgressRefused):
                        await client.get(url)
                with pytest.raises(EgressRefused) as caught:
                    await client.request("TRACE", f"{endpoint.origin}/collections")
                assert caught.value.reason_code == "method_not_allowed"
                assert listener.connections == 0
                with pytest.raises(DependencyUnavailable) as unavailable:
                    await client.get(
                        f"{endpoint.origin}/collections", headers={"api-key": "qdrant-key-1"}
                    )
                assert unavailable.value.service == "qdrant"
            await asyncio.sleep(0.05)
            return listener

    listener = asyncio.run(main())
    assert listener.connections == 1
    assert listener.text.startswith("GET /collections HTTP/1.1\r\n")
    assert "api-key: qdrant-key-1" in listener.text.lower()  # the owner's credential, to its host
    assert [d["reason_code"] for d in denials(database)] == [
        "endpoint_not_pinned",
        "endpoint_not_pinned",
        "endpoint_not_pinned",
        "userinfo_not_allowed",
        "method_not_allowed",
    ]
    assert {d["host_or_endpoint_id"] for d in denials(database)} == {"qdrant"}


def test_egress_client_refuses_any_other_transport() -> None:
    with pytest.raises(EgressPolicyInvalid):
        egress_client(httpx2.AsyncHTTPTransport())  # type: ignore[arg-type]
