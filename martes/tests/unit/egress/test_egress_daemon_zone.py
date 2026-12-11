"""The ``daemon`` zone against a loopback capture listener (design T-4 binding table; F-33).

Every non-bound path, every admin path, a wrong method, an unregistered tag, a tag on a path not
bound to it, a query string, another host or port, and a remote-role chat with no pass are each
refused before any byte reaches the listener. The deleted native chat path (``/api/chat``) is the
unlisted-path case for every tag (G1a6 F-33 (ii)): the path check precedes the model check.
Admitted requests reach it with the credential headers stripped. Every refusal is an
``egress_denied`` C-22 row.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import Awaitable, Callable
from typing import Any

import httpx2
import pytest
from egress_support import CaptureListener, denials

from martes.audit import AuditWriter
from martes.egress import (
    DaemonPass,
    DaemonZone,
    DependencyUnavailable,
    EgressPolicy,
    EgressPolicyInvalid,
    EgressRefused,
    EgressTransport,
    GatePassMissing,
    egress_client,
    pass_scope,
    pin_daemon_endpoint,
)
from martes.egress.endpoints import DaemonEndpoint
from martes.obs import counter
from martes.state import Database

REMOTE = "glm-5.3-flash:cloud"
EMBEDDING = "embeddinggemma-2:latest"
CLASSIFIER = "classifier-test:latest"
ROLE_TAGS: dict[str, Any] = {REMOTE: "remote", EMBEDDING: "embedding", CLASSIFIER: "classifier"}


class StructuredInputPass(DaemonPass):
    """A test-side instance of the pass kind C-06 builds (constructed here, under tests/)."""

    pass_kind = "StructuredInputPass"  # noqa: S105 - a pass kind name, not a secret


Scenario = Callable[[httpx2.AsyncClient, str], Awaitable[None]]


def _run(policy: EgressPolicy, audit: AuditWriter, scenario: Scenario) -> CaptureListener:
    async def main() -> CaptureListener:
        async with CaptureListener() as listener:
            endpoint = await pin_daemon_endpoint(
                f"http://127.0.0.1:{listener.port}", profile="bare_host", refused=policy.refused
            )
            transport = EgressTransport(
                policy=policy, zone=DaemonZone(endpoint, ROLE_TAGS), audit=audit
            )
            async with egress_client(transport) as client:
                await scenario(client, endpoint.origin)
            await asyncio.sleep(0.05)
            return listener

    return asyncio.run(main())


def _body(model: str) -> bytes:
    return json.dumps({"model": model, "messages": [], "input": "x"}).encode()


REFUSED: list[tuple[str, str, bytes | None, str]] = [
    # Admin and other unbound paths (T-4: pull, create, copy, delete, push, show, generate, ...).
    ("POST", "/api/pull", _body(REMOTE), "path_not_bound"),
    ("POST", "/api/push", _body(REMOTE), "path_not_bound"),
    ("POST", "/api/create", _body(REMOTE), "path_not_bound"),
    ("POST", "/api/copy", b'{"source":"a","destination":"b"}', "path_not_bound"),
    ("DELETE", "/api/delete", _body(REMOTE), "path_not_bound"),
    ("POST", "/api/show", _body(EMBEDDING), "path_not_bound"),
    ("POST", "/api/generate", _body(EMBEDDING), "path_not_bound"),
    ("POST", "/api/embeddings", _body(EMBEDDING), "path_not_bound"),
    ("GET", "/api/ps", None, "path_not_bound"),
    ("HEAD", "/api/blobs/sha256:00", None, "path_not_bound"),
    ("POST", "/api/blobs/sha256:00", b"x", "path_not_bound"),
    ("POST", "/api/signin", None, "path_not_bound"),
    ("POST", "/api/signout", None, "path_not_bound"),
    ("GET", "/v1/models", None, "path_not_bound"),
    ("POST", "/v1/embeddings", _body(EMBEDDING), "path_not_bound"),
    ("POST", "/v1/completions", _body(REMOTE), "path_not_bound"),
    ("POST", "/v1/chat/completions/", _body(REMOTE), "path_not_bound"),
    ("GET", "/", None, "path_not_bound"),
    ("GET", "/api/tags/", None, "path_not_bound"),
    # The deleted native chat path: unlisted, so unlisted for every tag (G1a6 F-33 (ii); the
    # path check precedes the model check, so no tag's class is ever reached).
    ("POST", "/api/chat", _body(REMOTE), "path_not_bound"),
    ("POST", "/api/chat", _body(EMBEDDING), "path_not_bound"),
    ("POST", "/api/chat", _body(CLASSIFIER), "path_not_bound"),
    ("POST", "/api/chat", _body("unknown:latest"), "path_not_bound"),
    # Bound paths, wrong method or body.
    ("POST", "/api/tags", b"{}", "method_not_allowed"),
    ("GET", "/v1/chat/completions", None, "method_not_allowed"),
    ("DELETE", "/api/embed", None, "method_not_allowed"),
    # Query strings.
    ("GET", "/api/tags?name=x", None, "query_not_allowed"),
    ("GET", "/api/version?x=1", None, "query_not_allowed"),
    # The binding table (F-33 (iii): three distinct codes at the classifier's own path).
    ("POST", "/api/embed", _body("unknown:latest"), "model_not_registered"),
    ("POST", "/api/embed", _body(REMOTE), "model_not_bound"),
    ("POST", "/v1/systemone", _body("unknown:latest"), "model_not_registered"),
    ("POST", "/v1/systemone", _body(EMBEDDING), "model_not_bound"),
    ("POST", "/v1/systemone", _body(REMOTE), "model_not_bound"),
    ("POST", "/v1/chat/completions", _body(EMBEDDING), "model_not_bound"),
    ("POST", "/v1/chat/completions", _body(CLASSIFIER), "model_not_bound"),
    ("POST", "/api/embed", b"not json", "body_invalid"),
    ("POST", "/api/embed", b'{"input":"x"}', "body_invalid"),
    ("POST", "/api/embed", b'["model"]', "body_invalid"),
]


@pytest.mark.parametrize(("method", "path", "body", "reason"), REFUSED)
def test_refused_before_any_byte(
    policy: EgressPolicy,
    audit: AuditWriter,
    database: Database,
    run: str,
    method: str,
    path: str,
    body: bytes | None,
    reason: str,
) -> None:
    async def scenario(client: httpx2.AsyncClient, origin: str) -> None:
        with pass_scope(StructuredInputPass()):
            with pytest.raises(EgressRefused) as caught:
                await client.request(method, origin + path, content=body)
        assert caught.value.reason_code == reason
        assert caught.value.zone == "daemon"

    listener = _run(policy, audit, scenario)
    assert listener.connections == 0 and listener.received == b""
    assert denials(database) == [
        {"zone": "daemon", "host_or_endpoint_id": "daemon", "reason_code": reason}
    ]


def test_remote_chat_without_a_pass_is_refused_before_any_byte(
    policy: EgressPolicy, audit: AuditWriter, database: Database, run: str
) -> None:
    async def scenario(client: httpx2.AsyncClient, origin: str) -> None:
        with pytest.raises(GatePassMissing):
            await client.post(origin + "/v1/chat/completions", content=_body(REMOTE))

    listener = _run(policy, audit, scenario)
    assert listener.connections == 0
    assert denials(database)[0]["reason_code"] == "gate_pass_missing"


@pytest.mark.parametrize("origin", ["http://localhost:{port}", "http://127.0.0.2:{port}"])
def test_another_host_or_port_is_refused(
    policy: EgressPolicy, audit: AuditWriter, database: Database, run: str, origin: str
) -> None:
    async def scenario(client: httpx2.AsyncClient, pinned: str) -> None:
        port = int(pinned.rsplit(":", 1)[1])
        for url in (
            origin.format(port=port) + "/api/tags",
            f"http://127.0.0.1:{port + 1}/api/tags",
        ):
            with pytest.raises(EgressRefused) as caught:
                await client.get(url)
            assert caught.value.reason_code == "endpoint_not_pinned"

    listener = _run(policy, audit, scenario)
    assert listener.connections == 0
    assert [d["reason_code"] for d in denials(database)] == ["endpoint_not_pinned"] * 2


def test_bound_requests_reach_the_daemon_with_credentials_stripped(
    policy: EgressPolicy, audit: AuditWriter, database: Database, run: str
) -> None:
    admitted = counter("egress_daemon_admitted_count")
    before = admitted.value(path="/v1/chat/completions", model_tag=REMOTE)

    async def scenario(client: httpx2.AsyncClient, origin: str) -> None:
        headers = {"Authorization": "Bearer ollama", "X-API-Key": "k1", "Cookie": "c=1"}
        with pass_scope(StructuredInputPass()):
            with pytest.raises(DependencyUnavailable) as caught:
                await client.post(
                    origin + "/v1/chat/completions", content=_body(REMOTE), headers=headers
                )
        assert caught.value.service == "ollama-daemon"
        assert caught.value.reason_code == "egress_transport_error"

    listener = _run(policy, audit, scenario)
    assert listener.connections == 1
    head = listener.text.lower()
    assert head.startswith("post /v1/chat/completions http/1.1\r\n")
    assert "\r\nhost: 127.0.0.1:" in head
    for name in ("authorization", "x-api-key", "cookie"):
        assert f"\r\n{name}:" not in head
    assert REMOTE in listener.text
    assert admitted.value(path="/v1/chat/completions", model_tag=REMOTE) == before + 1
    assert denials(database) == []


@pytest.mark.parametrize(
    ("method", "path", "body"),
    [
        ("GET", "/api/tags", None),
        ("GET", "/api/version", None),
        ("POST", "/api/embed", _body(EMBEDDING)),
        # F-33 (i): the classifier tag on its bound path, no pass in context (classification
        # precedes the gate), and a pass in scope changes nothing.
        ("POST", "/v1/systemone", _body(CLASSIFIER)),
    ],
)
def test_each_other_bound_path_is_admitted(
    policy: EgressPolicy,
    audit: AuditWriter,
    database: Database,
    run: str,
    method: str,
    path: str,
    body: bytes | None,
) -> None:
    async def scenario(client: httpx2.AsyncClient, origin: str) -> None:
        with pytest.raises(DependencyUnavailable):
            await client.request(method, origin + path, content=body)

    listener = _run(policy, audit, scenario)
    assert listener.connections == 1
    assert listener.text.startswith(f"{method} {path} HTTP/1.1\r\n")
    assert denials(database) == []


def test_a_global_daemon_address_cannot_be_bound(policy: EgressPolicy, audit: AuditWriter) -> None:
    import ipaddress

    endpoint = DaemonEndpoint(
        host="ollama.example", port=443, address=ipaddress.ip_address("8.8.8.8")
    )
    with pytest.raises(EgressPolicyInvalid):
        EgressTransport(policy=policy, zone=DaemonZone(endpoint, ROLE_TAGS), audit=audit)


def test_pass_types_must_be_named_as_their_kind() -> None:
    with pytest.raises(TypeError):

        class AnyPass(DaemonPass):
            pass_kind = "StructuredInputPass"  # noqa: S105

    with pytest.raises(TypeError):

        class GatePass(DaemonPass):
            pass_kind = "SomethingElse"  # noqa: S105

    with pytest.raises(TypeError):
        DaemonPass()
