"""The ``daemon`` zone and the run's ``GatePass`` (S-40; DoD 2 F-33 classifier limb; plan C-04).

The zone admits a request on a pass-required path while a pass of a designed kind is bound, and
the real ``GatePass`` (``martes.llm.gate``) is one. It widens nothing else: the path-and-model
binding holds under it, the classifier tag on ``/v1/systemone`` still needs no pass, and the
deleted native chat path stays unlisted for every tag. C-06 owns the run binding and the content
check (``tests/unit/llm``); the zone checks the pass kind only.

Every case runs against a loopback capture listener; a refused request reaches it with no byte.
The pass is built here with the issuer's private mint, which only ``tests/`` may reach.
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
    DaemonZone,
    DependencyUnavailable,
    EgressPolicy,
    EgressRefused,
    EgressTransport,
    egress_client,
    pass_scope,
    pin_daemon_endpoint,
)
from martes.llm import GatePass
from martes.llm import gate as gate_module
from martes.state import Database

REMOTE = "glm-5.3-flash:cloud"
EMBEDDING = "embeddinggemma-2:latest"
CLASSIFIER = "classifier-test:latest"
ROLE_TAGS: dict[str, Any] = {REMOTE: "remote", EMBEDDING: "embedding", CLASSIFIER: "classifier"}

Scenario = Callable[[httpx2.AsyncClient, str], Awaitable[None]]


def _gate_pass(run: str) -> GatePass:
    return GatePass(run_id=run, payload=("x",), _mint=gate_module._MINT)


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
    return json.dumps({"model": model, "messages": []}).encode()


def test_the_zone_admits_the_gate_pass_on_the_remote_chat_path(
    policy: EgressPolicy, audit: AuditWriter, database: Database, run: str
) -> None:
    async def scenario(client: httpx2.AsyncClient, origin: str) -> None:
        with pass_scope(_gate_pass(run)):
            with pytest.raises(DependencyUnavailable):  # the listener answers nothing
                await client.post(origin + "/v1/chat/completions", content=_body(REMOTE))

    listener = _run(policy, audit, scenario)
    assert listener.connections == 1
    assert listener.text.startswith("POST /v1/chat/completions HTTP/1.1\r\n")
    assert denials(database) == []


def test_the_classifier_tag_on_the_systemone_path_needs_no_pass(
    policy: EgressPolicy, audit: AuditWriter, database: Database, run: str
) -> None:
    async def scenario(client: httpx2.AsyncClient, origin: str) -> None:
        with pytest.raises(DependencyUnavailable):
            await client.post(origin + "/v1/systemone", content=_body(CLASSIFIER))
        with pass_scope(_gate_pass(run)):  # and a pass in scope changes nothing
            with pytest.raises(DependencyUnavailable):
                await client.post(origin + "/v1/systemone", content=_body(CLASSIFIER))

    listener = _run(policy, audit, scenario)
    assert listener.connections == 2 and denials(database) == []


@pytest.mark.parametrize(
    ("path", "model", "reason"),
    [
        # the deleted native chat path is unlisted for every tag: the path check precedes the
        # model check, so no tag's class is ever reached there
        ("/api/chat", REMOTE, "path_not_bound"),
        ("/api/chat", EMBEDDING, "path_not_bound"),
        ("/api/chat", CLASSIFIER, "path_not_bound"),
        ("/api/chat", "unknown:latest", "path_not_bound"),
        ("/v1/chat/completions", CLASSIFIER, "model_not_bound"),
        ("/v1/chat/completions", EMBEDDING, "model_not_bound"),
        ("/v1/chat/completions", "unknown:latest", "model_not_registered"),
        ("/api/embed", CLASSIFIER, "model_not_bound"),
        # F-33 (iii) at the classifier's own path: a configured wrong-class tag is model_not_bound
        # (known, wrong class); a tag no role holds is model_not_registered.
        ("/v1/systemone", REMOTE, "model_not_bound"),
        ("/v1/systemone", EMBEDDING, "model_not_bound"),
        ("/v1/systemone", "unknown:latest", "model_not_registered"),
    ],
)
def test_the_gate_pass_widens_no_path_or_model_binding(
    policy: EgressPolicy,
    audit: AuditWriter,
    database: Database,
    run: str,
    path: str,
    model: str,
    reason: str,
) -> None:
    async def scenario(client: httpx2.AsyncClient, origin: str) -> None:
        with pass_scope(_gate_pass(run)):
            with pytest.raises(EgressRefused) as caught:
                await client.post(origin + path, content=_body(model))
        assert caught.value.reason_code == reason

    listener = _run(policy, audit, scenario)
    assert listener.connections == 0 and listener.received == b""
    assert [d["reason_code"] for d in denials(database)] == [reason]


def test_the_gate_pass_does_not_open_an_unbound_path(
    policy: EgressPolicy, audit: AuditWriter, database: Database, run: str
) -> None:
    async def scenario(client: httpx2.AsyncClient, origin: str) -> None:
        with pass_scope(_gate_pass(run)):
            for method, path in (
                ("POST", "/api/generate"),
                ("POST", "/api/pull"),
                ("POST", "/v1/completions"),
                ("DELETE", "/api/delete"),
            ):
                with pytest.raises(EgressRefused) as caught:
                    await client.request(method, origin + path, content=_body(REMOTE))
                assert caught.value.reason_code == "path_not_bound"

    listener = _run(policy, audit, scenario)
    assert listener.connections == 0
