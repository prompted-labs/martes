"""Where the zone's time cap ran out: ``timeout_phase``, ``tls_verified`` and ``hops`` (S-05 delta).

S-26 egress ruling, condition 1-3 and the mandatory tests. Every stall below is real: a loopback
server (TLS with a throwaway certificate, or plain) that stops at a chosen point, reached through
the real ``EgressTransport``, the real httpcore2 connection and the real tracer. The seam
(``egress_tls.route_wire``) only maps the pinned address to 127.0.0.1 and trusts the test
certificate; verification and the hostname check stay on. Martes's own stages (``resolve``,
``rate_limit_wait``) stall at their own boundary (the resolver, the per-host limiter).
"""

from __future__ import annotations

import asyncio
import gc
import json
import logging
import time
import types
import weakref
from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import Any

import httpcore2
import httpx2
import pytest
from egress_support import chain_rows
from egress_tls import (
    ADDRESS,
    ALT_ADDRESS,
    ALT_HOST,
    BODY_STALL,
    HOLD,
    HOST,
    OTHER_HOST,
    SERVICE,
    SILENT,
    STALL,
    TIMEOUT,
    Answer,
    StubServer,
    make_certificate,
    overlay,
    route_wire,
    rule,
)

from martes.audit import AuditWriter
from martes.egress import (
    TIMEOUT_PHASES,
    DependencyUnavailable,
    EgressPolicy,
    EgressTransport,
    ServiceZone,
    egress_client,
    info_probe_degraded,
)
from martes.egress import transport as transport_module
from martes.egress.ratelimit import HostRateLimiter
from martes.obs.handlers import MartesFormatter
from martes.obs.schema import validate_log_record
from martes.state import Database

URL = f"https://{HOST}/optimade/v1/info"
ALT_URL = f"https://{ALT_HOST}/optimade/v1/info"
SENTINEL = "sentinel-credential-c04-delta"  # noqa: S105 (a marker, not a credential)


@pytest.fixture(scope="module")
def certificate(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, Path, Path]:
    return make_certificate(tmp_path_factory.mktemp("egress_tls"), [HOST, ALT_HOST])


@pytest.fixture(scope="module")
def other_certificate(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, Path, Path]:
    return make_certificate(tmp_path_factory.mktemp("egress_tls_other"), [OTHER_HOST])


def _transport(policy: EgressPolicy, audit: AuditWriter) -> EgressTransport:
    return EgressTransport(policy=policy, zone=ServiceZone(SERVICE), audit=audit)


async def _failure(client: httpx2.AsyncClient, url: str = URL, **kw: Any) -> BaseException:
    with pytest.raises(Exception) as caught:  # noqa: PT011 (the class is asserted by the caller)
        await client.request(kw.pop("method", "GET"), url, **kw)
    return caught.value


def _assert_timeout(error: BaseException, phase: str, *, tls_verified: bool, hops: int) -> None:
    assert type(error) is DependencyUnavailable, repr(error)
    assert error.reason_code == "egress_timeout" and error.service == SERVICE
    assert (error.timeout_phase, error.tls_verified, error.hops) == (phase, tls_verified, hops)
    assert error.redirect_followed is (hops != 0)
    assert str(error) == "a dependency is unavailable"  # unchanged; no phase in the text
    assert error.args == ("a dependency is unavailable",)


# ------------------------------------------------------------------ the wire phases, one each


@pytest.mark.parametrize(
    ("phase", "tls_verified"),
    [
        ("connect", False),
        ("tls", False),
        ("request_send", True),
        ("awaiting_response", True),
        ("reading_body", True),
    ],
)
def test_a_stall_at_each_wire_phase_is_named_with_its_tls_state(
    policy: EgressPolicy,
    audit: AuditWriter,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Path, Path, Path],
    phase: str,
    tls_verified: bool,
) -> None:
    script = {
        "connect": ([SILENT], certificate),  # never reached: the connect never completes
        "tls": ([HOLD], None),  # a plain listener: the TCP accept happens, no handshake
        "request_send": ([HOLD], certificate),  # handshake, then never reads the body
        "awaiting_response": ([SILENT], certificate),
        "reading_body": ([BODY_STALL], certificate),
    }
    actions, server_certificate = script[phase]
    kw: dict[str, Any] = {}
    if phase == "request_send":
        kw = {"method": "POST", "content": b"x" * (32 * 1024 * 1024)}

    async def main() -> tuple[BaseException, float, int]:
        async with StubServer(actions, certificate=server_certificate) as server:
            routes: dict[Any, Any] = {(ADDRESS, 443): STALL if phase == "connect" else server.port}
            route_wire(monkeypatch, routes, trust=certificate[2])
            async with egress_client(_transport(overlay(policy), audit)) as client:
                started = time.monotonic()
                error = await _failure(client, **kw)
                return error, time.monotonic() - started, server.connections

    error, elapsed, connections = asyncio.run(main())
    _assert_timeout(error, phase, tls_verified=tls_verified, hops=0)
    assert TIMEOUT <= elapsed < TIMEOUT + 2.0  # the zone's one cap; nothing retried
    assert connections == (0 if phase == "connect" else 1)  # no extra connection
    expected_degraded = phase in ("awaiting_response", "reading_body")
    assert info_probe_degraded(error, service=SERVICE) is expected_degraded


def test_a_rate_limit_wait_past_the_deadline_is_rate_limit_wait_and_sends_nothing(
    policy: EgressPolicy,
    audit: AuditWriter,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Path, Path, Path],
) -> None:
    async def main() -> tuple[BaseException, int]:
        async with StubServer([SILENT], certificate=certificate) as server:
            wire = route_wire(monkeypatch, {(ADDRESS, 443): server.port}, trust=certificate[2])
            transport = _transport(overlay(policy), audit)
            # One slot per minute, already taken: the next wait (~60 s) is inside the limiter's
            # own cap but far past the zone deadline.
            limiter = HostRateLimiter(1, service=SERVICE, max_wait_seconds=120.0)
            await limiter.acquire(HOST)
            monkeypatch.setattr(transport, "_limiter", limiter)
            async with egress_client(transport) as client:
                error = await _failure(client)
            return error, len(wire.connects) + server.connections

    error, sent = asyncio.run(main())
    _assert_timeout(error, "rate_limit_wait", tls_verified=False, hops=0)
    assert sent == 0
    assert info_probe_degraded(error, service=SERVICE) is False


def test_a_resolver_stall_is_resolve_and_sends_nothing(
    policy: EgressPolicy, audit: AuditWriter, monkeypatch: pytest.MonkeyPatch
) -> None:
    lookups: list[str] = []

    async def stalled(host: str, port: int, *, service: str) -> tuple[Any, ...]:
        lookups.append(host)
        await asyncio.Event().wait()
        raise AssertionError("unreachable")

    monkeypatch.setattr(transport_module, "resolve", stalled)
    wire = route_wire(monkeypatch, {}, trust=None)

    async def main() -> BaseException:
        async with egress_client(_transport(overlay(policy, [rule(address=None)]), audit)) as c:
            return await _failure(c)

    error = asyncio.run(main())
    _assert_timeout(error, "resolve", tls_verified=False, hops=0)
    assert lookups == [HOST] and wire.connects == []
    assert info_probe_degraded(error, service=SERVICE) is False


# ------------------------------------------------------------------ hard failures stay hard


@pytest.mark.parametrize("trusted", ["other_host_trusted", "untrusted"])
def test_a_certificate_or_hostname_mismatch_is_a_transport_error_never_a_timeout_code(
    policy: EgressPolicy,
    audit: AuditWriter,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Path, Path, Path],
    other_certificate: tuple[Path, Path, Path],
    trusted: str,
) -> None:
    trust = other_certificate[2] if trusted == "other_host_trusted" else certificate[2]

    async def main() -> tuple[BaseException, int]:
        async with StubServer([Answer(200, b"{}")], certificate=other_certificate) as server:
            route_wire(monkeypatch, {(ADDRESS, 443): server.port}, trust=trust)
            async with egress_client(_transport(overlay(policy), audit)) as client:
                return await _failure(client), len(server.requests)

    error, requests = asyncio.run(main())
    assert type(error) is DependencyUnavailable
    assert error.reason_code == "egress_transport_error"
    assert (error.timeout_phase, error.tls_verified, error.hops) == (None, False, None)
    assert error.redirect_followed is True
    assert requests == 0  # nothing was sent over the unverified session
    assert info_probe_degraded(error, service=SERVICE) is False


def test_a_timeout_on_the_hop_after_a_same_host_redirect_has_hops_1_and_is_hard(
    policy: EgressPolicy,
    audit: AuditWriter,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Path, Path, Path],
) -> None:
    redirect = Answer(302, headers=(("Location", "/optimade/v1/other"),), close=True)

    async def main() -> tuple[BaseException, StubServer]:
        async with StubServer([redirect, SILENT], certificate=certificate) as server:
            route_wire(monkeypatch, {(ADDRESS, 443): server.port}, trust=certificate[2])
            async with egress_client(_transport(overlay(policy), audit)) as client:
                return await _failure(client), server

    error, server = asyncio.run(main())
    # The second hop opened its own verified session (the first closed), so the phase is
    # established; only ``hops`` makes it hard.
    _assert_timeout(error, "awaiting_response", tls_verified=True, hops=1)
    assert server.connections == 2 and len(server.requests) == 2
    assert info_probe_degraded(error, service=SERVICE) is False


def test_a_stall_on_a_reused_pooled_connection_is_unknown_and_hard(
    policy: EgressPolicy,
    audit: AuditWriter,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Path, Path, Path],
) -> None:
    """A reused connection shows no ``connect_tcp`` or ``start_tls`` in the hop's trace."""

    async def main() -> tuple[int, BaseException, int]:
        async with StubServer([Answer(200, b"{}"), SILENT], certificate=certificate) as server:
            route_wire(monkeypatch, {(ADDRESS, 443): server.port}, trust=certificate[2])
            async with egress_client(_transport(overlay(policy), audit)) as client:
                first = await client.get(URL)
                return first.status_code, await _failure(client), server.connections

    status, error, connections = asyncio.run(main())
    assert status == 200 and connections == 1
    _assert_timeout(error, "unknown", tls_verified=False, hops=0)
    assert info_probe_degraded(error, service=SERVICE) is False


# ------------------------------------------------------------------ per-call, per-hop state


def test_two_concurrent_requests_stalled_in_different_phases_each_report_their_own(
    policy: EgressPolicy,
    audit: AuditWriter,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Path, Path, Path],
) -> None:
    rules = [rule(HOST, ADDRESS), rule(ALT_HOST, ALT_ADDRESS)]

    async def main() -> list[BaseException]:
        async with (
            StubServer([HOLD]) as no_handshake,
            StubServer([SILENT], certificate=certificate) as silent,
        ):
            routes = {(ADDRESS, 443): no_handshake.port, (ALT_ADDRESS, 443): silent.port}
            route_wire(monkeypatch, routes, trust=certificate[2])
            async with egress_client(_transport(overlay(policy, rules), audit)) as client:
                results = await asyncio.gather(
                    client.get(URL), client.get(ALT_URL), return_exceptions=True
                )
        return [r for r in results if isinstance(r, BaseException)]

    tls_stall, response_stall = asyncio.run(main())
    _assert_timeout(tls_stall, "tls", tls_verified=False, hops=0)
    _assert_timeout(response_stall, "awaiting_response", tls_verified=True, hops=0)


class _RecordingTrace(transport_module._HopTrace):
    """The product tracer, unchanged; each instance is kept so the test can inspect it."""

    __slots__ = ()
    made: list[transport_module._HopTrace] = []  # noqa: RUF012 (a test registry)

    def __init__(self) -> None:
        super().__init__()
        _RecordingTrace.made.append(self)


class _RecordingCall(transport_module._CallState):
    __slots__ = ()
    made: list[transport_module._CallState] = []  # noqa: RUF012 (a test registry)

    def __init__(self) -> None:
        super().__init__()
        _RecordingCall.made.append(self)


_OPAQUE = (
    type,
    types.ModuleType,
    types.FunctionType,
    types.BuiltinFunctionType,
    types.MethodType,
    types.CodeType,
)


def _reachable(root: object) -> Iterator[object]:
    """Every object reachable from ``root``'s own data (types, modules and code not followed)."""
    seen: set[int] = set()
    stack = [root]
    while stack:
        obj = stack.pop()
        if id(obj) in seen:
            continue
        seen.add(id(obj))
        yield obj
        if not isinstance(obj, _OPAQUE):
            stack.extend(gc.get_referents(obj))


def _holds_secret(obj: object) -> bool:
    if isinstance(obj, httpcore2.Request | httpx2.Request | httpx2.Headers | BaseException):
        return True
    if isinstance(obj, str | bytes | bytearray):
        return SENTINEL in (obj if isinstance(obj, str) else bytes(obj).decode("latin-1"))
    return isinstance(obj, dict) and ("request" in obj or "exception" in obj)


def test_the_tracer_keeps_no_request_header_or_credential_and_nothing_leaks_it(
    policy: EgressPolicy,
    audit: AuditWriter,
    database: Database,
    run: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    certificate: tuple[Path, Path, Path],
) -> None:
    _RecordingTrace.made.clear()
    _RecordingCall.made.clear()
    monkeypatch.setattr(transport_module, "_HopTrace", _RecordingTrace)
    monkeypatch.setattr(transport_module, "_CallState", _RecordingCall)

    async def main() -> tuple[BaseException, StubServer]:
        async with StubServer([SILENT], certificate=certificate) as server:
            route_wire(monkeypatch, {(ADDRESS, 443): server.port}, trust=certificate[2])
            async with egress_client(_transport(overlay(policy), audit)) as client:
                return await _failure(client, headers={"x-api-key": SENTINEL}), server

    with caplog.at_level(logging.DEBUG, logger="martes"):
        error, server = asyncio.run(main())
    _assert_timeout(error, "awaiting_response", tls_verified=True, hops=0)
    assert SENTINEL.encode() in server.requests[0]  # the header did go out, to the rule host
    assert len(_RecordingTrace.made) == 1 and len(_RecordingCall.made) == 1
    for root in (*_RecordingTrace.made, *_RecordingCall.made):
        leaks = [type(o).__name__ for o in _reachable(root) if _holds_secret(o)]
        assert leaks == [], leaks
    # The exception's own fields, the log lines, the audit chain and the store's files.
    assert SENTINEL not in repr(vars(error)) + repr(error.args) + str(error) + repr(error)
    assert all(SENTINEL not in record.getMessage() for record in caplog.records)
    assert all(SENTINEL not in MartesFormatter().format(r) for r in caplog.records)
    assert all(SENTINEL not in json.dumps(dict(row.fields)) for row in chain_rows(database))
    for path in (tmp_path / "data").rglob("*"):
        if path.is_file():
            assert SENTINEL.encode() not in path.read_bytes(), path.name


def test_a_caller_supplied_trace_extension_is_never_called_or_honoured(
    policy: EgressPolicy,
    audit: AuditWriter,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Path, Path, Path],
) -> None:
    calls: list[str] = []

    async def foreign(name: str, info: object) -> None:
        calls.append(name)

    async def main() -> BaseException:
        async with StubServer([SILENT], certificate=certificate) as server:
            route_wire(monkeypatch, {(ADDRESS, 443): server.port}, trust=certificate[2])
            async with egress_client(_transport(overlay(policy), audit)) as client:
                return await _failure(client, extensions={"trace": foreign})

    error = asyncio.run(main())
    assert calls == []
    _assert_timeout(error, "awaiting_response", tls_verified=True, hops=0)


class _Exploding(Mapping[str, tuple[str, str]]):
    """Stands in for the tracer's event table and fails on every lookup."""

    def __getitem__(self, key: str) -> tuple[str, str]:
        raise RuntimeError("the tracer's table failed")

    def __iter__(self) -> Iterator[str]:
        return iter(())

    def __len__(self) -> int:
        return 0


def test_a_tracer_that_fails_inside_gives_unknown_and_leaves_the_request_unchanged(
    policy: EgressPolicy,
    audit: AuditWriter,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Path, Path, Path],
) -> None:
    monkeypatch.setattr(transport_module, "_TRACE_EVENTS", _Exploding())
    body = b'{"meta": {"api_version": "1.1.0"}}'

    async def main() -> tuple[httpx2.Response, BaseException]:
        async with StubServer(
            [Answer(200, body, close=True), SILENT], certificate=certificate
        ) as s:
            route_wire(monkeypatch, {(ADDRESS, 443): s.port}, trust=certificate[2])
            async with egress_client(_transport(overlay(policy), audit)) as client:
                return await client.get(URL), await _failure(client)

    response, error = asyncio.run(main())
    assert response.status_code == 200 and response.content == body  # behaviour unchanged
    _assert_timeout(error, "unknown", tls_verified=False, hops=0)
    assert info_probe_degraded(error, service=SERVICE) is False


def test_a_timeout_log_line_validates_and_adds_no_field(
    policy: EgressPolicy,
    audit: AuditWriter,
    run: str,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    certificate: tuple[Path, Path, Path],
) -> None:
    async def main() -> None:
        async with StubServer([SILENT], certificate=certificate) as server:
            route_wire(monkeypatch, {(ADDRESS, 443): server.port}, trust=certificate[2])
            async with egress_client(_transport(overlay(policy), audit)) as client:
                await _failure(client)

    with caplog.at_level(logging.DEBUG, logger="martes.egress"):
        asyncio.run(main())
    lines = []
    for record in caplog.records:
        if record.name.startswith("martes.egress"):
            parsed = json.loads(MartesFormatter().format(record))
            assert validate_log_record(parsed) == [], parsed
            lines.append(parsed)
    [line] = [x for x in lines if x["event"] == "egress_dependency_unavailable"]
    assert line["reason_code"] == "egress_timeout"
    assert line["error_type"] == "DependencyUnavailable"
    assert line["endpoint_id"] == SERVICE
    assert not {"timeout_phase", "tls_verified", "hops"} & set(line)


# ------------------------------------------------------------------ the tracer itself


def _drive(tracer: transport_module._HopTrace, *names: str, info: object = None) -> None:
    """Feed events; each callback must finish on its first step (it never awaits)."""
    for name in names:
        coroutine = tracer(name, info if info is not None else {})
        with pytest.raises(StopIteration):
            coroutine.send(None)


_HANDSHAKE = (
    "connection.connect_tcp.started",
    "connection.connect_tcp.complete",
    "connection.start_tls.started",
    "connection.start_tls.complete",
)


@pytest.mark.parametrize(
    ("events", "expected"),
    [
        ((), ("unknown", False)),
        (("connection.connect_tcp.started",), ("connect", False)),
        (("connection.connect_tcp.started", "connection.connect_tcp.failed"), ("connect", False)),
        (_HANDSHAKE[:3], ("tls", False)),
        ((*_HANDSHAKE[:3], "connection.start_tls.failed"), ("tls", False)),
        (_HANDSHAKE, ("unknown", True)),
        ((*_HANDSHAKE, "http11.send_request_headers.started"), ("request_send", True)),
        (
            (
                *_HANDSHAKE,
                "http11.send_request_headers.started",
                "http11.send_request_headers.complete",
                "http11.send_request_body.started",
            ),
            ("request_send", True),
        ),
        (
            (*_HANDSHAKE, "http11.receive_response_headers.started"),
            ("awaiting_response", True),
        ),
        (
            (
                *_HANDSHAKE,
                "http11.receive_response_headers.started",
                "http11.receive_response_headers.failed",
                "http11.response_closed.started",
                "http11.response_closed.complete",
            ),
            ("awaiting_response", True),
        ),
        (
            (
                *_HANDSHAKE,
                "http11.receive_response_headers.started",
                "http11.receive_response_headers.complete",
                "http11.receive_response_body.started",
            ),
            ("reading_body", True),
        ),
        # A reused connection: http11 events with no connect_tcp in this hop.
        (("http11.receive_response_headers.started",), ("unknown", False)),
        # Outside the closed set: the hop is unknown, whatever came before.
        (
            (*_HANDSHAKE, "http11.receive_response_headers.started", "http2.x.started"),
            ("unknown", False),
        ),
        ((*_HANDSHAKE, "connection.retry.started"), ("unknown", False)),
        ((*_HANDSHAKE, "http11.receive_response_headers.started.extra"), ("unknown", False)),
    ],
)
def test_the_tracer_maps_the_closed_event_set_to_a_phase(
    events: tuple[str, ...], expected: tuple[str, bool]
) -> None:
    tracer = transport_module._HopTrace()
    _drive(tracer, *events)
    assert tracer.evidence() == expected


def test_the_tracer_never_keeps_info_or_the_name_object_and_never_raises() -> None:
    class Info:
        """A stand-in for httpcore2's ``info`` dict (weak-referenceable)."""

    tracer = transport_module._HopTrace()
    info = Info()
    ref = weakref.ref(info)
    _drive(tracer, *_HANDSHAKE, info=info)
    del info
    gc.collect()
    assert ref() is None  # nothing the tracer holds keeps ``info`` alive
    weird = transport_module._HopTrace()
    _drive(weird, "connection.connect_tcp.started")
    for odd in (None, 7, b"connection.connect_tcp.complete", ["x"]):
        coroutine = weird(odd, {})
        with pytest.raises(StopIteration):
            coroutine.send(None)
    assert weird.evidence() == ("unknown", False)


def test_each_hop_gets_a_fresh_tracer_and_the_call_state_is_not_on_the_transport() -> None:
    first, second = transport_module._CallState(), transport_module._CallState()
    assert first is not second and first.hops == second.hops == 0
    assert set(transport_module._HopTrace.__slots__) == {
        "_broken",
        "_connected",
        "_open",
        "_tls_verified",
    }
    assert set(transport_module._CallState.__slots__) == {"hop", "hops", "stage"}
    # Between stages, or on the wire with no tracer yet, nothing is established.
    assert first.evidence() == ("unknown", False)
    first.stage = "wire"
    assert first.evidence() == ("unknown", False)
    first.hop = transport_module._HopTrace()
    assert first.evidence() == ("unknown", False)  # a hop whose trace saw nothing
    assert "_call" not in vars(EgressTransport) and not hasattr(EgressTransport, "_tracer")


@pytest.mark.parametrize(
    ("phase", "tls", "hops", "expected"),
    [
        ("awaiting_response", True, 0, ("awaiting_response", True, 0)),
        ("not_a_phase", True, 0, ("unknown", True, 0)),
        (7, True, 0, ("unknown", True, 0)),
        ("reading_body", "yes", 0, ("reading_body", False, 0)),
        ("reading_body", 1, 0, ("reading_body", False, 0)),
        ("reading_body", True, True, ("reading_body", True, None)),
        ("reading_body", True, -1, ("reading_body", True, None)),
        ("reading_body", True, "0", ("reading_body", True, None)),
        ("reading_body", True, 2, ("reading_body", True, 2)),
    ],
)
def test_timed_out_keeps_only_closed_codes(
    phase: Any, tls: Any, hops: Any, expected: tuple[Any, ...]
) -> None:
    error = DependencyUnavailable.timed_out(
        SERVICE, timeout_phase=phase, tls_verified=tls, hops=hops
    )
    assert (error.timeout_phase, error.tls_verified, error.hops) == expected
    assert error.timeout_phase in TIMEOUT_PHASES
    assert error.redirect_followed is (expected[2] != 0)
    assert set(vars(error)) == {
        "service",
        "reason_code",
        "redirect_followed",
        "timeout_phase",
        "tls_verified",
        "hops",
    }
    assert TIMEOUT_PHASES == {
        "resolve",
        "rate_limit_wait",
        "connect",
        "tls",
        "request_send",
        "awaiting_response",
        "reading_body",
        "unknown",
    }


class _RecordingInner(httpx2.AsyncBaseTransport):
    """Answers each wire request in process and keeps its extensions."""

    def __init__(self) -> None:
        self.extensions: list[dict[str, Any]] = []

    async def handle_async_request(self, request: httpx2.Request) -> httpx2.Response:
        self.extensions.append(dict(request.extensions))
        return httpx2.Response(200, content=b"{}")


def test_only_the_service_zone_installs_a_tracer_and_each_hop_gets_its_own(
    policy: EgressPolicy, audit: AuditWriter, monkeypatch: pytest.MonkeyPatch
) -> None:
    from martes.egress import DaemonZone, pin_daemon_endpoint

    async def main() -> tuple[_RecordingInner, _RecordingInner]:
        service_inner, daemon_inner = _RecordingInner(), _RecordingInner()
        service = _transport(overlay(policy), audit)
        monkeypatch.setattr(service, "_inner_for", lambda _key: service_inner)
        async with egress_client(service) as client:
            await client.get(URL)
            await client.get(URL)
        endpoint = await pin_daemon_endpoint(
            "http://127.0.0.1:9", profile="bare_host", refused=policy.refused
        )
        daemon = EgressTransport(policy=policy, zone=DaemonZone(endpoint, {}), audit=audit)
        monkeypatch.setattr(daemon, "_inner_for", lambda _key: daemon_inner)
        async with egress_client(daemon) as client:
            await client.get(endpoint.origin + "/api/tags")
        return service_inner, daemon_inner

    service_inner, daemon_inner = asyncio.run(main())
    first, second = (e["trace"] for e in service_inner.extensions)
    assert type(first) is transport_module._HopTrace and type(second) is transport_module._HopTrace
    assert first is not second
    assert set(service_inner.extensions[0]) == {"timeout", "sni_hostname", "trace"}
    assert [set(e) for e in daemon_inner.extensions] == [{"timeout"}]


_TO_HEADERS = (
    *_HANDSHAKE,
    "http11.send_request_headers.started",
    "http11.send_request_headers.complete",
    "http11.send_request_body.started",
    "http11.send_request_body.complete",
    "http11.receive_response_headers.started",
)


class _HttpxTimeoutInner(httpx2.AsyncBaseTransport):
    """Stands in for httpx2's own transport: each hop drives the wire request's ``trace``
    extension exactly as httpcore2 does, then either answers a same-host redirect or raises
    httpx2's own ``ReadTimeout`` (its per-phase timeout, below the zone cap)."""

    def __init__(self, redirects: int) -> None:
        self.redirects = redirects
        self.hops = 0

    async def handle_async_request(self, request: httpx2.Request) -> httpx2.Response:
        trace = request.extensions["trace"]
        self.hops += 1
        if self.hops <= self.redirects:
            for name in (*_TO_HEADERS, "http11.receive_response_headers.complete"):
                await trace(name, {"request": request})
            return httpx2.Response(302, headers={"location": "/optimade/v1/other"})
        for name in _TO_HEADERS:
            await trace(name, {"request": request})
        await trace("http11.receive_response_headers.failed", {"exception": None})
        raise httpx2.ReadTimeout("read timed out")


@pytest.mark.parametrize("redirects", [0, 1])
def test_an_httpx_timeout_below_the_zone_cap_keeps_its_phase_evidence(
    policy: EgressPolicy, audit: AuditWriter, monkeypatch: pytest.MonkeyPatch, redirects: int
) -> None:
    """R13-4 T14: httpx2's own ``TimeoutException`` takes the same evidence as the zone cap."""
    inner = _HttpxTimeoutInner(redirects)

    async def main() -> tuple[BaseException, float]:
        transport = _transport(overlay(policy, timeout=30.0), audit)
        monkeypatch.setattr(transport, "_inner_for", lambda _key: inner)
        async with egress_client(transport) as client:
            started = time.monotonic()
            error = await _failure(client)
            return error, time.monotonic() - started

    error, elapsed = asyncio.run(main())
    assert elapsed < 5.0  # well below the 30 s zone cap: httpx2's timeout, not the deadline
    assert isinstance(error.__context__, httpx2.TimeoutException)
    _assert_timeout(error, "awaiting_response", tls_verified=True, hops=redirects)
    assert inner.hops == redirects + 1
    assert info_probe_degraded(error, service=SERVICE) is (redirects == 0)
