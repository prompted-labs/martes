"""Loopback TLS stand-ins for the C-04 timeout-phase and redirect-evidence tests (S-05 delta).

Nothing here leaves the machine. The ``service`` zone pins a global literal address (a
loopback address can never pass the refused set), so the test-only seam is one level below the
transport, inside httpcore2:

* ``route_wire`` wraps ``EgressTransport._inner_for``. The real inner ``AsyncHTTPTransport`` is
  built exactly as in the product, then its connection pool gets a ``LoopbackBackend`` and its
  verified TLS context also trusts the throwaway test certificate. Verification and the
  hostname check stay on. The product has no switch for any of this: no configuration key, no
  environment variable, no constructor argument.
* ``LoopbackBackend`` maps a pinned ``(address, port)`` to a 127.0.0.1 ephemeral port, or to a
  connect that never completes (``STALL``: no TCP accept). Any other address is refused without
  a connect.
* ``StubServer`` is a scripted loopback server, TLS or plain, that can stall at a chosen point.

The certificates (a throwaway CA and a server leaf it signs) are made by ``openssl`` at test
time, as the doctor tests make theirs; no key file is committed.
"""

from __future__ import annotations

import asyncio
import dataclasses
import ipaddress
import shutil
import ssl
import subprocess
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from types import TracebackType
from typing import Any, Final

import httpcore2
import pytest

from martes.egress import EgressPolicy, EgressTransport, HostRule, ServiceZonePolicy

PROVIDER: Final = "stub"
SERVICE: Final = "optimade-stub"  # an OPTIMADE provider's service id
HOST: Final = "info.optimade.test"
ALT_HOST: Final = "alt.optimade.test"
OTHER_HOST: Final = "elsewhere.test"
ADDRESS: Final = "203.0.114.7"  # global literals standing in for resolved public addresses
ALT_ADDRESS: Final = "203.0.114.8"
TIMEOUT: Final = 0.6  # the test overlay's zone time cap, in seconds
STALL: Final = object()


# ------------------------------------------------------------------------- certificates


def make_certificate(directory: Path, hosts: Sequence[str]) -> tuple[Path, Path, Path]:
    """A throwaway test CA and a server certificate it signs for ``hosts``.

    Returns ``(server key, server certificate, CA certificate)``. The server certificate is a
    plain TLS server leaf (not a CA, ``serverAuth``), so the platform verifier httpx2 uses
    accepts it once the CA is trusted.
    """
    openssl = shutil.which("openssl")
    if openssl is None:
        pytest.skip("openssl is needed to make the test certificate")
    ca_key, ca = directory / "ca-key.pem", directory / "ca.pem"
    key, request, cert = directory / "key.pem", directory / "req.pem", directory / "cert.pem"
    extensions = directory / "leaf.ext"
    names = ",".join(f"DNS:{host}" for host in hosts)
    extensions.write_text(
        "basicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=serverAuth\n"
        f"subjectAltName={names}\n"
    )

    def run(*args: str) -> None:
        subprocess.run([openssl, *args], check=True, capture_output=True)  # noqa: S603

    run(
        "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(ca_key),
        "-out", str(ca), "-days", "2", "-subj", "/CN=martes egress test CA",
    )  # fmt: skip
    run(
        "req", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key), "-out", str(request),
        "-subj", f"/CN={hosts[0]}",
    )  # fmt: skip
    run(
        "x509", "-req", "-in", str(request), "-CA", str(ca), "-CAkey", str(ca_key),
        "-CAcreateserial", "-out", str(cert), "-days", "2", "-extfile", str(extensions),
    )  # fmt: skip
    return key, cert, ca


# ------------------------------------------------------------------------- the policy overlay


def rule(host: str = HOST, address: str | None = ADDRESS) -> HostRule:
    return HostRule(
        host=host,
        methods=frozenset({"GET", "POST"}),
        pinned_address=None if address is None else ipaddress.ip_address(address),
    )


def overlay(
    policy: EgressPolicy,
    rules: Iterable[HostRule] | None = None,
    *,
    service: str = SERVICE,
    timeout: float = TIMEOUT,
) -> EgressPolicy:
    """The package policy with one test service and a short time cap (the N-3 ``policy=`` route)."""
    chosen = tuple(rules) if rules is not None else (rule(),)
    limits = dataclasses.replace(policy.service.limits, timeout_seconds=timeout)
    return dataclasses.replace(
        policy, service=ServiceZonePolicy(services={service: chosen}, limits=limits)
    )


# ------------------------------------------------------------------------- the wire seam


class LoopbackBackend(httpcore2.AsyncNetworkBackend):
    """Connects a pinned address to 127.0.0.1, or never (``STALL``). Nothing else connects."""

    def __init__(self, inner: httpcore2.AsyncNetworkBackend, routes: Mapping[Any, Any]) -> None:
        self._inner = inner
        self._routes = routes
        self.connects: list[tuple[str, int]] = []

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Iterable[Any] | None = None,
    ) -> httpcore2.AsyncNetworkStream:
        self.connects.append((host, port))
        target = self._routes.get((host, port))
        if target is None:
            raise httpcore2.ConnectError("no loopback route for this address")
        if target is STALL:
            await asyncio.Event().wait()  # a SYN nobody accepts
        assert isinstance(target, int)
        return await self._inner.connect_tcp(
            "127.0.0.1",
            target,
            timeout=timeout,
            local_address=local_address,
            socket_options=socket_options,
        )

    async def connect_unix_socket(
        self, path: str, timeout: float | None = None, socket_options: Iterable[Any] | None = None
    ) -> httpcore2.AsyncNetworkStream:
        raise httpcore2.ConnectError("no unix sockets here")

    async def sleep(self, seconds: float) -> None:
        await self._inner.sleep(seconds)


@dataclass
class Wire:
    """What ``route_wire`` installed: the routes (mutable) and every backend it made."""

    routes: dict[Any, Any]
    backends: list[LoopbackBackend]

    @property
    def connects(self) -> list[tuple[str, int]]:
        return [c for backend in self.backends for c in backend.connects]


def route_wire(
    monkeypatch: pytest.MonkeyPatch, routes: dict[Any, Any], *, trust: Path | None
) -> Wire:
    """Route every transport's pinned addresses to loopback and (optionally) trust ``trust``."""
    wire = Wire(routes=routes, backends=[])
    original = EgressTransport._inner_for

    def inner_for(self: EgressTransport, key: str) -> Any:
        inner = original(self, key)
        pool = inner._pool
        if not isinstance(pool._network_backend, LoopbackBackend):
            backend = LoopbackBackend(pool._network_backend, wire.routes)
            pool._network_backend = backend
            wire.backends.append(backend)
            if trust is not None:
                assert pool._ssl_context is not None
                pool._ssl_context.load_verify_locations(cafile=str(trust))
        return inner

    monkeypatch.setattr(EgressTransport, "_inner_for", inner_for)
    return wire


# ------------------------------------------------------------------------- scripted servers

HOLD: Final = "hold"  # never read a byte (with TLS: after the handshake; without: no handshake)
SILENT: Final = "silent"  # read the request, never answer
BODY_STALL: Final = "body_stall"  # answer the headers and 10 of 1000 body bytes, then stall


@dataclass(frozen=True)
class Answer:
    status: int
    body: bytes = b""
    headers: tuple[tuple[str, str], ...] = ()
    close: bool = False

    def wire(self) -> bytes:
        lines = [f"HTTP/1.1 {self.status} Stub", f"Content-Length: {len(self.body)}"]
        lines += [f"{k}: {v}" for k, v in self.headers]
        if self.close:
            lines.append("Connection: close")
        return ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + self.body


Action = Answer | str


class StubServer:
    """A loopback server on 127.0.0.1:<ephemeral>; ``actions`` script each request in order.

    The last action repeats. ``certificate`` (key, cert, ...) makes it a TLS server; without one a
    TLS client never gets past its handshake.
    """

    def __init__(
        self, actions: Sequence[Action], *, certificate: Sequence[Path] | None = None
    ) -> None:
        self._actions = list(actions)
        self._certificate = certificate
        self.connections = 0
        self.requests: list[bytes] = []
        self.port = 0
        self._release = asyncio.Event()
        self._writers: list[asyncio.StreamWriter] = []
        self._server: asyncio.Server | None = None

    async def __aenter__(self) -> StubServer:
        context = None
        if self._certificate is not None:
            key, cert = self._certificate[0], self._certificate[1]
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(str(cert), str(key))
        self._server = await asyncio.start_server(
            self._handle, host="127.0.0.1", port=0, ssl=context
        )
        self.port = int(self._server.sockets[0].getsockname()[1])
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self._release.set()
        for writer in self._writers:
            writer.close()
        assert self._server is not None
        self._server.close()
        try:
            await asyncio.wait_for(self._server.wait_closed(), 2.0)
        except TimeoutError:
            pass

    def _next(self) -> Action:
        return self._actions.pop(0) if len(self._actions) > 1 else self._actions[0]

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self.connections += 1
        self._writers.append(writer)
        try:
            while True:
                action = self._next()
                if action == HOLD:
                    await self._release.wait()
                    return
                head = await reader.readuntil(b"\r\n\r\n")
                length = 0
                for line in head.split(b"\r\n"):
                    name, _, value = line.partition(b":")
                    if name.strip().lower() == b"content-length":
                        length = int(value.strip())
                if length:
                    await reader.readexactly(length)
                self.requests.append(head)
                if action == SILENT:
                    await self._release.wait()
                    return
                if action == BODY_STALL:
                    writer.write(b"HTTP/1.1 200 Stub\r\nContent-Length: 1000\r\n\r\n" + b"x" * 10)
                    await writer.drain()
                    await self._release.wait()
                    return
                assert isinstance(action, Answer)
                writer.write(action.wire())
                await writer.drain()
                if action.close:
                    return
        except (OSError, EOFError, asyncio.IncompleteReadError, asyncio.LimitOverrunError):
            return
        finally:
            writer.close()
