"""The F-48 loopback fixture: one scripted ``https`` server and the below-transport wire seam.

**The server never makes an outbound call.** It is a ``ThreadingHTTPServer`` bound to
``127.0.0.1`` on an ephemeral port; it accepts, reads and answers. Every TCP connect the run
makes is recorded by ``LoopbackBackend`` and the leg reports the count, so "no outbound call" is
observed rather than asserted.

**Every limb asserts against this server's own request log** (``FixtureSite.requests``): the
fixture records, per request, the ``Host`` header, the path, every header (in memory only), the
``User-Agent`` value, the start and finish wall times and the in-flight count at start. A limb
that says "zero requests" is read from that log; a limb that says "the request is made" is read
from it too.

**The wire seam is the one ``tests/unit/egress/egress_tls.py`` already uses** (copied here so
the proving selftests need no cross-package import): ``route_wire`` wraps
``EgressTransport._inner_for`` so a pinned *global* address (a loopback address can never pass
the package's refused set) is routed to this loopback port, and the throwaway CA is trusted into
the inner pool's verified TLS context. Verification and the hostname check stay on. The product
has no configuration key, environment variable or constructor argument for any of this.

The certificates (a throwaway CA and a server leaf it signs) are made by ``openssl`` at test
time; no key file is committed.
"""

from __future__ import annotations

import shutil
import ssl
import subprocess
import threading
import time
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Final, cast

import httpcore2

__all__ = [
    "GLOBAL_ADDRESS",
    "GLOBAL_ADDRESS_2",
    "FixtureSite",
    "Request",
    "Wire",
    "make_certificate",
    "resolver",
    "route_wire",
]

# TEST-NET-2 adjacent global literals (``ipaddress`` reports both as global), standing in for
# resolved public addresses. Nothing connects to them: the wire seam routes them to loopback.
GLOBAL_ADDRESS: Final = "203.0.114.7"
GLOBAL_ADDRESS_2: Final = "203.0.114.8"

_HTML: Final = b"<html><body>fixture page</body></html>"
_ATOM: Final = (
    b'<?xml version="1.0" encoding="UTF-8"?>'
    b'<feed xmlns="http://www.w3.org/2005/Atom">'
    b'<entry><link title="pdf" href="https://arxiv.org/pdf/1234.5678v1"/></entry>'
    b"</feed>"
)


# ------------------------------------------------------------------------- certificates


def make_certificate(directory: Path, hosts: Sequence[str]) -> tuple[Path, Path, Path]:
    """A throwaway CA and a server leaf it signs for ``hosts``.

    Returns ``(server key, server certificate, CA certificate)``. Copied from
    ``tests/unit/egress/egress_tls.py`` (same construction, same throwaway lifetime).
    """
    openssl = shutil.which("openssl")
    if openssl is None:
        raise RuntimeError("openssl is needed to make the fixture certificate")
    directory.mkdir(parents=True, exist_ok=True)
    ca_key, ca = directory / "ca-key.pem", directory / "ca.pem"
    key, request, cert = directory / "key.pem", directory / "req.pem", directory / "cert.pem"
    extensions = directory / "leaf.ext"
    extensions.write_text(
        "basicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=serverAuth\n"
        f"subjectAltName={','.join(f'DNS:{host}' for host in hosts)}\n",
        encoding="utf-8",
    )

    def run(*args: str) -> None:
        subprocess.run([openssl, *args], check=True, capture_output=True)  # noqa: S603

    run(
        "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(ca_key), "-out",
        str(ca), "-days", "2", "-subj", "/CN=martes f48 fixture CA",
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


# ------------------------------------------------------------------------- the wire seam


class LoopbackBackend(httpcore2.AsyncNetworkBackend):
    """Route a pinned global address to loopback; every other address is refused."""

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
    """What ``route_wire`` installed: the routes and every backend it made."""

    routes: dict[Any, Any]
    backends: list[LoopbackBackend] = field(default_factory=list)

    @property
    def connects(self) -> list[tuple[str, int]]:
        return [c for backend in self.backends for c in backend.connects]


def route_wire(monkeypatch: Any, routes: dict[Any, Any], *, trust: Path | None) -> Wire:
    """Route every transport's pinned addresses to ``routes`` and trust ``trust`` if given.

    ``routes`` maps ``(address, port)`` to a loopback port. Any other address raises
    ``ConnectError`` without a connect.
    """
    from martes.egress.transport import EgressTransport

    wire = Wire(routes=routes)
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


def resolver(names: Mapping[str, str], *, loopback: Sequence[str] = ("127.0.0.1", "::1")) -> Any:
    """A ``socket.getaddrinfo`` replacement: ``names`` resolve to their address, loopback stays
    loopback, everything else raises (the offline selftest's own posture)."""

    def getaddrinfo(host: Any, port: Any, *args: Any, **kwargs: Any) -> Any:
        text = str(host)
        if text in loopback:
            return [(2, 1, 6, "", ("127.0.0.1", port))]
        address = names.get(text)
        if address is None:
            raise OSError("offline fixture: a name outside the fixture was looked up")
        return [(2, 1, 6, "", (address, port))]

    return getaddrinfo


# ------------------------------------------------------------------------- the server


@dataclass
class Request:
    """One request the fixture answered (memory only; the report carries counts, never text)."""

    host: str
    path: str
    user_agent: str
    headers: tuple[tuple[str, str], ...]
    started: float
    finished: float
    status: int
    in_flight: int

    def header(self, name: str) -> str | None:
        lowered = name.lower()
        for key, value in self.headers:
            if key.lower() == lowered:
                return value
        return None


@dataclass
class _Route:
    status: int = 200
    body: bytes = _HTML
    headers: tuple[tuple[str, str], ...] = ()
    delay_seconds: float = 0.0


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, site: FixtureSite) -> None:
        super().__init__(("127.0.0.1", 0), _Handler)
        self.site = site


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self) -> None:  # noqa: N802 - stdlib name
        site: FixtureSite = self.server.site  # type: ignore[attr-defined]
        host = (self.headers.get("Host") or "").split(":", 1)[0].lower()
        raw_path = self.path
        path = raw_path.split("?", 1)[0]
        with site.lock:
            site.in_flight += 1
            in_flight = site.in_flight
            site.max_in_flight = max(site.max_in_flight, in_flight)
            record = Request(
                host=host,
                path=path,
                user_agent=self.headers.get("User-Agent", ""),
                headers=tuple(self.headers.items()),
                started=time.time(),
                finished=0.0,
                status=0,
                in_flight=in_flight,
            )
            site.requests.append(record)
        try:
            route = site.route_for(host, raw_path)
            if route.delay_seconds:
                time.sleep(route.delay_seconds)
            self.send_response(route.status)
            for name, value in route.headers:
                self.send_header(name, value)
            self.send_header("Content-Length", str(len(route.body)))
            self.send_header("Connection", "close")
            self.end_headers()
            if route.body:
                self.wfile.write(route.body)
            record.status = route.status
        finally:
            with site.lock:
                record.finished = time.time()
                site.in_flight -= 1

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return


class FixtureSite:
    """The one loopback ``https`` fixture. Configure it, use it as a context manager, read
    ``requests`` after the limb."""

    def __init__(self, *, key: Path, cert: Path) -> None:
        self._key, self._cert = key, cert
        self.robots: dict[str, _Route] = {}
        self.routes: dict[tuple[str, str], _Route] = {}
        self.dynamic: dict[tuple[str, str], Any] = {}
        self.requests: list[Request] = []
        self.in_flight = 0
        self.max_in_flight = 0
        self.lock = threading.Lock()
        self._server: _Server | None = None
        self._thread: threading.Thread | None = None
        self.port = 0

    # ------------------------------------------------------------------ configuration

    def set_robots(self, host: str, *, status: int = 200, body: bytes = b"") -> None:
        self.robots[host.lower()] = _Route(status=status, body=body)

    def set_route(
        self,
        host: str,
        path: str,
        *,
        status: int = 200,
        body: bytes = _HTML,
        headers: tuple[tuple[str, str], ...] = (),
        delay_seconds: float = 0.0,
    ) -> None:
        self.routes[(host.lower(), path)] = _Route(
            status=status, body=body, headers=headers, delay_seconds=delay_seconds
        )

    def set_dynamic(self, host: str, path: str, handler: Any) -> None:
        """A route whose answer is built from the raw path (query included) at request time."""
        self.dynamic[(host.lower(), path)] = handler

    def set_redirect(self, host: str, path: str, target_for: Any) -> None:
        """Answer ``path`` with a 302 whose ``Location`` ``target_for(raw_path)`` returns."""

        def handler(raw_path: str) -> _Route:
            return _Route(
                status=302,
                body=b"",
                headers=(("Location", target_for(raw_path)),),
            )

        self.set_dynamic(host, path, handler)

    def route_for(self, host: str, raw_path: str) -> _Route:
        path = raw_path.split("?", 1)[0]
        if path == "/robots.txt":
            return self.robots.get(host, _Route(status=404, body=b""))
        route = self.routes.get((host, path))
        if route is not None:
            return route
        handler = self.dynamic.get((host, path))
        if handler is not None:
            return cast(_Route, handler(raw_path))
        return _Route()

    # ------------------------------------------------------------------ lifecycle

    def reset_concurrency(self) -> None:
        """Zero the in-flight high-water mark (one limb measures only its own window)."""
        with self.lock:
            self.max_in_flight = 0

    def __enter__(self) -> FixtureSite:
        self._server = _Server(self)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(str(self._cert), str(self._key))
        self._server.socket = context.wrap_socket(self._server.socket, server_side=True)
        self.port = int(self._server.server_address[1])
        self._thread = threading.Thread(
            target=self._server.serve_forever, name="f48-fixture", daemon=True
        )
        self._thread.start()
        return self

    def __exit__(self, *exc: object) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=5.0)
        self._server = None
        self._thread = None

    # ------------------------------------------------------------------ readings

    def requests_for(self, host: str, path: str | None = None) -> list[Request]:
        lowered = host.lower()
        return [r for r in self.requests if r.host == lowered and (path is None or r.path == path)]

    def target_requests(self, host: str) -> list[Request]:
        """Every request to ``host`` that is not the derived ``/robots.txt`` fetch."""
        return [r for r in self.requests_for(host) if r.path != "/robots.txt"]

    def robots_requests(self, host: str) -> list[Request]:
        return self.requests_for(host, "/robots.txt")
