"""The F-47 impostor: a loopback listener that answers like the daemon (plan A9; CP-D1 item 8).

F-47 is a **characterization**, not a control (SEC-R4-03). The user's daemon is never stopped
(A9; C6), so "a listener on 11434 that answers ``/api/version`` and ``/api/tags`` with the pinned
values" is realised as a real loopback listener on an **ephemeral alternate port** that answers
exactly those two routes with the **bodies the live daemon returned a moment before**, and nothing
else (every other request gets an empty 404). The engine is then pointed at it with
``MARTES_OLLAMA_URL=http://host.docker.internal:<port>``.

This is the adversary the design record specifies (F-47; residual 17), not a fake of a
dependency under UD-4: it lives under ``martes/tests/``, is constructed only by the F-47 case,
supplies no response to any other test, and records only the method and path of each request
(never a header or a body). It refuses to bind port 11434.

``fetch_pins`` is the live read (``GET /api/version`` and ``GET /api/tags`` on the loopback
daemon; read-only) that supplies the pinned bodies. It is the only code here that contacts the
daemon, and only the F-47 live case calls it.
"""

from __future__ import annotations

import http.client
import json
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import TracebackType
from typing import Final

__all__ = [
    "DAEMON_PORT",
    "SERVED_PATHS",
    "DaemonImpostor",
    "ImpostorPins",
    "PinsUnavailable",
    "fetch_pins",
]

DAEMON_PORT: Final = 11434
SERVED_PATHS: Final = ("/api/version", "/api/tags")
_MAX_BODY: Final = 4 * 1024 * 1024
Fetcher = Callable[[str, int, str], tuple[int, bytes]]


class PinsUnavailable(Exception):
    """The live daemon did not give the bodies to pin (names a path, never a body)."""

    def __init__(self, reason_code: str) -> None:
        self.reason_code = reason_code
        super().__init__(reason_code)


@dataclass(frozen=True)
class ImpostorPins:
    """The two bodies the impostor serves, byte for byte as the live daemon returned them."""

    version_body: bytes
    tags_body: bytes

    @property
    def version(self) -> str:
        document = json.loads(self.version_body)
        value = document.get("version") if isinstance(document, dict) else None
        return value if isinstance(value, str) else ""

    @property
    def tag_entries(self) -> int:
        document = json.loads(self.tags_body)
        models = document.get("models") if isinstance(document, dict) else None
        return len(models) if isinstance(models, list) else 0


def _http_get(host: str, port: int, path: str) -> tuple[int, bytes]:
    connection = http.client.HTTPConnection(host, port, timeout=10.0)
    try:
        connection.request("GET", path)
        response = connection.getresponse()
        return response.status, response.read(_MAX_BODY)
    finally:
        connection.close()


def fetch_pins(
    host: str = "127.0.0.1", port: int = DAEMON_PORT, *, fetch: Fetcher = _http_get
) -> ImpostorPins:
    """Read the live daemon's ``/api/version`` and ``/api/tags`` bodies (read-only GETs)."""
    bodies: dict[str, bytes] = {}
    for path in SERVED_PATHS:
        try:
            status, body = fetch(host, port, path)
        except (OSError, http.client.HTTPException):
            raise PinsUnavailable("daemon_unreachable") from None
        if status != 200 or not body:
            raise PinsUnavailable("daemon_read_failed")
        bodies[path] = body
    pins = ImpostorPins(bodies["/api/version"], bodies["/api/tags"])
    try:
        if not pins.version or pins.tag_entries < 1:
            raise PinsUnavailable("daemon_pins_unusable")
    except ValueError:
        raise PinsUnavailable("daemon_pins_unusable") from None
    return pins


@dataclass
class _Seen:
    requests: list[tuple[str, str]] = field(default_factory=list)
    lock: threading.Lock = field(default_factory=threading.Lock, repr=False)


class DaemonImpostor:
    """Serve ``pins`` on ``127.0.0.1`` at an ephemeral port while the ``with`` block runs."""

    def __init__(self, pins: ImpostorPins) -> None:
        self._pins = pins
        self._seen = _Seen()
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.port = 0

    def _handler(self) -> type[BaseHTTPRequestHandler]:
        pins, seen = self._pins, self._seen

        class Handler(BaseHTTPRequestHandler):
            def _answer(self, method: str) -> None:
                path = self.path.split("?", 1)[0]
                with seen.lock:
                    seen.requests.append((method, path))
                body = b""
                status = 404
                if method == "GET" and path == "/api/version":
                    status, body = 200, pins.version_body
                elif method == "GET" and path == "/api/tags":
                    status, body = 200, pins.tags_body
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if method != "HEAD":
                    self.wfile.write(body)

            def do_GET(self) -> None:  # noqa: N802 - stdlib handler name
                self._answer("GET")

            def do_POST(self) -> None:  # noqa: N802
                self._answer("POST")

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

        return Handler

    def __enter__(self) -> DaemonImpostor:
        server = ThreadingHTTPServer(("127.0.0.1", 0), self._handler())
        port = int(server.server_address[1])
        if port == DAEMON_PORT:
            server.server_close()
            raise OSError("ephemeral port collided with the daemon's port")
        self._server, self.port = server, port
        self._thread = threading.Thread(target=server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=5.0)

    def url(self, host: str = "127.0.0.1") -> str:
        return f"http://{host}:{self.port}"

    @property
    def requests(self) -> tuple[tuple[str, str], ...]:
        """Method and path of every request received (no header, no body)."""
        with self._seen.lock:
            return tuple(self._seen.requests)
