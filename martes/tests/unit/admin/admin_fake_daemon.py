"""An in-process stand-in for the four daemon routes the admin client uses (offline tests only).

It models the behaviour the S-12a interop note verified in Ollama v0.40.0 source, including the
two that make the guard necessary: a name without ``:tag`` is listed as ``<name>:latest``, a
copy **silently overwrites** an existing destination and shares its source's digest, and
delete reads ``model`` or the deprecated ``name``. It records every request it receives, so a
test can assert that a refused operation never reached it.

It serves two ways: as an ``httpx2.MockTransport`` handler, and behind a loopback HTTP server
bound to an ephemeral ``127.0.0.1`` port inside the test process (``LoopbackDaemon``). Nothing
here contacts the real daemon.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import httpx2

from martes.state import DataDirectory

REAL_DAEMON_PORT = 11434
FAKE_ENDPOINT = "http://127.0.0.1:59999"  # never connected to: the inner transport is a mock
RUN_A = "adminruna"
RUN_B = "adminrunb"

DIGEST_CLOUD = "1" * 64
DIGEST_EMBED = "2" * 64
DIGEST_USER = "3" * 64


def tamper(directory: DataDirectory, sql: str) -> None:
    """Edit the database file directly, as someone with file access could (drops the guards)."""
    conn = sqlite3.connect(directory.db_path)
    try:
        conn.execute("DROP TRIGGER IF EXISTS audit_chain_no_update")
        conn.execute("DROP TRIGGER IF EXISTS audit_chain_no_delete")
        conn.execute(sql)
        conn.commit()
    finally:
        conn.close()


def full_name(name: str) -> str:
    return name if ":" in name else f"{name}:latest"


@dataclass
class FakeDaemon:
    models: dict[str, dict[str, Any]] = field(default_factory=dict)
    requests: list[tuple[str, str, bytes]] = field(default_factory=list)
    tags_status: int = 200
    tags_body: bytes | None = None
    copy_failure: tuple[int, bytes] | None = None  # the daemon refuses every copy this way
    lock: threading.Lock = field(default_factory=threading.Lock)

    @classmethod
    def with_user_models(cls) -> FakeDaemon:
        daemon = cls()
        daemon.add(
            "glm-5.3-flash:cloud",
            DIGEST_CLOUD,
            remote_model="glm-5.3-flash",
            remote_host="https://ollama.com:443",
        )
        daemon.add("embeddinggemma-2:270m", DIGEST_EMBED)
        daemon.add("llama-user", DIGEST_USER)
        return daemon

    def add(self, name: str, digest: str, **remote: str) -> None:
        self.models[full_name(name)] = {"digest": digest, **remote}

    def listing(self) -> dict[str, Any]:
        return {
            "models": [
                {"name": n, "model": n, "size": 1, **facts} for n, facts in self.models.items()
            ]
        }

    def paths(self) -> list[tuple[str, str]]:
        return [(m, p) for m, p, _ in self.requests]

    # -- the four routes -----------------------------------------------------------------

    def respond(self, method: str, path: str, body: bytes) -> tuple[int, bytes]:
        with self.lock:
            self.requests.append((method, path, body))
            if (method, path) == ("GET", "/api/tags"):
                if self.tags_body is not None:
                    return self.tags_status, self.tags_body
                return self.tags_status, json.dumps(self.listing()).encode()
            try:
                payload = json.loads(body) if body else {}
            except ValueError:
                return 400, b'{"error":"bad body"}'
            if (method, path) == ("POST", "/api/copy"):
                if self.copy_failure is not None:
                    return self.copy_failure
                source = full_name(str(payload.get("source", "")))
                if source not in self.models:
                    return 404, b'{"error":"not found"}'
                self.models[full_name(str(payload["destination"]))] = dict(self.models[source])
                return 200, b'{"status":"success"}'
            if (method, path) == ("DELETE", "/api/delete"):
                name = full_name(str(payload.get("model") or payload.get("name") or ""))
                if name not in self.models:
                    return 404, b'{"error":"not found"}'
                del self.models[name]
                return 200, b""
            if (method, path) == ("POST", "/api/show"):
                name = full_name(str(payload.get("model") or payload.get("name") or ""))
                if name not in self.models:
                    return 404, b'{"error":"not found"}'
                return 200, b"{}"
            return 404, b"404 page not found"

    def handle(self, request: httpx2.Request) -> httpx2.Response:
        status, content = self.respond(
            request.method, request.url.raw_path.decode("ascii"), request.read()
        )
        return httpx2.Response(status, content=content)

    def transport(self) -> httpx2.MockTransport:
        return httpx2.MockTransport(self.handle)


class LoopbackDaemon:
    """``FakeDaemon`` behind a real HTTP server on ``127.0.0.1`` and an ephemeral port."""

    def __init__(self, daemon: FakeDaemon) -> None:
        self.daemon = daemon
        self.headers_seen: list[dict[str, str]] = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def _serve(self) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length) if length else b""
                outer.headers_seen.append({k.lower(): v for k, v in self.headers.items()})
                status, content = outer.daemon.respond(self.command, self.path, body)
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(content)))
                self.end_headers()
                self.wfile.write(content)

            do_GET = do_POST = do_DELETE = do_PUT = _serve

            def log_message(self, format: str, *args: Any) -> None:
                return

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    @property
    def port(self) -> int:
        return int(self._server.server_address[1])

    @property
    def endpoint(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def __enter__(self) -> LoopbackDaemon:
        if self.port == REAL_DAEMON_PORT:
            raise RuntimeError("the loopback fake must never take the real daemon's port")
        self._thread.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=5)
