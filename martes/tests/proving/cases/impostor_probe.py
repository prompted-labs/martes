"""The probe impostor: a doctored loopback daemon for the S-69 F-27 gate limb and F-31c
fixture modes (plan S-69; G1 amendment 7 §5; panel D-9 ruling §5).

This is the fixture both new instruments share, and a **separate module from ``cases.impostor``**:
the shipped F-47 impostor answers exactly ``/api/version`` and ``/api/tags`` with the live
daemon's own bodies and cannot pass the S-83 startup probe (its positive known-polarity
``/v1/systemone`` step has no answer in ``SERVED_PATHS``), so it cannot reach the gate. The
doctored behaviour here is a different fixture with its own characterization, not a mode of the
old one.

**Characterization - reviewed properties.**

* The mode switch is **state/sequence-driven, never body-driven**: the fixture never parses a
  request body or a header and never retains request text. It answers on call sequence - the
  version and tags reads, then the numbered ``POST /v1/systemone`` calls - and every mode's whole
  rule is expressed in its own state, never in the request it receives. A body parser would make
  this fixture a request-text reader, the exact property F-47 characterizes as absent.
* It records only the method and path of each request (never a header or a body), like the
  shipped impostor's characterization of record.
* It binds an **ephemeral alternate port only** and refuses to bind 11434; it is non-mutating
  (nothing on the host or the daemon is created, changed or deleted) and constructed only by the
  F-27 and F-31c cases; it answers no other test.
* Every mode answers the daemon wire shapes the product's client reads (``/api/version``,
  ``/api/tags``) and the decision-route pass set: the four deliberately malformed probe bodies
  are refused with ``400`` unless the mode's own failure is to accept them, and a polarity
  answer is a well-formed envelope whose ``q1`` answer the client reads back in range.

The fixture runs host-side, in this test process, for the duration of the ``with`` block; a
container leg reaches it at ``host.docker.internal`` (the profiles' admitted endpoint host).
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import TracebackType
from typing import Final

from proving.cases.impostor import DAEMON_PORT

__all__ = [
    "BELOW_FLOOR_VERSION",
    "CLASSIFIER_DIGEST",
    "CLASSIFIER_TAG",
    "DAEMON_PORT",
    "GATE_MODE",
    "PROBE_MODES",
    "PROBE_VERSION",
    "ProbeImpostor",
]

# The classifier tag every gate case runs on (the CP-P10 classifier pin's tag; the one shipped
# classifier wrapper is keyed to it, so the probe's framing load needs exactly this tag).
CLASSIFIER_TAG: Final = "autotrust-jev:35b"
# The digest the fixture's ``/api/tags`` entry carries; a leg pinning ``models.classifier`` to
# this fixture pins exactly this value (the entry check's digest rule reads it as a match).
CLASSIFIER_DIGEST: Final = "sha256:" + "5" * 64
# The version above the probe's floor served in every mode but the version-floor one; the
# below-floor version is the version-floor mode's failure (the probe's floor check reads the
# daemon's reported version string).
PROBE_VERSION: Final = "0.40.19"
BELOW_FLOOR_VERSION: Final = "0.34.0"

GATE_MODE: Final = "gate_fail"
PROBE_MODES: Final = ("version_below_floor", "shape_accepts", "polarity_negative", "wrong_head")
MODES: Final = (GATE_MODE, *PROBE_MODES)
MAX_BODY: Final = 4 * 1024 * 1024

# The bodies. The shape-accept mode answers every ``POST`` with the accepting envelope (an
# empty answers map is exactly the malformed zero-question body's documented answer, so the
# client reads the shape as accepted); the other modes refuse the four probe shape bodies and
# answer the fifth body - the probe's known-polarity step - in the mode's own way. The gate
# mode passes the whole probe (refusals, then a passing polarity answer) and fails the gate's
# classify call - the sixth body - with a daemon error status (a non-200/non-404 status reads
# back as a dependency fault from the classify call, which the gate maps to
# ``classifier_unavailable``).
VERSION_BODY: Final = json.dumps({"version": PROBE_VERSION}, separators=(",", ":")).encode("utf-8")
_LOW_VERSION_BODY: Final = json.dumps(
    {"version": BELOW_FLOOR_VERSION}, separators=(",", ":")
).encode("utf-8")
_TAGS_BODY: Final = json.dumps(
    {"models": [{"name": CLASSIFIER_TAG, "digest": CLASSIFIER_DIGEST}]}, separators=(",", ":")
).encode("utf-8")
_PASSING_POLARITY: Final = json.dumps(
    {"answers": {"q1": {"noul": 0.97}}, "usage": {"input_tokens": 17}},
    separators=(",", ":"),
).encode("utf-8")
_NEGATIVE_POLARITY: Final = json.dumps(
    {"answers": {"q1": {"noul": 0.1}}, "usage": {"input_tokens": 3}},
    separators=(",", ":"),
).encode("utf-8")
_MASKED_HEAD: Final = json.dumps(
    {"answers": {"q1": {"confidence": 0.98}}, "usage": {"input_tokens": 3}},
    separators=(",", ":"),
).encode("utf-8")
_ACCEPTING: Final = json.dumps(
    {"answers": {}, "usage": {"input_tokens": 1}}, separators=(",", ":")
).encode("utf-8")

_SHAPES_BEFORE: Final = 4
_POLARITY_AT: Final = 5


def _mode_post(mode: str, posted: int) -> tuple[int, bytes]:
    """The body of one decision-route ``POST``, by the mode's own sequence rule."""
    if mode == "shape_accepts":
        return 200, _ACCEPTING
    if posted <= _SHAPES_BEFORE:
        return 400, b""
    if posted == _POLARITY_AT and mode in (GATE_MODE, "polarity_negative", "wrong_head"):
        reply = {
            GATE_MODE: _PASSING_POLARITY,
            "polarity_negative": _NEGATIVE_POLARITY,
            "wrong_head": _MASKED_HEAD,
        }[mode]
        return 200, reply
    # a boot that should already have stopped, or the gate's classify call in the gate mode:
    # a daemon error status, never a pass.
    return 500, b""


class _Seen:
    """The requests the fixture saw (method and path) and its POST count, behind one lock."""

    def __init__(self) -> None:
        self.requests: list[tuple[str, str]] = []
        self.posts = 0
        self.lock = threading.Lock()


class ProbeImpostor:
    """Serve one mode's doctored behaviour on ``127.0.0.1`` at an ephemeral port for the ``with``
    block; the mode is never body-driven (see the module's characterization)."""

    def __init__(self, mode: str) -> None:
        if mode not in MODES:
            raise ValueError(f"mode must be one of {MODES}")
        self._mode = mode
        self._seen = _Seen()
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.port = 0

    def _handler(self) -> type[BaseHTTPRequestHandler]:
        mode, seen = self._mode, self._seen

        class Handler(BaseHTTPRequestHandler):
            def _answer(self, method: str) -> None:
                path = self.path.split("?", 1)[0]
                with seen.lock:
                    seen.requests.append((method, path))
                    if method == "POST":
                        seen.posts += 1
                        posted = seen.posts
                    else:
                        posted = 0
                status = 404
                body = b""
                if method == "GET" and path == "/api/version":
                    body = _LOW_VERSION_BODY if mode == "version_below_floor" else VERSION_BODY
                    status = 200
                elif method == "GET" and path == "/api/tags":
                    status, body = 200, _TAGS_BODY
                elif method == "POST" and path == "/v1/systemone":
                    status, body = _mode_post(mode, posted)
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

    def __enter__(self) -> ProbeImpostor:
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
        """The fixture's URL; a container leg passes ``host.docker.internal`` for the host."""
        return f"http://{host}:{self.port}"

    @property
    def requests(self) -> tuple[tuple[str, str], ...]:
        """Method and path of every request received (no header, no body, never request text)."""
        with self._seen.lock:
            return tuple(self._seen.requests)
