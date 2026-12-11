"""Host-side loopback listeners for the cases that need one (plan A1, A9; CP-D0 C4; CP-D1 item 8).

The user's daemon is never stopped, restarted or bound on 11434 (A9; C6). A case that needs a
different listener binds a real one on an **ephemeral alternate port**, for the case's duration
only:

* ``CaptureListener`` -- a capture listener (A1): it accepts connections on ``127.0.0.1`` and
  records only how many connections arrived and how many bytes they sent. It answers nothing
  and keeps no byte. A case points a transport at it to show that a refused request sends zero
  bytes, without any refused request ever being aimed at the user's daemon;
* ``wildcard_bound`` -- the SEC-R4-05 wildcard-bind case: a socket bound on every address on an
  ephemeral port and listening, which never accepts and so answers nothing (C4). It exists only
  inside the ``with`` block.

The engine reaches a host loopback listener from its container at ``host.docker.internal``
(Docker Desktop forwards the gateway address to the host's loopback, as it does for the daemon
itself, PT-11 (a)). A listener that answers in daemon wire shapes (the F-47 impostor) is its
case's own code, under ``martes/tests/``, and answers no other test.
"""

from __future__ import annotations

import socket
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from types import TracebackType
from typing import Final

__all__ = ["DAEMON_PORT", "CaptureListener", "CaptureTally", "wildcard_bound"]

DAEMON_PORT: Final = 11434
_RECV: Final = 65536


@dataclass
class CaptureTally:
    connections: int = 0
    bytes_received: int = 0
    lock: threading.Lock = field(default_factory=threading.Lock, repr=False)


class CaptureListener:
    """A loopback listener that counts connections and received bytes, and answers nothing.

    Use as a context manager. ``port`` is the ephemeral port; ``url`` the ``http`` URL a case
    passes as an endpoint (``host`` defaults to the loopback literal; a container uses
    ``host.docker.internal``).
    """

    def __init__(self, *, host: str = "127.0.0.1", hold_seconds: float = 2.0) -> None:
        if host not in ("127.0.0.1", "::1"):
            raise ValueError("a capture listener binds loopback only")
        family = socket.AF_INET6 if ":" in host else socket.AF_INET
        self._sock = socket.socket(family, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind((host, 0))
        port = int(self._sock.getsockname()[1])
        if port == DAEMON_PORT:
            self._sock.close()
            raise OSError("ephemeral port collided with the daemon's port")
        self.host = host
        self.port = port
        self.tally = CaptureTally()
        self._hold = hold_seconds
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, name="capture-listener", daemon=True)

    def __enter__(self) -> CaptureListener:
        self._sock.listen(16)
        self._sock.settimeout(0.2)
        self._thread.start()
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self._stop.set()
        self._thread.join(timeout=5.0)
        self._sock.close()

    def url(self, host: str | None = None) -> str:
        return f"http://{host or self.host}:{self.port}"

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _addr = self._sock.accept()
            except (TimeoutError, OSError):
                continue
            with self.tally.lock:
                self.tally.connections += 1
            threading.Thread(target=self._drain, args=(conn,), daemon=True).start()

    def _drain(self, conn: socket.socket) -> None:
        conn.settimeout(self._hold)
        try:
            while True:
                chunk = conn.recv(_RECV)
                if not chunk:
                    break
                with self.tally.lock:
                    self.tally.bytes_received += len(chunk)
        except (TimeoutError, OSError):
            pass
        finally:
            conn.close()


@contextmanager
def wildcard_bound() -> Iterator[int]:
    """Bind ``0.0.0.0`` and, on the same port, a ``127.0.0.1`` control socket, and listen,
    never accepting; yield the port.

    The MF-11 control half is a positive loopback bind bound on the **same port** as the
    wildcard socket (the criterion's one-port pairing), measured to yield a listing of
    ``['*', '127.0.0.1']`` with the doctor's check still ``non_loopback_refused``
    (``mf11_same_port_probe.json``). ``SO_REUSEPORT`` is set on both sockets so the second
    bind succeeds; the sockets exist only inside the ``with`` block.
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    control = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind(("0.0.0.0", 0))  # noqa: S104 - the SEC-R4-05 wildcard case, ephemeral, unanswered
        port = int(sock.getsockname()[1])
        if port == DAEMON_PORT:
            raise OSError("ephemeral port collided with the daemon's port")
        control.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        control.bind(("127.0.0.1", port))
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        sock.listen(1)
        control.listen(1)
        yield port
    finally:
        control.close()
        sock.close()
