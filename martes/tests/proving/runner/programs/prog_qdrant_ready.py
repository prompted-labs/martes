"""Qdrant readiness probe (L3, V14-22): ``GET /readyz`` on ``qdrant:6333``, retried.

Runs in a one-off **test-runner** container (``python -c <this source> ...``) on the compose
``internal`` network, where the ``qdrant`` service is reachable by name. ``up --wait`` means
only "running", since the compose file gives Qdrant no healthcheck; this request is what makes
it "ready".

The request carries **no API key**: no ``api-key`` header and no ``Authorization`` header,
and no key is ever on argv. ``/readyz`` is one of Qdrant's unauthenticated health routes: at
v1.20.1 it is on ``api_key_whitelist`` in ``src/actix/mod.rs``. It answers 200 when every
shard is ready and 503 otherwise (``src/actix/api/service_api.rs``; interop check, L3).
``/healthz`` and ``/livez`` always answer 200, so they are not used. If the server answers
401 or 403, it wants a key for this route, so the probe stops at once and reports
``status_401`` or ``status_403``. It never retries with a key.

Arguments: ``ATTEMPTS INTERVAL TIMEOUT``, with the same bounds as the receiver probe.
``--preflight`` checks the program and emits one ``preflight`` line without connecting.

Output: exactly one ``martes.result/1`` line, command ``qdrant_ready``, with fields:

* ``ready`` (bool);
* ``attempts`` (int);
* ``last_error``: an exception type name, ``status_<code>`` or ``none``.

The response body is read (at most 4096 bytes) and discarded, never printed. Exit codes: 0
when ready, 3 when not ready, 2 on bad arguments.

Imports: stdlib and ``martes`` only.
"""

from __future__ import annotations

import http.client
import sys
import time

from martes.obs import emit_result

PROGRAM = "prog_qdrant_ready"
COMMAND = "qdrant_ready"
HOST = "qdrant"
PORT = 6333
ROUTE = "/readyz"
MAX_ATTEMPTS = 120
INTERVAL_RANGE = (0.1, 5.0)
TIMEOUT_RANGE = (0.1, 5.0)
AUTH_STATUSES = frozenset({401, 403})


def parse(words: list[str]) -> tuple[int, float, float] | None:
    if len(words) != 3:
        return None
    try:
        attempts, interval, timeout = int(words[0]), float(words[1]), float(words[2])
    except ValueError:
        return None
    if not 1 <= attempts <= MAX_ATTEMPTS:
        return None
    if not INTERVAL_RANGE[0] <= interval <= INTERVAL_RANGE[1]:
        return None
    if not TIMEOUT_RANGE[0] <= timeout <= TIMEOUT_RANGE[1]:
        return None
    return attempts, interval, timeout


def request_status(timeout: float) -> int:
    connection = http.client.HTTPConnection(HOST, PORT, timeout=timeout)
    try:
        connection.request("GET", ROUTE, headers={"Accept": "*/*"})
        response = connection.getresponse()
        response.read(4096)
        return response.status
    finally:
        connection.close()


def probe(attempts: int, interval: float, timeout: float) -> tuple[bool, int, str]:
    last = "none"
    for attempt in range(1, attempts + 1):
        try:
            status = request_status(timeout)
        except (OSError, http.client.HTTPException) as error:
            last = type(error).__name__
        else:
            if status == 200:
                return True, attempt, last
            last = f"status_{status}"
            if status in AUTH_STATUSES:
                return False, attempt, last
        if attempt < attempts:
            time.sleep(interval)
    return False, attempts, last


def main(argv: list[str]) -> int:
    if argv == ["--preflight"]:
        if parse(["1", "0.1", "0.1"]) != (1, 0.1, 0.1) or parse(["0", "1", "1"]) is not None:
            return 3
        emit_result("preflight", {"program": PROGRAM, "ok": True})
        return 0
    parsed = parse(argv)
    if parsed is None:
        return 2
    ready, attempts, last = probe(*parsed)
    emit_result(COMMAND, {"ready": ready, "attempts": attempts, "last_error": last})
    return 0 if ready else 3


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
