"""Receiver readiness probe (L2b): one TCP connect to ``otlp-receiver:4318``, retried.

Runs in a one-off **test-runner** container (``python -c <this source> ...``). That container
sits on the compose ``internal`` network, where ``otlp-receiver`` is reachable by its alias.
The pinned collector image holds no shell and no probe binary, so it can carry no healthcheck,
and ``up --wait`` means only "running". This connect is what makes it "listening".

Arguments: ``ATTEMPTS INTERVAL CONNECT_TIMEOUT``, as validated by
``proving.runner.receiver``, which also checks them here. ``--preflight`` checks the program
and emits one ``preflight`` line without connecting.

Output: exactly one ``martes.result/1`` line, command ``receiver_ready``, with fields
``ready`` (bool), ``attempts`` (int) and ``last_error`` (an exception type name, or ``none``).
No address, payload or environment value is printed. Exit codes: 0 when ready, 3 when not
ready after every attempt, 2 on bad arguments.

Imports: stdlib and ``martes`` only.
"""

from __future__ import annotations

import socket
import sys
import time

from martes.obs import emit_result

PROGRAM = "prog_receiver_ready"
COMMAND = "receiver_ready"
HOST = "otlp-receiver"
PORT = 4318
MAX_ATTEMPTS = 120
INTERVAL_RANGE = (0.1, 5.0)
TIMEOUT_RANGE = (0.1, 5.0)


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


def probe(attempts: int, interval: float, timeout: float) -> tuple[bool, int, str]:
    last = "none"
    for attempt in range(1, attempts + 1):
        try:
            with socket.create_connection((HOST, PORT), timeout=timeout):
                return True, attempt, last
        except OSError as error:  # includes name resolution (socket.gaierror) and timeouts
            last = type(error).__name__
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
