"""F-43 case 1: a forced uncaught exception carrying a canary (engine; plan S-13).

Reads ``MARTES_SEARCH_KEY`` (a canary of the session) from the environment by name, installs
C-23 (``deployment="container"``), raises an uncaught exception in a thread, then on the main
thread, each with the canary in its message. Nothing is reported by this program: the process
dies, and the only output must be C-23's own ``uncaught_exception`` lines (error type and reason
code, never the message).
"""

from __future__ import annotations

import contextlib
import io
import os
import sys
import threading

from martes.obs import emit_result, get_logger, install_logging

CANARY_VARIABLE = "MARTES_SEARCH_KEY"


def _in_thread(text: str) -> None:
    raise RuntimeError(text)


def main() -> None:
    canary = os.environ[CANARY_VARIABLE]
    install_logging(deployment="container")
    worker = threading.Thread(target=_in_thread, args=(f"forced thread failure {canary}",))
    worker.start()
    worker.join()
    raise RuntimeError(f"forced uncaught failure {canary}")


PREFLIGHT_COMMANDS: tuple[str, ...] = ()
"""Every result command this program can write (an offline test checks the list against the
source)."""
PREFLIGHT_LOGGERS: tuple[str, ...] = ()
"""Every logger component this program builds (an offline test checks it against the source)."""


def preflight() -> int:
    """``--preflight`` (PT-0 live attempt, D1/D2): the module's imports have already run; build
    the logging and every logger this program uses, and write each result command it can write
    once, through the real ``emit_result`` (``martes.result/1`` validation), into a discarded
    buffer. Then one ``preflight`` result line on stdout (``program``, ``ok: true``) and exit
    0. No network call, no environment read, no data directory."""
    install_logging(deployment="container")
    for component in PREFLIGHT_LOGGERS:
        get_logger(component)
    with contextlib.redirect_stdout(io.StringIO()):
        for command in PREFLIGHT_COMMANDS:
            emit_result(command, {"preflight": True})
    emit_result(
        "preflight",
        {
            "program": "prog_f43_exception",
            "commands": ",".join(PREFLIGHT_COMMANDS),
            "loggers": ",".join(PREFLIGHT_LOGGERS),
            "ok": True,
        },
    )
    return 0


if __name__ == "__main__":
    if sys.argv[1:] == ["--preflight"]:
        sys.exit(preflight())
    main()
