"""F-32 and DoD 2 C-01 environment and endpoint cases, one process per case (engine; plan S-13).

Run as ``python -c <source> <case> [NAME=VALUE ...]``. Each ``NAME=VALUE`` is put into this
process's environment before the CLI runs; the host passes marker values that are not
credentials, so a refusal message that echoes a value can be found by text. Then
``martes.cli.run(["config", "show"])`` runs in process: C-01's loader (the site layer at
``MARTES_SITE_CONFIG``, the process environment), the environment refusals and the endpoint check
all run before any client or byte, and the refusal (or the configuration) is a ``config_show``
``martes.result/1`` line from the CLI itself.

This program then reports one ``f32_case`` line: the CLI's exit code, how many TCP connects and
name lookups the process made (counted from the start, so a refusal that comes late would show),
and the in-process ``daemon``-zone counters (admitted requests, responses, refused endpoints).
"""

from __future__ import annotations

import contextlib
import io
import os
import socket
import sys
from typing import Any

from martes.cli import run
from martes.obs import counters_snapshot, emit_result, get_logger, install_logging

TALLY: dict[str, int] = {"connects": 0, "lookups": 0}


def _count_network() -> None:
    real_connect = socket.socket.connect
    real_lookup = socket.getaddrinfo

    def connect(self: socket.socket, address: Any) -> Any:
        TALLY["connects"] += 1
        return real_connect(self, address)

    def lookup(*args: Any, **kwargs: Any) -> Any:
        TALLY["lookups"] += 1
        return real_lookup(*args, **kwargs)

    socket.socket.connect = connect  # type: ignore[assignment,method-assign]
    socket.getaddrinfo = lookup


def _total(name: str) -> int:
    return sum(counters_snapshot().get(name, {}).values())


def main() -> None:
    case = sys.argv[1]
    install_logging(deployment="container")
    _count_network()
    for pair in sys.argv[2:]:
        name, _, value = pair.partition("=")
        os.environ[name] = value
    code = run(["config", "show"])
    emit_result(
        "f32_case",
        {
            "case": case,
            "exit_code": code,
            "connects": TALLY["connects"],
            "lookups": TALLY["lookups"],
            "daemon_admitted": _total("egress_daemon_admitted_count"),
            "daemon_responses": _total("egress_daemon_responses_count"),
            "endpoint_refused": _total("egress_endpoint_refused_count"),
        },
    )


PREFLIGHT_COMMANDS: tuple[str, ...] = ("f32_case",)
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
            "program": "prog_f32_cases",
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
