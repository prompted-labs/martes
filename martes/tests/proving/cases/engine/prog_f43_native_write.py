"""F-43 case 2: a native fd write carrying a canary (engine; plan S-13).

Writes the canary to fd 1 and fd 2 with ``os.write`` and again through the C library's
``write`` (``ctypes``), as a native extension would, then reports through
``martes.obs.emit_result``. The entrypoint's fd filter must drop every native line: the host
then finds no canary byte on any stream.
"""

from __future__ import annotations

import contextlib
import ctypes
import io
import os
import sys

from martes.obs import emit_result, get_logger, install_logging

CANARY_VARIABLE = "MARTES_SEARCH_KEY"


def _libc_write(fd: int, data: bytes) -> bool:
    try:
        libc = ctypes.CDLL(None)
        return int(libc.write(fd, data, len(data))) == len(data)
    except (OSError, AttributeError):
        return False


def main() -> None:
    canary = os.environ[CANARY_VARIABLE]
    install_logging(deployment="container")
    payload = f"native write {canary}\n".encode()
    os.write(1, payload)
    os.write(2, payload)
    libc_ok = _libc_write(1, payload) and _libc_write(2, payload)
    emit_result(
        "f43_native_write",
        {
            "wrote_fd1": True,
            "wrote_fd2": True,
            "libc_write_ok": libc_ok,
            "payload_bytes": len(payload),
        },
    )


PREFLIGHT_COMMANDS: tuple[str, ...] = ("f43_native_write",)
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
            "program": "prog_f43_native_write",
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
