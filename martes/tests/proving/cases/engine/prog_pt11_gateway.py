"""PT-11 (a): the engine reaches the daemon's ``/api/version`` through the gateway (plan S-13).

Reads ``MARTES_OLLAMA_URL`` from the environment (``http://host.docker.internal:11434`` in the
container profile), resolves its host, and sends one read-only ``GET /api/version`` to the
resolved address with the original ``Host`` line. Standard library only (no C-04: the case
measures reachability of the gateway, not the product transport). Reports the endpoint host, the
resolved address, the status and the version string.
"""

from __future__ import annotations

import contextlib
import http.client
import io
import json
import os
import socket
import sys
from urllib.parse import urlsplit

from martes.obs import emit_result, get_logger, install_logging


def main() -> None:
    install_logging(deployment="container")
    parts = urlsplit(os.environ["MARTES_OLLAMA_URL"])
    host, port = parts.hostname or "", parts.port or 80
    fields: dict[str, str | int | bool] = {"endpoint_host": host, "port": port}
    try:
        address = str(socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM)[0][4][0])
    except OSError:
        fields["resolved_address"] = ""
        emit_result("pt11_gateway", fields)
        return
    fields["resolved_address"] = address
    connection = http.client.HTTPConnection(address, port, timeout=10.0)
    try:
        connection.putrequest("GET", "/api/version", skip_host=True)
        connection.putheader("Host", f"{host}:{port}")
        connection.endheaders()
        response = connection.getresponse()
        body = response.read(65536)
        fields["status"] = response.status
        try:
            version = json.loads(body).get("version", "")
        except (ValueError, AttributeError):
            version = ""
        fields["version"] = version if isinstance(version, str) else ""
    except (OSError, http.client.HTTPException):
        fields["status"] = -1
    finally:
        connection.close()
    emit_result("pt11_gateway", fields)


PREFLIGHT_COMMANDS: tuple[str, ...] = ("pt11_gateway",)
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
            "program": "prog_pt11_gateway",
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
