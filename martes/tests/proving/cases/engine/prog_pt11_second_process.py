"""PT-11 (e), engine side: a second process reaches ``GET /api/tags`` and, if approved, probes.

Run as ``python -c <source> <name> <probes>``: ``<name>`` is a nonexistent ``martes-test-`` tag name
the host chose (never a real tag), ``<probes>`` is ``yes`` when the probe limb is enabled, else
``no``. Standard library only, so it avoids C-04. It never sends an ``Authorization`` header and
never sends a chat request. Records the ``/api/tags`` status and entry count (no tag name), and
with probes: that the name is absent from ``/api/tags``, then the status of ``POST /api/show`` on
the name and of both routes with a foreign ``Origin`` and with a foreign ``Host`` header.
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

FOREIGN_ORIGIN = "http://pt11-foreign-origin.invalid"
FOREIGN_HOST = "pt11-foreign-host.invalid"


def _request(
    address: str,
    port: int,
    host: str,
    method: str,
    path: str,
    *,
    body: bytes | None = None,
    origin: str | None = None,
    host_header: str | None = None,
) -> tuple[int, bytes]:
    connection = http.client.HTTPConnection(address, port, timeout=10.0)
    try:
        connection.putrequest(method, path, skip_host=True)
        connection.putheader("Host", host_header or f"{host}:{port}")
        if origin is not None:
            connection.putheader("Origin", origin)
        if body is not None:
            connection.putheader("Content-Type", "application/json")
            connection.putheader("Content-Length", str(len(body)))
        connection.endheaders(body)
        response = connection.getresponse()
        return response.status, response.read(4 * 1024 * 1024)
    except (OSError, http.client.HTTPException):
        return -1, b""
    finally:
        connection.close()


def _entries(body: bytes) -> tuple[int, list[str]]:
    try:
        models = json.loads(body).get("models", [])
    except (ValueError, AttributeError):
        return -1, []
    if not isinstance(models, list):
        return -1, []
    names = [str(m.get("name", "")) for m in models if isinstance(m, dict)]
    return len(models), names


def main() -> None:
    install_logging(deployment="container")
    name, probes = sys.argv[1], sys.argv[2] == "yes"
    parts = urlsplit(os.environ["MARTES_OLLAMA_URL"])
    host, port = parts.hostname or "", parts.port or 80
    fields: dict[str, str | int | bool] = {"probes_requested": probes}
    try:
        address = str(socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM)[0][4][0])
    except OSError:
        fields["tags_status"] = -1
        emit_result("pt11_second_process", fields)
        return

    def call(method: str, path: str, **kw: object) -> tuple[int, bytes]:
        return _request(address, port, host, method, path, **kw)  # type: ignore[arg-type]

    status, body = call("GET", "/api/tags")
    count, names = _entries(body)
    fields.update({"tags_status": status, "tags_entries": count})
    if probes and status == 200:
        absent = name not in names
        fields["name_absent"] = absent
        if absent:
            payload = json.dumps({"model": name}).encode()
            fields["show_status"] = call("POST", "/api/show", body=payload)[0]
            fields["origin_tags_status"] = call("GET", "/api/tags", origin=FOREIGN_ORIGIN)[0]
            fields["origin_show_status"] = call(
                "POST", "/api/show", body=payload, origin=FOREIGN_ORIGIN
            )[0]
            fields["foreign_host_tags_status"] = call("GET", "/api/tags", host_header=FOREIGN_HOST)[
                0
            ]
            fields["foreign_host_show_status"] = call(
                "POST", "/api/show", body=payload, host_header=FOREIGN_HOST
            )[0]
    emit_result("pt11_second_process", fields)


PREFLIGHT_COMMANDS: tuple[str, ...] = ("pt11_second_process",)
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
            "program": "prog_pt11_second_process",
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
