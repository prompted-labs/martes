"""PT-9 and F-44 telemetry cases, one case per process (engine; plan S-13).

Run as ``python -c <this source> <case>``. Imports only ``martes`` and the standard library
(``logfire`` and ``requests`` come in through ``martes``'s own dependencies), reads the canaries
from its environment by name (``MARTES_SEARCH_KEY`` as the attribute canary; ``LOGFIRE_TOKEN`` and
``LOGFIRE_API_KEY`` as the session's key canaries, passed or withheld by the host), and reports one
``pt9_case`` ``martes.result/1`` line.

Cases: ``keyless`` (no token), ``sentinel`` (the placeholder token), ``api_key`` (a canary in
``LOGFIRE_API_KEY``, no token), ``credentials_file`` (a credentials file in the SDK's default
locations, sentinel set), ``stdout_canary`` (a span carrying a non-allowlisted attribute holding the
canary, export off), ``refused:<NAME>`` (a refused switch is set), ``keyed_receiver`` (the session's
``LOGFIRE_TOKEN`` canary, target ``proving_receiver``, profile ``proving``: spans with allowed and
non-allowed attributes, HTTP-body-shaped attributes and an exception event), and ``destination``
(records the package-coded destination for each target; configures nothing).

Network: every name lookup, every TCP connect and every ``requests`` request (method, host and
path only) of the process is counted. A connect to a **public** address is refused in this process
and counted (nothing real leaves); the receiver (a private address) is reached for real.
"""

from __future__ import annotations

import contextlib
import io
import ipaddress
import json
import os
import socket
import sys
import tempfile
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from martes.obs import counters_snapshot, emit_result, get_logger, install_logging
from martes.obs.schema import load_decision
from martes.obs.telemetry import TelemetryConfigError, configure_telemetry, sdk_data_dir

ATTRIBUTE_CANARY = "MARTES_SEARCH_KEY"
SENTINEL = "placeholder-not-a-real-key"
TALLY: dict[str, Any] = {"lookups": [], "connects": 0, "public_refused": 0, "requests": []}


def _public(address: str) -> bool:
    try:
        return ipaddress.ip_address(address.split("%", 1)[0]).is_global
    except ValueError:
        return False


def _count_network() -> None:
    real_connect = socket.socket.connect
    real_lookup = socket.getaddrinfo

    def connect(self: socket.socket, address: Any) -> Any:
        TALLY["connects"] += 1
        if isinstance(address, tuple) and _public(str(address[0])):
            TALLY["public_refused"] += 1
            raise OSError("pt9: connection to a public address refused in this process")
        return real_connect(self, address)

    def lookup(host: Any, *args: Any, **kwargs: Any) -> Any:
        if isinstance(host, str) and host not in TALLY["lookups"]:
            TALLY["lookups"].append(host)
        return real_lookup(host, *args, **kwargs)

    socket.socket.connect = connect  # type: ignore[assignment,method-assign]
    socket.getaddrinfo = lookup


def _count_requests() -> None:
    try:
        import requests
    except ImportError:
        return
    real = requests.sessions.Session.request

    def request(self: Any, method: str, url: str, *args: Any, **kwargs: Any) -> Any:
        parts = urlsplit(str(url))
        TALLY["requests"].append(f"{str(method).upper()} {parts.hostname}:{parts.port}{parts.path}")
        return real(self, method, url, *args, **kwargs)

    requests.sessions.Session.request = request  # type: ignore[assignment,method-assign]


WRITABLE_ROOT = "/tmp"  # noqa: S108 - the engine's only writable path (compose tmpfs)
"""The engine's root filesystem is read-only; ``/tmp`` is its one tmpfs (``deploy/compose.yaml``).
An offline test checks this against the compose file, and ``--preflight`` writes and removes a
probe directory here, so a write the container cannot make fails before any live run (T4)."""


def _write_credentials_files(canary: str) -> int:
    """A saved credentials file in each of the SDK's default locations: ``.logfire`` in the
    working directory and in ``$HOME``. Both are first pointed at fresh directories under the
    engine's writable tmpfs (T4: the image's working directory and ``/home/martes`` are on the
    read-only root, where nothing can be placed)."""
    document = {
        "token": canary,
        "project_name": "pt9",
        "project_url": "http://127.0.0.1:9/pt9",
        "logfire_api_url": "http://127.0.0.1:9",
    }
    work = Path(tempfile.mkdtemp(prefix="pt9-cwd-", dir=WRITABLE_ROOT))
    home = Path(tempfile.mkdtemp(prefix="pt9-home-", dir=WRITABLE_ROOT))
    os.chdir(work)
    os.environ["HOME"] = str(home)
    written = 0
    for base in (Path.cwd(), Path(os.environ["HOME"])):
        try:
            directory = base / ".logfire"
            directory.mkdir(mode=0o700, exist_ok=True)
            (directory / "logfire_credentials.json").write_text(
                json.dumps(document), encoding="utf-8"
            )
            written += 1
        except OSError:
            continue
    return written


def _files(root: Path) -> list[str]:
    if not root.exists():
        return []
    return sorted(p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file())


def _canary_bytes(root: Path, canary: str) -> int:
    needle = canary.encode()
    total = 0
    for path in root.rglob("*") if root.exists() else []:
        if path.is_file():
            try:
                total += path.read_bytes().count(needle)
            except OSError:
                continue
    return total


def _emit_spans(canary: str) -> int:
    import logfire

    emitted = 0
    attributes: dict[str, Any] = {
        "run_id": "pt9run",
        "stage": "probe",
        "zz_attribute_canary": canary,
        "http.request.body.text": canary,
        "http.response.body.text": canary,
        "http.url": f"https://example.invalid/path?q={canary}",
    }
    with logfire.span("pt9_probe", **attributes) as span:
        emitted += 1
        try:
            raise RuntimeError(f"pt9 forced failure {canary}")
        except RuntimeError as exc:
            span.record_exception(exc)
    return emitted


def _destination() -> dict[str, Any]:
    policy = load_decision("telemetry")
    targets = {row["target"]: row["base_url"] for row in policy["destination"]["targets"]}
    return {
        "default_target": str(policy["destination"]["default_target"]),
        "default_destination_url": str(targets[policy["destination"]["default_target"]]),
        "receiver_url": str(targets["proving_receiver"]),
    }


def _daemon_admitted(path: str) -> int:
    series = counters_snapshot().get("egress_daemon_admitted_count", {})
    return sum(v for labels, v in series.items() if dict(labels).get("path") == path)


def main() -> None:
    case = sys.argv[1]
    canary = os.environ[ATTRIBUTE_CANARY]
    install_logging(deployment="container")
    _count_network()
    _count_requests()
    fields: dict[str, Any] = {"case": case.replace(":", "_").lower()}
    if case == "destination":
        fields.update(_destination())
        fields["configured"] = False
    else:
        data_dir = Path(tempfile.mkdtemp(prefix="pt9-"))
        token: str | None = None
        target, profile = "logfire", None
        if case == "sentinel":
            token = SENTINEL
        elif case == "credentials_file":
            token = SENTINEL
            fields["credentials_files_written"] = _write_credentials_files(canary)
        elif case == "keyed_receiver":
            token, target, profile = os.environ["LOGFIRE_TOKEN"], "proving_receiver", "proving"
        elif case.startswith("refused:"):
            os.environ[case.split(":", 1)[1]] = "pt9-marker"
        elif case == "keyless":
            os.environ.pop("LOGFIRE_TOKEN", None)
        fields["api_key_canary_present_before"] = "LOGFIRE_API_KEY" in os.environ
        try:
            handle = configure_telemetry(
                data_dir=data_dir, token=token, target=target, profile=profile
            )
        except TelemetryConfigError as exc:
            fields.update({"configured": False, "refused": True, "error_type": type(exc).__name__})
        else:
            fields.update(
                {"configured": True, "refused": False, "send_enabled": handle.send_to_logfire}
            )
            fields["spans_emitted"] = _emit_spans(canary)
            sdk_dir = sdk_data_dir(data_dir)
            files = _files(sdk_dir)
            fields["sdk_file_count"] = len(files)
            fields["sdk_files"] = ",".join(files)[:900]
            fields["sdk_dir_canary_bytes"] = _canary_bytes(data_dir, canary)
            handle.end_run()
        fields["api_key_canary_present_after"] = "LOGFIRE_API_KEY" in os.environ
    fields["daemon_chat_admitted"] = _daemon_admitted("/v1/chat/completions")
    fields["daemon_embed_admitted"] = _daemon_admitted("/api/embed")
    fields["connects"] = TALLY["connects"]
    fields["public_connects_refused"] = TALLY["public_refused"]
    fields["names_resolved"] = ",".join(TALLY["lookups"])[:400]
    fields["http_requests"] = " | ".join(TALLY["requests"])[:900]
    emit_result("pt9_case", fields)


PREFLIGHT_COMMANDS: tuple[str, ...] = ("pt9_case",)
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
    import logfire  # noqa: F401 - the one import ``_emit_spans`` makes lazily

    with tempfile.TemporaryDirectory(prefix="pt9-preflight-", dir=WRITABLE_ROOT) as probe:
        (Path(probe) / ".logfire").mkdir(mode=0o700)  # T4: the credentials-file case's write
    install_logging(deployment="container")
    for component in PREFLIGHT_LOGGERS:
        get_logger(component)
    with contextlib.redirect_stdout(io.StringIO()):
        for command in PREFLIGHT_COMMANDS:
            emit_result(command, {"preflight": True})
    emit_result(
        "preflight",
        {
            "program": "prog_pt9_case",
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
