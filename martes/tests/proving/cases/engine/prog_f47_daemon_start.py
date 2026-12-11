"""F-47 (any daemon-start characterization): one real engine start against the endpoint given.

The product's own start sequence, in order: C-01 ``load_config`` (production sources: the site layer
at ``/etc/martes/site.toml``, the process environment), the data directory, the engine lock, the
SQLite database, the audit writer, the package egress policy, then C-06 ``DaemonClient.start``
(endpoint check and pinning, the version record, the startup role-class check for the local roles).
It sends nothing else: no chat, no embed. It reports one ``f47_startup`` result: ``started``, and
on a refusal the error's type name, reason code and exit code (never a message); on a start, the
daemon version the endpoint reported and how many local roles it checked.
"""

from __future__ import annotations

import asyncio
import contextlib
import io
import sys
from pathlib import Path

from martes.audit import AuditWriter
from martes.cli.exit_codes import exit_code_for
from martes.config import load_config
from martes.egress import load_package_policy
from martes.llm import DaemonClient
from martes.obs import counters_snapshot, emit_result, get_logger, install_logging, new_event_loop
from martes.state import Database, acquire_engine_lock, prepare_data_directory


async def _start() -> dict[str, str | int | bool | None]:
    config = load_config()
    directory = prepare_data_directory(config.data_dir)
    with acquire_engine_lock(directory):
        database = Database.open(directory)
        try:
            audit = AuditWriter.from_key_file(
                database, Path(config.snapshot.text("audit.key_file")), data_dir=config.data_dir
            )
            client = await DaemonClient.start(
                config, policy=load_package_policy(), audit=audit, database=database
            )
            try:
                startup = client.startup
                return {
                    "started": True,
                    "daemon_version": startup.version.reported,
                    "version_changed": startup.version.changed,
                    "local_roles_checked": len(startup.local_roles),
                    "endpoint_form": config.endpoint.form,
                }
            finally:
                await client.aclose()
        finally:
            database.close()


def _chat_and_embed_admitted() -> int:
    total = 0
    for labels, value in counters_snapshot().get("egress_daemon_admitted_count", {}).items():
        if dict(labels).get("path") in ("/v1/chat/completions", "/api/embed"):
            total += value
    return total


def main() -> None:
    install_logging(deployment="container")
    fields: dict[str, str | int | bool | None]
    try:
        fields = asyncio.run(_start(), loop_factory=new_event_loop)
    except Exception as exc:  # noqa: BLE001 - reported by type, reason code and exit code only
        reason = getattr(exc, "reason_code", None)
        fields = {
            "started": False,
            "error_type": type(exc).__name__,
            "reason_code": reason if isinstance(reason, str) else "start_failed",
            "exit_code": exit_code_for(exc),
        }
    fields["chat_or_embed_admitted"] = _chat_and_embed_admitted()
    emit_result("f47_startup", fields)


PREFLIGHT_COMMANDS: tuple[str, ...] = ("f47_startup",)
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
            "program": "prog_f47_daemon_start",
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
