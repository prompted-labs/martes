"""The base site layer's one daemon read: the model list, for the local roles' digests (fixL1).

Run by the harness (``LiveHarness.base_site``) in the engine as
``python -c <this source> --run-id R <role>=<tag> ...``, on the bootstrap layer: container
profile, data directory and the plan's remote role tags, and no local role, since a local role
without its digest pin is refused at registry build (``digest_pin_missing``). It makes exactly
one request: ``GET /api/tags`` through C-04's daemon zone, built the way ``DaemonClient.start``
builds it -- the read-only model-list read the plan already allows (no ``ollama`` command, no
mutating route). It imports only ``martes`` and the standard library and reports through
``martes.obs.emit_result`` only (command ``site_tags``): per local role, the tag looked up,
whether the daemon lists it, the listed digest (64 hex, or absent) and whether the entry is
remote-backed.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import io
import os
import re
import sys
from pathlib import Path
from typing import Any

from martes.audit import AuditWriter
from martes.config import ConfigSources, LoadedConfig, load_config
from martes.egress import (
    DaemonZone,
    EgressTransport,
    egress_client,
    load_package_policy,
    pin_daemon_endpoint,
)
from martes.llm import build_registry
from martes.llm.client import TAGS_PATH
from martes.llm.identity import find_entry, parse_tags
from martes.obs import emit_result, get_logger, install_logging, run_scope
from martes.state import Database, prepare_data_directory

COMMAND = "site_tags"
LOCAL_ROLES = ("embedding", "classifier")
_ROLE_ARG = re.compile(r"(embedding|classifier)=([a-z0-9][a-z0-9._:-]{0,127})", re.ASCII)


def parse_roles(argv: list[str]) -> dict[str, str]:
    """``<role>=<tag>`` per local role; anything else is refused (``ValueError``)."""
    roles: dict[str, str] = {}
    for item in argv:
        match = _ROLE_ARG.fullmatch(item)
        if match is None or match.group(1) in roles:
            raise ValueError("site_tags_argument_invalid")
        roles[match.group(1)] = match.group(2)
    if not roles:
        raise ValueError("site_tags_argument_invalid")
    return roles


async def read_tags(
    config: LoadedConfig, audit: AuditWriter, roles: dict[str, str]
) -> dict[str, Any]:
    registry = build_registry(config.snapshot)
    gateway = config.snapshot.value("daemon.gateway_address")
    policy = load_package_policy()
    endpoint = await pin_daemon_endpoint(
        config.endpoint.base_url,
        profile="container_profile" if config.profile == "container" else "bare_host",
        refused=policy.refused,
        gateway_address=gateway if isinstance(gateway, str) else None,
    )
    transport = EgressTransport(
        policy=policy, zone=DaemonZone(endpoint, registry.zone_role_tags()), audit=audit
    )
    async with egress_client(transport, base_url=endpoint.origin) as http:
        response = await http.get(TAGS_PATH)
    entries = parse_tags(bytes(response.content))
    fields: dict[str, Any] = {"status": response.status_code, "listed": len(entries)}
    for role, tag in sorted(roles.items()):
        entry = find_entry(entries, tag)
        fields[f"{role}_tag"] = tag
        fields[f"{role}_present"] = entry is not None
        fields[f"{role}_digest"] = None if entry is None else entry.digest
        fields[f"{role}_remote"] = None if entry is None else entry.is_remote
    return fields


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="prog_site_tags")
    parser.add_argument("--run-id", required=True)
    parser.add_argument("roles", nargs="+")
    args = parser.parse_args(argv)
    roles = parse_roles(args.roles)
    run_id = args.run_id
    config = load_config(ConfigSources(environ=dict(os.environ)))
    install_logging(deployment="container")
    fields: dict[str, Any] = {}
    with run_scope(run_id):
        database = Database.open(prepare_data_directory(config.data_dir))
        try:
            audit = AuditWriter.from_key_file(
                database, Path(config.snapshot.text("audit.key_file")), data_dir=config.data_dir
            )
            fields.update(asyncio.run(read_tags(config, audit, roles)))
        except Exception as exc:  # noqa: BLE001 - reported by type and reason code only
            fields.update(
                error_type=type(exc).__name__,
                reason_code=str(getattr(exc, "reason_code", "") or "site_tags_raised"),
            )
        finally:
            database.close()
        emit_result(COMMAND, {k: v for k, v in fields.items() if v is not None})
    return 0


PREFLIGHT_COMMANDS: tuple[str, ...] = (COMMAND,)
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
            "program": "prog_site_tags",
            "commands": ",".join(PREFLIGHT_COMMANDS),
            "loggers": ",".join(PREFLIGHT_LOGGERS),
            "ok": True,
        },
    )
    return 0


if __name__ == "__main__":
    if sys.argv[1:] == ["--preflight"]:
        sys.exit(preflight())
    sys.exit(main(sys.argv[1:]))
