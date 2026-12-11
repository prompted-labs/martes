"""PT-0 and N3-1 legs that run in the **engine** container, on the default package policy.

Run by the host as ``python -c <this source> <mode> --run-id R [--credential yes|no]`` under the
engine's fd-filter entrypoint (see ``proving.cases.engine``). It imports only ``martes`` and the
standard library, reads every canary from its own environment by name, and reports through
``martes.obs.emit_result`` only (``martes.result/1``, command ``pt0_leg``). The modes:

* ``tags`` -- ``GET /api/tags`` through C-04's daemon zone, built the way ``DaemonClient.start``
  builds it; reports the embedding role's digest as observed now (PT-0: "the embedding pin is
  the digest observed at that time");
* ``chat`` -- ``canary.request_text`` to the ingestion role (``glm-5.3-flash:cloud``) on
  ``/v1/chat/completions`` under ``StructuredInputPass(ShippedFixture)``. A typed-output failure
  is an acceptable outcome; what counts is that the request reached the daemon (the daemon-zone
  admitted counter and the ledger rows). A ``PassContentRefused`` is recorded as its typed outcome
  (``outcome: pass_content_refused`` with ``pass_content_code``, the field names of
  ``proving.cases.passcontent``; F2), never as an error: the judge reads it as
  ``canary_leg_not_sent``;
* ``embed`` -- the same fixture to the embedding role on ``/api/embed``;
* ``deny`` -- a request to the echo host through the default policy's ``materials-project``
  service zone: refused, with an ``egress_denied`` row. ``--credential yes`` puts a canary in
  the query string and a credential header (PT-0's forced egress denial of a credential-bearing
  URL); ``no`` is N3-1. Every TCP connect and name lookup of the process is counted;
* ``handled`` -- a forced error carrying a canary, handled and logged as an error event;
* ``uncaught`` -- a forced uncaught exception carrying a canary, after logging is installed;
* ``rows`` -- counts of this data directory's ``test_overlay_active`` and ``egress_denied`` rows
  (the overlay row must exist for the runner only).
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import io
import os
import re
import socket
import sys
from pathlib import Path
from typing import Any

from martes.audit import AuditKey, AuditWriter, read_key_file, read_rows
from martes.config import ConfigSources, LoadedConfig, load_config
from martes.egress import (
    DaemonZone,
    EgressRefused,
    EgressTransport,
    ServiceZone,
    egress_client,
    load_package_policy,
    pin_daemon_endpoint,
)
from martes.egress.services import MP_SERVICE_ID
from martes.fixtures.loader import package_fixture_manifest
from martes.llm import DaemonClient, StructuredInputPass, TypedOutputFailed, build_registry
from martes.llm.client import TAGS_PATH
from martes.llm.errors import PassContentRefused
from martes.llm.identity import find_entry, parse_tags
from martes.obs import counters_snapshot, emit_result, get_logger, install_logging, run_scope
from martes.state import Database, prepare_data_directory, read_llm_calls

COMMAND = "pt0_leg"
LOG_COMPONENT = "martes.proving.pt0"
"""A component under ``martes``: the product logger refuses any other (PT-0 live attempt, D1)."""
ECHO_URL = "https://httpbin.org/anything"
REQUEST_TEXT = "canary.request_text"
CONTENT_CODE_FORM = r"pass_content_[a-z0-9]+(_[a-z0-9]+)*"
"""The code form of ``proving.cases.passcontent`` (this program imports no test module)."""
INGESTION_PROMPT = "martes.prompt.extraction_profile"
ADMITTED = "egress_daemon_admitted_count"
CHAT_PATH = "/v1/chat/completions"
EMBED_PATH = "/api/embed"
CANARY_VARIABLE = "MARTES_MP_KEY"

_tally = {"connect": 0, "lookup": 0}


def _count_network() -> None:
    real_connect = socket.socket.connect
    real_lookup = socket.getaddrinfo

    def connect(self: socket.socket, address: Any) -> None:
        _tally["connect"] += 1
        real_connect(self, address)

    def lookup(*args: Any, **kwargs: Any) -> Any:
        _tally["lookup"] += 1
        return real_lookup(*args, **kwargs)

    socket.socket.connect = connect  # type: ignore[method-assign,assignment]
    socket.getaddrinfo = lookup


def _admitted(path: str) -> int:
    series = counters_snapshot().get(ADMITTED, {})
    return sum(v for labels, v in series.items() if dict(labels).get("path") == path)


def _config() -> LoadedConfig:
    return load_config(ConfigSources(environ=dict(os.environ)))


def _store(config: LoadedConfig) -> tuple[Database, AuditWriter, AuditKey]:
    """The database, the writer and the key the chain is read under: all from ``audit.key_file``.

    The engine service bind-mounts the launch's key file there; martes generates the key into it
    at first use and later invocations of the same launch load it (S-41, NQ-7).
    """
    database = Database.open(prepare_data_directory(config.data_dir))
    key_file = Path(config.snapshot.text("audit.key_file"))
    audit = AuditWriter.from_key_file(database, key_file, data_dir=config.data_dir)
    return database, audit, read_key_file(key_file, data_dir=config.data_dir)


async def _tags(config: LoadedConfig, audit: AuditWriter) -> dict[str, Any]:
    registry = build_registry(config.snapshot)
    gateway = config.snapshot.value("daemon.gateway_address")
    endpoint = await pin_daemon_endpoint(
        config.endpoint.base_url,
        profile="container_profile" if config.profile == "container" else "bare_host",
        refused=load_package_policy().refused,
        gateway_address=gateway if isinstance(gateway, str) else None,
    )
    transport = EgressTransport(
        policy=load_package_policy(),
        zone=DaemonZone(endpoint, registry.zone_role_tags()),
        audit=audit,
    )
    async with egress_client(transport, base_url=endpoint.origin) as http:
        response = await http.get(TAGS_PATH)
    entries = parse_tags(bytes(response.content))
    embedding = registry.binding("embedding").tag or ""
    ingestion = registry.binding("ingestion").tag or ""
    entry = find_entry(entries, embedding)
    return {
        "status": response.status_code,
        "embedding_tag": embedding,
        "embedding_present": entry is not None,
        "embedding_digest": None if entry is None else entry.digest,
        "embedding_remote": None if entry is None else entry.is_remote,
        "ingestion_tag": ingestion,
        "ingestion_present": find_entry(entries, ingestion) is not None,
    }


async def _model_call(mode: str, config: LoadedConfig, db: Database, audit: AuditWriter) -> Any:
    manifest = package_fixture_manifest()
    fixture = manifest.load(REQUEST_TEXT)
    path = CHAT_PATH if mode == "chat" else EMBED_PATH
    before = _admitted(path)
    fields: dict[str, Any] = {"path": path, "fixture_id": REQUEST_TEXT}
    client = await DaemonClient.start(
        config, policy=load_package_policy(), audit=audit, database=db
    )
    try:
        if mode == "chat":
            fields["prompt_id"] = INGESTION_PROMPT
            fields["role"] = "ingestion"
            try:
                result = await client.chat(
                    "ingestion", INGESTION_PROMPT, StructuredInputPass(fixture, manifest=manifest)
                )
                fields.update(outcome="typed_output", requests=result.requests)
                fields["model_tag"] = result.model_tag
            except TypedOutputFailed as failed:
                fields.update(outcome="typed_output_failed", reason_code=failed.reason_code)
            except PassContentRefused as refused:  # F2: a typed outcome, never exit 1
                code = refused.reason_code
                if re.fullmatch(CONTENT_CODE_FORM, code, re.ASCII) is None:
                    code = "pass_content_unnamed"
                fields.update(
                    outcome="pass_content_refused", pass_content_code=code, reason_code=code
                )
        else:
            fields["role"] = "embedding"
            embedded = await client.embed([fixture])
            fields.update(outcome="embedded", vectors=len(embedded.vectors))
    finally:
        await client.aclose()
    fields["admitted"] = _admitted(path) - before
    return fields


def _deny(db: Database, audit: AuditWriter, key: AuditKey, credential: bool) -> dict[str, Any]:
    before = len(read_rows(db, key, kind="egress_denied"))
    transport = EgressTransport(
        policy=load_package_policy(), zone=ServiceZone(MP_SERVICE_ID), audit=audit
    )
    params: dict[str, str] = {}
    headers: dict[str, str] = {}
    if credential:
        value = os.environ[CANARY_VARIABLE]  # read by name; never on the command line
        params["api_key"] = value
        headers["x-api-key"] = value
    _tally.update(connect=0, lookup=0)
    fields: dict[str, Any] = {"credential_bearing": credential}

    async def send() -> None:
        async with egress_client(transport) as http:
            await http.get(ECHO_URL, params=params, headers=headers)

    try:
        asyncio.run(send())
        fields["refused"] = False
    except EgressRefused as refusal:
        fields.update(refused=True, reason_code=refusal.reason_code)
    fields.update(connects=_tally["connect"], lookups=_tally["lookup"])
    rows = read_rows(db, key, kind="egress_denied")[before:]
    fields["new_rows"] = len(rows)
    if rows:
        row = rows[-1]
        fields["row_fields"] = ",".join(sorted(row.fields))
        fields["row_zone"] = str(row.fields.get("zone", ""))
        fields["row_reason_code"] = str(row.fields.get("reason_code", ""))
        fields["row_host"] = str(row.fields.get("host_or_endpoint_id", ""))
    return fields


def _rows(db: Database, key: AuditKey) -> dict[str, Any]:
    return {
        "test_overlay_active_rows": len(read_rows(db, key, kind="test_overlay_active")),
        "egress_denied_rows": len(read_rows(db, key, kind="egress_denied")),
    }


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="prog_pt0")
    parser.add_argument(
        "mode", choices=("tags", "chat", "embed", "deny", "handled", "uncaught", "rows")
    )
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--credential", choices=("yes", "no"), default="no")
    args = parser.parse_args(argv)
    canary = os.environ[CANARY_VARIABLE]  # read before C-01 runs
    _count_network()
    config = _config()
    install_logging(deployment="container")
    log = get_logger(LOG_COMPONENT)
    fields: dict[str, Any] = {"mode": args.mode}
    with run_scope(args.run_id):
        if args.mode == "uncaught":
            raise RuntimeError(f"pt0 forced uncaught exception {canary}")
        db, audit, key = _store(config)
        try:
            if args.mode == "handled":
                try:
                    raise ValueError(f"pt0 forced handled error {canary}")
                except ValueError as exc:
                    log.exception_event("pt0_forced_error", exc, reason_code="pt0_forced_error")
                    fields["handled"] = True
            elif args.mode == "tags":
                fields.update(asyncio.run(_tags(config, audit)))
            elif args.mode in ("chat", "embed"):
                fields.update(asyncio.run(_model_call(args.mode, config, db, audit)))
                rows = read_llm_calls(db, run_id=args.run_id)
                fields["ledger_rows"] = len(rows)
            elif args.mode == "deny":
                fields.update(_deny(db, audit, key, args.credential == "yes"))
            else:
                fields.update(_rows(db, key))
        except Exception as exc:  # noqa: BLE001 - reported by type and reason code only
            fields.update(
                error_type=type(exc).__name__,
                reason_code=str(getattr(exc, "reason_code", "") or "leg_raised"),
            )
        finally:
            db.close()
        emit_result(COMMAND, {k: v for k, v in fields.items() if v is not None})
    return 0


PREFLIGHT_COMMANDS: tuple[str, ...] = ("pt0_leg",)
"""Every result command this program can write (an offline test checks the list against the
source)."""
PREFLIGHT_LOGGERS: tuple[str, ...] = (LOG_COMPONENT,)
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
            "program": "prog_pt0",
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
