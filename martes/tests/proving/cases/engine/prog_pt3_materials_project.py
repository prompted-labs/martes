"""PT-3 (Materials Project half): one authenticated query; names, version, header and limits.

Runs in the engine with the **real** Materials Project key, which the engine receives only through
the optional secrets file (CP-U2; ``MARTES_SECRETS_FILE``, read by compose, never by a test). The
key is read by the product's own loader (``config.credentials``), used by the product's own client
(``MaterialsProjectClient``) and attached in the request header by that client only.

Records: the summary field names the API returns, the database version (``/heartbeat``), the API
version, the **name** of the key header (the product's constant, never a value), the rate-limit
response header names and values (numbers only), and whether the same request without the key is
refused. The report is checked, in this process, for the key's bytes before it is emitted; the
count is reported (0 expected) and the key is never reported. Never prints a record.

Emits ``pt3_materials_project``.
"""

from __future__ import annotations

import asyncio
import contextlib
import io
import os
import re
import sys
from pathlib import Path
from typing import Any

from martes.audit import AuditWriter
from martes.config import ConfigSources, load_config
from martes.egress import (
    EgressError,
    EgressTransport,
    MaterialsProjectClient,
    ServiceZone,
    egress_client,
    load_package_policy,
)
from martes.egress.services import MP_BASE_URL, MP_KEY_HEADER, MP_SERVICE_ID, MP_SUMMARY_PATH
from martes.obs import emit_result, get_logger, install_logging
from martes.state import Database, prepare_data_directory

ELEMENTS = ("Li", "O")
FIELDS = ("material_id", "formula_pretty", "elements", "nelements", "band_gap", "energy_above_hull")
LIMIT = 3
_LIMIT_HEADER = re.compile(r"(x-)?(rate-?limit|retry-after)[a-z0-9-]*", re.ASCII)
_PLAIN_VALUE = re.compile(r"[0-9A-Za-z .:/,=;+-]{0,60}", re.ASCII)


def error_fields(exc: BaseException) -> dict[str, Any]:
    reason = getattr(exc, "reason_code", "")
    return {
        "error_type": type(exc).__name__,
        "reason_code": reason if isinstance(reason, str) else "",
    }


async def run(audit: AuditWriter, key: str) -> dict[str, Any]:
    policy = load_package_policy()
    fields: dict[str, Any] = {"auth_header_name": MP_KEY_HEADER, "requested_limit": LIMIT}
    client = MaterialsProjectClient(policy=policy, audit=audit, api_key=key)
    try:
        page = await client.summary(elements=ELEMENTS, fields=FIELDS, limit=LIMIT)
        fields["database_version"] = await client.database_version()
    except (EgressError, ValueError) as exc:
        await client.aclose()
        return {**fields, "outcome": "failed", **error_fields(exc)}
    await client.aclose()
    names = sorted({str(k) for record in page.data for k in record})
    fields.update(
        outcome="answered",
        results=len(page.data),
        returned_field_names=",".join(names)[:300],
        api_version=str(page.api_version or "")[:40],
        total_doc=page.total_doc if page.total_doc is not None else -1,
    )
    # headers: the same request again through the zone transport, to read the response headers
    transport = EgressTransport(policy=policy, zone=ServiceZone(MP_SERVICE_ID), audit=audit)
    params = {"elements": ",".join(ELEMENTS), "_fields": "material_id", "_limit": "1"}
    async with egress_client(transport, base_url=MP_BASE_URL) as http:
        try:
            keyed = await http.get(MP_SUMMARY_PATH, params=params, headers={MP_KEY_HEADER: key})
            keyless = await http.get(MP_SUMMARY_PATH, params=params)
        except EgressError as exc:
            return {**fields, "headers_outcome": "failed", **error_fields(exc)}
    limits = sorted(
        f"{name}={value}"
        for name, value in keyed.headers.items()
        if _LIMIT_HEADER.fullmatch(name.lower()) and _PLAIN_VALUE.fullmatch(value)
    )
    fields.update(
        headers_outcome="answered",
        keyed_status=int(keyed.status_code),
        keyless_status=int(keyless.status_code),
        rate_limit_headers=";".join(limits)[:300] or "none_reported",
    )
    return fields


async def main() -> None:
    config = load_config(ConfigSources(environ=dict(os.environ)))
    key = config.credentials.get("MARTES_MP_KEY")
    if key is None:
        emit_result("pt3_materials_project", {"outcome": "no_credential"})
        return
    key = key.strip()
    database = Database.open(prepare_data_directory(config.data_dir))
    audit = AuditWriter.from_key_file(
        database, Path(config.snapshot.text("audit.key_file")), data_dir=config.data_dir
    )
    fields = await run(audit, key)
    fields["real_key_bytes_in_report"] = sum(str(v).count(key) for v in fields.values())
    for name, value in list(fields.items()):
        if isinstance(value, str) and key in value:
            fields[name] = "withheld"
    emit_result("pt3_materials_project", fields)


PREFLIGHT_COMMANDS: tuple[str, ...] = ("pt3_materials_project",)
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
            "program": "prog_pt3_materials_project",
            "commands": ",".join(PREFLIGHT_COMMANDS),
            "loggers": ",".join(PREFLIGHT_LOGGERS),
            "ok": True,
        },
    )
    return 0


if __name__ == "__main__":
    if sys.argv[1:] == ["--preflight"]:
        sys.exit(preflight())
    install_logging(deployment="container")
    asyncio.run(main())
