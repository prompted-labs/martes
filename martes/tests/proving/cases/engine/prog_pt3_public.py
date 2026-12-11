"""PT-3 (public half): OPTIMADE two-filter queries per provider, and Unpaywall without the address.

Runs in the engine through the product's own C-04 ``service`` zone clients (``OptimadeClient``;
the package policy, unmodified). No credential is used or needed: the OPTIMADE providers and
Unpaywall are public, and no contact address is sent (the case records whether Unpaywall requires
one by making **one** call without it). Reports, per provider, the API version, the filter text,
the result count, whether every returned record satisfies the filter (elements and nelements, read
from the records' attributes) and the response ``meta`` field names; never a record. A refused or
failed call is reported by exception type and reason code only.

Emits ``pt3_optimade`` (one line per provider) and ``pt3_unpaywall``. With ``--no-unpaywall``
the Unpaywall line records ``not_called`` and no Unpaywall client is built (the S-67 M1 rule:
the step says Unpaywall is not called).
"""

from __future__ import annotations

import asyncio
import contextlib
import io
import os
import sys
from pathlib import Path
from typing import Any

from martes.audit import AuditWriter
from martes.config import ConfigSources, load_config
from martes.egress import (
    EgressError,
    EgressTransport,
    OptimadeClient,
    ServiceZone,
    egress_client,
    load_package_policy,
)
from martes.egress.services import optimade_filter
from martes.obs import emit_result, get_logger, install_logging
from martes.state import Database, prepare_data_directory

# The base URL of each provider the package policy lists (a base path is not a policy value;
# these are the product's own, ``martes.cli.doctor``'s).
OPTIMADE_BASES = {
    "alexandria": "https://alexandria.icams.rub.de/pbe",
    "cod": "https://www.crystallography.net/cod/optimade",
    "oqmd": "https://oqmd.org/optimade",
}
ELEMENTS = ("Li", "O")
NELEMENTS = 2
RESPONSE_FIELDS = ("elements", "nelements", "chemical_formula_reduced")
PAGE_LIMIT = 3
UNPAYWALL_PATH = "/v2/10.1038/nature12373"


def error_fields(exc: BaseException) -> dict[str, Any]:
    reason = getattr(exc, "reason_code", "")
    return {
        "error_type": type(exc).__name__,
        "reason_code": reason if isinstance(reason, str) else "",
    }


def satisfies(attributes: Any) -> bool:
    if not isinstance(attributes, dict):
        return False
    listed = attributes.get("elements")
    return (
        isinstance(listed, list)
        and all(e in listed for e in ELEMENTS)
        and attributes.get("nelements") == NELEMENTS
    )


def short(value: Any, limit: int = 60) -> str:
    text = "".join(ch if 0x20 <= ord(ch) < 0x7F else "?" for ch in str(value))
    return text[:limit]


async def provider(name: str, base: str, audit: AuditWriter) -> dict[str, Any]:
    fields: dict[str, Any] = {
        "provider": name,
        "filter": optimade_filter(ELEMENTS, NELEMENTS),
        "page_limit": PAGE_LIMIT,
    }
    client = OptimadeClient(
        provider_id=name, base_url=base, policy=load_package_policy(), audit=audit
    )
    try:
        fields["info_api_version"] = short(await client.check())
        page = await client.structures(
            elements=ELEMENTS,
            nelements=NELEMENTS,
            page_limit=PAGE_LIMIT,
            response_fields=RESPONSE_FIELDS,
        )
    except (EgressError, ValueError, KeyError) as exc:
        return {**fields, "outcome": "failed", **error_fields(exc)}
    finally:
        await client.aclose()
    attributes = [(r.get("attributes") if isinstance(r, dict) else None) for r in page.data]
    meta = page.meta
    provider_meta = meta.get("provider")
    return {
        **fields,
        "outcome": "answered",
        "results": len(page.data),
        "all_satisfy_filter": bool(attributes) and all(satisfies(a) for a in attributes),
        "meta_fields": ",".join(sorted(short(k, 40) for k in meta))[:300],
        "response_api_version": short(meta.get("api_version", "")),
        "provider_name": short(provider_meta.get("name", ""))
        if isinstance(provider_meta, dict)
        else "",
        "data_returned": meta.get("data_returned")
        if isinstance(meta.get("data_returned"), int)
        else -1,
    }


async def unpaywall(audit: AuditWriter) -> dict[str, Any]:
    """One call without the contact address (the case never sends one)."""
    transport = EgressTransport(
        policy=load_package_policy(), zone=ServiceZone("unpaywall"), audit=audit
    )
    fields: dict[str, Any] = {"contact_address_sent": False, "path": UNPAYWALL_PATH}
    async with egress_client(transport, base_url="https://api.unpaywall.org") as http:
        try:
            response = await http.get(UNPAYWALL_PATH)
        except EgressError as exc:
            return {**fields, "outcome": "failed", **error_fields(exc)}
    status = int(response.status_code)
    return {
        **fields,
        "outcome": "answered",
        "status": status,
        "requires_contact_address": "yes"
        if 400 <= status < 500
        else "no"
        if status < 300
        else "unknown",
    }


async def main(*, skip_unpaywall: bool = False) -> None:
    config = load_config(ConfigSources(environ=dict(os.environ)))
    database = Database.open(prepare_data_directory(config.data_dir))
    audit = AuditWriter.from_key_file(
        database, Path(config.snapshot.text("audit.key_file")), data_dir=config.data_dir
    )
    for name, base in OPTIMADE_BASES.items():
        emit_result("pt3_optimade", await provider(name, base, audit))
    if skip_unpaywall:
        emit_result(
            "pt3_unpaywall",
            {"outcome": "not_called", "contact_address_sent": False, "path": UNPAYWALL_PATH},
        )
    else:
        emit_result("pt3_unpaywall", await unpaywall(audit))


PREFLIGHT_COMMANDS: tuple[str, ...] = ("pt3_optimade", "pt3_unpaywall")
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
            "program": "prog_pt3_public",
            "commands": ",".join(PREFLIGHT_COMMANDS),
            "loggers": ",".join(PREFLIGHT_LOGGERS),
            "ok": True,
        },
    )
    return 0


if __name__ == "__main__":
    _arguments = sys.argv[1:]
    if _arguments == ["--preflight"]:
        sys.exit(preflight())
    _unknown = [argument for argument in _arguments if argument != "--no-unpaywall"]
    if _unknown:
        print(
            f"prog_pt3_public: unknown arguments: {' '.join(_unknown)}",
            file=sys.stderr,
        )
        sys.exit(2)
    install_logging(deployment="container")
    asyncio.run(main(skip_unpaywall="--no-unpaywall" in _arguments))
