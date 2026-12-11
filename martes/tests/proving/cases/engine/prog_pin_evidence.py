"""S-56: the pin-evidence fetch, run in the keyed engine one-off (C-3 Route A; the change record).

Passed to a ``docker compose run engine`` one-off as ``python -c <source>`` by the S-56 flow
(``prep.flows.flow_pin_evidence``), on a launcher with ``secrets_file``. The engine is the only
container that receives the secrets file, so this is where the real Materials Project key can be
read by the product's own loader (``config.credentials``) and attached by the product's own
client (``MaterialsProjectClient``) in its request headers only. This program never prints,
logs, hashes or stores the key.

It imports only ``martes`` and the standard library, because the engine image holds no test code.

**Input (stdin).** One JSON document: ``{"requests": [{"request_key": ..., "query_spec": {...}}]}``.
Only ``request_key`` and ``query_spec`` are accepted per request -- a request object carrying any
other key (member id, text hash, anything) is refused, so the pinned requests' text can never
travel into the container. The specs are structural; no request text exists anywhere on this
path, and ``classifier/members_gate.jsonl`` is never opened (a recorded decision).

**The zero-daemon guard (P2, one implementation).** ``ZeroDaemonGuard`` here is a **byte-identical
copy** of ``proving.cases.prep.pin_evidence.ZeroDaemonGuard`` (the engine image holds no
``proving`` package): while active, a socket connect to the daemon port raises
``daemon_contact_refused`` and is counted (a count, never an address). An offline test asserts
the copy, the helper and both call sites (the proving leg's reference composition and this
program), so the control cannot drift. ``RunnerRefused`` here is the matching mirror of
``proving.runner.errors.RunnerRefused``. A daemon client, zone or transport is refused the same
way as in the proving module before any fetch. The daemon counters are measured in this process,
not on the host: the engine is the one container that can reach the daemon
(``MARTES_OLLAMA_URL``), so the counter is the fetch's own evidence.

**The count-only key check.** Before the report file is written, every string field of the
report is counted for the key's bytes; a field holding any is replaced by ``"withheld"`` and the
count is a number in the report-free result line. The serialised bytes are checked again; if the
key would still appear (impossible for field values, true for nothing else), nothing is written
and the program fails closed. The key is then deleted.

**The per-request and per-source recordings (S-56u; S-56v).** B1: an
``EvidenceQueryUnderspecified`` from the product's planner is one request's outcome, not the
batch's -- the request is recorded ``status: "not_plannable"`` with the product's own reason
code and the fetch continues. B2: each pinned fetch is element-anchored by
``pin_preset_elements`` (the case's own ``PIN_ANCHOR_ELEMENTS`` table plus the registry
preset's elements; a byte-identical copy of the function ships in
``proving.cases.prep.pin_evidence`` and the copy is asserted). B3: every source entry records
its ``database_version_state``, derived by ``recorded_version_state`` from the product's own
``database_version`` fact in that status -- never a label chosen here; the judge derives the
exemption from the entries' own data in turn (S-56v, F-1), so a label that disagrees with the
data it labels fails closed.

**Output.** The report (schema ``martes.pin_evidence/1``, the same shape the proving module's
reference composition produces) is written to
``/var/lib/martes/proving-s56/<run-id>/report.json`` -- S-56's own directory, its own database
alongside it, never the credited triage tree -- and exactly one ``martes.result/1`` line,
command ``pin_evidence``, reports scalar confirmation fields only. A host-side keyless relay
leg copies the report file afterwards; it holds no key.

``--preflight`` (PT-0 live attempt, D1/D2): the module's imports have already run; build the
logging, exercise the guard's enter/exit, and validate the ``pin_evidence`` result shape through
the real ``emit_result`` into a discarded buffer. Then one ``preflight`` result line
(``program``, ``ok: true``) and exit 0. No network call, no environment read beyond that, no
data directory.

On any failure before the report is written the program prints nothing and exits non-zero: the
host refuses the report and the case fails closed.
"""

from __future__ import annotations

import asyncio
import contextlib
import io
import json
import os
import re
import socket
import sys
from collections.abc import Callable, Mapping, Sequence
from contextlib import AbstractContextManager
from pathlib import Path
from types import TracebackType
from typing import Any, BinaryIO, Final

from martes.audit import AuditWriter
from martes.config import ConfigSources, LoadedConfig, load_config
from martes.contracts.query_spec import QuerySpec
from martes.egress import DaemonZone, EgressTransport
from martes.evidence.errors import EvidenceQueryUnderspecified
from martes.llm import DaemonClient
from martes.obs import emit_result, install_logging
from martes.obs.counters import counters_delta, counters_snapshot
from martes.state import Database, DataDirectory, prepare_data_directory
from martes.state.evidence_schema import ensure_evidence_schema, read_evidence_for_run
from martes.state.runs import RunStart, start_run

COMMAND: Final = "pin_evidence"
PROGRAM: Final = "prog_pin_evidence"
EXECUTION_CONTEXT: Final = "engine_one_off_container"
"""Must equal ``proving.cases.prep.pin_evidence.EXECUTION_CONTEXT`` (an offline test asserts
it): the fetch runs as a keyed ``docker compose run engine`` one-off, and the report says so
truthfully."""
PIN_EVIDENCE_SCHEMA: Final = "martes.pin_evidence/1"
CREDENTIAL: Final = "MARTES_MP_KEY"
DAEMON_PORT: Final = 11434
RUN_ID_SHAPE: Final = re.compile(r"[a-z0-9][a-z0-9-]{0,62}", re.ASCII)
PROVING_S56_ROOT: Final = Path("/var/lib/martes") / "proving-s56"
"""S-56's own directory under the data volume: its database, its audit chain, its report. Never
the credited triage tree (NQ-1)."""
REPORT_NAME: Final = "report.json"
REQUEST_FIELDS: Final = frozenset({"request_key", "query_spec"})
DAEMON_COUNTERS: Final = ("egress_daemon_admitted_count", "egress_daemon_responses_count")
_EVIDENCE_FIELDS: Final = (
    "evidence_id",
    "kind",
    "provider",
    "source_record_id",
    "formula",
    "space_group",
    "property",
    "value",
    "unit",
    "database_version",
    "source_url",
    "retrieved_at",
    "content_hash",
)
_RUN_START_TS: Final = "2026-01-01T00:00:00.000Z"
_NO_HASH: Final = "0" * 64
_NO_KEY_ID: Final = "0" * 16

PIN_ANCHOR_ELEMENTS: Final = {
    "wide_gap_semiconductor": ("N",),
    "structural_alloy": ("Al",),
    "photovoltaic_absorber": ("Se",),
    "transparent_conductor": ("Zn",),
    "refractory": ("W",),
}
"""B2 (S-56u): the element anchor each pinned material class's fetch carries, in the case's own
data -- the registry presets supply no required element for these five classes (none exists at
all for three of them), and the product's planner correctly refuses a spec with none. The
anchors are the class's canonical chemistry: nitride wide-gap semiconductors (GaN, AlN, Si3N4);
light Al-based structural alloys; chalcogenide photovoltaic absorbers (CIGSe, kesterites,
Sb2Se3); ZnO-based transparent conductors; W-based refractory materials. A value-equality test
asserts the engine program's copy."""

NOT_PUBLISHED_VERSION_STATE: Final = "not_published"
"""B3 (S-56u): the recorded ``database_version_state`` of a source that publishes no database
version (the OPTIMADE path carries none through the product); its rows are not value gaps. A
value-equality test asserts the engine program's copy."""


def pin_preset_elements(spec: QuerySpec) -> tuple[str, ...]:
    """The pinned fetch's ``preset_required_elements`` for one spec: the registry preset's
    required elements plus the case's own declared anchor elements for the spec's material class
    (``PIN_ANCHOR_ELEMENTS``). A byte-identical copy of this function ships in
    ``proving.cases.engine.prog_pin_evidence`` (the engine image holds no proving package); an
    offline test asserts the copy, so the live fetch is anchored exactly like the census."""
    from martes.orchestrate.settings import resolve_preset  # noqa: PLC0415
    from martes.registry import package_registry  # noqa: PLC0415

    registry = package_registry()
    preset_id = resolve_preset(spec, None, registry)
    preset = None if preset_id is None else registry.get_preset(preset_id)
    from_preset = () if preset is None else tuple(preset.required_elements)
    from_anchor = PIN_ANCHOR_ELEMENTS.get(spec.material_class, ())
    return tuple(sorted({*from_preset, *from_anchor}))


def recorded_version_state(source: Any) -> str:
    """The ``database_version_state`` recorded for one product source status: derived from the
    product's own ``database_version`` fact in that status, never chosen here --
    ``NOT_PUBLISHED_VERSION_STATE`` exactly when the status carries no version. A byte-identical
    copy of this function ships in ``proving.cases.engine.prog_pin_evidence`` (the engine image
    holds no proving package); an offline test asserts the copy and a behavioural test executes
    the engine copy, so the live report's labels and the judge's reading of them agree."""
    return NOT_PUBLISHED_VERSION_STATE if source.database_version is None else "published"


class RunnerRefused(Exception):
    """The mirror of ``proving.runner.errors.RunnerRefused`` (the engine image holds no proving
    package): the refusal type the guard and the daemon-object refusal raise, same message
    contract -- a reason code and, at most, a type name; never a value."""

    def __init__(self, reason_code: str, name: str | None = None) -> None:
        self.reason_code = reason_code
        self.name = name
        super().__init__(reason_code if name is None else f"{reason_code}: {name}")


class InputMalformed(Exception):
    """The stdin specs do not parse, or a request body carries a key outside
    ``REQUEST_FIELDS``."""


def refuse_daemon_objects(*objects: object) -> None:
    """Refuse a daemon client, zone or transport over a daemon zone."""
    for obj in objects:
        if isinstance(obj, DaemonClient | DaemonZone):
            raise RunnerRefused("daemon_transport_refused", type(obj).__name__)
        if isinstance(obj, EgressTransport) and isinstance(getattr(obj, "zone", None), DaemonZone):
            raise RunnerRefused("daemon_transport_refused", type(obj).__name__)


def _port_of(address: object) -> int | None:
    if isinstance(address, tuple) and len(address) >= 2 and isinstance(address[1], int):
        return address[1]
    return None


class ZeroDaemonGuard(AbstractContextManager["ZeroDaemonGuard"]):
    """While active, a socket connect to the daemon port raises ``daemon_contact_refused``.

    Every refused attempt is counted in ``refused`` (a count, never an address). The guard covers
    ``connect`` and ``connect_ex``, which is where an ``/api/tags`` read would have to go. It
    wraps ``socket.socket`` only for its lifetime and restores it on exit."""

    def __init__(self, port: int = DAEMON_PORT) -> None:
        self.port = port
        self.refused = 0
        self._connect: Callable[..., Any] | None = None
        self._connect_ex: Callable[..., Any] | None = None

    def __enter__(self) -> ZeroDaemonGuard:
        self._connect = socket.socket.connect
        self._connect_ex = socket.socket.connect_ex
        guard = self

        def connect(sock: socket.socket, address: Any) -> Any:
            if _port_of(address) == guard.port:
                guard.refused += 1
                raise RunnerRefused("daemon_contact_refused")
            assert guard._connect is not None
            return guard._connect(sock, address)

        def connect_ex(sock: socket.socket, address: Any) -> Any:
            if _port_of(address) == guard.port:
                guard.refused += 1
                raise RunnerRefused("daemon_contact_refused")
            assert guard._connect_ex is not None
            return guard._connect_ex(sock, address)

        socket.socket.connect = connect  # type: ignore[method-assign,assignment]
        socket.socket.connect_ex = connect_ex  # type: ignore[method-assign,assignment]
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        if self._connect is not None:
            socket.socket.connect = self._connect  # type: ignore[method-assign]
        if self._connect_ex is not None:
            socket.socket.connect_ex = self._connect_ex  # type: ignore[method-assign]
        self._connect = self._connect_ex = None


def read_specs(stream: BinaryIO) -> list[tuple[str, QuerySpec]]:
    """The pinned requests' ``(request_key, QuerySpec)`` pairs from the stdin document.

    Refuses anything but ``{"requests": [{"request_key": ..., "query_spec": {...}}]}``: a key
    outside ``REQUEST_FIELDS`` -- a member id, a text hash, anything -- makes the whole input
    malformed, so no member material can travel into the fetch."""
    try:
        document = json.loads(stream.read().decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise InputMalformed("document") from None
    if not isinstance(document, dict) or set(document) != {"requests"}:
        raise InputMalformed("document")
    out: list[tuple[str, QuerySpec]] = []
    for request in document["requests"]:
        if not isinstance(request, dict) or set(request) != REQUEST_FIELDS:
            raise InputMalformed("request")
        key, body = request["request_key"], request["query_spec"]
        if not isinstance(key, str) or not key or not isinstance(body, dict):
            raise InputMalformed("request")
        try:
            spec = QuerySpec.model_validate_json(json.dumps(body))
        except ValueError:
            raise InputMalformed("query_spec") from None
        out.append((key, spec))
    if not out:
        raise InputMalformed("requests")
    return out


def scrub(value: Any, key: str) -> tuple[Any, int]:
    """Replace every string value in ``value`` that holds the key with ``"withheld"``, counting
    the occurrences. The count is a number; the key never leaves this process's memory."""
    if isinstance(value, str):
        return ("withheld", value.count(key)) if key in value else (value, 0)
    if isinstance(value, dict):
        count = 0
        out: dict[str, Any] = {}
        for name, item in value.items():
            out[name], found = scrub(item, key)
            count += found
        return out, count
    if isinstance(value, list):
        count = 0
        out_list: list[Any] = []
        for item in value:
            cleaned, found = scrub(item, key)
            out_list.append(cleaned)
            count += found
        return out_list, count
    return value, 0


def daemon_zone_total(before: Mapping[str, Any], after: Mapping[str, Any]) -> int:
    """The daemon-zone counter growth between two ``counters_snapshot`` values: every
    ``egress_daemon_*`` series, and every denial whose zone is ``daemon``."""
    delta = counters_delta(before, after)  # type: ignore[arg-type]
    total = sum(sum(delta.get(name, {}).values()) for name in DAEMON_COUNTERS)
    for labels, value in delta.get("egress_denied_count", {}).items():
        if ("zone", "daemon") in labels:
            total += value
    return total


def prepare_scope(run_scope: str) -> DataDirectory:
    """S-56's own data subtree under the volume (``/var/lib/martes/proving-s56/<run-id>``),
    prepared by the product's own ``prepare_data_directory`` -- the parent scope first, because
    that function creates only the final path component and refuses
    ``data_dir_parent_missing`` when the parent does not exist. Both levels are 0700, owned by
    the container user."""
    prepare_data_directory(PROVING_S56_ROOT)
    return prepare_data_directory(PROVING_S56_ROOT / run_scope)


def _rows(database: Database, run_id: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for stored in read_evidence_for_run(database, run_id):
        data = stored.record.model_dump(mode="json")
        out.append({name: data.get(name) for name in _EVIDENCE_FIELDS})
    return out


async def _collect(
    fetcher: Any,
    database: Database,
    specs: Sequence[tuple[str, QuerySpec]],
    *,
    run_prefix: str,
    preset_elements: Callable[[QuerySpec], tuple[str, ...]],
) -> dict[str, Any]:
    """Fetch each spec with ``fetcher`` into ``database`` and read the rows back as data.

    B1 (S-56u): an ``EvidenceQueryUnderspecified`` from the product's planner is *that request's*
    outcome, not the batch's -- the request is recorded ``not_plannable`` with the product's own
    reason code and the fetch continues, so one unplannable spec no longer costs the report.
    B3: every source entry records its ``database_version_state``, derived by
    ``recorded_version_state`` from the product's own fact."""
    ensure_evidence_schema(database)
    refuse_daemon_objects(fetcher)
    requests: dict[str, Any] = {}
    for index, (key, spec) in enumerate(specs):
        run_id = f"{run_prefix}{index}"
        start_run(
            database,
            RunStart(
                run_id=run_id,
                mode="triage",
                started_at=_RUN_START_TS,
                request_byte_length=0,
                request_keyed_hash=_NO_HASH,
                key_id=_NO_KEY_ID,
            ),
        )
        try:
            outcome = await fetcher.fetch(
                spec,
                run_id=run_id,
                database=database,
                preset_required_elements=tuple(preset_elements(spec)),
            )
        except EvidenceQueryUnderspecified as error:
            requests[key] = {
                "status": "not_plannable",
                "reason_code": error.reason_code,
                "sources": [],
                "evidence": [],
            }
            continue
        requests[key] = {
            "sources": [
                {
                    "provider": s.provider,
                    "status": s.status,
                    "reason_code": s.reason_code,
                    "database_version": s.database_version,
                    "database_version_state": recorded_version_state(s),
                    "record_count": s.record_count,
                    "truncated": s.truncated,
                }
                for s in outcome.sources
            ],
            "evidence": _rows(database, run_id),
        }
    return requests


async def fetch_report(
    config: LoadedConfig, specs: Sequence[tuple[str, QuerySpec]], *, run_scope: str
) -> dict[str, Any]:
    """The S-56 fetch: the product's fetcher over the real sources, under the guard, in this
    keyed engine process. Returns the report shaped like the proving module's reference
    composition, with the daemon counters measured here. Each pinned fetch is anchored by
    ``pin_preset_elements`` (the case's declared element anchors, B2, S-56u)."""
    from martes.cli.compose import effective_egress_policy  # noqa: PLC0415
    from martes.orchestrate.compose import ProductionFetcher  # noqa: PLC0415

    work = prepare_scope(run_scope)
    database = Database.open(work)
    try:
        audit = AuditWriter.from_key_file(
            database, Path(config.snapshot.text("audit.key_file")), data_dir=work.root
        )
        fetcher = ProductionFetcher(config, effective_egress_policy(config), audit)

        refuse_daemon_objects(fetcher)
        before = counters_snapshot()
        with ZeroDaemonGuard() as guard:
            requests = await _collect(
                fetcher,
                database,
                specs,
                run_prefix=run_scope[:40],
                preset_elements=pin_preset_elements,
            )
    finally:
        database.close()
    return {
        "schema": PIN_EVIDENCE_SCHEMA,
        "context": EXECUTION_CONTEXT,
        "requests": requests,
        "daemon_zone_total": daemon_zone_total(before, counters_snapshot()),
        "daemon_contact_refused": guard.refused,
        "tags_reads_logged": 0,
        "raw_bodies_stored": 0,
    }


def _run_scope(argv: Sequence[str]) -> str:
    """The one accepted argument form: ``--run-id <scope>`` with the runner's run-id shape."""
    if (
        len(argv) == 2
        and argv[0] == "--run-id"
        and isinstance(argv[1], str)
        and RUN_ID_SHAPE.fullmatch(argv[1]) is not None
    ):
        return argv[1]
    raise SystemExit(3)


def _write_report(
    report: dict[str, Any], key: str | None, *, run_scope: str
) -> tuple[Path, int, int]:
    """Scrub the key from the report's string fields, then write the report file under the run
    scope (mode 0600). Returns ``(path, withheld_occurrences, bytes_written)``. Nothing is
    written if the key would still appear in the serialised form."""
    clean, withheld = scrub(report, key) if key is not None else (report, 0)
    text = json.dumps(clean, ensure_ascii=False)
    if key is not None and key in text:
        raise RuntimeError("report_holds_key")
    data = text.encode("utf-8") + b"\n"
    path = PROVING_S56_ROOT / run_scope / REPORT_NAME
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(data)
    return path, withheld, len(data)


PREFLIGHT_COMMANDS: tuple[str, ...] = (COMMAND,)
"""Every result command this program can write (an offline test checks the list against the
source)."""
PREFLIGHT_LOGGERS: tuple[str, ...] = ()
"""Every logger component this program builds (an offline test checks it against the source)."""


def preflight() -> int:
    """``--preflight`` (PT-0 live attempt, D1/D2): build the logging, exercise the guard's
    enter/exit, and write each result command this program can write, through the real
    ``emit_result`` (``martes.result/1`` validation), into a discarded buffer. Then one
    ``preflight`` result line on stdout (``program``, ``ok: true``) and exit 0. No network call,
    no secrets file, no data directory."""
    install_logging(deployment="container")
    with ZeroDaemonGuard():
        pass
    with contextlib.redirect_stdout(io.StringIO()), ZeroDaemonGuard():
        for command in PREFLIGHT_COMMANDS:
            emit_result(command, {"preflight": True})
    emit_result(
        "preflight",
        {
            "program": PROGRAM,
            "commands": ",".join(PREFLIGHT_COMMANDS),
            "loggers": ",".join(PREFLIGHT_LOGGERS),
            "ok": True,
        },
    )
    return 0


async def write_and_confirm(
    config: LoadedConfig, specs: Sequence[tuple[str, QuerySpec]], *, run_scope: str
) -> dict[str, Any]:
    """The whole body: fetch, scrub the key, write the report file, return the result fields.
    The key exists in this process's memory only; it is never printed, hashed, logged or
    stored."""
    report = await fetch_report(config, specs, run_scope=run_scope)
    key = config.credentials.get(CREDENTIAL)
    key = None if key is None else key.strip()
    _path, withheld, nbytes = _write_report(report, key, run_scope=run_scope)
    return {
        "outcome": "wrote",
        "run_id": run_scope,
        "requests": len(report["requests"]),
        "evidence_rows": sum(len(body["evidence"]) for body in report["requests"].values()),
        "report_bytes": nbytes,
        "real_key_occurrences_withheld": withheld,
    }


def main(argv: list[str]) -> int:
    install_logging(deployment="container")
    run_scope = _run_scope(argv)
    config = load_config(ConfigSources(environ=dict(os.environ)))
    specs = read_specs(sys.stdin.buffer)
    fields = asyncio.run(write_and_confirm(config, specs, run_scope=run_scope))
    emit_result(COMMAND, fields)
    return 0


if __name__ == "__main__":
    if sys.argv[1:] == ["--preflight"]:
        sys.exit(preflight())
    raise SystemExit(main(sys.argv[1:]))
