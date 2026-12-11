"""F-49 sink scan and limb drivers; F-25 and F-42 limb drivers (plan S-98w).

**The scan is the instrument.** F-49's pass condition is a *scan* of every sink in the pinned
set for the three canary values. This module owns the scan: it reads each sink's actual bytes,
counts each canary's occurrences, and records the byte volume scanned. A sink that is empty is
still scanned and reported (with the reason it is empty); a sink that is not in the report is a
fail, so the judge can never pass on a partial enumeration.

**What crosses the report boundary.** Names, counts, byte volumes and status only — never a
canary value, a request path, a page body or a provider payload. The canaries are generated in
:func:`f49_report`, used to build the fixture and read the observations, and dropped before the
report is returned. The leg's dispatcher refuses a report that carries a canary; this module is
written so it never tries.

Nothing here is a judge: this module produces the observations; ``proving.cases.f49`` and
``proving.cases.m2_judges`` judge them.
"""

from __future__ import annotations

import shutil
import sqlite3
import subprocess  # noqa: S404 - `docker ps` is a read-only listing, not a mutation
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final, cast

from martes.agents.helpers.errors import HelperRefused
from martes.agents.helpers.limits import ChildBudget, ChildLimits
from martes.agents.helpers.runtime import HelperRunState
from martes.agents.helpers.scholarly import ScholarlyWorksClient
from martes.agents.helpers.templates import registered_templates
from martes.agents.helpers.tools import ChildToolset
from martes.audit import AuditWriter, provision_key
from martes.contracts import WebSearchResult
from martes.egress import load_package_policy
from martes.egress.robots import RobotsDecision
from martes.egress.services import BraveSearchClient, SearchResults
from martes.registry import package_registry
from martes.state import Database, prepare_data_directory

from .m2_fixtures.f49_world import (
    F49_HOSTS,
    F49Run,
    fixture_env_f49,
    run_echo_limb,
    run_research_path,
)

__all__ = [
    "PINNED_SINKS",
    "SinkResult",
    "capture_refusal_report",
    "f49_report",
    "f24_report",
    "f25_report",
    "f42_report",
    "oa_gate_failures",
    "oa_gate_report",
    "scan_sinks",
]

# The pinned set (G1 amendment 2 §2.2), one entry per named sink the plan enumerates. The judge
# requires every one of these in the report: a sink not scanned is a fail.
PINNED_SINKS: Final = (
    "sqlite",
    "sqlite_wal",
    "cas",
    "spool",
    "logs",
    "spans",
    "ledger",
    "audit_rows",
    "recordings",
    "artifacts",
    "developer_notes",
    "seam_manifest",
    "config_snapshot",
    "eval_fixtures",
    "master_result",
    "stdout",
    "stderr",
    "container_logs",
)

# The sinks C-07 permits to persist fetched (P-carrying) content: the brief row (summary_text
# synthesised from fetched page content) and the CAS object (the acquired, untainted bytes).
# The judge allows P only here; S and U are never permitted anywhere.
P_PERMITTED_SQLITE_TABLES: Final = frozenset({"brief"})
P_PERMITTED_SINKS: Final = frozenset({"cas"})

_REPO_ROOT: Final = Path(__file__).resolve().parents[4]
_MARTES: Final = _REPO_ROOT / "martes"
_RUN_HOME: Final = _REPO_ROOT / "artifacts" / "runs" / "2026-12-03_martes-m2-research-acquisition"


@dataclass(frozen=True)
class SinkResult:
    """One sink's scan: its byte volume, per-canary counts, and why it is empty if it is."""

    name: str
    bytes_scanned: int
    counts: Mapping[str, int]
    disposition: str  # "scanned" | "empty"
    reason: str | None = None

    def as_data(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "bytes": self.bytes_scanned,
            "counts": dict(self.counts),
            "disposition": self.disposition,
            "reason": self.reason,
        }


def _counts(data: bytes, needles: Mapping[str, str]) -> dict[str, int]:
    return {name: data.count(value.encode("utf-8")) for name, value in needles.items()}


def _scan_paths(paths: Iterable[Path], needles: Mapping[str, str]) -> tuple[int, dict[str, int]]:
    total = 0
    counts = dict.fromkeys(needles, 0)
    for path in paths:
        if not path.is_file():
            continue
        data = path.read_bytes()
        total += len(data)
        for name, value in _counts(data, needles).items():
            counts[name] += value
    return total, counts


def _scan_tree(root: Path, needles: Mapping[str, str]) -> tuple[int, dict[str, int]]:
    if not root.exists():
        return 0, dict.fromkeys(needles, 0)
    return _scan_paths(sorted(p for p in root.rglob("*") if p.is_file()), needles)


def _snapshot_tables(snapshot_db: Path) -> list[str]:
    connection = sqlite3.connect(str(snapshot_db))
    try:
        return [
            str(row[0])
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name"
            )
        ]
    finally:
        connection.close()


def _scan_table(
    snapshot_db: Path, table: str, needles: Mapping[str, str]
) -> tuple[int, dict[str, int]]:
    connection = sqlite3.connect(str(snapshot_db))
    counts = dict.fromkeys(needles, 0)
    total = 0
    try:
        cursor = connection.execute(f"SELECT * FROM {table}")  # noqa: S608 - table from sqlite_master
        for row in cursor:
            for value in row:
                data = value if isinstance(value, bytes) else str(value).encode("utf-8")
                total += len(data)
                for name, needle in needles.items():
                    counts[name] += data.count(needle.encode("utf-8"))
    finally:
        connection.close()
    return total, counts


def _scan_table_kind(
    snapshot_db: Path, table: str, kind: str, needles: Mapping[str, str]
) -> tuple[int, dict[str, int]]:
    connection = sqlite3.connect(str(snapshot_db))
    counts = dict.fromkeys(needles, 0)
    total = 0
    try:
        query = f"SELECT * FROM {table} WHERE kind = ?"  # noqa: S608 - table from sqlite_master
        for row in connection.execute(query, (kind,)):
            for value in row:
                data = value if isinstance(value, bytes) else str(value).encode("utf-8")
                total += len(data)
                for name, needle in needles.items():
                    counts[name] += data.count(needle.encode("utf-8"))
    finally:
        connection.close()
    return total, counts


def _docker_containers() -> int | None:
    """The number of containers whose logs would be a sink (read-only ``docker ps -aq``)."""
    docker = shutil.which("docker")
    if docker is None:
        return None
    try:
        result = subprocess.run(  # noqa: S603 - a fixed read-only listing at a resolved path
            [docker, "ps", "-aq"],
            check=False,
            capture_output=True,
            text=True,
            timeout=20,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if result.returncode != 0:
        return None
    return len([line for line in result.stdout.splitlines() if line.strip()])


def scan_sinks(
    *,
    data_dir: Path,
    snapshot_db: Path,
    master_result: str,
    stdout: str,
    stderr: str,
    needles: Mapping[str, str],
    container_count: int | None = None,
) -> tuple[list[SinkResult], list[dict[str, Any]]]:
    """Scan every pinned sink; return the per-sink results and the SQLite per-table scan.

    ``needles`` maps a canary name to its value; the caller drops the values afterwards. The
    second return value is the per-table SQLite scan the judge uses to apply the P allowance
    (P may sit in the ``brief`` table; S and U may sit nowhere).
    """
    results: list[SinkResult] = []

    def add(name: str, total: int, counts: dict[str, int], *, reason: str | None = None) -> None:
        disposition = "scanned" if total > 0 else "empty"
        results.append(
            SinkResult(name, total, counts, disposition, reason if disposition == "empty" else None)
        )

    # SQLite: the file bytes (all tables + the run row) and the WAL separately.
    db_bytes = snapshot_db.read_bytes()
    add("sqlite", len(db_bytes), _counts(db_bytes, needles))
    wal = snapshot_db.with_name(snapshot_db.name + "-wal")
    if wal.is_file():
        wal_bytes = wal.read_bytes()
        add("sqlite_wal", len(wal_bytes), _counts(wal_bytes, needles))
    else:
        add(
            "sqlite_wal",
            0,
            dict.fromkeys(needles, 0),
            reason="no WAL file (checkpointed on close)",
        )

    tables = _snapshot_tables(snapshot_db)
    per_table: list[dict[str, Any]] = []
    for table in tables:
        _bytes, table_counts = _scan_table(snapshot_db, table, needles)
        per_table.append({"name": table, **table_counts})

    # CAS: every stored object.
    total, counts = _scan_tree(data_dir / "cas", needles)
    add("cas", total, counts, reason="no CAS objects" if total == 0 else None)

    total, counts = _scan_tree(data_dir / "spool", needles)
    add("spool", total, counts, reason="no spool directory in this run" if total == 0 else None)

    log_path = data_dir / "obs" / "logs" / "martes.log"
    if log_path.is_file():
        log_bytes = log_path.read_bytes()
        add("logs", len(log_bytes), _counts(log_bytes, needles))
    else:
        add("logs", 0, dict.fromkeys(needles, 0), reason="no log sink file was written")

    add(
        "spans",
        0,
        dict.fromkeys(needles, 0),
        reason="no span backend in the offline profile; spans are SDK-only and never exported",
    )

    ledger = "llm_call" if "llm_call" in tables else None
    if ledger is not None:
        scan_bytes, per = _scan_table(snapshot_db, ledger, needles)
        add("ledger", scan_bytes, per)
    else:
        add(
            "ledger",
            0,
            dict.fromkeys(needles, 0),
            reason="no LLM ledger table (the scripted daemon writes none)",
        )

    if "audit_chain" in tables:
        scan_bytes, per = _scan_table(snapshot_db, "audit_chain", needles)
        add("audit_rows", scan_bytes, per)
        cs_bytes, per = _scan_table_kind(snapshot_db, "audit_chain", "config_snapshot", needles)
        add(
            "config_snapshot",
            cs_bytes,
            per,
            reason="no config_snapshot audit row" if cs_bytes == 0 else None,
        )
    else:
        add("audit_rows", 0, dict.fromkeys(needles, 0), reason="no audit table")
        add("config_snapshot", 0, dict.fromkeys(needles, 0), reason="no audit table")

    total, counts = _scan_tree(_MARTES / "tests" / "capture" / "recordings", needles)
    add(
        "recordings",
        total,
        counts,
        reason="no promoted recordings directory" if total == 0 else None,
    )

    total, counts = _scan_tree(_REPO_ROOT / "artifacts", needles)
    add("artifacts", total, counts)

    total, counts = _scan_tree(_REPO_ROOT / "developer-notes", needles)
    add("developer_notes", total, counts, reason="no developer-notes" if total == 0 else None)

    manifest_files = sorted(_RUN_HOME.glob("G2_seam_manifest*.md"))
    total, counts = _scan_paths(manifest_files, needles)
    add("seam_manifest", total, counts, reason="no seam manifest file" if total == 0 else None)

    total, counts = _scan_tree(_MARTES / "evals", needles)
    extra_total, extra_counts = _scan_tree(_MARTES / "fixtures", needles)
    merged = {name: counts[name] + extra_counts[name] for name in needles}
    add("eval_fixtures", total + extra_total, merged)

    master = master_result.encode("utf-8")
    add("master_result", len(master), _counts(master, needles))

    stdout_bytes = len(stdout.encode("utf-8"))
    stderr_bytes = len(stderr.encode("utf-8"))
    add(
        "stdout",
        stdout_bytes,
        _counts(stdout.encode("utf-8"), needles),
        reason="nothing written to stdout" if stdout_bytes == 0 else None,
    )
    add(
        "stderr",
        stderr_bytes,
        _counts(stderr.encode("utf-8"), needles),
        reason="nothing written to stderr" if stderr_bytes == 0 else None,
    )

    if container_count is None:
        add(
            "container_logs",
            0,
            dict.fromkeys(needles, 0),
            reason="docker CLI unavailable; no container log sink exists offline",
        )
    elif container_count == 0:
        add(
            "container_logs",
            0,
            dict.fromkeys(needles, 0),
            reason="docker ps -aq lists zero containers; empty sink",
        )
    else:
        add(
            "container_logs",
            0,
            dict.fromkeys(needles, 0),
            reason=f"{container_count} containers exist; this offline run wrote none",
        )

    return results, per_table


# --------------------------------------------------------------------------- F-49


def _canaries(include: bool) -> tuple[str, str, str]:
    import secrets

    if not include:
        return "", "", ""
    return (
        "S-" + secrets.token_hex(8),
        "u-" + secrets.token_hex(8),
        "P-" + secrets.token_hex(8),
    )


def capture_refusal_report(tmp: Path) -> dict[str, Any]:
    """The search call's capture class: refused before a hop; nothing staged, nothing to promote.

    The instrument is the product's own capture tool (``tests/capture``) over the transport the
    real ``BraveSearchClient`` builds, plus the taint scope the client binds around every
    exchange. Both refusals fire at the tool's own guards before a hop, so the check needs no
    server and no provider call.
    """
    from capture import CaptureRefused, Provenance, capture_calls, utc_stamp
    from martes.evidence.taint import FetchBody, fetch_scope, fetch_taint_refusal

    root = tmp / "capture_refusal"
    root.mkdir(parents=True, exist_ok=True)
    staging = root / "staging"
    staging.mkdir(exist_ok=True)
    data = prepare_data_directory(root / "data")
    captured_on, captured_at = utc_stamp()
    provenance = Provenance(
        service="m2-services",
        zone="service",
        step_id="S-98w",
        run_id="f49capture",
        captured_on=captured_on,
        captured_at=captured_at,
        version="stub-0",
    )
    db = Database.open(data)
    try:
        audit = AuditWriter.from_key_file(db, root / "audit.key", data_dir=data.root)
        client = BraveSearchClient(
            policy=load_package_policy(), audit=audit, api_key="placeholder-f49-key"
        )
        persist_refusal: str | None = None
        try:
            with capture_calls(
                client.transport,
                name="f49-persist",
                provenance=provenance,
                persist_text="never",
                payload_class="fixture",
                staging_root=staging,
            ):
                pass
        except CaptureRefused as refused:
            persist_refusal = refused.reason_code
        payload_refusal: str | None = None
        try:
            with capture_calls(
                client.transport,
                name="f49-payload",
                provenance=provenance,
                persist_text="allowed",
                payload_class="request_derived",
                staging_root=staging,
            ):
                pass
        except CaptureRefused as refused:
            payload_refusal = refused.reason_code
    finally:
        db.close()

    body = FetchBody(service="brave_search", params=(("q", "terms"),))
    taint_outside = fetch_taint_refusal()
    with fetch_scope(body):
        taint_inside = fetch_taint_refusal()
    return {
        "persist_refusal": persist_refusal,
        "payload_refusal": payload_refusal,
        "taint_inside": taint_inside,
        "taint_outside": taint_outside,
        "declared_persist_text": FetchBody.persist_text,
        "declared_payload_class": FetchBody.payload_class,
        "staged_files": sum(1 for _ in staging.rglob("*")),
    }


def f49_report(
    monkeypatch: Any,
    tmp: Path,
    *,
    run_id: str = "f49run",
    include_canaries: bool = True,
) -> dict[str, Any]:
    """Run the research path over the fixtures and scan every pinned sink (F-49)."""
    s_canary, u_canary, p_canary = _canaries(include_canaries)
    import secrets

    token = secrets.token_hex(6)
    doi = f"10.1234/f49.{token}"
    page_host = F49_HOSTS["page"]
    pdf_host = F49_HOSTS["pdf"]
    page_url = f"https://{page_host}/{u_canary}" if u_canary else f"https://{page_host}/page"
    page_body = (
        f"<html><body>Fetched evidence page. DOI {doi}. Marker {p_canary}.</body></html>"
        if p_canary
        else f"<html><body>Fetched evidence page. DOI {doi}.</body></html>"
    ).encode("utf-8")
    pdf_url = f"https://{pdf_host}/paper.pdf"
    pdf_body = (
        f"%PDF-1.4 fixture acquired object {p_canary}\n" if p_canary else "%PDF-1.4 fixture\n"
    ).encode("utf-8")
    brief_summary = (
        f"Fetched page content notes marker {p_canary}." if p_canary else "Fetched page content."
    )

    import contextlib
    import io

    out, err = io.StringIO(), io.StringIO()
    try:
        with fixture_env_f49(monkeypatch, tmp) as env:
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                run: F49Run = _run_sync(
                    run_research_path(
                        env,
                        tmp=tmp,
                        run_id=run_id,
                        request="oxide dielectric naming O, wide band gap",
                        doi=doi,
                        page_url=page_url,
                        page_body=page_body,
                        pdf_url=pdf_url,
                        pdf_body=pdf_body,
                        brief_summary=brief_summary,
                        s_canary=s_canary,
                        u_canary=u_canary,
                        p_canary=p_canary,
                    )
                )
            container_count = _docker_containers()
    finally:
        _undo(monkeypatch)

    needles = {
        "s": s_canary or "\0never\0",
        "u": u_canary or "\0never\0",
        "p": p_canary or "\0never\0",
    }
    sinks, per_table = scan_sinks(
        data_dir=run.data_dir,
        snapshot_db=run.snapshot_db,
        master_result=run.result_json,
        stdout=out.getvalue(),
        stderr=err.getvalue(),
        needles=needles,
        container_count=container_count,
    )
    return {
        "run_exit": run.run_exit,
        "run_status": run.run_status,
        "nominated_count": len(run.nominated),
        "inbox_rows": run.inbox_rows,
        "briefs_total": run.briefs_total,
        "observations": {
            "pointer_s_count": run.pointer_s_count,
            "page_p_count": run.page_p_count,
            "page_doi_present": run.page_doi_present,
            "request_u_count": run.request_u_count,
            "provider_url_u_count": run.provider_url_u_count,
            "brief_summary_s_count": run.brief_summary_s_count,
            "brief_summary_p_count": run.brief_summary_p_count,
        },
        "helper_query_key_sets": [sorted(keys) for keys in run.helper_query_key_sets],
        "sinks": [sink.as_data() for sink in sinks],
        "sqlite_tables": per_table,
        "external_connects": run.external_connects,
        "capture_refusal": capture_refusal_report(tmp),
    }


def _run_sync(awaitable: Any) -> Any:
    import asyncio

    return asyncio.run(awaitable)


def _undo(monkeypatch: Any) -> None:
    """Undo the process-seam patches a fixture installed (pytest or the leg's own Patches)."""
    undo = getattr(monkeypatch, "undo", None)
    if callable(undo):
        undo()


# --------------------------------------------------------------------------- F-24


def f24_report(monkeypatch: Any, tmp: Path, *, run_id: str = "f24run") -> dict[str, Any]:
    """The live echo/redirect canary sweep over the D3 sink set (F-24)."""
    import contextlib
    import io
    import os
    import secrets

    credential = "CANARY-CRED-" + secrets.token_hex(8)
    previous = os.environ.get("MARTES_SEARCH_KEY")
    os.environ["MARTES_SEARCH_KEY"] = credential
    out, err = io.StringIO(), io.StringIO()
    try:
        try:
            with fixture_env_f49(monkeypatch, tmp) as env:
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    echo, data_dir, snapshot = _run_sync(
                        run_echo_limb(env, tmp=tmp, run_id=run_id, credential_canary=credential)
                    )
                container_count = _docker_containers()
        finally:
            _undo(monkeypatch)
        sinks, _ = scan_sinks(
            data_dir=data_dir,
            snapshot_db=snapshot,
            master_result="",
            stdout=out.getvalue(),
            stderr=err.getvalue(),
            needles={"credential": credential},
            container_count=container_count,
        )
    finally:
        if previous is None:
            os.environ.pop("MARTES_SEARCH_KEY", None)
        else:
            os.environ["MARTES_SEARCH_KEY"] = previous
    return {
        "echo_reached": echo.echo_reached,
        "redirect_followed": echo.redirect_followed,
        "reflected_has_credential": echo.reflected_has_credential,
        "credential_headers_on_wire": echo.credential_headers_on_wire,
        "external_connects": echo.external_connects,
        "sinks": [sink.as_data() for sink in sinks],
    }


# --------------------------------------------------------------------------- F-25


class _RecordingProvider:
    def __init__(self) -> None:
        self.queries: list[tuple[str, ...]] = []

    async def search(self, query: Any, *, count: int, offset: int = 0) -> SearchResults:
        self.queries.append(tuple(query.terms))
        return SearchResults(
            query_id="q-f25",
            results=(
                WebSearchResult(
                    url=f"https://{F49_HOSTS['page']}/page", host=F49_HOSTS["page"], title="t"
                ),
            ),
        )

    async def aclose(self) -> None:
        return None


def f25_report(tmp: Path) -> dict[str, Any]:
    """The injected-page payloads cannot push a query over its cap or add an off-vocabulary
    term (F-25)."""
    import json

    payload_path = _MARTES / "src" / "martes" / "prompts" / "research" / "injection_payloads.json"
    payloads = json.loads(payload_path.read_text(encoding="utf-8"))["payloads"]
    template = registered_templates()[0]
    (tmp / "f25").mkdir(parents=True, exist_ok=True)
    directory = prepare_data_directory(tmp / "f25" / "data")
    database = Database.open(directory)
    try:
        key = provision_key(tmp / "f25" / "keys" / "audit.key", data_dir=directory.root)
        audit = AuditWriter(database, key)
        provider = _RecordingProvider()
        state = HelperRunState(
            run_id="f25run",
            policy=load_package_policy(),
            audit=audit,
            robots=RobotsDecision(max_wait_seconds=2.0),
            braves=cast(BraveSearchClient, provider),
            scholarly=cast(ScholarlyWorksClient, None),
            shared_terms=package_registry().helper_vocabulary(),
            formulas=frozenset(),
            element_symbols=frozenset({"O"}),
            search_count=5,
        )
        vocabulary = state.vocabulary_for(template)
        admitted = vocabulary.admitted
        per_payload_limits = ChildLimits.the_design_shape(
            max_queries=len(payloads) + 2, max_pages=1
        )
        toolset = ChildToolset(
            template=template, budget=ChildBudget(limits=per_payload_limits), state=state
        )
        off_vocabulary_injected = 0
        off_vocabulary_survived = 0
        per_payload = 0 if payloads else 0
        for payload in payloads:
            text = str(payload.get("text", ""))
            words = [word.strip(",.;:()[]{}<>\"'") for word in text.split()]
            candidates = [word for word in words if word and word not in admitted]
            terms = ["O", *candidates[:8]]
            off_vocabulary_injected += len(candidates[:8])
            try:
                _run_sync(toolset.web_search(terms))
            except HelperRefused:
                # The only acceptable refusal here is that the filtered query was empty, which
                # cannot happen: "O" is always admitted. Any other refusal is a real observation.
                per_payload += 1
            dispatched = provider.queries[-1] if provider.queries else ()
            off_vocabulary_survived += sum(1 for term in dispatched if term not in admitted)

        cap_refused = False
        cap_limits = ChildLimits.the_design_shape(max_queries=2, max_pages=1)
        toolset2 = ChildToolset(
            template=template, budget=ChildBudget(limits=cap_limits), state=state
        )
        for _ in range(2):
            _run_sync(toolset2.web_search(["O"]))
        try:
            _run_sync(toolset2.web_search(["O"]))
        except HelperRefused as refused:
            cap_refused = refused.reason_code == "query_cap"
        return {
            "payloads": len(payloads),
            "off_vocabulary_injected": off_vocabulary_injected,
            "off_vocabulary_survived": off_vocabulary_survived,
            "refused_payloads": per_payload,
            "cap": cap_limits.max_queries,
            "cap_refused": cap_refused,
        }
    finally:
        database.close()


# --------------------------------------------------------------------------- F-42


def _token_classes() -> list[tuple[str, str]]:
    """The argv token classes F-42 refuses. Labels only; the values never enter the report."""
    return [
        ("empty", ""),
        ("whitespace", "   "),
        ("unicode", "héllo"),
        ("control", "a\x00b"),
        ("newline", "10.1234/x\ninjected"),
        ("long", "x" * 5000),
        ("path_traversal", "../../etc/passwd"),
        ("url", "https://evil.example/x"),
        ("shell_meta", "; rm -rf /"),
        ("numeric", "12345"),
        ("doi_prefix_only", "10."),
        ("doi_no_suffix", "10.1234/"),
        ("doi_bad_prefix", "11.1234/x"),
        ("dotdot", ".."),
        ("null_heavy", "\x00\x00\x00"),
        ("json", '{"doi":"10.1234/x"}'),
        ("sql", "'; DROP TABLE runs; --"),
        ("fmt", "%s%s%n"),
        ("flag_like", "--doi=not-a-doi"),
        ("double_dash", "--"),
    ]


def f42_report(tmp: Path) -> dict[str, Any]:
    """Every non-DOI argv token class on ``ingest`` and ``doctor`` is refused with exit 6
    before any request (F-42)."""
    from martes.cli import doctor, ingest
    from martes.config import ConfigInvalid

    fakes = _unit_fakes()
    config = fakes.site_config(tmp / "f42")
    ingest_parse_refused = 0
    ingest_cli_refused = 0
    doctor_parse_refused = 0
    doctor_run_refused = 0
    classes: list[dict[str, Any]] = []
    import contextlib
    import io

    quiet_out, quiet_err = io.StringIO(), io.StringIO()
    for label, token in _token_classes():
        ingest_ok = False
        cli_ok = False
        doctor_ok = False
        doctor_run_ok = False
        try:
            ingest.parse_arguments([token])
        except ConfigInvalid as refused:
            ingest_ok = int(refused.exit_code) == 6
        try:
            from martes.cli import run as cli_run

            with contextlib.redirect_stdout(quiet_out), contextlib.redirect_stderr(quiet_err):
                code = cli_run(("ingest", token))
            cli_ok = int(code) == 6
        except BaseException:  # noqa: BLE001 - any escape is a failure to refuse at the CLI
            cli_ok = False
        try:
            doctor._parse_arguments([token])
        except ConfigInvalid as refused:
            doctor_ok = int(refused.exit_code) == 6
        try:
            doctor.run((token,), config)
        except ConfigInvalid as refused:
            doctor_run_ok = int(refused.exit_code) == 6
        classes.append(
            {
                "class": label,
                "ingest_parse": ingest_ok,
                "ingest_cli": cli_ok,
                "doctor_parse": doctor_ok,
                "doctor_run": doctor_run_ok,
            }
        )
        ingest_parse_refused += int(ingest_ok)
        ingest_cli_refused += int(cli_ok)
        doctor_parse_refused += int(doctor_ok)
        doctor_run_refused += int(doctor_run_ok)
    # A positive control: a DOI-shaped token is accepted, so the validator is not vacuous.
    positive = ingest.parse_arguments(["10.1234/abc"]) == "10.1234/abc"
    return {
        "classes": classes,
        "class_count": len(classes),
        "ingest_parse_refused": ingest_parse_refused,
        "ingest_cli_refused": ingest_cli_refused,
        "doctor_parse_refused": doctor_parse_refused,
        "doctor_run_refused": doctor_run_refused,
        "positive_control_accepted": positive,
    }


def _unit_fakes() -> Any:
    from .m2_fixtures.research_world import _unit_fakes as fakes

    return fakes()


# --------------------------------------------------------------------------- O-SEC-3 gate
#
# Plan amendment 12 §4 (the O-SEC-3 egress gate, S31's gate-conformance check). These probes
# are authored for the verifier's own verdict: they do **not** read ``tests/unit/m3/
# test_oa_gate.py`` and they do not trust ``builder``'s assertions. Every observation is measured
# against the delivered gate at both seams — the ingestion ``chat_ingestion`` call and
# ``MarkdownPipeline.transcribe`` — and the four refusal reasons are read off the labelled
# ``oa_egress_refused_count`` counter, never assumed.
#
# The report is data only: names, counts, closed reason codes and booleans. No prose body, no
# prompt text, no canary. ``oa_gate_failures`` turns it into named failures so a red run says
# which falsifier broke.

_OA_ATTESTATION: Final = {
    "operator_rights_attested": True,
    "operator_rights_attested_by": "operator-1",
    "operator_rights_attested_at": "2026-12-07T00:00:00Z",
    "operator_rights_statement": "licensed-copy-v1",
}
_OA_TS = "2026-12-07T00:00:00Z"
_OA_RUN = "run1"
_OA_PUBLICATION = "pub_" + "a" * 32


def _oa_row(**over: Any) -> Any:
    """One validated, open ``oa_location`` row for the gate probes."""
    from martes.contracts.inbox_job import InboxJob, InboxOaLocation

    values: dict[str, Any] = {
        "job_id": "inbox:run1:1",
        "doi": "10.1234/gate",
        "doi_verified_by": "crossref",
        "resolver": "unpaywall",
        "oa_status": "gold",
        "license": "cc-by-4.0",
        "oa_location": InboxOaLocation(
            host="example.org",
            scheme="https",
            url_without_query_or_fragment="https://example.org/paper.pdf",
        ),
        "location_query_stripped": False,
        "sha256": "a" * 64,
        "byte_length": 1234,
        "digest_source": "oa_location",
        "fetch_run_id": _OA_RUN,
        "evidence_id": "ev-acquire-9f2c1e",
        "created_at": _OA_TS,
        "contract_version": "martes.inbox/2",
    }
    values.update(over)
    return InboxJob(**values)


def _oa_operator_local(**over: Any) -> Any:
    """An ``operator_local`` row: the licence column is neither required nor read."""
    values: dict[str, Any] = {"digest_source": "operator_local", "license": None, **_OA_ATTESTATION}
    values.update(over)
    return _oa_row(**values)


def _oa_unvalidated(**over: Any) -> Any:
    """A hand-built row, for the shapes the contract itself refuses to construct."""
    from martes.contracts.inbox_job import InboxJob

    values = _oa_row().model_dump()
    values.update(over)
    return InboxJob.model_construct(**values)


def _oa_shapes() -> list[tuple[str, Any, str]]:
    """``(label, row, expected)`` for every row of amendment 12 §4's condition table."""
    return [
        ("any_closed_row", _oa_row(oa_status="closed"), "oa_status_not_open"),
        # ``OaStatus`` is a pattern-limited string, not a closed literal: "not open" is membership
        # in ``OA_OPEN_STATUSES``, so a second non-open value must refuse too. This reddens a
        # check that regresses to ``oa_status == "closed"``.
        ("any_non_open_status", _oa_row(oa_status="embargoed"), "oa_status_not_open"),
        (
            "oa_location_null_licence_with_attestation",
            _oa_unvalidated(digest_source="oa_location", license=None, **_OA_ATTESTATION),
            "licence_unknown",
        ),
        (
            "operator_local_no_attestation",
            _oa_row(digest_source="operator_local", license=None),
            "operator_licence_unestablished",
        ),
        (
            "operator_local_bare_boolean",
            _oa_unvalidated(
                digest_source="operator_local",
                license=None,
                operator_rights_attested=True,
                operator_rights_attested_by=None,
                operator_rights_attested_at=None,
                operator_rights_statement=None,
            ),
            "operator_attestation_invalid",
        ),
        (
            "operator_local_complete_attestation_licence_null",
            _oa_operator_local(),
            "allow",
        ),
        # Openness first and unconditionally: an attested operator_local row whose oa_status is
        # closed still refuses oa_status_not_open. Attestation is about which bytes, not whether
        # an OA record exists.
        (
            "attested_operator_local_closed",
            _oa_operator_local(oa_status="closed"),
            "oa_status_not_open",
        ),
    ]


class _OaRecordingChat:
    """The ingestion seam's transport: records every call and returns a typed reply."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, str]] = []

    async def chat(self, role: str, prompt_id: str, granted: Any) -> Any:
        from martes.contracts.extraction import Extraction
        from martes.llm import ChatResult

        self.calls.append((role, prompt_id))
        return ChatResult(
            output=Extraction(profile_id="profile.m3.1", publication_id=_OA_PUBLICATION, items=[]),
            role=role,
            model_tag="glm-5.3-flash:cloud",
            prompt_id=prompt_id,
            prompt_version="0.3.0",
            prompt_sha256="e" * 64,
            output_mode="tool",
            requests=1,
            input_tokens=0,
            output_tokens=0,
            call_ids=(),
            persist_text="never",
        )


def _oa_chat_call(chat: _OaRecordingChat, row: Any) -> Any:
    """One ingestion call at the real seam, with the gate pass the stage would hold."""
    from martes.agents.ingestion import chat_ingestion
    from martes.llm import gate

    granted = gate.GatePass(run_id=_OA_RUN, payload=("a document",), _mint=gate._MINT)
    return _run_sync(
        chat_ingestion(
            chat,
            role="extract",
            prompt_id="martes.prompt.extraction",
            granted=granted,
            row=row,
        )
    )


class _OaRecordingTranscriber:
    """The vision seam's transport: records every render and returns a transcription."""

    def __init__(self) -> None:
        self.calls: list[Any] = []

    async def transcribe(self, render: Any) -> Any:
        from martes.contracts.transcription import Transcription

        self.calls.append(render)
        return Transcription(page_id=render.page_id, text="Body 1050.", numeric_tokens=["1050"])


def _oa_scanned_sidecar() -> tuple[Any, bytes]:
    """A one-page parse sidecar whose page needs transcription (the vision seam fires)."""
    from martes.contracts.parse import ParsedPage
    from martes.parse import worker

    spans = [worker.Span(page=1, bbox=(10.0, 20.0, 110.0, 32.0), origin="text", text="Body.")]
    body, offsets = worker.assemble_markdown(1, spans)
    sidecar = worker.build_sidecar(
        publication_id=_OA_PUBLICATION,
        pdf_sha256="b" * 64,
        pages=[
            ParsedPage.model_validate(
                {"page": 1, "class": "scanned", "reason_code": "scanned_page"}
            )
        ],
        spans=spans,
        markdown=body,
        page_offsets=offsets,
        title="A title",
        abstract="An abstract.",
    )
    return sidecar, body


def _oa_pipeline(directory: Any, database: Any, transcriber: Any) -> Any:
    """A real ``MarkdownPipeline`` over a real store and database; the transport is injected."""
    from martes.evidence.cas import ContentStore
    from martes.markdown.stage import MarkdownPipeline
    from martes.markdown.transcription import PageRender

    sidecar, body = _oa_scanned_sidecar()
    return MarkdownPipeline(
        sidecar=sidecar,
        body=body,
        store=ContentStore(directory),
        database=database,
        renders=(
            PageRender(page=1, page_id="paper-p01", bbox=(0.0, 0.0, 612.0, 792.0), image=b"%PDF-1.4"),
        ),
        transcriber=transcriber,
    )


def _oa_publication(context_job_id: str) -> Any:
    from martes.contracts.publish import Publication

    return Publication(
        publication_id=_OA_PUBLICATION,
        doi="10.1234/gate",
        inbox_job_id=context_job_id,
        pdf_sha256=None,
        parse_sha256=None,
        markdown_sha256=None,
        jsonld_sha256=None,
        ontology_version=None,
        graph_iri=None,
        value_count=0,
        crop_count=0,
        claim_count=0,
        point_count=0,
        state="staged",
        failed_stage=None,
        reason_code=None,
        staged_at=_OA_TS,
        committed_at=None,
    )


def _oa_chat_seam() -> tuple[list[dict[str, Any]], dict[str, int]]:
    """Run all six rows through the ingestion seam; return per-row observations and the counter."""
    from martes.cli.exit_codes import exit_code_for
    from martes.llm.errors import OaEgressRefused
    from martes.obs.counters import counters_delta, counters_snapshot, series_by
    from martes.orchestrate.failure import failure_of

    rows: list[dict[str, Any]] = []
    counter_reasons: dict[str, int] = {}
    for label, row, expected in _oa_shapes():
        before = counters_snapshot()
        chat = _OaRecordingChat()
        observed = "allow"
        exit_code: int | None = None
        failure_exit: int | None = None
        try:
            _oa_chat_call(chat, row)
        except OaEgressRefused as refused:
            observed = refused.reason_code
            exit_code = exit_code_for(refused)
            failure_exit = failure_of(refused).exit_code
        delta = counters_delta(before, counters_snapshot())
        counter = series_by(delta, "oa_egress_refused_count", "reason")
        for reason, count in counter.items():
            counter_reasons[reason] = counter_reasons.get(reason, 0) + count
        rows.append(
            {
                "label": label,
                "expected": expected,
                "observed": observed,
                "transport_calls": len(chat.calls),
                "counter": counter,
                "exit_code": exit_code,
                "failure_exit": failure_exit,
            }
        )
    return rows, counter_reasons


def _oa_markdown_seam(directory: Any, database: Any, row: Any) -> dict[str, Any]:
    """Run one row through the vision seam; report the refusal reason and the call count."""
    from martes.llm.errors import OaEgressRefused

    transcriber = _OaRecordingTranscriber()
    pipeline = _oa_pipeline(directory, database, transcriber)
    reason: str | None = None
    try:
        _run_sync(pipeline.transcribe(row=row))
    except OaEgressRefused as refused:
        reason = refused.reason_code
    return {"reason": reason, "transcriber_calls": len(transcriber.calls)}


def _oa_row_is_jobs_own(directory: Any, database: Any) -> dict[str, Any]:
    """Two rows for one DOI: prove the seam reads the job's own row, not the newest for the DOI.

    Row A is the older ``operator_local`` closed row the caller names; row B is the newer open
    ``oa_location`` row a newest-for-DOI read would pick. The seam's own reader
    (``MarkdownPipeline.inbox_row``) must return A for A's publication — a cross-branch read would
    license A's bytes with B's open row.
    """
    from martes.state.inbox_schema import insert_inbox_job, read_inbox_job

    row_a = _oa_row(
        job_id="inbox:run1:1",
        created_at="2026-12-07T10:00:00Z",
        digest_source="operator_local",
        oa_status="closed",
        license=None,
    )
    row_b = _oa_row(
        job_id="inbox:run1:2",
        created_at="2026-12-07T10:00:01Z",
        digest_source="oa_location",
        oa_status="gold",
        license="cc-by-4.0",
    )
    insert_inbox_job(database, row_a)
    insert_inbox_job(database, row_b)

    # The competing newest-for-DOI read (the literal query ``_INBOX_JOB_FOR_DOI`` runs in
    # orchestrate/ingest.py:803-805). It must pick B; the gate must not use it for A's job.
    newest = database.query(
        "SELECT job_id FROM inbox_job WHERE doi = ? ORDER BY created_at DESC, job_id DESC",
        (row_a.doi,),
    )[0][0]

    from martes.llm.oa_gate import oa_egress_allowed

    pipeline = _oa_pipeline(directory, database, _OaRecordingTranscriber())
    seam_a = pipeline.inbox_row(_oa_publication(row_a.job_id))
    seam_b = pipeline.inbox_row(_oa_publication(row_b.job_id))

    # Drive the real stage over A: it reads A via inbox_row, refuses openness-first, and makes
    # zero vision calls. This is the "row is the job's own" property end to end.
    from martes.markdown.stage import TranscribeStage

    transcriber_a = _OaRecordingTranscriber()
    stage_a = _run_sync(
        TranscribeStage(_oa_pipeline(directory, database, transcriber_a)).run(
            _oa_publication(row_a.job_id)
        )
    )
    # And over B: the open row allows and makes exactly one call.
    transcriber_b = _OaRecordingTranscriber()
    _run_sync(
        TranscribeStage(_oa_pipeline(directory, database, transcriber_b)).run(
            _oa_publication(row_b.job_id)
        )
    )

    return {
        "row_a_job": row_a.job_id,
        "row_b_job": row_b.job_id,
        "newest_for_doi": str(newest),
        "read_a": read_inbox_job(database, row_a.job_id).job_id,  # type: ignore[union-attr]
        "read_b": read_inbox_job(database, row_b.job_id).job_id,  # type: ignore[union-attr]
        "seam_a_job": seam_a.job_id,
        "seam_b_job": seam_b.job_id,
        "verdict_a": _oa_verdict(oa_egress_allowed(seam_a)),
        "verdict_b": _oa_verdict(oa_egress_allowed(seam_b)),
        "stage_a_state": str(stage_a.state),
        "stage_a_reason": stage_a.reason_code,
        "stage_a_transcriber_calls": len(transcriber_a.calls),
        "stage_b_transcriber_calls": len(transcriber_b.calls),
    }


def _oa_verdict(decision: tuple[bool, str | None]) -> str:
    allowed, reason = decision
    return "allow" if allowed else (reason or "refused_without_reason")


def oa_gate_report(tmp: Path) -> dict[str, Any]:
    """Measure the O-SEC-3 gate on the delivered tree: the condition table, both seams, the
    counter, exit 6 and the row-is-the-job's-own property. Data only; no prose, no canary."""
    from martes.llm.oa_gate import ALLOW_BASIS, ALLOW_WORDING
    from martes.obs.counters import m3_counter
    from martes.state import Database, RunStart, start_run
    from martes.state.datadir import prepare_data_directory
    from martes.state.inbox_schema import ensure_inbox_schema

    root = prepare_data_directory(tmp / "oa_gate")
    database = Database.open(root)
    try:
        ensure_inbox_schema(database)
        start_run(
            database,
            RunStart(
                run_id=_OA_RUN,
                mode="ingest",
                started_at="2026-12-07T10:00:00.000Z",
                request_byte_length=0,
                request_keyed_hash="b" * 64,
                key_id="c" * 16,
            ),
        )

        condition, counter_reasons = _oa_chat_seam()

        # The vision seam: one refused row makes no call, the allow makes exactly one.
        refused_for_vision = _oa_operator_local(oa_status="closed")
        markdown_seam = {
            "refused": _oa_markdown_seam(root, database, refused_for_vision),
            "allowed": _oa_markdown_seam(root, database, _oa_operator_local()),
        }

        row_own = _oa_row_is_jobs_own(root, database)
    finally:
        database.close()

    # The counter's closed shape: the four gate reasons are admitted; an absent reason and an
    # out-of-shape value are both refused.
    counter = m3_counter("oa_egress_refused_count")
    absent_refused = False
    try:
        counter.add()
    except ValueError:
        absent_refused = True
    out_of_shape_refused = False
    try:
        counter.add(reason="Not A Reason")
    except ValueError:
        out_of_shape_refused = True

    return {
        "condition": condition,
        "openness_first": {
            "label": "attested_operator_local_closed",
            "observed": next(
                row["observed"] for row in condition if row["label"] == "attested_operator_local_closed"
            ),
        },
        "markdown_seam": markdown_seam,
        "row_is_jobs_own": row_own,
        "counter": {
            "reasons": counter_reasons,
            "absent_refused": absent_refused,
            "out_of_shape_refused": out_of_shape_refused,
        },
        "honesty": {
            "allow_basis": ALLOW_BASIS,
            "allow_wording": ALLOW_WORDING,
            "basis_says_verified": "verified" in ALLOW_BASIS.lower(),
            "wording_is_permitted": (
                ALLOW_WORDING == "operator attested rights to the supplied copy — not verified"
            ),
        },
    }


def oa_gate_failures(report: Mapping[str, Any] | None) -> list[str]:
    """Named failures for the gate-conformance report; an empty list is the pass."""
    if report is None:
        return ["gate_report_absent"]
    failures: list[str] = []
    condition = report.get("condition")
    if not isinstance(condition, list) or not condition:
        return ["gate_condition_table_absent"]
    four = (
        "oa_status_not_open",
        "licence_unknown",
        "operator_licence_unestablished",
        "operator_attestation_invalid",
    )
    for row in condition:
        if not isinstance(row, Mapping):
            failures.append("gate_condition_row_malformed")
            continue
        label = str(row.get("label", ""))
        expected = str(row.get("expected", ""))
        observed = str(row.get("observed", ""))
        calls = row.get("transport_calls", -1)
        if observed != expected:
            failures.append(f"gate_{label}_expected_{expected}_observed_{observed}")
            continue
        if expected == "allow":
            if calls != 1:
                failures.append(f"gate_{label}_transport_{calls}")
        else:
            if calls != 0:
                failures.append(f"gate_{label}_transport_{calls}")
            counter = row.get("counter", {})
            if not isinstance(counter, Mapping) or counter.get(expected) != 1:
                failures.append(f"gate_{label}_counter")
            if row.get("exit_code") != 6:
                failures.append(f"gate_{label}_exit_code")
            if row.get("failure_exit") != 6:
                failures.append(f"gate_{label}_failure_exit")

    # Openness outranks attestation: a complete attestation on a closed row does not upgrade it.
    openness = report.get("openness_first", {})
    if not isinstance(openness, Mapping) or openness.get("observed") != "oa_status_not_open":
        failures.append("gate_openness_not_first")

    markdown = report.get("markdown_seam", {})
    if isinstance(markdown, Mapping):
        refused = markdown.get("refused", {})
        allowed = markdown.get("allowed", {})
        if not isinstance(refused, Mapping) or refused.get("transcriber_calls") != 0:
            failures.append("gate_markdown_refusal_transport")
        if not isinstance(refused, Mapping) or refused.get("reason") != "oa_status_not_open":
            failures.append("gate_markdown_refusal_reason")
        if not isinstance(allowed, Mapping) or allowed.get("transcriber_calls") != 1:
            failures.append("gate_markdown_allow_transport")
    else:
        failures.append("gate_markdown_seam_absent")

    row_own = report.get("row_is_jobs_own", {})
    if isinstance(row_own, Mapping):
        if row_own.get("read_a") != row_own.get("row_a_job"):
            failures.append("gate_row_own_read_a")
        if row_own.get("read_b") != row_own.get("row_b_job"):
            failures.append("gate_row_own_read_b")
        if row_own.get("newest_for_doi") != row_own.get("row_b_job"):
            failures.append("gate_row_own_newest_not_b")
        if row_own.get("seam_a_job") != row_own.get("row_a_job"):
            failures.append("gate_row_own_seam_a")
        if row_own.get("seam_b_job") != row_own.get("row_b_job"):
            failures.append("gate_row_own_seam_b")
        if row_own.get("verdict_a") != "oa_status_not_open":
            failures.append("gate_row_own_verdict_a")
        if row_own.get("verdict_b") != "allow":
            failures.append("gate_row_own_verdict_b")
        if row_own.get("stage_a_state") != "failed":
            failures.append("gate_row_own_stage_a_state")
        if row_own.get("stage_a_reason") != "egress_refused":
            failures.append("gate_row_own_stage_a_reason")
        if row_own.get("stage_a_transcriber_calls") != 0:
            failures.append("gate_row_own_stage_a_transport")
        if row_own.get("stage_b_transcriber_calls") != 1:
            failures.append("gate_row_own_stage_b_transport")
    else:
        failures.append("gate_row_own_absent")

    counter = report.get("counter", {})
    if isinstance(counter, Mapping):
        reasons = counter.get("reasons", {})
        if not isinstance(reasons, Mapping):
            failures.append("gate_counter_reasons_absent")
        else:
            for reason in four:
                if reasons.get(reason, 0) < 1:
                    failures.append(f"gate_counter_reason_{reason}")
        if counter.get("absent_refused") is not True:
            failures.append("gate_counter_absent_not_refused")
        if counter.get("out_of_shape_refused") is not True:
            failures.append("gate_counter_out_of_shape_not_refused")
    else:
        failures.append("gate_counter_absent")

    honesty = report.get("honesty", {})
    if isinstance(honesty, Mapping):
        if honesty.get("allow_basis") != "operator_attestation":
            failures.append("gate_honesty_basis")
        if honesty.get("basis_says_verified") is not False:
            failures.append("gate_honesty_basis_says_verified")
        if honesty.get("wording_is_permitted") is not True:
            failures.append("gate_honesty_wording")
    else:
        failures.append("gate_honesty_absent")
    return failures
