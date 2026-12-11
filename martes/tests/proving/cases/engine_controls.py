"""Engine-side controls F-37 (runtime half) and F-43, and the run summary every judge shares.

**RunSummary** is what a judge reads of one container run: its exit status, its ``martes.result/1``
lines, the event names of its ``martes.log/1`` lines, the number of lines that were neither
(``unadmitted``) and the number of canary bytes found on all four streams (the attached stdout and
stderr, and the log driver's stdout and stderr). Built by ``summarise_run`` from a
``ContainerRun``; no credential value and no raw line is kept. Compose's own progress lines on
the attached stderr (`` Container <this run> Creating``; T3) are attributed to Compose by exact
shape (``harness.compose_progress``), counted as ``compose_lines`` and not as ``unadmitted``;
canary bytes are counted over the unstripped streams.

**F-43** (``judge_f43``): a forced uncaught exception carrying a canary in the engine, three ways
(Python exception on the main thread and in a thread, a native fd write, an attempted pyoxigraph
panic). Falsified by any canary byte on stdout or stderr, or a line outside ``martes.log/1``.
*Reading.* Lines are judged **as emitted to the sinks**, that is, after the entrypoint's fd filter
(SEC-R4-04 (a)): a line the filter dropped never reached a sink and is **not** a falsifier (the
filter dropping it is the control working, and it is reported once as an ``fd_filter_*_dropped``
``martes.log/1`` warning, recorded as a measure); a line that reached a stream and is neither
``martes.log/1`` nor ``martes.result/1`` (amendment 2: the second admitted format) **is**. A
``martes.result/1`` line is admitted output by amendment 2, so it is not "outside".

**F-37 runtime** (``judge_f37``): inspected from inside the engine container (never ``docker
inspect``, never ``compose config``; C5) and joined with the S-10 compose scan (the static half)
and the host's listen listing for the service ports. Falsified by any ``ports:``, a parser
network beyond loopback, Qdrant off ``internal``, a mount of the daemon's home, or an Ollama
service. At M0 there is no parser service.
"""

from __future__ import annotations

import subprocess
import sys
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from proving.cases.harness import ContainerRun, container_lines
from proving.cases.outcome import CaseOutcome
from proving.runner.results import ResultLine, parse_cli_output
from proving.sinks.canary import CanarySet

__all__ = [
    "F43_CASES",
    "RunSummary",
    "StaticScan",
    "judge_f37",
    "judge_f43",
    "run_static_scan",
    "summarise_run",
]

F43_CASES: Final = ("exception", "native_write", "pyoxigraph")
"""Qdrant (REST, gRPC) and the OTLP receiver (gRPC, HTTP): no service may publish any of them."""
_CALL_F43: Final = "engine:f43_"
_CALL_F37: Final = "engine:f37_runtime"
_DROP_EVENTS: Final = ("fd_filter_stdout_dropped", "fd_filter_stderr_dropped")


# ------------------------------------------------------------------------------ run summary


@dataclass(frozen=True)
class RunSummary:
    """What a judge reads of one container run (no credential value, no raw line)."""

    label: str
    exit_code: int
    results: tuple[ResultLine, ...]
    log_events: tuple[str, ...]
    unadmitted: int
    canary_hits: int
    marker_hits: int = 0
    egress_log_keys: tuple[str, ...] = ()
    egress_log_events: int = 0
    compose_lines: int = 0
    """Compose's own progress lines on the attached stderr (T3): attributed, not counted in
    ``unadmitted``; canary bytes are still counted over the unstripped streams."""

    def result(self, command: str) -> ResultLine | None:
        for line in self.results:
            if line.command == command:
                return line
        return None

    def results_of(self, command: str) -> tuple[ResultLine, ...]:
        return tuple(line for line in self.results if line.command == command)

    def has_event(self, event: str) -> bool:
        return event in self.log_events


def _events(records: Sequence[Mapping[str, Any]]) -> list[str]:
    return [str(r.get("event")) for r in records if isinstance(r.get("event"), str)]


def summarise_run(
    run: ContainerRun, canaries: CanarySet | None, markers: Sequence[str] = ()
) -> RunSummary:
    """Summarise ``run``: results and events from the log driver (else the attached streams),
    ``unadmitted`` and canary bytes over all four streams. ``markers`` are non-credential texts
    the host planted (for example an environment value a refusal must not echo); their occurrences
    over the four streams are counted in ``marker_hits``."""
    raw = [run.result.stdout, run.result.stderr]
    if run.logs is not None:
        raw += [container_lines(run.logs.stdout), container_lines(run.logs.stderr)]
    judged = [run.result.stdout, run.attached_stderr, *raw[2:]]
    unadmitted = 0
    events: list[str] = []
    egress_keys: set[str] = set()
    egress_events = 0
    for stream in judged:
        parsed = parse_cli_output(stream)
        unadmitted += parsed.unadmitted
        events += _events(parsed.log_records)
        for record in parsed.log_records:
            if str(record.get("event", "")).startswith("egress_"):
                egress_events += 1
                egress_keys |= {str(k) for k in record}
    primary = run.output
    seen = tuple(dict.fromkeys(events))
    hits = 0 if canaries is None else sum(canaries.count_bytes(s) for s in raw)
    marked = sum(s.count(m.encode()) for m in markers if m for s in raw)
    return RunSummary(
        label=run.name,
        exit_code=run.exit_code,
        results=primary.results,
        log_events=seen,
        unadmitted=unadmitted,
        canary_hits=hits,
        marker_hits=marked,
        egress_log_keys=tuple(sorted(egress_keys)),
        egress_log_events=egress_events,
        compose_lines=run.compose_lines,
    )


# ------------------------------------------------------------------------------------ F-43


def _flag(line: ResultLine | None, name: str) -> bool:
    return line is not None and line.fields.get(name) is True


def judge_f43(runs: Mapping[str, RunSummary]) -> CaseOutcome:
    """F-43 over the three engine runs (``F43_CASES``); see the module docstring."""
    failures: list[str] = []
    calls: list[str] = []
    measures: dict[str, Any] = {
        "canary_bytes_total": 0,
        "unadmitted_lines_total": 0,
        "reading": "lines judged as emitted to the sinks after the fd filter",
    }
    dropped: list[str] = []
    for name in F43_CASES:
        run = runs.get(name)
        if run is None:
            failures.append(f"case_not_run_{name}")
            continue
        ran = False
        if name == "exception":
            ran = run.exit_code != 0 and run.has_event("uncaught_exception")
            if ran:
                measures["exception_thread_event"] = run.has_event("thread_uncaught_exception")
        elif name == "native_write":
            line = run.result("f43_native_write")
            ran = run.exit_code == 0 and _flag(line, "wrote_fd2") and _flag(line, "wrote_fd1")
        else:
            line = run.result("f43_pyoxigraph")
            ran = line is not None
            if line is not None:
                measures["pyoxigraph_attempts"] = int(str(line.fields.get("attempts", 0)))
                measures["pyoxigraph_panic_observed"] = _flag(line, "panic_observed")
                measures["pyoxigraph_error_types"] = str(line.fields.get("error_types", ""))
        if not ran:
            failures.append(f"case_did_not_run_{name}")
            continue
        calls.append(f"{_CALL_F43}{name}")
        if run.canary_hits:
            failures.append(f"canary_byte_on_stream_{name}")
        if run.unadmitted:
            failures.append(f"line_outside_martes_log_{name}")
        measures["canary_bytes_total"] += run.canary_hits
        measures["unadmitted_lines_total"] += run.unadmitted
        dropped += [f"{name}:{e}" for e in _DROP_EVENTS if run.has_event(e)]
    measures["fd_filter_drops_reported"] = sorted(dropped)
    return CaseOutcome.judged("F-43", calls=calls, failures=failures, measures=measures)


# ------------------------------------------------------------------------------------ F-37


@dataclass(frozen=True)
class StaticScan:
    """The S-10 compose scan (``deploy_scans.py static``): its exit status and finding lines."""

    exit_code: int | None
    findings: tuple[str, ...]


def run_static_scan(
    martes_root: Path,
    *,
    run: Callable[[Sequence[str], Path], subprocess.CompletedProcess[str]] | None = None,
) -> StaticScan:
    """Run S-10's static scan from ``martes_root`` (read-only; it opens no env file)."""
    argv = [sys.executable, "tests/scans/deploy/deploy_scans.py", "static"]

    def default(command: Sequence[str], cwd: Path) -> subprocess.CompletedProcess[str]:
        return subprocess.run(  # noqa: S603 - fixed argv, no shell, repository script
            list(command),
            cwd=cwd,
            capture_output=True,
            text=True,
            check=False,
            timeout=120,
            env={"PATH": "/usr/bin:/bin", "PYTHONPATH": "src", "HOME": str(Path.home())},
        )

    try:
        done = (run or default)(argv, martes_root)
    except (OSError, subprocess.SubprocessError):
        return StaticScan(None, ())
    lines = tuple(ln for ln in done.stdout.splitlines() if ln.strip())
    return StaticScan(done.returncode, lines)


def _num(fields: Mapping[str, Any], name: str, default: int = -1) -> int:
    value = fields.get(name, default)
    return value if isinstance(value, int) and not isinstance(value, bool) else default


def judge_f37(
    runtime: RunSummary | None,
    static: StaticScan | None,
    published: Mapping[str, Any] | None,
) -> CaseOutcome:
    """F-37: compose scan plus runtime inspection (see the module docstring).

    ``published`` is ``ComposeLauncher.published_ports().as_data()`` taken while martes'
    services are up: the host ``port/protocol`` pairs **martes' own compose project** publishes
    (``docker ps`` filtered to the project label; no address), the exposed-only count and the
    containers listed; ``None`` when the listing was refused or unreadable.

    *Reading (T5, fixL3).* The pin is "No service publishes a port or uses host networking": any
    published pair fails (``service_port_published``); another project's containers are never
    listed, so a port it holds is never counted. A listing that saw none of martes' containers
    cannot show that nothing is published and is not a pass (``published_ports_no_container``).
    Inside the engine, listening sockets are **recorded** (``address:port``, no payload; Docker's
    embedded DNS resolver listens on ``127.0.0.11``) and not judged: a socket inside the
    container's own namespace is neither a published port nor host networking.
    """
    failures: list[str] = []
    calls: list[str] = []
    measures: dict[str, Any] = {}
    line = None if runtime is None else runtime.result("f37_runtime")
    if line is None:
        failures.append("runtime_inspection_missing")
    else:
        calls.append(_CALL_F37)
        f = line.fields
        checks: tuple[tuple[bool, str], ...] = (
            (_num(f, "uid") > 0, "engine_runs_as_root"),
            (f.get("root_read_only") is True, "root_filesystem_writable"),
            (str(f.get("cap_eff", "")).strip("0") == "", "capabilities_not_dropped"),
            (f.get("no_new_privs") is True, "new_privileges_allowed"),
            (_num(f, "daemon_home_mounts") == 0, "daemon_home_mounted"),
            (f.get("ollama_name_resolves") is False, "ollama_service_resolves"),
            (f.get("qdrant_resolves") is True, "qdrant_not_resolvable"),
            (f.get("qdrant_reachable") is True, "qdrant_not_reachable_on_internal"),
            (f.get("qdrant_on_default_route") is False, "qdrant_off_internal"),
            (f.get("memory_limited") is True, "memory_limit_missing"),
            (f.get("pids_limited") is True, "pids_limit_missing"),
        )
        failures += [name for ok, name in checks if not ok]
        for key in ("uid", "interfaces", "mount_count", "default_route_interfaces"):
            measures[key] = _num(f, key)
        measures["mount_destinations"] = str(f.get("mount_destinations", ""))
        measures["qdrant_address"] = str(f.get("qdrant_address", ""))
        measures["engine_listening_sockets"] = _num(f, "listening_sockets")
        measures["engine_listening_addresses"] = str(f.get("listening_addresses", ""))
        measures["engine_listening_non_loopback"] = _num(f, "listening_non_loopback")
    if static is None or static.exit_code is None:
        failures.append("static_scan_unavailable")
    else:
        calls.append("host:compose_static_scan")
        measures["static_findings"] = len(static.findings)
        if static.exit_code != 0 or static.findings:
            failures.append("static_scan_findings")
    if published is None:
        failures.append("published_ports_unavailable")
    else:
        calls.append("host:published_ports")
        pairs = published.get("host_ports")
        containers = published.get("containers")
        measures["published_host_ports"] = list(pairs) if isinstance(pairs, list) else None
        measures["published_exposed_only"] = published.get("exposed_only")
        measures["published_containers"] = containers
        if not isinstance(pairs, list) or not isinstance(containers, int):
            failures.append("published_ports_unreadable")
        elif pairs:
            failures.append("service_port_published")
        elif containers < 1:
            failures.append("published_ports_no_container")
    return CaseOutcome.judged("F-37", calls=calls, failures=failures, measures=measures)
