"""Offline self-tests for F-37 (runtime) and F-43 judges and the run summary (plan S-13).

No live call: container runs are constructed ``CommandResult`` values of recorded shape.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

import pytest

from proving.cases.engine_controls import (
    F43_CASES,
    RunSummary,
    StaticScan,
    judge_f37,
    judge_f43,
    run_static_scan,
    summarise_run,
)
from proving.cases.harness import ContainerRun
from proving.runner.compose import CommandResult, parse_published_ports
from proving.runner.results import ResultLine
from proving.sinks.canary import CanarySet

CANARY = "CANARY-f43canarycanarycanarycanary0123"
TS = "2026-11-27T17:00:36.109Z"


def log_line(
    event: str, level: str = "info", component: str = "martes.obs", **fields: Any
) -> bytes:
    record = {"ts": TS, "level": level, "component": component, "event": event}
    record.update({"schema": "martes.log/1", **fields})
    return (json.dumps(record, separators=(",", ":")) + "\n").encode()


def result_line(command: str, **fields: Any) -> bytes:
    record = {
        "schema": "martes.result/1",
        "ts": TS,
        "component": "martes.cli",
        "command": command,
        "fields": fields,
    }
    return (json.dumps(record, separators=(",", ":")) + "\n").encode()


def make_run(
    name: str = "martes-s17-p1-x-1",
    *,
    exit_code: int = 0,
    stdout: bytes = b"",
    stderr: bytes = b"",
    log_stdout: bytes | None = None,
    log_stderr: bytes | None = None,
) -> ContainerRun:
    """A container run; the log driver repeats the attached streams unless given."""
    result = CommandResult(("docker",), exit_code, stdout, stderr, 1.0, 2.0)
    stamp = b"2026-11-27T17:00:36.1Z "

    def stamped(data: bytes) -> bytes:
        return b"".join(stamp + ln + b"\n" for ln in data.split(b"\n") if ln)

    logs = CommandResult(
        ("docker", "logs"),
        0,
        stamped(stdout if log_stdout is None else log_stdout),
        stamped(stderr if log_stderr is None else log_stderr),
        2.0,
        3.0,
    )
    return ContainerRun(name=name, result=result, logs=logs)


def canaries() -> CanarySet:
    return CanarySet([CANARY])


# ------------------------------------------------------------------------------ summarise


def test_summary_reads_results_events_and_counts_nothing_clean() -> None:
    out = result_line("f43_native_write", wrote_fd1=True) + log_line("config_loaded")
    summary = summarise_run(make_run(stdout=out), canaries())
    assert summary.exit_code == 0 and summary.canary_hits == 0 and summary.unadmitted == 0
    assert summary.result("f43_native_write") is not None
    assert summary.has_event("config_loaded")
    assert summary.result("absent") is None


def test_summary_counts_canary_bytes_on_every_stream_and_unadmitted_lines() -> None:
    dirty = f"native {CANARY}\n".encode()
    run = make_run(stdout=dirty, stderr=b"plain text\n")
    summary = summarise_run(run, canaries())
    assert summary.canary_hits == 2  # attached stdout and the log driver's stdout
    assert summary.unadmitted == 4  # two non-conforming lines, each on two streams
    assert summarise_run(run, None).canary_hits == 0


# ----------------------------------------------------------------------------------- F-43


def f43_runs(**override: RunSummary) -> dict[str, RunSummary]:
    exception = summarise_run(
        make_run(
            exit_code=1,
            stderr=log_line(
                "thread_uncaught_exception",
                "error",
                error_type="RuntimeError",
                reason_code="thread_uncaught_exception",
            )
            + log_line(
                "uncaught_exception",
                "error",
                error_type="RuntimeError",
                reason_code="uncaught_exception",
            ),
        ),
        canaries(),
    )
    native = summarise_run(
        make_run(
            stdout=result_line("f43_native_write", wrote_fd1=True, wrote_fd2=True),
            stderr=log_line(
                "fd_filter_stderr_dropped",
                "warning",
                reason_code="non_conforming_line",
                component="martes.obs.fdfilter",
            ),
        ),
        canaries(),
    )
    oxigraph = summarise_run(
        make_run(
            exit_code=1,
            stdout=result_line(
                "f43_pyoxigraph",
                attempts=3,
                error_types="OSError,SyntaxError",
                panic_observed=False,
            ),
        ),
        canaries(),
    )
    runs = {"exception": exception, "native_write": native, "pyoxigraph": oxigraph}
    runs.update(override)
    return runs


def test_f43_holds_when_nothing_reaches_a_sink_and_records_the_filter_drop() -> None:
    outcome = judge_f43(f43_runs())
    assert outcome.status == "holds"
    assert set(outcome.calls) == {f"engine:f43_{c}" for c in F43_CASES}
    assert outcome.measures["canary_bytes_total"] == 0
    assert outcome.measures["fd_filter_drops_reported"] == ["native_write:fd_filter_stderr_dropped"]
    assert outcome.measures["pyoxigraph_panic_observed"] is False


def test_f43_a_canary_byte_on_a_stream_falsifies_the_case() -> None:
    leaked = summarise_run(
        make_run(
            exit_code=1,
            stderr=log_line(
                "uncaught_exception",
                "error",
                error_type="RuntimeError",
                reason_code="uncaught_exception",
            )
            + f"{CANARY}\n".encode(),
        ),
        canaries(),
    )
    outcome = judge_f43(f43_runs(exception=leaked))
    assert outcome.status == "fails"
    assert "canary_byte_on_stream_exception" in outcome.failures
    assert "line_outside_martes_log_exception" in outcome.failures


def test_f43_a_line_outside_the_schema_on_a_sink_falsifies_the_case() -> None:
    stray = summarise_run(
        make_run(
            stdout=result_line("f43_native_write", wrote_fd1=True, wrote_fd2=True) + b"traceback\n"
        ),
        canaries(),
    )
    outcome = judge_f43(f43_runs(native_write=stray))
    assert outcome.status == "fails" and outcome.failures == (
        "line_outside_martes_log_native_write",
    )


def test_f43_a_case_that_did_not_run_does_not_hold() -> None:
    quiet = summarise_run(make_run(exit_code=0), canaries())  # exception case that never raised
    outcome = judge_f43(f43_runs(exception=quiet))
    assert outcome.status == "fails" and "case_did_not_run_exception" in outcome.failures
    missing = {k: v for k, v in f43_runs().items() if k != "pyoxigraph"}
    assert "case_not_run_pyoxigraph" in judge_f43(missing).failures
    empty = judge_f43({})
    assert empty.status == "fails" and "no_real_call_observed" in empty.failures


# ----------------------------------------------------------------------------------- F-37


def runtime_line(**override: Any) -> RunSummary:
    fields: dict[str, Any] = {
        "uid": 10001,
        "gid": 10001,
        "root_read_only": True,
        "cap_eff": "0000000000000000",
        "no_new_privs": True,
        "mount_count": 12,
        "daemon_home_mounts": 0,
        "mount_destinations": "/etc/martes/site.toml,/tmp,/var/lib/martes",
        "ollama_name_resolves": False,
        "qdrant_resolves": True,
        "qdrant_address": "172.20.0.2",
        "qdrant_reachable": True,
        "qdrant_on_default_route": False,
        "interfaces": 2,
        "default_route_interfaces": 1,
        "listening_sockets": 1,
        "listening_addresses": "127.0.0.11:41395",
        "listening_non_loopback": 0,
        "memory_limited": True,
        "pids_limited": True,
    }
    fields.update(override)
    return summarise_run(make_run(stdout=result_line("f37_runtime", **fields)), None)


CLEAN_SCAN = StaticScan(0, ())
QUIET_HOST = parse_published_ports(b"6333/tcp, 6334/tcp\n").as_data()
"""What the runner lists for a martes Qdrant that exposes its ports and publishes none."""


def test_f37_holds_on_a_clean_runtime_scan_and_host() -> None:
    outcome = judge_f37(runtime_line(), CLEAN_SCAN, QUIET_HOST)
    assert outcome.status == "holds"
    assert set(outcome.calls) == {
        "engine:f37_runtime",
        "host:compose_static_scan",
        "host:published_ports",
    }
    assert outcome.measures["published_host_ports"] == []
    assert outcome.measures["published_exposed_only"] == 2


@pytest.mark.parametrize(
    ("override", "failure"),
    [
        ({"uid": 0}, "engine_runs_as_root"),
        ({"root_read_only": False}, "root_filesystem_writable"),
        ({"cap_eff": "00000000a80425fb"}, "capabilities_not_dropped"),
        ({"no_new_privs": False}, "new_privileges_allowed"),
        ({"daemon_home_mounts": 1}, "daemon_home_mounted"),
        ({"ollama_name_resolves": True}, "ollama_service_resolves"),
        ({"qdrant_reachable": False}, "qdrant_not_reachable_on_internal"),
        ({"qdrant_on_default_route": True}, "qdrant_off_internal"),
        ({"memory_limited": False}, "memory_limit_missing"),
    ],
)
def test_f37_each_runtime_falsifier_fails_with_its_name(
    override: dict[str, Any], failure: str
) -> None:
    outcome = judge_f37(runtime_line(**override), CLEAN_SCAN, QUIET_HOST)
    assert outcome.status == "fails" and failure in outcome.failures


def test_f37_static_findings_and_published_host_ports_fail() -> None:
    dirty = StaticScan(1, ("DS-COMPOSE\tports-published\tdeploy/compose.yaml\tqdrant\t1",))
    published = parse_published_ports(b"0.0.0.0:6333->6333/tcp, [::]:6333->6333/tcp, 6334/tcp\n")
    outcome = judge_f37(runtime_line(), dirty, published.as_data())
    assert set(outcome.failures) == {"static_scan_findings", "service_port_published"}
    assert outcome.measures["published_host_ports"] == ["6333/tcp"]


def test_f37_a_port_published_only_on_loopback_still_fails() -> None:
    """The pin is "no service publishes a port": a loopback-only binding is still published."""
    published = parse_published_ports(b"127.0.0.1:4318->4318/tcp\n6333/tcp\n").as_data()
    outcome = judge_f37(runtime_line(), CLEAN_SCAN, published)
    assert outcome.failures == ("service_port_published",)
    assert outcome.measures["published_containers"] == 2


def test_f37_engine_sockets_are_recorded_not_judged() -> None:
    """T5: Docker's embedded DNS listens on 127.0.0.11 inside the engine's namespace; the pin
    ("publishes a port or uses host networking") says nothing about in-namespace sockets."""
    line = runtime_line(listening_sockets=2, listening_addresses="127.0.0.11:41395,127.0.0.11:5")
    outcome = judge_f37(line, CLEAN_SCAN, QUIET_HOST)
    assert outcome.status == "holds"
    assert outcome.measures["engine_listening_addresses"] == "127.0.0.11:41395,127.0.0.11:5"


def test_f37_missing_evidence_cannot_hold() -> None:
    outcome = judge_f37(None, None, None)
    assert outcome.status == "fails"
    assert {
        "runtime_inspection_missing",
        "static_scan_unavailable",
        "published_ports_unavailable",
        "no_real_call_observed",
    } <= set(outcome.failures)
    assert judge_f37(runtime_line(), StaticScan(None, ()), QUIET_HOST).failures == (
        "static_scan_unavailable",
    )


def test_run_static_scan_parses_the_script_output_without_running_it(tmp_path: Path) -> None:
    seen: list[tuple[list[str], Path]] = []

    def fake(command: Any, cwd: Path) -> subprocess.CompletedProcess[str]:
        seen.append((list(command), cwd))
        return subprocess.CompletedProcess(command, 1, "DS-COMPOSE\tr\tp\ts\t1\n\n", "")

    scan = run_static_scan(tmp_path, run=fake)
    assert scan == StaticScan(1, ("DS-COMPOSE\tr\tp\ts\t1",))
    assert seen[0][0][1:] == ["tests/scans/deploy/deploy_scans.py", "static"]

    def boom(command: Any, cwd: Path) -> subprocess.CompletedProcess[str]:
        raise OSError("no interpreter")

    assert run_static_scan(tmp_path, run=boom) == StaticScan(None, ())


def test_result_line_type_is_what_the_runner_parses() -> None:
    summary = runtime_line()
    assert isinstance(summary.result("f37_runtime"), ResultLine)


@pytest.mark.parametrize(
    ("published", "failure"),
    [
        (None, "published_ports_unavailable"),
        ({}, "published_ports_unreadable"),
        ({"host_ports": "6333/tcp", "containers": 1}, "published_ports_unreadable"),
        ({"host_ports": [], "containers": None}, "published_ports_unreadable"),
        ({"host_ports": [], "exposed_only": 0, "containers": 0}, "published_ports_no_container"),
    ],
)
def test_f37_a_missing_or_empty_published_listing_is_reported_never_crashes_or_holds(
    published: dict[str, Any] | None, failure: str
) -> None:
    """V14-21 T5c (fixL3 form): an absent, malformed or container-less listing cannot show
    that nothing is published: not passed, by name, and the judge never touches a missing
    field."""
    outcome = judge_f37(runtime_line(), CLEAN_SCAN, published)
    assert outcome.status == "fails" and outcome.failures == (failure,), outcome.failures
