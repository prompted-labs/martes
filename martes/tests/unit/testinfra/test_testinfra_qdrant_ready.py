"""L3 offline tests (V14-22): ``require_qdrant_ready`` and the published-ports listing.

``require_qdrant_ready`` sends ``GET /readyz`` to ``qdrant:6333`` from a test-runner one-off and
never sends a key. ``launcher.published_ports()`` reads the host ports martes' running
containers publish (F-37), ports only. ``FakeDocker`` stands in for the CLI. The probe program
runs in-process with ``http.client`` and ``time`` replaced.
"""

from __future__ import annotations

import contextlib
import http.client
import io
import json
import runpy
from pathlib import Path
from typing import Any

import pytest
from testinfra_helpers import FakeDocker, image_id

from martes.obs import emit_result
from proving.runner import CanaryEnvironment, ComposeLauncher, ProvingSession, RunnerRefused
from proving.runner.compose import COMPOSE_FILE, PublishedPorts, parse_published_ports
from proving.runner.evidence import EVIDENCE_ENV
from proving.runner.pins import PinGuard
from proving.runner.receiver import (
    QDRANT_PROBE_PROGRAM_PATH,
    QdrantReadiness,
    qdrant_probe_source,
    require_qdrant_ready,
)

ENGINE, RUNNER, RECEIVER = image_id("1"), image_id("2"), image_id("3")
QDRANT = image_id("4")
PINS = {
    "engine": ENGINE,
    "test_runner": RUNNER,
    "otlp_receiver": RECEIVER,
    "qdrant": QDRANT,
}
TAGS = {
    "martes-engine:m0": ENGINE,
    "martes-test-runner:m0": RUNNER,
    "martes-otlp-receiver:m0": RECEIVER,
    "martes-qdrant:m0": QDRANT,
}
BASE = {"PATH": "/usr/bin:/bin", "HOME": "/Users/someone"}
RUN = "p15abcdefghijkl"
NAME = "martes-15-qdrant-ready-1"


def _launcher(canary: CanaryEnvironment, docker: FakeDocker, **kw: Any) -> ComposeLauncher:
    return ComposeLauncher(
        canary, runner=docker, base_environ=BASE, pin_guard=PinGuard(PINS), run_id=RUN, **kw
    )


def _line(command: str, fields: dict[str, Any]) -> bytes:
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        emit_result(command, fields)
    return out.getvalue().encode()


def _is_probe(call: tuple[str, ...]) -> bool:
    return "run" in call and "test-runner" in call


# ---------------------------------------------------------------------- the runner side


def test_ready_qdrant_exact_argv_no_key_and_removal(canary: CanaryEnvironment) -> None:
    docker = FakeDocker(TAGS)
    ok = _line("qdrant_ready", {"ready": True, "attempts": 3, "last_error": "status_503"})
    docker.answers.append((_is_probe, (0, ok, b"")))
    with _launcher(canary, docker) as launcher:
        readiness = require_qdrant_ready(launcher, name=NAME)
        empty = str(launcher.interpolation_file)
    assert readiness == QdrantReadiness(attempts=3, max_attempts=30)
    assert readiness.as_data() == {
        "ready": True,
        "route": "/readyz",
        "attempts": 3,
        "max_attempts": 30,
    }
    run, remove = docker.non_image_calls()
    assert list(run) == [
        "docker",
        "compose",
        "--env-file",
        empty,
        "-f",
        str(COMPOSE_FILE),
        "--progress",
        "quiet",
        "--profile",
        "proving",
        "run",
        "--name",
        NAME,
        "test-runner",
        "python",
        "-c",
        qdrant_probe_source(),
        "30",
        "1.0",
        "2.0",
    ]
    assert "-e" not in run  # no credential name, so no key reaches the probe container
    assert remove == ("docker", "rm", NAME)
    for value in (canary.as_environment()["MARTES_QDRANT_KEY"],):
        assert all(value not in word for word in run)


@pytest.mark.parametrize(
    ("code", "fields", "detail"),
    [
        (
            3,
            {"ready": False, "attempts": 30, "last_error": "ConnectionRefusedError"},
            "not_reachable",
        ),
        (3, {"ready": False, "attempts": 30, "last_error": "gaierror"}, "not_reachable"),
        (3, {"ready": False, "attempts": 30, "last_error": "status_503"}, "not_ready_status"),
        (3, {"ready": False, "attempts": 1, "last_error": "status_401"}, "auth_required"),
        (3, {"ready": False, "attempts": 1, "last_error": "status_403"}, "auth_required"),
        (1, None, "probe_exit_status"),
        (0, {"ready": False, "attempts": 1, "last_error": "none"}, "probe_result_invalid"),
        (0, {"ready": True, "attempts": 31, "last_error": "none"}, "probe_result_invalid"),
        (0, {"ready": True, "attempts": 1.0, "last_error": "none"}, "probe_result_invalid"),
    ],
)
def test_not_ready_qdrant_refusals(
    canary: CanaryEnvironment, code: int, fields: dict[str, Any] | None, detail: str
) -> None:
    docker = FakeDocker(TAGS)
    out = b"" if fields is None else _line("qdrant_ready", fields)
    docker.answers.append((_is_probe, (code, out, b"")))
    with _launcher(canary, docker) as launcher, pytest.raises(RunnerRefused) as caught:
        require_qdrant_ready(launcher, name=NAME)
    assert (caught.value.reason_code, caught.value.name) == ("qdrant_not_ready", detail)
    assert docker.non_image_calls()[-1] == ("docker", "rm", NAME)


def test_a_receiver_line_is_not_a_qdrant_result(canary: CanaryEnvironment) -> None:
    docker = FakeDocker(TAGS)
    wrong = _line("receiver_ready", {"ready": True, "attempts": 1, "last_error": "none"})
    docker.answers.append((_is_probe, (0, wrong, b"")))
    with _launcher(canary, docker) as launcher, pytest.raises(RunnerRefused) as caught:
        require_qdrant_ready(launcher, name=NAME)
    assert (caught.value.reason_code, caught.value.name) == (
        "qdrant_not_ready",
        "probe_result_invalid",
    )


@pytest.mark.parametrize("bounds", [{"attempts": 0}, {"interval": 9.0}, {"request_timeout": 0.0}])
def test_qdrant_bounds_are_checked_before_any_command(
    canary: CanaryEnvironment, bounds: dict[str, Any]
) -> None:
    docker = FakeDocker(TAGS)
    with _launcher(canary, docker) as launcher, pytest.raises(RunnerRefused) as caught:
        require_qdrant_ready(launcher, name=NAME, **bounds)
    assert caught.value.reason_code == "qdrant_probe_bounds_invalid"
    assert docker.calls == []


def test_the_probe_and_the_listing_write_evidence_lines(
    canary: CanaryEnvironment, tmp_path: Path
) -> None:
    session = ProvingSession(step_id="S-17", run_id=RUN, canary=canary)
    docker = FakeDocker(TAGS)
    ok = _line("qdrant_ready", {"ready": True, "attempts": 1, "last_error": "none"})
    docker.answers.append((_is_probe, (0, ok, b"")))
    docker.answers.append((lambda c: "{{.Ports}}" in c, (0, b"\n", b"")))
    env = {**BASE, EVIDENCE_ENV: str(tmp_path)}
    with session.launcher(runner=docker, base_environ=env) as launcher:
        require_qdrant_ready(launcher, name=NAME)
        launcher.published_ports()
    lines = [
        json.loads(x) for x in (tmp_path / "commands" / f"{RUN}.jsonl").read_text().splitlines()
    ]
    verbs = [
        "run" if "run" in line["argv"] else line["argv"][1]
        for line in lines
        if line["argv"][1:3] != ["image", "ls"]
    ]
    assert verbs == ["run", "rm", "ps"]
    assert all(line["closure"]["closure_holds"] for line in lines)
    (probe,) = [line for line in lines if "run" in line["argv"]]
    assert any(str(w).startswith("<python -c source sha256:") for w in probe["argv"])


# ---------------------------------------------------------------------- the probe program


def _run_main(
    monkeypatch: pytest.MonkeyPatch, argv: list[str], answers: list[int | Exception]
) -> tuple[int, list[dict[str, Any]], list[float], bytes]:
    program = runpy.run_path(str(QDRANT_PROBE_PROGRAM_PATH), run_name="qdrant_probe_under_test")
    requests: list[dict[str, Any]] = []
    sleeps: list[float] = []

    class Response:
        def __init__(self, status: int) -> None:
            self.status = status

        def read(self, limit: int) -> bytes:
            assert limit == 4096
            return b"all shards are ready"

    class Connection:
        def __init__(self, host: str, port: int, timeout: float) -> None:
            self.seen: dict[str, Any] = {"host": host, "port": port, "timeout": timeout}
            requests.append(self.seen)

        def request(self, method: str, path: str, headers: dict[str, str]) -> None:
            self.seen.update(method=method, path=path, headers=dict(headers))

        def getresponse(self) -> Response:
            answer = answers[len(requests) - 1]
            if isinstance(answer, Exception):
                raise answer
            return Response(answer)

        def close(self) -> None:
            self.seen["closed"] = True

    monkeypatch.setattr(http.client, "HTTPConnection", Connection)
    monkeypatch.setattr(program["time"], "sleep", sleeps.append)
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = program["main"](argv)
    return code, requests, sleeps, out.getvalue().encode()


def _fields(stdout: bytes) -> dict[str, Any]:
    (line,) = stdout.decode().splitlines()
    record = json.loads(line)
    assert record["schema"] == "martes.result/1"
    return dict(record["fields"], command=record["command"])


def test_probe_retries_on_503_and_refused_then_ready(monkeypatch: pytest.MonkeyPatch) -> None:
    code, requests, sleeps, out = _run_main(
        monkeypatch, ["5", "0.5", "2.0"], [ConnectionRefusedError(), 503, 200]
    )
    assert code == 0 and sleeps == [0.5, 0.5]
    for seen in requests:
        assert seen == {
            "host": "qdrant",
            "port": 6333,
            "timeout": 2.0,
            "method": "GET",
            "path": "/readyz",
            "headers": {"Accept": "*/*"},
            "closed": True,
        }
    assert _fields(out) == {
        "command": "qdrant_ready",
        "ready": True,
        "attempts": 3,
        "last_error": "status_503",
    }


def test_probe_never_sends_a_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MARTES_QDRANT_KEY", "CANARY-qdrant-value-1234567890")
    _, requests, _, _ = _run_main(monkeypatch, ["1", "0.1", "0.1"], [200])
    headers = {k.lower() for k in requests[0]["headers"]}
    assert headers == {"accept"}


@pytest.mark.parametrize("status", [401, 403])
def test_probe_stops_at_once_on_an_auth_status(
    monkeypatch: pytest.MonkeyPatch, status: int
) -> None:
    code, requests, sleeps, out = _run_main(monkeypatch, ["10", "0.1", "0.1"], [status] * 10)
    assert code == 3 and len(requests) == 1 and sleeps == []
    assert _fields(out)["last_error"] == f"status_{status}"


def test_probe_is_bounded(monkeypatch: pytest.MonkeyPatch) -> None:
    answers: list[int | Exception] = [http.client.BadStatusLine("x"), 503, 503, OSError()]
    code, requests, sleeps, out = _run_main(monkeypatch, ["4", "0.1", "0.1"], answers)
    assert code == 3 and len(requests) == 4 and len(sleeps) == 3
    assert not isinstance(answers[0], OSError)  # an HTTPException that is not an OSError
    assert _fields(out) == {
        "command": "qdrant_ready",
        "ready": False,
        "attempts": 4,
        "last_error": "OSError",
    }


@pytest.mark.parametrize("argv", [[], ["0", "1", "1"], ["1", "1", "9"], ["a", "1", "1"]])
def test_probe_refuses_bad_arguments(monkeypatch: pytest.MonkeyPatch, argv: list[str]) -> None:
    code, requests, _, out = _run_main(monkeypatch, argv, [])
    assert code == 2 and requests == [] and out == b""


def test_probe_preflight(monkeypatch: pytest.MonkeyPatch) -> None:
    code, requests, _, out = _run_main(monkeypatch, ["--preflight"], [])
    assert code == 0 and requests == []
    assert _fields(out) == {"command": "preflight", "program": "prog_qdrant_ready", "ok": True}


# ---------------------------------------------------------------------- published ports


def test_published_ports_exact_argv_and_parse(canary: CanaryEnvironment) -> None:
    docker = FakeDocker(TAGS)
    listing = (
        b"0.0.0.0:6333->6333/tcp, [::]:6333->6333/tcp, :::6334->6334/tcp\n"
        b"4318/tcp\n"
        b"\n"
        b"127.0.0.1:8000-8001->9000-9001/udp\n"
    )
    docker.answers.append((lambda c: "{{.Ports}}" in c, (0, listing, b"")))
    with _launcher(canary, docker) as launcher:
        ports = launcher.published_ports()
    assert docker.calls == [
        (
            "docker",
            "ps",
            "--no-trunc",
            "--filter",
            "label=com.docker.compose.project=martes",
            "--format",
            "{{.Ports}}",
        )
    ]
    assert ports == PublishedPorts(
        host_ports=((6333, "tcp"), (6334, "tcp"), (8000, "udp"), (8001, "udp")),
        exposed_only=1,
        containers=4,
    )
    data = ports.as_data()
    assert data == {
        "host_ports": ["6333/tcp", "6334/tcp", "8000/udp", "8001/udp"],
        "exposed_only": 1,
        "containers": 4,
    }
    assert "->" not in json.dumps(data) and ":" not in "".join(data["host_ports"])  # type: ignore[arg-type]


def test_no_running_container_is_an_empty_listing() -> None:
    assert parse_published_ports(b"") == PublishedPorts((), 0, 0)


@pytest.mark.parametrize(
    "stdout",
    [
        b"6333->6333\n",
        b"0.0.0.0:0->6333/tcp\n",
        b"0.0.0.0:70000->6333/tcp\n",
        b"0.0.0.0:6334-6333->6333/tcp\n",
        b"free text\n",
        b"0.0.0.0:6333->6333/tcp,0.0.0.0:6334->6334/tcp\n",
        "0.0.0.0:6333->6333/tcp \n".encode(),
    ],
)
def test_an_unparsed_entry_is_refused(stdout: bytes) -> None:
    with pytest.raises(RunnerRefused) as caught:
        parse_published_ports(stdout)
    assert caught.value.reason_code == "published_ports_unreadable"


def test_a_failed_listing_is_refused(canary: CanaryEnvironment) -> None:
    docker = FakeDocker(TAGS)
    docker.answers.append((lambda c: "{{.Ports}}" in c, (1, b"", b"error")))
    with _launcher(canary, docker) as launcher, pytest.raises(RunnerRefused) as caught:
        launcher.published_ports()
    assert (caught.value.reason_code, caught.value.name) == (
        "published_ports_unreadable",
        "exit_status",
    )
