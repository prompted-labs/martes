"""L2b offline tests: the receiver's per-run ``MARTES_RUN_ID`` and the readiness probe.

Deploy e71dfc6 makes the receiver write ``/data/${MARTES_RUN_ID}/``, so every ``up`` carries
the launcher's own run id, validated, never inherited. The pinned collector image has no
healthcheck, so ``require_receiver_ready`` probes ``otlp-receiver:4318`` from a test-runner
one-off. ``FakeDocker`` stands in for the CLI; the probe program is run in-process with
``socket`` and ``time`` replaced.
"""

from __future__ import annotations

import contextlib
import io
import json
import runpy
import socket
from pathlib import Path
from typing import Any

import pytest
from testinfra_helpers import FakeDocker, image_id

from martes.obs import emit_result
from proving.runner import CanaryEnvironment, ComposeLauncher, ProvingSession, RunnerRefused
from proving.runner.compose import COMPOSE_FILE, RECEIVER_RUN_ID, RUN_ID_VARIABLE
from proving.runner.evidence import EVIDENCE_ENV, closure_of
from proving.runner.ids import new_run_id
from proving.runner.pins import PinGuard
from proving.runner.receiver import (
    PROBE_PROGRAM_PATH,
    ReceiverReadiness,
    probe_source,
    require_receiver_ready,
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
BASE = {"PATH": "/usr/bin:/bin", "HOME": "/Users/someone", RUN_ID_VARIABLE: "inherited-x"}
RUN = "p15abcdefghijkl"
NAME = "martes-15-ready-1"


def _launcher(canary: CanaryEnvironment, docker: FakeDocker, **kw: Any) -> ComposeLauncher:
    kw.setdefault("run_id", RUN)
    return ComposeLauncher(canary, runner=docker, base_environ=BASE, pin_guard=PinGuard(PINS), **kw)


def _prefix(launcher: ComposeLauncher) -> list[str]:
    return [
        "docker",
        "compose",
        "--env-file",
        str(launcher.interpolation_file),
        "-f",
        str(COMPOSE_FILE),
        "--progress",
        "quiet",
    ]


# ---------------------------------------------------------------------- MARTES_RUN_ID


def test_up_of_the_receiver_carries_the_run_id_exactly(canary: CanaryEnvironment) -> None:
    with _launcher(canary, FakeDocker(TAGS)) as launcher:
        inv = launcher.compose(["up", "-d", "--wait", "otlp-receiver"], profiles=("proving",))
        assert list(inv.argv) == [
            *_prefix(launcher),
            "--profile",
            "proving",
            "up",
            "--no-build",
            "--pull",
            "never",
            "-d",
            "--wait",
            "otlp-receiver",
        ]
        assert inv.env == {**launcher.child_environment(), RUN_ID_VARIABLE: RUN}


def test_the_run_id_is_never_inherited(canary: CanaryEnvironment) -> None:
    with _launcher(canary, FakeDocker(TAGS)) as launcher:
        assert RUN_ID_VARIABLE not in launcher.child_environment()
        for inv in (
            launcher.compose(["down"]),
            launcher.run("test-runner", ["true"], name=NAME, credentials=()),
            launcher.logs_command(NAME),
        ):
            assert RUN_ID_VARIABLE not in inv.env
        up = launcher.compose(["up", "-d", "qdrant"])
        assert up.env[RUN_ID_VARIABLE] == RUN


def test_up_of_the_receiver_without_a_run_id_is_refused(canary: CanaryEnvironment) -> None:
    with _launcher(canary, FakeDocker(TAGS), run_id=None) as launcher:
        for words in (["up", "-d", "otlp-receiver"], ["up", "-d"]):
            with pytest.raises(RunnerRefused) as caught:
                launcher.compose(words, profiles=("proving",))
            assert caught.value.reason_code == "receiver_run_id_missing"
        assert RUN_ID_VARIABLE not in launcher.compose(["up", "-d", "qdrant"]).env


@pytest.mark.parametrize("run_id", ["", "-a", "Abc", "a_b", "a.b", "a\n", "a" * 64, " a", "a/b", 7])
def test_a_run_id_outside_the_receiver_pattern_is_refused(
    canary: CanaryEnvironment, run_id: Any
) -> None:
    with pytest.raises(RunnerRefused) as caught:
        _launcher(canary, FakeDocker(TAGS), run_id=run_id)
    assert caught.value.reason_code == "receiver_run_id_invalid"


@pytest.mark.parametrize("run_id", ["a", "0", "a-b", "a" * 63, "p15abc-d"])
def test_a_run_id_inside_the_pattern_is_accepted(canary: CanaryEnvironment, run_id: str) -> None:
    assert _launcher(canary, FakeDocker(TAGS), run_id=run_id).run_id == run_id


@pytest.mark.parametrize("step", ["S-01", "S-12b", "S-14p", "S-26", "S-99z-extra"])
def test_the_run_id_generator_always_satisfies_the_receiver_pattern(step: str) -> None:
    for _ in range(200):
        assert RECEIVER_RUN_ID.fullmatch(new_run_id(step)) is not None


def test_a_session_launcher_carries_the_session_run_id(canary: CanaryEnvironment) -> None:
    session = ProvingSession(step_id="S-24", run_id=RUN, canary=canary)
    assert session.launcher(base_environ=BASE).run_id == RUN
    with pytest.raises(RunnerRefused) as caught:
        session.launcher(base_environ=BASE, run_id="other")
    assert caught.value.reason_code == "launcher_run_id_mismatch"
    long = ProvingSession(step_id="S-24", run_id="a" * 64, canary=canary)
    with pytest.raises(RunnerRefused) as refused:
        long.launcher(base_environ=BASE)
    assert refused.value.reason_code == "receiver_run_id_invalid"


def test_the_evidence_line_records_the_run_id_name(
    canary: CanaryEnvironment, tmp_path: Path
) -> None:
    session = ProvingSession(step_id="S-24", run_id=RUN, canary=canary)
    env = {**BASE, EVIDENCE_ENV: str(tmp_path)}
    with session.launcher(runner=FakeDocker(TAGS), base_environ=env) as launcher:
        launcher.execute(launcher.compose(["up", "-d", "otlp-receiver"], profiles=("proving",)))
    lines = [
        json.loads(x) for x in (tmp_path / "commands" / f"{RUN}.jsonl").read_text().splitlines()
    ]
    (up,) = [line for line in lines if "up" in line["argv"]]
    assert RUN_ID_VARIABLE in up["env_names"]
    assert up["closure"]["run_id_variable_set"] is True
    assert up["closure"]["run_id_variable_matches"] is True
    assert up["closure"]["closure_holds"] is True
    others = [line for line in lines if "up" not in line["argv"]]
    assert others and all(RUN_ID_VARIABLE not in line["env_names"] for line in others)


def test_a_foreign_run_id_breaks_the_closure() -> None:
    env = {"COMPOSE_DISABLE_ENV_FILE": "1", RUN_ID_VARIABLE: "other"}
    closure = closure_of(["docker", "image", "ls"], env, "S-24", RUN)
    assert closure["run_id_variable_matches"] is False and closure["closure_holds"] is False


# ---------------------------------------------------------------------- the readiness probe


def _line(command: str, fields: dict[str, Any]) -> bytes:
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        emit_result(command, fields)
    return out.getvalue().encode()


def _is_probe(call: tuple[str, ...]) -> bool:
    return "run" in call and "test-runner" in call


def test_ready_probe_exact_argv_and_removal(canary: CanaryEnvironment) -> None:
    docker = FakeDocker(TAGS)
    ok = _line("receiver_ready", {"ready": True, "attempts": 2, "last_error": "gaierror"})
    docker.answers.append((_is_probe, (0, ok, b"")))
    with _launcher(canary, docker) as launcher:
        readiness = require_receiver_ready(launcher, name=NAME)
        prefix = _prefix(launcher)
    assert readiness == ReceiverReadiness(attempts=2, max_attempts=30)
    assert readiness.as_data() == {"ready": True, "attempts": 2, "max_attempts": 30}
    run, remove = docker.non_image_calls()
    assert list(run) == [
        *prefix,
        "--profile",
        "proving",
        "run",
        "--name",
        NAME,
        "test-runner",
        "python",
        "-c",
        probe_source(),
        "30",
        "1.0",
        "1.0",
    ]
    assert remove == ("docker", "rm", NAME)
    assert "martes-test-runner:m0" in docker.image_checks()


@pytest.mark.parametrize(
    ("answer", "detail"),
    [
        ((3, "ready_false", b""), "not_listening"),
        ((1, "", b"boom"), "probe_exit_status"),
        ((0, "", b""), "probe_result_invalid"),
        ((0, "wrong_command", b""), "probe_result_invalid"),
        ((0, "ready_false", b""), "probe_result_invalid"),
        ((3, "ready_true", b""), "probe_result_invalid"),
        ((0, "too_many", b""), "probe_result_invalid"),
        ((0, "two_lines", b""), "probe_result_invalid"),
        ((0, b"not json\n", b""), "probe_result_invalid"),
    ],
)
def test_not_ready_is_a_clear_refusal_and_the_container_is_removed(
    canary: CanaryEnvironment, answer: tuple[int, Any, bytes], detail: str
) -> None:
    code, shape, err = answer
    outputs = {
        "": b"",
        "ready_false": _line("receiver_ready", {"ready": False, "attempts": 30, "last_error": "x"}),
        "ready_true": _line("receiver_ready", {"ready": True, "attempts": 1, "last_error": "none"}),
        "wrong_command": _line("preflight", {"ready": True, "attempts": 1, "last_error": "none"}),
        "too_many": _line("receiver_ready", {"ready": True, "attempts": 31, "last_error": "x"}),
    }
    if isinstance(shape, bytes):
        out = shape
    elif shape == "two_lines":
        out = outputs["ready_true"] * 2
    else:
        out = outputs[shape]
    docker = FakeDocker(TAGS)
    docker.answers.append((_is_probe, (code, out, err)))
    with _launcher(canary, docker) as launcher, pytest.raises(RunnerRefused) as caught:
        require_receiver_ready(launcher, name=NAME)
    assert caught.value.reason_code == "receiver_not_ready"
    assert caught.value.name == detail
    assert docker.non_image_calls()[-1] == ("docker", "rm", NAME)


@pytest.mark.parametrize(
    "bounds",
    [
        {"attempts": 0},
        {"attempts": 121},
        {"interval": 0.0},
        {"interval": 6.0},
        {"connect_timeout": 0.05},
        {"connect_timeout": 9.0},
    ],
)
def test_probe_bounds_are_checked_before_any_command(
    canary: CanaryEnvironment, bounds: dict[str, Any]
) -> None:
    docker = FakeDocker(TAGS)
    with _launcher(canary, docker) as launcher, pytest.raises(RunnerRefused) as caught:
        require_receiver_ready(launcher, name=NAME, **bounds)
    assert caught.value.reason_code == "receiver_probe_bounds_invalid"
    assert docker.calls == []


def test_a_secrets_file_launcher_cannot_probe(canary: CanaryEnvironment, tmp_path: Path) -> None:
    docker = FakeDocker(TAGS)
    launcher = _launcher(canary, docker, step_id="S-20", secrets_file=tmp_path / "never-created")
    with launcher, pytest.raises(RunnerRefused) as caught:
        require_receiver_ready(launcher, name=NAME)
    assert caught.value.reason_code == "secrets_file_service_refused"


# ---------------------------------------------------------------------- the probe program


def _program() -> dict[str, Any]:
    return runpy.run_path(str(PROBE_PROGRAM_PATH), run_name="probe_under_test")


def _run_main(
    monkeypatch: pytest.MonkeyPatch, argv: list[str], failures: int
) -> tuple[int, list[tuple[Any, float]], list[float], bytes]:
    program = _program()
    connects: list[tuple[Any, float]] = []
    sleeps: list[float] = []

    def connect(address: Any, timeout: float) -> contextlib.nullcontext[None]:
        connects.append((address, timeout))
        if len(connects) <= failures:
            raise ConnectionRefusedError
        return contextlib.nullcontext()

    monkeypatch.setattr(socket, "create_connection", connect)
    monkeypatch.setattr(program["time"], "sleep", sleeps.append)
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = program["main"](argv)
    return code, connects, sleeps, out.getvalue().encode()


def _fields(stdout: bytes) -> dict[str, Any]:
    (line,) = stdout.decode().splitlines()
    record = json.loads(line)
    assert record["schema"] == "martes.result/1"
    return dict(record["fields"], command=record["command"])


def test_probe_retries_then_reports_ready(monkeypatch: pytest.MonkeyPatch) -> None:
    code, connects, sleeps, out = _run_main(monkeypatch, ["5", "0.5", "1.0"], failures=2)
    assert code == 0
    assert connects == [(("otlp-receiver", 4318), 1.0)] * 3
    assert sleeps == [0.5, 0.5]
    assert _fields(out) == {
        "command": "receiver_ready",
        "ready": True,
        "attempts": 3,
        "last_error": "ConnectionRefusedError",
    }


def test_probe_is_bounded_and_reports_not_ready(monkeypatch: pytest.MonkeyPatch) -> None:
    code, connects, sleeps, out = _run_main(monkeypatch, ["4", "0.1", "0.2"], failures=99)
    assert code == 3 and len(connects) == 4 and len(sleeps) == 3
    assert _fields(out)["ready"] is False and _fields(out)["attempts"] == 4


@pytest.mark.parametrize(
    "argv", [[], ["1"], ["0", "1", "1"], ["121", "1", "1"], ["1", "9", "1"], ["x", "1", "1"]]
)
def test_probe_refuses_bad_arguments_without_connecting(
    monkeypatch: pytest.MonkeyPatch, argv: list[str]
) -> None:
    code, connects, _, out = _run_main(monkeypatch, argv, failures=0)
    assert code == 2 and connects == [] and out == b""


def test_probe_preflight_connects_nowhere(monkeypatch: pytest.MonkeyPatch) -> None:
    code, connects, _, out = _run_main(monkeypatch, ["--preflight"], failures=0)
    assert code == 0 and connects == []
    assert _fields(out) == {"command": "preflight", "program": "prog_receiver_ready", "ok": True}


# ---------------------------------------------------------------------- V14-21 (Y06, Y08, Y11)


def _ready_line() -> bytes:
    return _line("receiver_ready", {"ready": True, "attempts": 1, "last_error": "none"})


def _log_line() -> bytes:
    import time

    from martes.obs.records import build_record, finalize, to_line

    record = build_record(
        created=time.time(), level="info", component="martes.cli", event="cli_started", fields={}
    )
    return to_line(finalize(record, time.time())).encode() + b"\n"


@pytest.mark.parametrize("extra", ["unadmitted", "log_record"])
def test_y06_a_valid_line_with_any_other_line_is_refused(
    canary: CanaryEnvironment, extra: str
) -> None:
    """Y06: one valid result line plus an unadmitted or log line is not a clean probe result."""
    from proving.runner.results import parse_cli_output

    other = b"Container martes-qdrant-1 Started\n" if extra == "unadmitted" else _log_line()
    parsed = parse_cli_output(_ready_line() + other)
    assert len(parsed.results) == 1
    assert (parsed.unadmitted if extra == "unadmitted" else len(parsed.log_records)) == 1
    docker = FakeDocker(TAGS)
    docker.answers.append((_is_probe, (0, _ready_line() + other, b"")))
    with _launcher(canary, docker) as launcher, pytest.raises(RunnerRefused) as caught:
        require_receiver_ready(launcher, name=NAME)
    assert (caught.value.reason_code, caught.value.name) == (
        "receiver_not_ready",
        "probe_result_invalid",
    )


@pytest.mark.parametrize(
    "fields",
    [
        {"ready": True, "attempts": 2.0, "last_error": "none"},
        {"ready": 1, "attempts": 2, "last_error": "none"},
        {"ready": True, "attempts": 2, "last_error": 0},
        {"ready": True, "attempts": True, "last_error": "none"},
    ],
)
def test_y08_field_types_are_exact(canary: CanaryEnvironment, fields: dict[str, Any]) -> None:
    """Y08: a float attempts, an int ready, a non-string last_error are all refused."""
    docker = FakeDocker(TAGS)
    docker.answers.append((_is_probe, (0, _line("receiver_ready", fields), b"")))
    with _launcher(canary, docker) as launcher, pytest.raises(RunnerRefused) as caught:
        require_receiver_ready(launcher, name=NAME)
    assert (caught.value.reason_code, caught.value.name) == (
        "receiver_not_ready",
        "probe_result_invalid",
    )


@pytest.mark.parametrize("error", [ValueError("bad"), RunnerRefused("result_line_invalid")])
def test_y11_any_parse_error_is_a_probe_result_refusal(
    canary: CanaryEnvironment, monkeypatch: pytest.MonkeyPatch, error: Exception
) -> None:
    """Y11: a parse failure, ValueError included, maps to probe_result_invalid, never escapes."""
    import proving.runner.receiver as receiver

    def raising(_data: bytes) -> Any:
        raise error

    monkeypatch.setattr(receiver, "parse_cli_output", raising)
    docker = FakeDocker(TAGS)
    docker.answers.append((_is_probe, (0, _ready_line(), b"")))
    with _launcher(canary, docker) as launcher, pytest.raises(RunnerRefused) as caught:
        require_receiver_ready(launcher, name=NAME)
    assert (caught.value.reason_code, caught.value.name) == (
        "receiver_not_ready",
        "probe_result_invalid",
    )
