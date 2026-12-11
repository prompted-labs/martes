"""Offline tests of the sanctioned live entry and the container preflight (find->fix L1).

``python -m proving.runner live`` replaces the hand-written ``env -i ... pytest`` of the first
PT-0 attempt. ``python -m proving.runner preflight`` starts every container-side program in its
pinned image with no network. Neither runs here. pytest is a recording stand-in, and docker is
``FakeDocker``.

This file also holds the D2 regression: every runner, capture and sinks entry module, and the
case CLI, must import in a fresh interpreter. A circular import killed every test-runner leg.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import subprocess
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path

import pytest
from testinfra_helpers import FakeDocker, image_id

from capture.capture import STAGING_ROOT as CAPTURE_STAGING
from martes.obs import emit_result
from proving.cases.catalog import cases_for_step
from proving.runner import CANARY_CREDENTIALS, CommandResult, RunnerRefused
from proving.runner.__main__ import (
    PREFLIGHT_SCHEMA,
    PreflightProgram,
    judge_preflight,
    live,
    main,
    plan_live,
    preflight,
    preflight_programs,
)
from proving.runner.compose import MARTES_ROOT, PREFLIGHT_HARDENING
from proving.runner.engine import prog_real_key_count as prog
from proving.runner.pins import write_pins
from proving.runner.session import STAGING_ROOT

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
HOST = {
    "PATH": "/usr/bin:/bin",
    "HOME": "/Users/someone",
    "DOCKER_CONTEXT": "desktop-linux",
    "MARTES_MP_KEY": "mp-real-0123456789abcdefghijklmnopqrstuv",
    "MARTES_SECRETS_FILE": "/Users/someone/elsewhere/secrets",
    "COMPOSE_ENV_FILES": "/x",
    "OPENAI_API_KEY": "sk-0123456789abcdefghijklmnop",
}


def _paths(tmp_path: Path) -> tuple[Path, Path, Path]:
    pins = write_pins(tmp_path / "image_pins.json", PINS)
    site = tmp_path / "base_site.toml"
    site.write_text("", encoding="utf-8")
    return pins, site, tmp_path / "evidence"


# ---------------------------------------------------------------------- live


def test_live_plan_exact_argv_and_environment(tmp_path: Path) -> None:
    pins, site, evidence = _paths(tmp_path)
    plan = plan_live(
        "S-15", pins=pins, site=site, evidence=evidence, environ=HOST, python="/usr/bin/python3"
    )
    nodes = list(dict.fromkeys(spec.test for spec in cases_for_step("S-15")))
    assert plan.argv == (
        "/usr/bin/python3",
        "-m",
        "pytest",
        *nodes,
        "-m",
        "live",
        "-p",
        "no:cacheprovider",
        "--tb=short",
        "-rA",
        f"--junitxml={evidence / 'junit-S-15.xml'}",
    )
    assert dict(plan.env) == {
        "PATH": "/usr/bin:/bin",
        "HOME": "/Users/someone",
        "DOCKER_CONTEXT": "desktop-linux",
        "MARTES_PROVING_STEP": "S-15",
        "MARTES_PROVING_PINS": str(pins),
        "MARTES_SITE_CONFIG": str(site),
        "MARTES_PROVING_EVIDENCE": str(evidence),
        "PYTHONPATH": f"{MARTES_ROOT / 'src'}:{MARTES_ROOT / 'tests'}",
    }
    assert plan.cwd == MARTES_ROOT
    assert set(plan.cases) == {spec.case_id for spec in cases_for_step("S-15")}


def test_live_case_filter_and_refusals(tmp_path: Path) -> None:
    pins, site, evidence = _paths(tmp_path)
    one = cases_for_step("S-15")[0]
    plan = plan_live("S-15", pins=pins, site=site, evidence=evidence, cases=[one.case_id])
    assert plan.cases == (one.case_id,)
    assert one.test in plan.argv
    with pytest.raises(RunnerRefused) as unknown:
        plan_live("S-15", pins=pins, site=site, evidence=evidence, cases=["PT-3.a"])
    assert unknown.value.reason_code == "case_not_in_step"
    with pytest.raises(RunnerRefused) as relative:
        plan_live("S-15", pins=Path("pins.json"), site=site, evidence=evidence)
    assert relative.value.reason_code == "path_not_absolute"
    env_site = tmp_path / "site.env"
    with pytest.raises(RunnerRefused) as named:
        plan_live("S-15", pins=pins, site=env_site, evidence=evidence)
    assert named.value.reason_code == "live_input_name_refused"
    with pytest.raises(RunnerRefused):
        plan_live("S-99", pins=pins, site=site, evidence=evidence)


class Pytest:
    def __init__(self, code: int = 0) -> None:
        self.code = code
        self.calls: list[tuple[tuple[str, ...], dict[str, str], Path]] = []

    def __call__(self, argv: Sequence[str], env: Mapping[str, str], cwd: Path) -> int:
        self.calls.append((tuple(argv), dict(env), cwd))
        return self.code


def test_live_checks_the_pins_then_runs_pytest_and_records(tmp_path: Path) -> None:
    pins, site, evidence = _paths(tmp_path)
    plan = plan_live("S-15", pins=pins, site=site, evidence=evidence, environ=HOST)
    docker = FakeDocker(TAGS)
    runner = Pytest(code=1)
    code, record_path = live(plan, runner=docker, pytest_runner=runner)
    assert code == 1
    assert runner.calls == [(plan.argv, dict(plan.env), MARTES_ROOT)]
    assert sorted(docker.image_checks()) == sorted(TAGS)
    assert docker.non_image_calls() == []
    record = json.loads(record_path.read_text(encoding="utf-8"))
    assert record["returncode"] == 1 and record["step_id"] == "S-15"
    assert record["env_names"] == sorted(plan.env)
    assert record["pins"] == PINS
    text = record_path.read_text(encoding="utf-8")
    for value in ("mp-real", "sk-0123", "/elsewhere/"):
        assert value not in text
    for env in docker.envs:
        assert "MARTES_MP_KEY" in env and env["MARTES_MP_KEY"].startswith("CANARY-")


def test_live_refuses_when_the_local_tags_are_not_the_pins(tmp_path: Path) -> None:
    pins, site, evidence = _paths(tmp_path)
    plan = plan_live("S-15", pins=pins, site=site, evidence=evidence, environ=HOST)
    runner = Pytest()
    with pytest.raises(RunnerRefused) as caught:
        live(
            plan,
            runner=FakeDocker({**TAGS, "martes-engine:m0": image_id("9")}),
            pytest_runner=runner,
        )
    assert caught.value.reason_code == "image_pin_mismatch"
    assert runner.calls == []


def test_live_cli_refuses_bad_input(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    args = ["live", "--step", "S-15", "--pins", "rel.json", "--site", "/s", "--evidence", "/e"]
    assert main(args) == 2
    assert "refused" in capsys.readouterr().err


# ---------------------------------------------------------------------- preflight


def test_preflight_program_list_covers_every_container_program() -> None:
    programs = preflight_programs()
    engine = {p.name for p in programs if p.image == "engine"}
    tests = MARTES_ROOT / "tests" / "proving"
    expected = {
        p.stem for d in ("cases/engine", "runner/engine") for p in (tests / d).glob("prog_*.py")
    }
    assert engine == expected and "prog_real_key_count" in engine
    runner_side = {p.name for p in programs if p.image == "test_runner"}
    legs = {
        f"proving.cases.runner.{p.stem}" for p in (tests / "cases" / "runner").glob("legs_*.py")
    }
    assert runner_side == {"proving.sinks", "prog_receiver_ready", "prog_qdrant_ready"} | legs
    for program in programs:
        assert program.command[-1] == "--preflight" or program.command[-2] == "--preflight"


def _ok_line(name: str) -> bytes:
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        emit_result("preflight", {"program": name, "ok": True})
    return out.getvalue().encode()


def test_preflight_exact_argv_no_network_by_pinned_id(tmp_path: Path) -> None:
    pins, _site, _evidence = _paths(tmp_path)
    programs = [
        PreflightProgram("prog_x", "engine", ("python", "-c", "src", "--preflight"), None),
        PreflightProgram(
            "proving.sinks",
            "test_runner",
            ("python", "-m", "proving.sinks", "--preflight"),
            "/opt/martes/tests",
        ),
    ]
    docker = FakeDocker(TAGS)
    docker.answers.append(
        (lambda c: "prog_x" not in c and "src" in c, (0, _ok_line("prog_x"), b""))
    )
    docker.answers.append((lambda c: "proving.sinks" in c, (0, _ok_line("proving.sinks"), b"x")))
    records = preflight(pins, runner=docker, base_environ=HOST, programs=programs)
    env_flags = [x for n in CANARY_CREDENTIALS for x in ("-e", n)]
    head = ["docker", "run", "--rm", "--pull", "never", "--network", "none", *PREFLIGHT_HARDENING]
    assert docker.calls == [
        (*head, *env_flags, ENGINE, "python", "-c", "src", "--preflight"),
        (
            *head,
            "--workdir",
            "/opt/martes/tests",
            *env_flags,
            RUNNER,
            "python",
            "-m",
            "proving.sinks",
            "--preflight",
        ),
    ]
    assert [(r["program"], r["ok"], r["reason"]) for r in records] == [
        ("prog_x", True, "ok"),
        ("proving.sinks", True, "ok"),
    ]
    assert records[1]["stderr_bytes"] == 1 and records[0]["schema"] == PREFLIGHT_SCHEMA
    for env in docker.envs:
        assert "MARTES_SECRETS_FILE" not in env and "OPENAI_API_KEY" not in env
        assert env["MARTES_MP_KEY"].startswith("CANARY-")


@pytest.mark.parametrize(
    ("code", "stdout", "reason"),
    [
        (0, _ok_line("prog_x"), "ok"),
        (1, _ok_line("prog_x"), "exit_status"),
        (0, b"", "result_count"),
        (0, _ok_line("prog_x") + _ok_line("prog_x"), "result_count"),
        (0, _ok_line("other"), "result_fields"),
        (0, _ok_line("prog_x") + b"Traceback (most recent call last):\n", "line_shape"),
    ],
)
def test_judge_preflight(code: int, stdout: bytes, reason: str) -> None:
    program = PreflightProgram("prog_x", "engine", ("python",), None)
    ok, got = judge_preflight(program, CommandResult(("docker",), code, stdout, b"", 0.0, 0.0))
    assert (ok, got) == (reason == "ok", reason)


def test_real_key_program_preflight_in_process(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(prog, "load_config", lambda _s: pytest.fail("preflight loads no config"))
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        assert prog.main(["--preflight"]) == 0
    program = PreflightProgram("prog_real_key_count", "engine", ("python",), None)
    result = CommandResult(("x",), 0, out.getvalue().encode(), b"", 0.0, 0.0)
    assert judge_preflight(program, result) == (True, "ok")


def test_real_key_program_preflight_as_python_c(tmp_path: Path) -> None:
    source = (MARTES_ROOT / "tests/proving/runner/engine/prog_real_key_count.py").read_text()
    proc = subprocess.run(  # noqa: S603 - the program under test, offline
        [sys.executable, "-c", source, "--preflight"],
        env={"PATH": os.environ.get("PATH", ""), "PYTHONPATH": str(MARTES_ROOT / "src")},
        capture_output=True,
        timeout=60,
        check=False,
        cwd=tmp_path,
    )
    program = PreflightProgram("prog_real_key_count", "engine", ("python",), None)
    result = CommandResult(("x",), proc.returncode, proc.stdout, proc.stderr, 0.0, 0.0)
    assert judge_preflight(program, result) == (True, "ok"), proc.stderr[-500:]


def test_sinks_preflight_in_process(canary_env: object) -> None:
    from proving.sinks.__main__ import main as sinks_main

    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        assert sinks_main(["--preflight"]) == 0
    program = PreflightProgram("proving.sinks", "test_runner", ("python",), None)
    result = CommandResult(("x",), 0, out.getvalue().encode(), b"", 0.0, 0.0)
    assert judge_preflight(program, result) == (True, "ok")


# ---------------------------------------------------------------------- D2


@pytest.mark.parametrize(
    "module",
    [
        "capture",
        "capture.scrub",
        "capture.recording",
        "capture.promote",
        "capture.capture",
        "proving.runner",
        "proving.runner.record",
        "proving.runner.session",
        "proving.runner.__main__",
        "proving.sinks",
        "proving.sinks.canary",
        "proving.sinks.__main__",
        "proving.overlay",
        "proving.cases.__main__",
    ],
)
def test_module_imports_in_a_fresh_interpreter(module: str, tmp_path: Path) -> None:
    proc = subprocess.run(  # noqa: S603 - offline import check
        [sys.executable, "-c", f"import {module}"],
        env={
            "PATH": os.environ.get("PATH", ""),
            "PYTHONPATH": f"{MARTES_ROOT / 'src'}:{MARTES_ROOT / 'tests'}",
        },
        capture_output=True,
        timeout=120,
        check=False,
        cwd=tmp_path,
    )
    assert proc.returncode == 0, proc.stderr.decode()[-800:]


def test_staging_root_is_one_path() -> None:
    assert STAGING_ROOT == CAPTURE_STAGING
