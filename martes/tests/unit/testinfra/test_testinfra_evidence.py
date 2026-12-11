"""L2 offline tests: per-command closure evidence, and the V14-17 / V14-18 / item-4 follow-ups.

Every docker command a session launcher executes or refuses is written to
``<evidence>/commands/<run_id>.jsonl``, with three fields:

* the argv, shaped by rule: program sources hashed, credential-bearing words redacted,
  ``NAME=VALUE`` environment forms cut to the name;
* the environment names, never a value;
* the ``.env`` closure booleans.

``FakeDocker`` stands in for the CLI.
"""

from __future__ import annotations

import dataclasses
import json
from pathlib import Path
from typing import Any
from urllib.parse import quote

import pytest
from testinfra_helpers import FakeDocker, image_id

from proving.cases.harness import LEG_BOOTSTRAP
from proving.runner import CanaryEnvironment, ComposeLauncher, ProvingSession, RunnerRefused
from proving.runner.__main__ import live, plan_live, preflight_programs
from proving.runner.evidence import EVIDENCE_ENV, CommandLog, closure_of, shape_argv
from proving.runner.pins import PINS_ENV, ImagePinBreach, PinGuard, write_pins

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
NAME = "martes-15-run1-leg-1"
REAL = "mp/real-looking+value_0123456789"


def _lines(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


# ---------------------------------------------------------------------- the argv rules


def test_program_source_is_hashed() -> None:
    shaped, hits = shape_argv(["docker", "run", "engine", "python", "-c", "print('x')", "a"], {})
    assert shaped[:5] == ["docker", "run", "engine", "python", "-c"]
    assert shaped[5].startswith("<python -c source sha256:") and shaped[6] == "a"
    assert hits == 0


@pytest.mark.parametrize("form", [REAL, json.dumps(REAL)[1:-1], quote(REAL, safe="")])
def test_a_credential_value_on_argv_is_redacted_and_counted(form: str) -> None:
    shaped, hits = shape_argv(["docker", "x", f"--flag={form}"], {"MARTES_MP_KEY": REAL})
    assert shaped == ["docker", "x", "<redacted:MARTES_MP_KEY>"]
    assert hits == 1


def test_the_process_environment_values_are_checked_too() -> None:
    shaped, hits = shape_argv(["docker", REAL], {}, {"OPENAI_API_KEY": REAL})
    assert shaped == ["docker", "<redacted:OPENAI_API_KEY>"] and hits == 1


def test_name_value_environment_forms_keep_the_name_only() -> None:
    shaped, _ = shape_argv(["docker", "run", "-e", "X=secretish", "--env", "Y=z", "-e", "Z"], {})
    assert shaped == ["docker", "run", "-e", "X=<redacted>", "--env", "Y=<redacted>", "-e", "Z"]


def test_an_uncheckable_short_value_redacts_every_word() -> None:
    shaped, _ = shape_argv(["docker", "ps"], {"MARTES_CONTACT_ADDRESS": "a@b"})
    assert shaped == ["<redacted:uncheckable>", "<redacted:uncheckable>"]


# ---------------------------------------------------------------------- the closure booleans


def _compose_argv(empty: Path) -> list[str]:
    return ["docker", "compose", "--env-file", str(empty), "-f", "/c.yaml", "run", "x"]


def test_closure_holds_on_a_canary_compose_command(tmp_path: Path) -> None:
    empty = tmp_path / "empty"
    empty.write_bytes(b"")
    closure = closure_of(_compose_argv(empty), {"COMPOSE_DISABLE_ENV_FILE": "1"}, "S-15")
    assert closure == {
        "compose_command": True,
        "env_file_flag_first": True,
        "env_file_empty": True,
        "compose_disable_env_file": True,
        "secrets_file_set": False,
        "secrets_file_authorised": False,
        "other_compose_vars": [],
        "run_id_variable_set": False,
        "run_id_variable_matches": False,
        "closure_holds": True,
    }


@pytest.mark.parametrize(
    ("mutate", "field"),
    [
        ("flag_late", "env_file_flag_first"),
        ("file_not_empty", "env_file_empty"),
        ("no_disable", "compose_disable_env_file"),
        ("secrets_on_s15", "secrets_file_set"),
        ("other_compose", "other_compose_vars"),
    ],
)
def test_each_closure_break_is_visible(mutate: str, field: str, tmp_path: Path) -> None:
    empty = tmp_path / "empty"
    empty.write_bytes(b"")
    argv = _compose_argv(empty)
    env = {"COMPOSE_DISABLE_ENV_FILE": "1"}
    if mutate == "flag_late":
        argv = ["docker", "compose", "-f", "/c.yaml", "--env-file", str(empty), "run", "x"]
    elif mutate == "file_not_empty":
        empty.write_bytes(b"MARTES_MP_KEY=x\n")
    elif mutate == "no_disable":
        env = {}
    elif mutate == "secrets_on_s15":
        env["MARTES_SECRETS_FILE"] = "/s"
    else:
        env["COMPOSE_ENV_FILES"] = "/x"
    closure = closure_of(argv, env, "S-15")
    assert closure["closure_holds"] is False
    broken = {"secrets_file_set": True, "other_compose_vars": ["COMPOSE_ENV_FILES"]}
    assert closure[field] == broken.get(field, False)  # the breaking field reports the break


def test_a_secrets_file_holds_for_s20_and_s26_only(tmp_path: Path) -> None:
    empty = tmp_path / "empty"
    empty.write_bytes(b"")
    env = {"COMPOSE_DISABLE_ENV_FILE": "1", "MARTES_SECRETS_FILE": "/s"}
    assert closure_of(_compose_argv(empty), env, "S-20")["closure_holds"] is True
    assert closure_of(_compose_argv(empty), env, "S-26")["closure_holds"] is True
    assert closure_of(_compose_argv(empty), env, "S-18")["closure_holds"] is False


def test_a_plain_docker_command_needs_no_env_file() -> None:
    closure = closure_of(["docker", "image", "ls"], {"COMPOSE_DISABLE_ENV_FILE": "1"}, "S-15")
    assert closure["compose_command"] is False and closure["closure_holds"] is True
    assert closure["env_file_empty"] is None


# ---------------------------------------------------------------------- the session log


def test_every_session_command_is_recorded_without_a_value(
    canary: CanaryEnvironment, tmp_path: Path
) -> None:
    pins = write_pins(tmp_path / "pins.json", PINS)
    evidence = tmp_path / "evidence"
    session = ProvingSession(step_id="S-15", run_id="testinfrarun1", canary=canary)
    docker = FakeDocker(TAGS)
    env = {**BASE, PINS_ENV: str(pins), EVIDENCE_ENV: str(evidence)}
    with session.launcher(runner=docker, base_environ=env) as launcher:
        inv = launcher.run("test-runner", ["python", "-c", "src"], name=NAME)
        launcher.execute(inv)
        launcher.execute(launcher.logs_command(NAME))
        launcher.execute(launcher.remove_command(NAME))
    assert session.command_log is not None and launcher.command_log is session.command_log
    path = evidence / "commands" / "testinfrarun1.jsonl"
    lines = _lines(path)
    assert len(lines) == len(docker.calls)
    for line in lines:
        assert line["schema"] == "martes.proving-command/1"
        assert line["closure"]["closure_holds"] is True
        assert line["credential_values_on_argv"] == 0
        assert line["refused"] is None and line["returncode"] == 0
    run_line = next(line for line in lines if "run" in line["argv"])
    assert run_line["guarded"] is True
    assert run_line["env_names"] == sorted(inv.env)
    assert any(str(w).startswith("<python -c source") for w in run_line["argv"])
    text = path.read_text(encoding="utf-8")
    for _name, value in canary.items():
        assert value not in text


def test_refused_and_breached_commands_are_recorded(
    canary: CanaryEnvironment, tmp_path: Path
) -> None:
    log = CommandLog(tmp_path, step_id="S-15", run_id="testinfrarun1")
    docker = FakeDocker({**TAGS, "martes-engine:m0": image_id("9")})
    guard = PinGuard(PINS)
    launcher = ComposeLauncher(
        canary, runner=docker, base_environ=BASE, pin_guard=guard, command_log=log
    )
    with launcher:
        with pytest.raises(RunnerRefused):
            launcher.execute(launcher.run("engine", ["true"], name=NAME, credentials=()))
        docker.tags["martes-engine:m0"] = ENGINE
        docker.effects.append(
            (
                lambda c: "run" in c,
                lambda: docker.tags.__setitem__("martes-engine:m0", image_id("8")),
            )
        )
        with pytest.raises(ImagePinBreach):
            launcher.execute(launcher.run("engine", ["true"], name=NAME, credentials=()))
    refused = [line for line in _lines(log.path) if line["refused"]]
    assert [line["refused"] for line in refused] == [
        "image_pin_mismatch",
        "image_changed_during_run",
    ]
    assert refused[0]["returncode"] is None and refused[1]["returncode"] == 0


def test_secrets_launch_is_recorded_as_authorised_with_stdin_bytes(
    canary: CanaryEnvironment, tmp_path: Path
) -> None:
    log = CommandLog(tmp_path, step_id="S-20", run_id="testinfrarun1")
    launcher = ComposeLauncher(
        canary,
        runner=FakeDocker(TAGS),
        base_environ=BASE,
        step_id="S-20",
        secrets_file=tmp_path / "never-created",
        command_log=log,
    )
    with launcher:
        launcher.execute_with_input(launcher.run("engine", ["true"], name=NAME, stdin=True), b"abc")
    (run_line,) = [line for line in _lines(log.path) if "run" in line["argv"]]
    closure = run_line["closure"]
    assert closure["secrets_file_set"] is True and closure["secrets_file_authorised"] is True
    assert closure["closure_holds"] is True
    assert run_line["stdin_bytes"] == 3
    assert str(tmp_path / "never-created") not in json.dumps(run_line["argv"])


def test_no_evidence_variable_means_no_log(canary: CanaryEnvironment) -> None:
    session = ProvingSession(step_id="S-15", run_id="testinfrarun1", canary=canary)
    assert session.launcher(base_environ=BASE).command_log is None


# ---------------------------------------------------------------------- live and preflight


def test_live_records_its_own_pin_check_and_site_is_optional(tmp_path: Path) -> None:
    pins = write_pins(tmp_path / "pins.json", PINS)
    evidence = tmp_path / "evidence"
    plan = plan_live("S-15", pins=pins, evidence=evidence, environ=BASE)
    assert "MARTES_SITE_CONFIG" not in plan.env
    code, record_path = live(plan, runner=FakeDocker(TAGS), pytest_runner=lambda a, e, c: 0)
    record = json.loads(record_path.read_text(encoding="utf-8"))
    lines = _lines(Path(record["pin_check_log"]))
    assert len(lines) == 4 and all(line["closure"]["closure_holds"] for line in lines)
    assert code == 0


def test_preflight_starts_legs_through_the_real_bootstrap() -> None:
    legs = [p for p in preflight_programs() if p.name.startswith("proving.cases.runner.")]
    assert legs
    for program in legs:
        assert program.command == ("python", "-c", LEG_BOOTSTRAP, "--preflight", program.name)
        assert program.workdir is None  # the image's own working directory, as a real leg


# ---------------------------------------------------------------------- V14-17


def test_a_result_added_after_a_stop_carries_the_stop_reason(canary: CanaryEnvironment) -> None:
    session = ProvingSession(step_id="S-15", run_id="testinfrarun1", canary=canary)
    record = session.record
    record.record_image("engine", reference="martes-engine:m0", observed=ENGINE, pinned=ENGINE)
    record.stop("image_changed_during_run", ["engine"])
    assert record.add_result("later", image="engine", data={}) is False
    (result,) = record.as_dict()["results"]
    assert result["reason"] == "image_changed_during_run" and result["credited"] is False


@pytest.mark.parametrize(
    "reason", ["Image Changed", "", "9image", "image__changed", "image_", "imagé"]
)
def test_stop_reason_shape_is_checked(canary: CanaryEnvironment, reason: str) -> None:
    session = ProvingSession(step_id="S-15", run_id="testinfrarun1", canary=canary)
    with pytest.raises(RunnerRefused) as caught:
        session.record.stop(reason)
    assert caught.value.reason_code == "stop_reason_invalid"
    assert session.record.stopped is False


def test_two_different_guards_conflict(canary: CanaryEnvironment, tmp_path: Path) -> None:
    session = ProvingSession(step_id="S-15", run_id="testinfrarun1", canary=canary)
    first, second = PinGuard(PINS), PinGuard(PINS)
    assert session.launcher(base_environ=BASE, pin_guard=first).pin_guard is first
    assert session.launcher(base_environ=BASE, pin_guard=first).pin_guard is first
    with pytest.raises(RunnerRefused) as caught:
        session.launcher(base_environ=BASE, pin_guard=second)
    assert caught.value.reason_code == "pin_guard_conflict"
    pins = write_pins(tmp_path / "pins.json", PINS)
    with pytest.raises(RunnerRefused) as from_env:
        session.launcher(base_environ={**BASE, PINS_ENV: str(pins)})
    assert from_env.value.reason_code == "pin_guard_conflict"


def test_e07_the_runner_process_environment_is_checked_on_the_logged_argv(
    canary: CanaryEnvironment, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E07: a credential value held only by the runner's own process environment (not by the
    child environment) is redacted on the evidence line's argv and counted."""
    monkeypatch.setenv("OPENAI_API_KEY", REAL)
    log = CommandLog(tmp_path, step_id="S-15", run_id="testinfrarun1")
    launcher = ComposeLauncher(canary, runner=FakeDocker(TAGS), base_environ=BASE, command_log=log)
    with launcher:
        inv = launcher.logs_command(NAME)
        leaky = dataclasses.replace(inv, argv=(*inv.argv[:-1], f"--since={REAL}"))
        assert "OPENAI_API_KEY" not in leaky.env
        launcher.execute(leaky)
    (line,) = _lines(log.path)
    assert line["argv"][-1] == "<redacted:OPENAI_API_KEY>"
    assert line["credential_values_on_argv"] == 1
    assert REAL not in log.path.read_text(encoding="utf-8")
