"""S-12b delta offline tests: the ``secrets_file`` launch option (S-13 handoff H-1).

No docker command is executed and no secrets file exists: the path handed to the launcher is
never created, and every file-system entry point that could open, stat or read it raises if it
is called with that path. The tests show, on the exact argv and environment:

* ``secrets_file`` is accepted for the seven steps named by ``SECRETS_FILE_STEPS`` only; every
  other step is refused, PT-0 (S-15) above all, and a PT-0 launch is unchanged (no
  ``MARTES_SECRETS_FILE`` in its environment);
* for those steps, exactly one more variable enters the child environment,
  ``MARTES_SECRETS_FILE=<path>``; the empty ``--env-file`` and ``COMPOSE_DISABLE_ENV_FILE=1`` are
  unchanged, and the caller's own ``MARTES_SECRETS_FILE`` and ``COMPOSE_*`` are not inherited;
* ``MARTES_MP_KEY`` is neither in the child environment nor passed with ``-e`` (a ``-e`` canary
  would override the secrets file's value); the other canaries still are;
* only the ``engine`` service may be ``run`` on such a launcher (the test-runner never gets it),
  and ``up`` is refused (``up_with_secrets_file``): the key never sits in a long-lived
  service container;
* ``ProvingSession.launcher`` authorises the session's own step and no other.
"""

from __future__ import annotations

import builtins
import io
import os
from collections.abc import Callable, Iterator, Mapping, Sequence
from pathlib import Path
from typing import Any

import pytest

from proving.runner import (
    CANARY_CREDENTIALS,
    COMPOSE_FILE,
    DEFAULT_SECRETS_FILE,
    SECRETS_FILE_CREDENTIALS,
    SECRETS_FILE_STEPS,
    SECRETS_FILE_VARIABLE,
    CanaryEnvironment,
    CommandResult,
    ComposeLauncher,
    ProvingSession,
    RunnerRefused,
)
from proving.runner.compose import AUDIT_KEY_FILE_VARIABLE

CALLER_ENV = {
    "PATH": "/usr/bin:/bin",
    "HOME": "/Users/someone",
    "DOCKER_CONTEXT": "desktop-linux",
    "MARTES_SECRETS_FILE": "/Users/someone/elsewhere/other-secrets",
    "COMPOSE_ENV_FILES": "/Users/someone/elsewhere/other-secrets",
    "COMPOSE_PROJECT_NAME": "other",
    "MARTES_MP_KEY": "mp-real-0123456789abcdefghijklmnopqrstuv",
}
SITE = {"MARTES_SITE_CONFIG": "/srv/martes/site.toml"}
ENGINE_COMMAND = ["python", "-m", "martes.cli", "doctor"]
REFUSED_STEPS = ["S-15", "S-12b", "S-13", "S-18", "S-19", "S-21", "S-25", "S-20a", "S-26-x", ""]


class Recorder:
    def __init__(self) -> None:
        self.calls: list[tuple[tuple[str, ...], dict[str, str]]] = []

    def __call__(
        self, argv: Sequence[str], env: Mapping[str, str], timeout: float
    ) -> CommandResult:
        if tuple(argv[1:3]) == ("image", "ls"):
            return CommandResult(tuple(argv), 0, b"sha256:" + b"e" * 64 + b"\n", b"", 0.0, 0.0)
        self.calls.append((tuple(argv), dict(env)))
        return CommandResult(tuple(argv), 0, b"", b"", 0.0, 0.0)


@pytest.fixture
def secrets_path(tmp_path: Path) -> Path:
    """An absolute path that is never created."""
    return tmp_path / "deploy-never-created" / "secrets-file"


@pytest.fixture
def untouchable(secrets_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[list[str]]:
    """Every open/stat/access entry point raises if it is given the secrets path."""
    touched: list[str] = []
    target = os.fspath(secrets_path)

    def guard(name: str, real: Callable[..., Any]) -> Callable[..., Any]:
        def wrapper(path: Any, *args: Any, **kwargs: Any) -> Any:
            if isinstance(path, (str, bytes, os.PathLike)) and os.fsdecode(path) == target:
                touched.append(name)
                raise AssertionError(f"{name} called on the secrets file")
            return real(path, *args, **kwargs)

        return wrapper

    for module, name in [
        (builtins, "open"),
        (io, "open"),
        (os, "open"),
        (os, "stat"),
        (os, "lstat"),
        (os, "access"),
        (os.path, "exists"),
        (os.path, "isfile"),
        (os.path, "getsize"),
        (os.path, "realpath"),
    ]:
        monkeypatch.setattr(module, name, guard(name, getattr(module, name)))
    yield touched


def _launcher(
    canary: CanaryEnvironment, step_id: str | None, secrets_file: Path | None, recorder: Recorder
) -> ComposeLauncher:
    return ComposeLauncher(
        canary,
        runner=recorder,
        base_environ=CALLER_ENV,
        passthrough=SITE,
        step_id=step_id,
        secrets_file=secrets_file,
    )


def test_the_authorised_steps_are_exactly_the_secrets_file_steps() -> None:
    # S-53b adjudication: the secrets-file legs widen with the M1 steps that run with the real
    # Materials Project key (S-67 PT-3 and the live triage steps S-73/S-74/S-75). S-56 joins the
    # set here (C-3 Route A, driver amendment 2): the pinned-evidence fetch re-hosts into a keyed
    # engine one-off. Exact equality on purpose: a widened set must never pass as a superset.
    assert frozenset({"S-20", "S-26", "S-56", "S-67", "S-73", "S-74", "S-75"}) == SECRETS_FILE_STEPS
    assert SECRETS_FILE_CREDENTIALS == ("MARTES_MP_KEY",)
    assert DEFAULT_SECRETS_FILE == COMPOSE_FILE.parent / ".env"


@pytest.mark.parametrize("step_id", sorted(SECRETS_FILE_STEPS))
def test_secrets_launch_exact_argv_and_environment(
    step_id: str, canary: CanaryEnvironment, secrets_path: Path, untouchable: list[str]
) -> None:
    recorder = Recorder()
    launcher = _launcher(canary, step_id, secrets_path, recorder)
    assert launcher.secrets_file == secrets_path
    name = f"martes-{step_id[2:]}-run1-engine-1"
    with launcher:
        empty = launcher.interpolation_file
        inv = launcher.run("engine", ENGINE_COMMAND, name=name)
        launcher.execute(inv)
        expected_names = [n for n in CANARY_CREDENTIALS if n != "MARTES_MP_KEY"]
        env_flags = [x for n in expected_names for x in ("-e", n)]
        assert list(inv.argv) == [
            "docker",
            "compose",
            "--env-file",
            str(empty),
            "-f",
            str(COMPOSE_FILE),
            "--progress",
            "quiet",
            "run",
            "--name",
            name,
            *env_flags,
            "engine",
            *ENGINE_COMMAND,
        ]
    argv, env = recorder.calls[0]
    assert argv == inv.argv
    canaries = canary.as_environment()
    assert env == {
        "PATH": "/usr/bin:/bin",
        "HOME": "/Users/someone",
        "DOCKER_CONTEXT": "desktop-linux",
        **SITE,
        "COMPOSE_DISABLE_ENV_FILE": "1",
        **{n: v for n, v in canaries.items() if n != "MARTES_MP_KEY"},
        SECRETS_FILE_VARIABLE: str(secrets_path),
        AUDIT_KEY_FILE_VARIABLE: str(empty.parent / "audit.key"),
    }
    assert "MARTES_MP_KEY" not in env and "MARTES_MP_KEY" not in argv
    assert [k for k in env if k.startswith("COMPOSE_")] == ["COMPOSE_DISABLE_ENV_FILE"]
    assert SECRETS_FILE_VARIABLE not in argv and str(secrets_path) not in " ".join(argv)
    assert str(secrets_path) not in repr(inv)
    assert untouchable == []


@pytest.mark.parametrize("step_id", sorted(SECRETS_FILE_STEPS))
def test_every_secrets_launch_command_carries_only_the_path(
    step_id: str, canary: CanaryEnvironment, secrets_path: Path, untouchable: list[str]
) -> None:
    recorder = Recorder()
    launcher = _launcher(canary, step_id, secrets_path, recorder)
    with launcher:
        invocations = [
            launcher.run("engine", ENGINE_COMMAND, name="martes-x-run1-engine-1"),
            launcher.logs_command("martes-x-run1-engine-1"),
            launcher.remove_command("martes-x-run1-engine-1"),
        ]
        for inv in invocations:
            assert inv.env[SECRETS_FILE_VARIABLE] == str(secrets_path)
            assert inv.env["COMPOSE_DISABLE_ENV_FILE"] == "1"
            assert "MARTES_MP_KEY" not in inv.env
        assert invocations[0].argv[2:4] == ("--env-file", str(launcher.interpolation_file))
    assert untouchable == []


@pytest.mark.parametrize("step_id", sorted(SECRETS_FILE_STEPS))
def test_a_secrets_file_launcher_refuses_up(
    step_id: str, canary: CanaryEnvironment, secrets_path: Path
) -> None:
    """P1 (C-3 Route A): a keyed ``compose up`` would put the real key in a long-lived service
    container's environment. Every authorised step's launcher refuses it before any command is
    built or run; only one-off ``run`` commands go out."""
    recorder = Recorder()
    launcher = _launcher(canary, step_id, secrets_path, recorder)
    with launcher, pytest.raises(RunnerRefused) as caught:
        launcher.compose(["up", "-d", "qdrant"])
    assert caught.value.reason_code == "up_with_secrets_file"
    assert recorder.calls == []


def test_a_plain_launcher_still_runs_up(canary: CanaryEnvironment, secrets_path: Path) -> None:
    """The new refusal is bound to the secrets file, not to ``up``: a canary-only launcher that
    starts a long-running service is unchanged."""
    recorder = Recorder()
    launcher = _launcher(canary, "S-15", None, recorder)
    with launcher:
        inv = launcher.compose(["up", "-d", "qdrant"])
        launcher.execute(inv)
    argv, _env = recorder.calls[0]
    assert argv[-6:] == ("up", "--no-build", "--pull", "never", "-d", "qdrant")
    assert "--pull" in argv and argv[argv.index("--pull") + 1] == "never"
    assert inv.env["MARTES_MP_KEY"] == canary.value("MARTES_MP_KEY")


@pytest.mark.parametrize("step_id", REFUSED_STEPS + [None])
def test_secrets_file_refused_for_every_other_step(
    step_id: str | None, canary: CanaryEnvironment, secrets_path: Path, untouchable: list[str]
) -> None:
    with pytest.raises(RunnerRefused) as caught:
        _launcher(canary, step_id, secrets_path, Recorder())
    assert caught.value.reason_code == "secrets_file_not_authorised"
    assert str(secrets_path) not in str(caught.value)
    assert untouchable == []


def test_pt0_launch_is_unchanged_and_carries_no_secrets_path(canary: CanaryEnvironment) -> None:
    recorder = Recorder()
    launcher = _launcher(canary, "S-15", None, recorder)
    assert launcher.secrets_file is None
    with launcher:
        inv = launcher.run("engine", ["martes", "config", "show"], name="martes-15-run1-engine-1")
    assert SECRETS_FILE_VARIABLE not in inv.env
    assert inv.env["MARTES_MP_KEY"] == canary.value("MARTES_MP_KEY")
    assert ("-e", "MARTES_MP_KEY") in zip(inv.argv, inv.argv[1:], strict=False)


@pytest.mark.parametrize("step_id", sorted(SECRETS_FILE_STEPS))
def test_authorised_step_without_secrets_file_is_a_canary_launch(
    step_id: str, canary: CanaryEnvironment
) -> None:
    launcher = _launcher(canary, step_id, None, Recorder())
    with launcher:
        inv = launcher.run("engine", ENGINE_COMMAND, name="martes-x-run1-engine-1")
    assert SECRETS_FILE_VARIABLE not in inv.env
    assert inv.env["MARTES_MP_KEY"] == canary.value("MARTES_MP_KEY")


@pytest.mark.parametrize("bad", ["relative/secrets", "/abs/with\nnewline", "/abs/with\x00nul"])
def test_secrets_path_must_be_absolute_and_single_line(bad: str, canary: CanaryEnvironment) -> None:
    with pytest.raises(RunnerRefused) as caught:
        _launcher(canary, "S-20", Path(bad), Recorder())
    assert caught.value.reason_code == "secrets_file_path_invalid"


@pytest.mark.parametrize("service", ["test-runner", "otlp-receiver", "qdrant"])
def test_only_the_engine_is_run_with_a_secrets_file(
    service: str, canary: CanaryEnvironment, secrets_path: Path
) -> None:
    launcher = _launcher(canary, "S-26", secrets_path, Recorder())
    with launcher, pytest.raises(RunnerRefused) as caught:
        launcher.run(service, ["true"], name="martes-26-run1-other-1", profiles=("proving",))
    assert caught.value.reason_code == "secrets_file_service_refused"


def test_an_explicit_mp_canary_is_still_dropped(
    canary: CanaryEnvironment, secrets_path: Path
) -> None:
    launcher = _launcher(canary, "S-20", secrets_path, Recorder())
    with launcher:
        inv = launcher.run(
            "engine", ENGINE_COMMAND, name="martes-20-run1-engine-1", credentials=CANARY_CREDENTIALS
        )
    assert "MARTES_MP_KEY" not in inv.argv


def test_caller_secrets_variable_is_never_the_one_passed(
    canary: CanaryEnvironment, secrets_path: Path
) -> None:
    launcher = _launcher(canary, "S-20", secrets_path, Recorder())
    with launcher:
        env = launcher.child_environment()
    assert env[SECRETS_FILE_VARIABLE] == str(secrets_path)
    assert env[SECRETS_FILE_VARIABLE] != CALLER_ENV["MARTES_SECRETS_FILE"]
    assert "COMPOSE_ENV_FILES" not in env and "COMPOSE_PROJECT_NAME" not in env


@pytest.mark.parametrize("step_id", ["S-20", "S-26"])
def test_session_launcher_authorises_its_own_step(
    step_id: str, tmp_path: Path, secrets_path: Path, untouchable: list[str]
) -> None:
    session = ProvingSession.start(step_id, staging_root=tmp_path)
    launcher = session.launcher(
        runner=Recorder(), base_environ=CALLER_ENV, passthrough=SITE, secrets_file=secrets_path
    )
    with launcher:
        assert launcher.child_environment()[SECRETS_FILE_VARIABLE] == str(secrets_path)
    with pytest.raises(RunnerRefused) as caught:
        session.launcher(step_id="S-15")
    assert caught.value.reason_code == "launcher_step_mismatch"
    assert untouchable == []


@pytest.mark.parametrize("step_id", ["S-15", "S-18", "S-21"])
def test_session_launcher_refuses_secrets_for_other_steps(
    step_id: str, tmp_path: Path, secrets_path: Path
) -> None:
    session = ProvingSession.start(step_id, staging_root=tmp_path)
    with pytest.raises(RunnerRefused) as caught:
        session.launcher(base_environ=CALLER_ENV, secrets_file=secrets_path)
    assert caught.value.reason_code == "secrets_file_not_authorised"
    with pytest.raises(RunnerRefused):
        session.launcher(base_environ=CALLER_ENV, step_id="S-20", secrets_file=secrets_path)


def test_secrets_launch_keeps_the_canary_rule_for_every_other_credential(
    canary: CanaryEnvironment, secrets_path: Path
) -> None:
    base = {**CALLER_ENV}
    launcher = ComposeLauncher(
        canary,
        runner=Recorder(),
        base_environ=base,
        passthrough=SITE,
        step_id="S-20",
        secrets_file=secrets_path,
    )
    with launcher:
        env = launcher.child_environment()
    for name in CANARY_CREDENTIALS:
        if name in SECRETS_FILE_CREDENTIALS:
            assert name not in env
        else:
            assert env[name].startswith("CANARY-")
