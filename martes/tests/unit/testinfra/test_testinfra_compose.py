"""S-12b offline tests: the canary-only Compose launch never reads ``martes/deploy/.env``.

No docker command is executed: a recording runner stands in for ``subprocess_runner``. The
tests show, on the exact argv and environment the verifier's live run will use:

* ``--env-file <empty regular file>`` comes before the subcommand (an explicit env file
  replaces Compose's project-directory ``.env``), and ``COMPOSE_DISABLE_ENV_FILE=1`` is set;
* ``MARTES_SECRETS_FILE``, ``COMPOSE_ENV_FILES``, ``COMPOSE_FILE`` and every real credential in
  the caller's environment are not inherited, so the engine's ``env_file`` resolves to
  ``/dev/null``;
* credentials travel as ``-e NAME`` with canary values; no value is on the command line;
* ``config`` and ``inspect`` are refused.
"""

from __future__ import annotations

import os
import stat
from collections.abc import Mapping, Sequence
from pathlib import Path

import pytest

from proving.runner import (
    CANARY_CREDENTIALS,
    COMPOSE_FILE,
    CanaryEnvironment,
    CommandResult,
    ComposeLauncher,
    RunnerRefused,
)
from proving.runner.compose import AUDIT_KEY_FILE_VARIABLE
from proving.runner.session import ProvingSession

REAL_LOOKING = "mp-real-0123456789abcdefghijklmnopqrstuv"
CALLER_ENV = {
    "PATH": "/usr/bin:/bin",
    "HOME": "/Users/someone",
    "DOCKER_CONTEXT": "desktop-linux",
    "MARTES_SECRETS_FILE": "/Users/someone/martes/deploy/.env",
    "COMPOSE_ENV_FILES": "/Users/someone/martes/deploy/.env",
    "COMPOSE_FILE": "/elsewhere/compose.yaml",
    "COMPOSE_PROJECT_NAME": "other",
    "MARTES_MP_KEY": REAL_LOOKING,
    "OPENAI_API_KEY": "sk-0123456789abcdefghijklmnop",
}


class Recorder:
    def __init__(self, stdout: bytes = b"") -> None:
        self.calls: list[tuple[tuple[str, ...], dict[str, str]]] = []
        self.stdout = stdout

    def __call__(
        self, argv: Sequence[str], env: Mapping[str, str], timeout: float
    ) -> CommandResult:
        self.calls.append((tuple(argv), dict(env)))
        return CommandResult(tuple(argv), 0, self.stdout, b"", 0.0, 0.0)


@pytest.fixture
def launcher(canary: CanaryEnvironment) -> ComposeLauncher:
    return ComposeLauncher(
        canary,
        runner=Recorder(),
        base_environ=CALLER_ENV,
        passthrough={"MARTES_SITE_CONFIG": "/srv/martes/site.toml"},
    )


def test_pt0_launch_neutralises_both_env_read_paths(
    launcher: ComposeLauncher, canary: CanaryEnvironment
) -> None:
    with launcher:
        inv = launcher.run("engine", ["martes", "config", "show"], name="martes-pt0-engine-1")
        empty = launcher.interpolation_file
        argv = list(inv.argv)
        assert argv[:8] == [
            "docker",
            "compose",
            "--env-file",
            str(empty),
            "-f",
            str(COMPOSE_FILE),
            "--progress",
            "quiet",
        ]
        assert argv.index("--env-file") < argv.index("run")
        st = os.lstat(empty)
        assert stat.S_ISREG(st.st_mode) and st.st_size == 0
        assert stat.S_IMODE(st.st_mode) == 0o600
        assert empty.parent != COMPOSE_FILE.parent
        assert not any(".env" in part for part in argv)
        env = inv.env
        assert env["COMPOSE_DISABLE_ENV_FILE"] == "1"
        for name in (
            "MARTES_SECRETS_FILE",
            "COMPOSE_ENV_FILES",
            "COMPOSE_FILE",
            "COMPOSE_PROJECT_NAME",
            "OPENAI_API_KEY",
        ):
            assert name not in env
        assert env["MARTES_MP_KEY"] == canary.value("MARTES_MP_KEY") != REAL_LOOKING
        assert env["PATH"] == CALLER_ENV["PATH"] and env["DOCKER_CONTEXT"] == "desktop-linux"
        assert env["MARTES_SITE_CONFIG"] == "/srv/martes/site.toml"
    assert not empty.exists() and not empty.parent.exists()


def test_credentials_travel_by_name_only(
    launcher: ComposeLauncher, canary: CanaryEnvironment
) -> None:
    with launcher:
        inv = launcher.run("engine", ["martes", "doctor"], name="martes-pt0-engine-2")
    argv = list(inv.argv)
    passed = [argv[i + 1] for i, part in enumerate(argv) if part == "-e"]
    assert passed == list(CANARY_CREDENTIALS)
    for _name, value in canary.items():
        assert all(value not in part for part in argv)
        assert value not in repr(inv)
    assert "--rm" not in argv and argv[argv.index("--name") + 1] == "martes-pt0-engine-2"


@pytest.mark.parametrize("verb", ["config", "inspect", "exec", "cp", "push"])
def test_rendering_and_unknown_subcommands_refused(launcher: ComposeLauncher, verb: str) -> None:
    with launcher, pytest.raises(RunnerRefused) as caught:
        launcher.compose([verb])
    assert caught.value.reason_code == "subcommand_refused"


def test_launch_refused_when_interpolation_file_is_not_empty(launcher: ComposeLauncher) -> None:
    with launcher:
        launcher.interpolation_file.write_bytes(b"MARTES_SECRETS_FILE=/x\n")
        with pytest.raises(RunnerRefused) as caught:
            launcher.compose(["up", "-d", "qdrant"])
    assert caught.value.reason_code == "interpolation_file_not_empty"


def test_launch_refused_outside_context(launcher: ComposeLauncher) -> None:
    with pytest.raises(RunnerRefused):
        launcher.compose(["down"])


def test_unknown_passthrough_and_bad_names_refused(canary: CanaryEnvironment) -> None:
    with pytest.raises(RunnerRefused):
        ComposeLauncher(canary, passthrough={"MARTES_SECRETS_FILE": "/x"})
    with ComposeLauncher(canary, runner=Recorder(), base_environ={}) as launcher:
        with pytest.raises(RunnerRefused):
            launcher.run("engine", [], name="Not A Name")
        with pytest.raises(RunnerRefused):
            launcher.run("engine", [], name="martes-x", extra_env_names=["MARTES_PROVING_STEP"])


def test_test_runner_gets_proving_step_only_when_passed(canary: CanaryEnvironment) -> None:
    with ComposeLauncher(
        canary, runner=Recorder(), base_environ={}, passthrough={"MARTES_PROVING_STEP": "S-18"}
    ) as launcher:
        inv = launcher.run(
            "test-runner",
            ["python", "-m", "pytest"],
            name="martes-s18-runner",
            profiles=["proving"],
            extra_env_names=["MARTES_PROVING_STEP"],
        )
        engine = launcher.run("engine", ["martes", "doctor"], name="martes-s18-engine")
    assert "--profile" in inv.argv and inv.argv[inv.argv.index("--profile") + 1] == "proving"
    assert "MARTES_PROVING_STEP" in inv.argv
    assert "MARTES_PROVING_STEP" not in engine.argv  # the engine's environment block omits it


def test_logs_remove_and_image_id(canary: CanaryEnvironment) -> None:
    digest = "sha256:" + "d" * 64
    recorder = Recorder(stdout=(digest + "\n").encode())
    with ComposeLauncher(canary, runner=recorder, base_environ=CALLER_ENV) as launcher:
        assert launcher.image_id("martes-engine:m0") == digest
        logs = launcher.logs_command("martes-pt0-engine-1")
        remove = launcher.remove_command("martes-pt0-engine-1")
        launcher.execute(logs)
    assert recorder.calls[0][0] == (
        "docker",
        "image",
        "ls",
        "--no-trunc",
        "--format",
        "{{.ID}}",
        "martes-engine:m0",
    )
    assert logs.argv == ("docker", "logs", "--timestamps", "martes-pt0-engine-1")
    assert remove.argv == ("docker", "rm", "martes-pt0-engine-1")
    assert "MARTES_SECRETS_FILE" not in recorder.calls[1][1]


def test_image_id_refuses_ambiguous_output(canary: CanaryEnvironment) -> None:
    two = ("sha256:" + "d" * 64 + "\nsha256:" + "e" * 64 + "\n").encode()
    with ComposeLauncher(canary, runner=Recorder(stdout=two), base_environ={}) as launcher:
        with pytest.raises(RunnerRefused):
            launcher.image_id("martes-engine:m0")


def test_compose_file_is_the_deploy_definition() -> None:
    assert COMPOSE_FILE.name == "compose.yaml" and COMPOSE_FILE.parent.name == "deploy"
    text = COMPOSE_FILE.read_text(encoding="utf-8")
    assert "${MARTES_SECRETS_FILE:-/dev/null}" in text  # the env_file the launch leaves unset


# --- the per-launch audit key file (S-41m, NQ-7: martes generates the key; the runner holds none)


def test_each_launch_has_an_empty_owner_only_audit_key_file_the_environment_names(
    launcher: ComposeLauncher,
) -> None:
    with launcher:
        named = launcher.child_environment()[AUDIT_KEY_FILE_VARIABLE]
        key_file = Path(named)
        info = os.lstat(key_file)
        assert stat.S_ISREG(info.st_mode) and info.st_size == 0  # martes fills it at first use
        assert stat.S_IMODE(info.st_mode) == 0o600
        assert key_file.parent == launcher.interpolation_file.parent  # the launch's private dir
        assert stat.S_IMODE(os.lstat(key_file.parent).st_mode) == 0o700
        inv = launcher.run("engine", ["martes", "doctor"], name="martes-pt0-engine-1")
        assert inv.env[AUDIT_KEY_FILE_VARIABLE] == named
        assert named not in " ".join(inv.argv)  # a path in the environment only, no key anywhere
    assert not key_file.exists() and not key_file.parent.exists()


def test_the_audit_key_file_is_never_the_retired_variable_and_never_a_credential(
    launcher: ComposeLauncher, canary: CanaryEnvironment
) -> None:
    assert AUDIT_KEY_FILE_VARIABLE == "MARTES_AUDIT_KEY_FILE"
    assert AUDIT_KEY_FILE_VARIABLE not in CANARY_CREDENTIALS
    with launcher:
        env = launcher.child_environment()
    assert env["MARTES_AUDIT_KEY"] == canary.value("MARTES_AUDIT_KEY")  # a stray canary, ignored
    assert env[AUDIT_KEY_FILE_VARIABLE] != env["MARTES_AUDIT_KEY"]


def test_two_launches_never_share_an_audit_key_file(canary: CanaryEnvironment) -> None:
    def make() -> ComposeLauncher:
        return ComposeLauncher(canary, runner=Recorder(), base_environ=CALLER_ENV, passthrough={})

    with make() as first, make() as second:
        assert (
            first.child_environment()[AUDIT_KEY_FILE_VARIABLE]
            != second.child_environment()[AUDIT_KEY_FILE_VARIABLE]
        )


def test_a_launcher_that_was_never_entered_names_no_audit_key_file(
    launcher: ComposeLauncher,
) -> None:
    assert AUDIT_KEY_FILE_VARIABLE not in launcher.child_environment()


def test_a_session_gives_every_launcher_its_one_empty_owner_only_key_file(
    tmp_path: Path,
) -> None:
    session = ProvingSession.start("S-18", staging_root=tmp_path)
    first = session.launcher(runner=Recorder(), base_environ=CALLER_ENV, passthrough={})
    second = session.launcher(runner=Recorder(), base_environ=CALLER_ENV, passthrough={})
    key_file = session.audit_key_file
    assert session.audit_key_file == key_file  # made once
    info = os.lstat(key_file)
    assert stat.S_ISREG(info.st_mode) and info.st_size == 0 and stat.S_IMODE(info.st_mode) == 0o600
    assert stat.S_IMODE(os.lstat(key_file.parent).st_mode) == 0o700
    with first:
        pass  # a launcher leaving never removes the session's file
    assert key_file.exists()
    with second:
        assert second.child_environment()[AUDIT_KEY_FILE_VARIABLE] == str(key_file)
    session.close()
    assert not key_file.exists() and not key_file.parent.exists()
    session.close()  # idempotent


def test_a_launcher_refuses_a_relative_or_multiline_audit_key_file_path(
    canary: CanaryEnvironment,
) -> None:
    for bad in (Path("audit.key"), Path("/srv/a\nb")):
        with pytest.raises(RunnerRefused) as caught:
            ComposeLauncher(canary, runner=Recorder(), base_environ=CALLER_ENV, audit_key_file=bad)
        assert caught.value.reason_code == "audit_key_file_path_invalid"
