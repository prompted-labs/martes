"""S28-05 re-check and R1-02 offline tests: no implicit image build, and service state listing.

Compose built a missing image of a service with ``build:`` on ``run`` or ``up``. compose.yaml now
has none (``pull_policy: never``), and the launcher adds two fences: ``up`` always carries
``--no-build --pull never``, and (without a pin guard) every ``run`` or ``up`` first
checks each built image it needs with ``docker image ls``, refusing ``image_absent`` before the
Compose command is executed.

``service_state`` is the receiver observation the PT-3 / doctor cases make before and after
the real-key legs. It runs ``docker ps`` with label filters and an id/state format: no
``inspect``, no ``config``, no environment.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from pathlib import Path

import pytest

from proving.runner import (
    BUILT_IMAGES,
    COMPOSE_FILE,
    CanaryEnvironment,
    CommandResult,
    ComposeLauncher,
    RunnerRefused,
    ServiceState,
)

BASE_ENV = {"PATH": "/usr/bin:/bin", "HOME": "/Users/someone"}
IMAGE_ID = b"sha256:" + b"d" * 64
CID = "c" * 64


class Docker:
    """Answers ``image ls`` from ``present`` and ``ps`` from ``ps``; records every argv."""

    def __init__(self, present: set[str] | None = None, ps: bytes = b"", ps_code: int = 0) -> None:
        self.present = set(BUILT_IMAGES.values()) if present is None else present
        self.ps = ps
        self.ps_code = ps_code
        self.calls: list[tuple[str, ...]] = []
        self.envs: list[dict[str, str]] = []

    def __call__(
        self,
        argv: Sequence[str],
        env: Mapping[str, str],
        timeout: float,
        *,
        input: bytes | None = None,  # noqa: A002
    ) -> CommandResult:
        self.calls.append(tuple(argv))
        self.envs.append(dict(env))
        if tuple(argv[1:3]) == ("image", "ls"):
            out = IMAGE_ID + b"\n" if argv[-1] in self.present else b""
            return CommandResult(tuple(argv), 0, out, b"", 0.0, 0.0)
        if argv[1] == "ps":
            return CommandResult(tuple(argv), self.ps_code, self.ps, b"", 0.0, 0.0)
        return CommandResult(tuple(argv), 0, b"", b"", 0.0, 0.0)


def _ls(reference: str) -> tuple[str, ...]:
    return ("docker", "image", "ls", "--no-trunc", "--format", "{{.ID}}", reference)


def _launcher(canary: CanaryEnvironment, docker: Docker) -> ComposeLauncher:
    return ComposeLauncher(canary, runner=docker, base_environ=BASE_ENV, run_id="testinfrarun1")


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


def test_built_images_match_the_compose_file() -> None:
    text = COMPOSE_FILE.read_text(encoding="utf-8")
    services: dict[str, dict[str, str | bool]] = {}
    current: str | None = None
    in_services = False
    for line in text.splitlines():
        if re.fullmatch(r"services:\s*", line):
            in_services = True
            continue
        if in_services and re.fullmatch(r"[a-z]\S*:\s*", line):
            break
        match = re.fullmatch(r"  ([a-z][a-z0-9-]*):\s*", line)
        if in_services and match:
            current = match.group(1)
            services[current] = {"build": False}
        elif current and (image := re.fullmatch(r"    image:\s*(\S+)\s*", line)):
            services[current]["image"] = image.group(1)
        elif current and re.fullmatch(r"    (build:.*|pull_policy:\s*never\s*)", line):
            services[current]["build"] = True
    built = {name: str(v["image"]) for name, v in services.items() if v["build"]}
    assert built == BUILT_IMAGES


@pytest.mark.parametrize(("service", "image"), sorted(BUILT_IMAGES.items()))
def test_run_checks_the_built_image_first(
    canary: CanaryEnvironment, service: str, image: str
) -> None:
    docker = Docker()
    with _launcher(canary, docker) as launcher:
        inv = launcher.run(service, ["true"], name="martes-x-run1-a-1", credentials=())
        launcher.execute(inv)
        assert docker.calls == [_ls(image), inv.argv]
        assert "--build" not in inv.argv
        assert list(inv.argv) == [
            *_prefix(launcher),
            "run",
            "--name",
            "martes-x-run1-a-1",
            service,
            "true",
        ]


def test_run_refuses_an_absent_image_and_never_runs_compose(canary: CanaryEnvironment) -> None:
    docker = Docker(present=set())
    with _launcher(canary, docker) as launcher:
        inv = launcher.run("engine", ["true"], name="martes-x-run1-a-1", credentials=())
        with pytest.raises(RunnerRefused) as caught:
            launcher.execute(inv)
    assert caught.value.reason_code == "image_absent"
    assert caught.value.name == "martes-engine:m0"
    assert docker.calls == [_ls("martes-engine:m0")]


def test_stdin_run_refuses_an_absent_image_too(canary: CanaryEnvironment, tmp_path: Path) -> None:
    docker = Docker(present=set())
    launcher = ComposeLauncher(
        canary,
        runner=docker,
        base_environ=BASE_ENV,
        step_id="S-20",
        secrets_file=tmp_path / "never-created",
    )
    with launcher:
        inv = launcher.run("engine", ["true"], name="martes-x-run1-a-1", stdin=True)
        with pytest.raises(RunnerRefused) as caught:
            launcher.execute_with_input(inv, b"x")
    assert caught.value.reason_code == "image_absent"
    assert all(call[1] != "compose" for call in docker.calls)


def test_each_image_is_checked_once_per_launcher(canary: CanaryEnvironment) -> None:
    docker = Docker()
    with _launcher(canary, docker) as launcher:
        for n in (1, 2, 3):
            launcher.execute(
                launcher.run("engine", ["true"], name=f"martes-x-run1-a-{n}", credentials=())
            )
    assert [c for c in docker.calls if c[1] == "image"] == [_ls("martes-engine:m0")]


def test_run_of_a_pulled_service_needs_no_build_check(canary: CanaryEnvironment) -> None:
    """No shipped service is pulled now: every image is local, so a run checks its image."""
    docker = Docker()
    with _launcher(canary, docker) as launcher:
        inv = launcher.run("qdrant", ["true"], name="martes-x-run1-a-1", credentials=())
        launcher.execute(inv)
    assert [c for c in docker.calls if c[1] == "image"] == [_ls("martes-qdrant:m0")]
    assert docker.calls[-1] == inv.argv


@pytest.mark.parametrize(
    ("words", "expected", "images"),
    [
        (
            ["up", "-d", "--wait", "otlp-receiver"],
            ["up", "--no-build", "--pull", "never", "-d", "--wait", "otlp-receiver"],
            ["martes-otlp-receiver:m0"],
        ),
        (
            ["up", "--no-build", "-d", "qdrant"],
            ["up", "--pull", "never", "--no-build", "-d", "qdrant"],
            ["martes-qdrant:m0"],
        ),
        (
            ["up", "-d", "--pull", "never", "qdrant"],
            ["up", "--no-build", "-d", "--pull", "never", "qdrant"],
            ["martes-qdrant:m0"],
        ),
        (
            ["up", "-d", "--wait-timeout", "30", "qdrant"],
            ["up", "--no-build", "--pull", "never", "-d", "--wait-timeout", "30", "qdrant"],
            ["martes-qdrant:m0"],
        ),
        (
            ["up", "-d"],
            ["up", "--no-build", "--pull", "never", "-d"],
            sorted(BUILT_IMAGES.values()),
        ),
    ],
)
def test_up_carries_no_build_and_checks_its_images(
    canary: CanaryEnvironment, words: list[str], expected: list[str], images: list[str]
) -> None:
    docker = Docker()
    with _launcher(canary, docker) as launcher:
        inv = launcher.compose(words, profiles=("proving",))
        launcher.execute(inv)
        assert list(inv.argv) == [*_prefix(launcher), "--profile", "proving", *expected]
    assert sorted(c[-1] for c in docker.calls if c[1] == "image") == images
    assert docker.calls[-1] == inv.argv


def test_bare_up_without_the_proving_profile_checks_the_core_images(
    canary: CanaryEnvironment,
) -> None:
    docker = Docker()
    with _launcher(canary, docker) as launcher:
        launcher.execute(launcher.compose(["up", "-d"]))
    assert [c[-1] for c in docker.calls if c[1] == "image"] == [
        "martes-engine:m0",
        "martes-parser:m0",
        "martes-qdrant:m0",
    ]


def test_up_refuses_an_absent_image_and_build(canary: CanaryEnvironment) -> None:
    docker = Docker(present={"martes-engine:m0"})
    with _launcher(canary, docker) as launcher:
        with pytest.raises(RunnerRefused) as caught:
            launcher.execute(launcher.compose(["up", "-d", "otlp-receiver"], profiles=("proving",)))
        assert caught.value.reason_code == "image_absent"
        with pytest.raises(RunnerRefused) as built:
            launcher.compose(["up", "--build", "-d", "engine"])
        assert built.value.reason_code == "subcommand_refused"
        with pytest.raises(RunnerRefused) as pulled:
            launcher.compose(["up", "--pull", "always", "-d", "qdrant"])
        assert pulled.value.reason_code == "subcommand_refused"
    assert all(c[1] != "compose" for c in docker.calls)


# ---------------------------------------------------------------------- service state


def _ps(service: str) -> tuple[str, ...]:
    return (
        "docker",
        "ps",
        "--all",
        "--no-trunc",
        "--filter",
        "label=com.docker.compose.project=martes",
        "--filter",
        f"label=com.docker.compose.service={service}",
        "--format",
        "{{.ID}}\t{{.State}}",
    )


def test_service_state_exact_argv_and_parse(canary: CanaryEnvironment) -> None:
    docker = Docker(ps=f"{CID}\trunning\n{'b' * 64}\texited\n".encode())
    with _launcher(canary, docker) as launcher:
        state = launcher.service_state("otlp-receiver")
    assert docker.calls == [_ps("otlp-receiver")]
    assert state == ServiceState("otlp-receiver", ((CID, "running"), ("b" * 64, "exited")))
    assert state.running
    for word in docker.calls[0]:
        assert word not in {"inspect", "config", "--format={{json .}}"}
    assert "MARTES_SECRETS_FILE" not in docker.envs[0]
    assert docker.envs[0]["COMPOSE_DISABLE_ENV_FILE"] == "1"


@pytest.mark.parametrize(
    ("ps", "running"),
    [
        (b"", False),
        (f"{CID}\texited\n".encode(), False),
        (f"{CID}\tcreated\n".encode(), False),
        (f"{CID}\tpaused\n".encode(), True),
        (f"{CID}\trestarting\n".encode(), True),
    ],
)
def test_running_means_a_live_container(
    canary: CanaryEnvironment, ps: bytes, running: bool
) -> None:
    with _launcher(canary, Docker(ps=ps)) as launcher:
        assert launcher.service_state("otlp-receiver").running is running


@pytest.mark.parametrize(
    "ps",
    [
        f"{CID}\tUp 3 minutes\n".encode(),
        f"{CID}\n".encode(),
        b"short\trunning\n",
        f'{CID}\trunning\t{{"Env": ["X=1"]}}\n'.encode(),
    ],
)
def test_any_other_line_shape_is_refused(canary: CanaryEnvironment, ps: bytes) -> None:
    with _launcher(canary, Docker(ps=ps)) as launcher, pytest.raises(RunnerRefused) as caught:
        launcher.service_state("otlp-receiver")
    assert caught.value.reason_code == "service_state_unreadable"


def test_failed_listing_and_unknown_service_are_refused(canary: CanaryEnvironment) -> None:
    with _launcher(canary, Docker(ps_code=1)) as launcher:
        with pytest.raises(RunnerRefused) as failed:
            launcher.service_state("otlp-receiver")
        assert failed.value.reason_code == "service_state_unreadable"
        with pytest.raises(RunnerRefused) as unknown:
            launcher.service_state("otlp-receiver,label=x")
        assert unknown.value.reason_code == "service_unknown"
