"""D4 offline tests: the image pins hold before and after every compose ``run`` and ``up``.

The failure these reproduce is D4. In the first live PT-0 attempt each ``compose run
test-runner`` rebuilt and re-tagged ``martes-engine:m0``, and the old present-image check
noticed nothing. ``FakeDocker`` keeps a tag table, and an ``effect`` re-tags the engine while
a run executes, as Compose did. The tests check:

* **a mismatch before:** the command is refused (``image_pin_mismatch``) and Compose is never
  invoked;
* **a change during:** ``ImagePinBreach`` is raised carrying the result. The run record is
  stopped, so no result is credited, including those added earlier. Every later ``run``/``up``
  on any launcher of the session is refused (``session_stopped``). Clean-up still runs.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from testinfra_helpers import FakeDocker, image_id

from proving.runner import CanaryEnvironment, ComposeLauncher, ProvingSession, RunnerRefused
from proving.runner.pins import (
    PINS_ENV,
    ImagePinBreach,
    PinGuard,
    load_pins,
    write_pins,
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
NAME = "martes-15-run1-leg-1"


def _guarded(canary: CanaryEnvironment, docker: FakeDocker) -> ComposeLauncher:
    return ComposeLauncher(
        canary, runner=docker, base_environ=BASE, pin_guard=PinGuard(PINS), run_id="testinfrarun1"
    )


def _ls(reference: str) -> tuple[str, ...]:
    return ("docker", "image", "ls", "--no-trunc", "--format", "{{.ID}}", reference)


ALL_LS = [
    _ls(r)
    for r in (
        "martes-engine:m0",
        "martes-otlp-receiver:m0",
        "martes-qdrant:m0",
        "martes-test-runner:m0",
    )
]


def test_run_checks_every_pin_before_and_after(canary: CanaryEnvironment) -> None:
    docker = FakeDocker(TAGS)
    with _guarded(canary, docker) as launcher:
        inv = launcher.run("test-runner", ["true"], name=NAME, credentials=())
        launcher.execute(inv)
    assert docker.calls == [*ALL_LS, inv.argv, *ALL_LS]
    assert "--build" not in inv.argv


def test_up_checks_every_pin_and_cannot_build_or_pull(canary: CanaryEnvironment) -> None:
    docker = FakeDocker(TAGS)
    with _guarded(canary, docker) as launcher:
        inv = launcher.compose(["up", "-d", "--wait", "otlp-receiver"], profiles=("proving",))
        launcher.execute(inv)
    assert inv.argv[-7:] == ("up", "--no-build", "--pull", "never", "-d", "--wait", "otlp-receiver")
    assert docker.calls == [*ALL_LS, inv.argv, *ALL_LS]


@pytest.mark.parametrize(
    ("tags", "kind"),
    [
        ({**TAGS, "martes-engine:m0": image_id("9")}, "engine"),
        ({k: v for k, v in TAGS.items() if k != "martes-test-runner:m0"}, "test_runner"),
        ({**TAGS, "martes-otlp-receiver:m0": image_id("8")}, "otlp_receiver"),
    ],
)
def test_mismatch_before_refuses_to_start(
    canary: CanaryEnvironment, tags: dict[str, str], kind: str
) -> None:
    docker = FakeDocker(tags)
    with _guarded(canary, docker) as launcher:
        inv = launcher.run("engine", ["true"], name=NAME, credentials=())
        with pytest.raises(RunnerRefused) as caught:
            launcher.execute(inv)
        assert caught.value.reason_code == "image_pin_mismatch"
        assert caught.value.name == kind
        assert launcher.pin_guard is not None and not launcher.pin_guard.stopped
    assert docker.non_image_calls() == []


def test_change_during_a_run_stops_the_session_and_uncredits_the_record(
    canary: CanaryEnvironment, tmp_path: Path
) -> None:
    pins_path = write_pins(tmp_path / "pins.json", PINS)
    docker = FakeDocker(TAGS)
    docker.effects.append(
        (
            lambda c: "run" in c and "test-runner" in c,
            lambda: docker.tags.__setitem__("martes-engine:m0", image_id("7")),
        )
    )
    session = ProvingSession(step_id="S-15", run_id="testinfrarun1", canary=canary)
    session.record.record_image(
        "engine", reference="martes-engine:m0", observed=ENGINE, pinned=ENGINE
    )
    assert session.record.add_result("earlier", image="engine", data={"ok": True})
    env = {**BASE, PINS_ENV: str(pins_path)}
    with session.launcher(runner=docker, base_environ=env) as launcher:
        inv = launcher.run("test-runner", ["true"], name=NAME, credentials=())
        with pytest.raises(ImagePinBreach) as caught:
            launcher.execute(inv)
        assert caught.value.reason_code == "image_changed_during_run"
        assert caught.value.kinds == ("engine",)
        assert caught.value.result.argv == inv.argv  # type: ignore[attr-defined]
        # the session is stopped: any later run or up is refused, before any docker call
        before = len(docker.calls)
        with pytest.raises(RunnerRefused) as stopped:
            launcher.execute(launcher.run("engine", ["true"], name=NAME, credentials=()))
        assert stopped.value.reason_code == "session_stopped"
        assert len(docker.calls) == before
        # clean-up still runs
        launcher.execute(launcher.remove_command(NAME))
        assert docker.calls[-1] == ("docker", "rm", NAME)
    with session.launcher(runner=docker, base_environ=env) as second:
        with pytest.raises(RunnerRefused) as again:
            second.execute(second.compose(["up", "-d", "qdrant"]))
        assert again.value.reason_code == "session_stopped"
    data = session.record.as_dict()
    assert data["stopped"]["reason"] == "image_changed_during_run"
    assert data["stopped"]["image_kinds"] == ["engine"]
    assert [r["credited"] for r in data["results"]] == [False]
    assert data["results"][0]["reason"] == "image_changed_during_run"
    assert session.record.add_result("later", image="engine", data={}) is False


def test_stdin_run_is_guarded_too(canary: CanaryEnvironment, tmp_path: Path) -> None:
    docker = FakeDocker(TAGS)
    docker.effects.append(
        (lambda c: "-T" in c, lambda: docker.tags.__setitem__("martes-engine:m0", image_id("6")))
    )
    launcher = ComposeLauncher(
        canary,
        runner=docker,
        base_environ=BASE,
        step_id="S-20",
        secrets_file=tmp_path / "never-created",
        pin_guard=PinGuard(PINS),
    )
    with launcher:
        inv = launcher.run("engine", ["true"], name=NAME, stdin=True)
        with pytest.raises(ImagePinBreach):
            launcher.execute_with_input(inv, b"frames")
    assert docker.inputs[docker.calls.index(inv.argv)] == b"frames"


def test_a_run_needing_an_unpinned_image_is_refused(canary: CanaryEnvironment) -> None:
    pins = {k: v for k, v in PINS.items() if k != "otlp_receiver"}
    docker = FakeDocker(TAGS)
    launcher = ComposeLauncher(
        canary, runner=docker, base_environ=BASE, pin_guard=PinGuard(pins), run_id="testinfrarun1"
    )
    with launcher, pytest.raises(RunnerRefused) as caught:
        launcher.execute(launcher.compose(["up", "-d", "otlp-receiver"], profiles=("proving",)))
    assert caught.value.reason_code == "image_pin_missing"
    assert docker.calls == []


def test_logs_rm_and_image_listing_are_not_guarded(canary: CanaryEnvironment) -> None:
    docker = FakeDocker({})
    with _guarded(canary, docker) as launcher:
        launcher.execute(launcher.logs_command(NAME))
        launcher.execute(launcher.remove_command(NAME))
    assert docker.calls == [("docker", "logs", "--timestamps", NAME), ("docker", "rm", NAME)]


def test_session_shares_one_guard_and_refuses_a_second_pins_file(
    canary: CanaryEnvironment, tmp_path: Path
) -> None:
    first = write_pins(tmp_path / "a.json", PINS)
    second = write_pins(tmp_path / "b.json", PINS)
    session = ProvingSession(step_id="S-15", run_id="testinfrarun1", canary=canary)
    a = session.launcher(base_environ={**BASE, PINS_ENV: str(first)})
    b = session.launcher(base_environ={**BASE, PINS_ENV: str(first)})
    assert a.pin_guard is b.pin_guard is session.pin_guard is not None
    with pytest.raises(RunnerRefused) as caught:
        session.launcher(base_environ={**BASE, PINS_ENV: str(second)})
    assert caught.value.reason_code == "pin_guard_conflict"
    assert session.launcher(base_environ=BASE).pin_guard is session.pin_guard


@pytest.mark.parametrize(
    "document",
    [
        [],
        {"engine": ENGINE},
        {"engine": ENGINE, "test_runner": "sha256:short"},
        {"engine": ENGINE, "test_runner": RUNNER, "qdrant": RECEIVER, "bogus": RECEIVER},
    ],
)
def test_pins_file_shape(document: object, tmp_path: Path) -> None:
    path = tmp_path / "pins.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    with pytest.raises(RunnerRefused):
        load_pins(path)


def test_the_qdrant_pin_is_required_not_merely_known(tmp_path: Path) -> None:
    """A derived image that can start unpinned is the defect the pin exists to prevent."""
    path = tmp_path / "pins.json"
    path.write_text(
        json.dumps({"engine": ENGINE, "test_runner": RUNNER, "otlp_receiver": RECEIVER}),
        encoding="utf-8",
    )
    with pytest.raises(RunnerRefused) as caught:
        load_pins(path)
    assert caught.value.reason_code == "image_pins_incomplete"


def test_pins_round_trip_and_never_overwrite(tmp_path: Path) -> None:
    path = write_pins(tmp_path / "pins.json", PINS)
    assert load_pins(path) == PINS
    with pytest.raises(FileExistsError):
        write_pins(path, PINS)


def test_the_s14p_pins_format_is_read(tmp_path: Path) -> None:
    path = tmp_path / "image_pins.json"
    path.write_text(json.dumps(PINS, indent=2), encoding="utf-8")
    assert PinGuard.from_environment({PINS_ENV: str(path)}) is not None
    assert PinGuard.from_environment({}) is None
