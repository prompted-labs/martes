"""fixL6b offline tests: a failed timeout clean-up stops the session.

A timed-out one-off container that may still exist could keep calling the daemon, which would
break the no-concurrent-load rule for every case after it. Every path that leaves
``cleanup_ok`` false (a failed, timed-out or refused step; a skipped, ambiguous or unreadable
listing) must therefore:

* raise ``ContainerCleanupFailed`` (``container_cleanup_failed``, a ``CommandTimeout``);
* halt the session's ``SessionHalt``, stop the run record with that code, and record it in the
  evidence line and the run record's ``timeouts``;
* refuse every later ``run`` and ``up`` on any launcher of the session (``session_stopped``),
  while clean-up commands still run;
* make the harness send nothing more and fail every later outcome with that code.

No docker command runs: the fake runner of ``test_testinfra_timeout_budget`` stands in.
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any, cast

import pytest
from test_testinfra_timeout_budget import BASE, NAME, OTHER, OWN, RUN, TimingOut
from testinfra_helpers import image_id

from proving.cases.catalog import case
from proving.cases.harness import STOPPED_REASON, LiveHarness
from proving.cases.outcome import CaseOutcome
from proving.runner import (
    CanaryEnvironment,
    CommandTimeout,
    ComposeLauncher,
    ContainerCleanupFailed,
    ProvingSession,
    RunnerRefused,
    SessionHalt,
)
from proving.runner.compose import CLEANUP_FAILED, CommandResult
from proving.runner.evidence import EVIDENCE_ENV

ONE = f"{OWN}\t{NAME}\n".encode()


def _is_run(call: tuple[str, ...]) -> bool:
    return "run" in call and "--name" in call


class Scripted(TimingOut):
    """``TimingOut`` (the ``run`` times out) whose ``fail`` step misbehaves: ``exit`` exits 1,
    ``timeout`` times out, ``refuse`` raises ``RunnerRefused``."""

    def __init__(self, listing: bytes, fail: str | None = None, how: str = "exit") -> None:
        self.fail, self.how = fail, how
        super().__init__(lambda c: _is_run(c) or (how == "timeout" and c[1] == fail), listing)
        if how == "exit" and fail is not None:
            self.answers.insert(0, (lambda c: c[1] == fail, (1, b"", b"")))

    def __call__(
        self,
        argv: Sequence[str],
        env: Mapping[str, str],
        timeout: float,
        *,
        input: bytes | None = None,  # noqa: A002
    ) -> CommandResult:
        if self.how == "refuse" and argv[1] == self.fail:
            self.calls.append(tuple(argv))
            raise RunnerRefused("scripted_refusal")
        return super().__call__(argv, env, timeout, input=input)


def _session_launcher(docker: TimingOut, tmp_path: Path, canary: CanaryEnvironment) -> Any:
    session = ProvingSession(step_id="S-19", run_id=RUN, canary=canary)
    env = {**BASE, EVIDENCE_ENV: str(tmp_path)}
    return session, session.launcher(runner=docker, base_environ=env)


# every path to cleanup_ok false: (id, listing, failing step, how, container name, expected tail)
FAILING = [
    ("listing_exit", ONE, "ps", "exit", NAME, ["ps"]),
    ("listing_timeout", ONE, "ps", "timeout", NAME, ["ps"]),
    ("listing_refused", ONE, "ps", "refuse", NAME, ["ps"]),
    ("stop_exit", ONE, "stop", "exit", NAME, ["ps", "stop", "rm"]),
    ("stop_timeout", ONE, "stop", "timeout", NAME, ["ps", "stop", "rm"]),
    ("stop_refused", ONE, "stop", "refuse", NAME, ["ps", "stop", "rm"]),
    ("rm_exit", ONE, "rm", "exit", NAME, ["ps", "stop", "rm"]),
    ("rm_timeout", ONE, "rm", "timeout", NAME, ["ps", "stop", "rm"]),
    ("rm_refused", ONE, "rm", "refuse", NAME, ["ps", "stop", "rm"]),
    ("ambiguous", f"{OWN}\t{NAME}\n{OTHER}\t{NAME}\n".encode(), None, "exit", NAME, ["ps"]),
    ("id_unreadable", f"{image_id('1')}\t{NAME}\n".encode(), None, "exit", NAME, ["ps"]),
    ("not_run_scoped", ONE, None, "exit", "martes-19-someone-else-x-1", []),
]


@pytest.mark.parametrize(
    ("listing", "fail", "how", "name", "steps"),
    [pytest.param(*row[1:], id=row[0]) for row in FAILING],
)
def test_every_failed_cleanup_stops_the_session(
    canary: CanaryEnvironment,
    tmp_path: Path,
    listing: bytes,
    fail: str | None,
    how: str,
    name: str,
    steps: list[str],
) -> None:
    docker = Scripted(listing, fail, how)
    session, launcher = _session_launcher(docker, tmp_path, canary)
    with launcher:
        inv = launcher.run("test-runner", ["true"], name=name, credentials=())
        with pytest.raises(ContainerCleanupFailed) as caught:
            launcher.execute(inv)
        error = caught.value
        assert isinstance(error, CommandTimeout)
        assert error.reason_code == CLEANUP_FAILED == "container_cleanup_failed"
        assert error.cleanup_ok is False
        assert [s["argv"][1] for s in error.cleanup if "argv" in s] == steps  # type: ignore[index]
        # the session is halted: no later run or up on this launcher starts
        assert session.halt.stopped and session.halt.reason == CLEANUP_FAILED
        assert session.halt.container == name
        sent = len(docker.calls)
        for later in (
            launcher.run("test-runner", ["true"], name=f"martes-19-{RUN}-next-9", credentials=()),
            launcher.compose(["up", "-d", "qdrant"]),
        ):
            with pytest.raises(RunnerRefused) as refused:
                launcher.execute(later)
            assert (refused.value.reason_code, refused.value.name) == (
                "session_stopped",
                CLEANUP_FAILED,
            )
        assert len(docker.calls) == sent  # nothing was sent, not even the pin or image checks
        launcher.execute(launcher.logs_command(name))  # a clean-up command still runs
        assert "logs" in docker.calls[-1]
    record = session.record.as_dict()
    assert record["stopped"]["reason"] == CLEANUP_FAILED
    assert record["cleanup_ok"] is False
    assert record["timeouts"][-1]["reason"] == CLEANUP_FAILED  # a timed-out step comes first
    lines = [
        json.loads(x) for x in (tmp_path / "commands" / f"{RUN}.jsonl").read_text().splitlines()
    ]
    (timed,) = [line for line in lines if line["refused"] == CLEANUP_FAILED]
    assert timed["container"] == name and timed["cleanup_ok"] is False
    assert [line["refused"] for line in lines].count("session_stopped") == 2


def test_another_launcher_of_the_session_is_refused_too(
    canary: CanaryEnvironment, tmp_path: Path
) -> None:
    docker = Scripted(ONE, "rm", "exit")
    session, launcher = _session_launcher(docker, tmp_path, canary)
    with launcher:
        inv = launcher.run("test-runner", ["true"], name=NAME, credentials=())
        with pytest.raises(ContainerCleanupFailed):
            launcher.execute(inv)
    other = session.launcher(runner=Scripted(b""), base_environ=BASE)
    assert other.halt is session.halt
    with other:
        with pytest.raises(RunnerRefused) as refused:
            other.execute(
                other.run("engine", ["true"], name=f"martes-19-{RUN}-e-1", credentials=())
            )
    assert refused.value.reason_code == "session_stopped"


def test_a_bare_launcher_without_a_run_id_halts_itself(canary: CanaryEnvironment) -> None:
    """R9-7 path: no run id, the clean-up is skipped, so the launcher halts (fail closed)."""
    docker = Scripted(ONE)
    with ComposeLauncher(canary, runner=docker, base_environ=BASE) as launcher:
        inv = launcher.run("test-runner", ["true"], name=NAME, credentials=())
        with pytest.raises(ContainerCleanupFailed) as caught:
            launcher.execute(inv)
        assert caught.value.cleanup == ({"skipped": "no_run_id"},)
        assert launcher.halt.stopped
        with pytest.raises(RunnerRefused) as refused:
            launcher.execute(launcher.run("test-runner", ["true"], name=NAME, credentials=()))
        assert refused.value.reason_code == "session_stopped"


def test_a_clean_timeout_does_not_stop_the_session(
    canary: CanaryEnvironment, tmp_path: Path
) -> None:
    for listing in (ONE, b""):  # removed, or already gone
        docker = Scripted(listing)
        session, launcher = _session_launcher(docker, tmp_path / str(len(listing)), canary)
        with launcher:
            inv = launcher.run("test-runner", ["true"], name=NAME, credentials=())
            with pytest.raises(CommandTimeout) as caught:
                launcher.execute(inv)
            assert type(caught.value) is CommandTimeout and caught.value.cleanup_ok is True
            assert not session.halt.stopped
            docker.expire = lambda c: False
            launcher.execute(launcher.run("test-runner", ["true"], name=NAME, credentials=()))
        assert session.record.as_dict()["stopped"] is None
        assert session.record.as_dict()["timeouts"][0]["reason"] == "command_timed_out"


def test_a_halt_keeps_its_first_reason_and_calls_back() -> None:
    halt = SessionHalt()
    seen: list[tuple[str, str | None]] = []
    halt.on_halt(lambda reason, container: seen.append((reason, container)))
    halt.require_running()
    assert not halt.stopped
    halt.halt(CLEANUP_FAILED, NAME)
    halt.halt("other_reason", None)
    assert (halt.reason, halt.container) == (CLEANUP_FAILED, NAME)
    assert seen == [(CLEANUP_FAILED, NAME), ("other_reason", None)]
    with pytest.raises(RunnerRefused) as refused:
        halt.require_running()
    assert (refused.value.reason_code, refused.value.name) == ("session_stopped", CLEANUP_FAILED)


def test_the_harness_refuses_further_cases_after_a_halt(canary: CanaryEnvironment) -> None:
    session = ProvingSession(step_id="S-19", run_id=RUN, canary=canary)
    docker = Scripted(b"")
    harness = LiveHarness(session, pins=cast(Any, None), runner=docker, environ=BASE)
    assert not harness.stopped
    session.halt.halt(CLEANUP_FAILED, NAME)
    assert harness.stopped
    launcher = session.launcher(runner=docker, base_environ=BASE)
    with launcher:
        run = harness.run_engine(launcher, ["true"], label="after")
        assert run.stopped == STOPPED_REASON and not any(_is_run(c) for c in docker.calls)
        assert harness.execute(launcher, ["up", "-d", "qdrant"]).returncode != 0
        assert not any("up" in c for c in docker.calls)
    spec = case("PT-2")
    holding = CaseOutcome.judged(spec.case_id, calls=("x",), failures=())
    out = harness.conclude(spec, holding, image=None)
    assert out.status == "fails" and CLEANUP_FAILED in out.failures
    assert out.measures["session_halt"] == CLEANUP_FAILED
    assert "pin_breach" not in out.measures
    assert session.record.as_dict()["stopped"]["reason"] == CLEANUP_FAILED
