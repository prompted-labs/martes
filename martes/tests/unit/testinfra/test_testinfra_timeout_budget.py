"""fixL5 and fixL6 offline tests (S-19 PT-2 defects; r9 R9-1 to R9-7): leg budgets sized from
the work, including the product's transient retries, and the timeout path. That path stops and
removes exactly the timed-out run's one container, fails closed otherwise, says whether the
clean-up worked, and still runs the after-run pin check.

No docker command runs: a fake runner records argv and timeouts, and raises
``subprocess.TimeoutExpired`` on the command under test.
"""

from __future__ import annotations

import inspect
import json
import subprocess
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

import pytest
from testinfra_helpers import FakeDocker, image_id

import martes.llm
import martes.llm.model
from martes.egress.rules import load_package_policy
from martes.llm import OUTPUT_RETRIES
from martes.llm.model import BACKOFF_SECONDS, TRANSIENT_RETRIES
from proving.cases import harness as harness_module
from proving.cases.livesupport import LEG_CALLS, UNLISTED_LEG_CALLS, bind_legs, leg_budget
from proving.cases.pt2_pt4 import M0_INGESTION_PROMPTS
from proving.runner import CanaryEnvironment, ComposeLauncher, ProvingSession, RunnerRefused
from proving.runner.budget import (
    EMBED_REQUESTS_PER_CALL,
    LEG_MARGIN_SECONDS,
    LegBudget,
    daemon_request_limit,
    transient_backoff_per_attempt,
    transient_requests_per_attempt,
    typed_attempts_per_call,
    typed_requests_per_call,
)
from proving.runner.compose import (
    CLEANUP_NO_RUN_ID,
    COMMAND_TIMEOUT,
    CommandResult,
    CommandTimeout,
)
from proving.runner.evidence import EVIDENCE_ENV
from proving.runner.pins import PinGuard
from proving.runner.record import RunRecord

BASE = {"PATH": "/usr/bin:/bin", "HOME": "/Users/someone"}
RUN = "p19abcdefghijkl"
NAME = f"martes-19-{RUN}-pt2transcriptiontool-8"
OWN, OTHER = "a" * 64, "b" * 64


# ---------------------------------------------------------------------- budget arithmetic


def test_the_product_limits_are_pinned_by_value() -> None:
    """R9-3: every factor by value, so a dropped factor or a changed constant fails here."""
    assert daemon_request_limit() == load_package_policy().daemon.limits.timeout_seconds == 600
    assert (OUTPUT_RETRIES, TRANSIENT_RETRIES, tuple(BACKOFF_SECONDS)) == (2, 2, (0.5, 1.0))
    assert typed_attempts_per_call() == 3
    assert transient_requests_per_attempt() == 3
    assert typed_requests_per_call() == 9
    assert transient_backoff_per_attempt() == 1.5
    assert (UNLISTED_LEG_CALLS, LEG_MARGIN_SECONDS) == (2, 120.0)


def test_the_factors_are_read_from_the_product(monkeypatch: pytest.MonkeyPatch) -> None:
    """R9-1: the transient retries and the backoff come from ``martes.llm.model`` at call
    time, by its own formula (the last backoff step repeats)."""
    monkeypatch.setattr(martes.llm.model, "TRANSIENT_RETRIES", 0)
    assert (typed_requests_per_call(), transient_backoff_per_attempt()) == (3, 0.0)
    monkeypatch.setattr(martes.llm.model, "TRANSIENT_RETRIES", 4)
    monkeypatch.setattr(martes.llm.model, "BACKOFF_SECONDS", (0.25, 2.0))
    assert transient_requests_per_attempt() == 5
    assert transient_backoff_per_attempt() == 0.25 + 2.0 + 2.0 + 2.0
    monkeypatch.setattr(martes.llm.model, "BACKOFF_SECONDS", ())
    assert transient_backoff_per_attempt() == 0.0
    monkeypatch.setattr(martes.llm, "OUTPUT_RETRIES", 1)
    assert (typed_attempts_per_call(), typed_requests_per_call()) == (2, 10)
    budget = LegBudget.daemon_calls(1, basis="x", margin_s=0.0)
    assert budget.seconds == 10 * 600 + 2 * 0.0


def test_the_pt2_series_budget_covers_the_worst_case() -> None:
    budget = LegBudget.daemon_calls(20, basis="legs_pt1.series=20")
    # 20 calls x (3 typed attempts x 3 transient requests x 600 s + 3 x (0.5 + 1.0) s) + 120 s
    assert budget.seconds == 20 * (9 * 600 + 4.5) + LEG_MARGIN_SECONDS == 108210.0
    assert budget.seconds > 20 * 3 * 600 + LEG_MARGIN_SECONDS  # more than fixL5's 18 120 s
    assert budget.seconds > 899  # the observed S-19 series that the fixed 600 s killed
    assert budget.as_data() == {
        "calls": 20,
        "requests_per_call": 9,
        "per_request_s": 600.0,
        "margin_s": 120.0,
        "backoff_per_call_s": 4.5,
        "seconds": 108210.0,
        "basis": "legs_pt1.series=20",
    }


def test_an_embedding_budget_counts_the_clients_three_requests() -> None:
    """R10-2: one ``DaemonClient.embed`` is tags, embed, tags; no retries, no backoff."""
    assert EMBED_REQUESTS_PER_CALL == 3
    budget = LegBudget.daemon_calls(4, basis="legs_pt5.throughput=4", typed=False)
    assert budget.seconds == 4 * 3 * 600 + 120 == 7320.0
    assert (budget.requests_per_call, budget.backoff_per_call_s) == (3, 0.0)
    raw = LegBudget.daemon_calls(10, basis="legs_pt5.crop_recall=10", typed=False, raw=True)
    assert raw.seconds == 10 * 600 + 120
    assert (raw.requests_per_call, raw.backoff_per_call_s) == (1, 0.0)
    with pytest.raises(RunnerRefused) as caught:
        LegBudget.daemon_calls(1, basis="x", raw=True)
    assert (caught.value.reason_code, caught.value.name) == ("leg_budget_invalid", "typed_and_raw")


def test_the_embed_request_count_matches_the_product_client() -> None:
    """R10-2 drift tripwire: the product holds no constant for it, so the pinned 3 is checked
    against the shared embedding request path, ``DaemonClient._embed_inputs``: one tags read
    before the POST, one POST, and the after-check (one tags read). A change there fails here
    until the pin is revisited. ``embed``, ``embed_text`` and ``embed_image`` each delegate to
    that path exactly once, so a new entry point cannot bill a fourth request past this check."""
    from martes.llm.client import DaemonClient

    shared = inspect.getsource(DaemonClient._embed_inputs)
    after = inspect.getsource(DaemonClient._after_check)
    read_tags = inspect.getsource(DaemonClient.read_tags)
    get = inspect.getsource(DaemonClient._get)
    assert shared.count("await self.read_tags()") == 1
    assert shared.count("self._http.post(") == 1 and shared.count("self._http.get(") == 0
    assert shared.count("await self._after_check(") == 1
    for entry in (DaemonClient.embed, DaemonClient.embed_text, DaemonClient.embed_image):
        source = inspect.getsource(entry)
        assert source.count("await self._embed_inputs(") == 1
        assert "self._http" not in source and "await self.read_tags()" not in source
    assert after.count("await self.read_tags()") == 1 and "self._http" not in after
    assert read_tags.count("await self._get(") == 1 and "self._http" not in read_tags
    assert get.count("await self._http.get(") == 1 and "for " not in get and "while " not in get
    assert EMBED_REQUESTS_PER_CALL == 1 + 1 + 1


@pytest.mark.parametrize(
    "fields",
    [
        {"calls": 0},
        {"calls": 1001},
        {"requests_per_call": 0},
        {"per_request_s": 0.0},
        {"margin_s": -1.0},
        {"requests_per_call": 51},
        {"backoff_per_call_s": -0.5},
        {"backoff_per_call_s": 601.0},
        {"basis": ""},
        {"basis": "Has Space"},
        {"calls": 1000, "requests_per_call": 10, "per_request_s": 3600.0},
    ],
)
def test_bad_budgets_are_refused(fields: dict[str, Any]) -> None:
    base: dict[str, Any] = {
        "calls": 1,
        "requests_per_call": 1,
        "per_request_s": 300.0,
        "margin_s": 120.0,
        "basis": "x",
    }
    with pytest.raises(RunnerRefused) as caught:
        LegBudget(**{**base, **fields})
    assert caught.value.reason_code == "leg_budget_invalid"


def test_every_listed_leg_budget_is_pinned_by_value() -> None:
    """R9-2, R9-3: each listed leg's calls, basis and seconds, by value (typed legs carry 9
    requests and 4.5 s of backoff per call; embedding legs 3 requests and none, R10-2).

    The ingestion window is the **pinned-set** path PT-1 (c).glm runs: five calls on each of
    M0's six prompts. Five calls on the live ``role: "ingestion"`` membership would be eight
    prompts (M3's two ``claimify`` ones), which the leg never bills when it is given the set."""
    typed = 9 * 600 + 4.5
    embed = 3 * 600
    cases = [
        ("legs_pt1.series", {"n": "20"}, 20, 20 * typed + 120),
        (
            "legs_pt1.window_series",
            {
                "role": "ingestion",
                "per_prompt": "5",
                "prompts": ",".join(M0_INGESTION_PROMPTS),
            },
            30,
            30 * typed + 120,
        ),
        # Role ``martes`` carries three prompts since M4's ``martes.prompt.answer`` joined it,
        # and the leg iterates the role's live membership: the run really is three calls
        # longer, so the budget follows rather than under-bounding it.
        ("legs_pt1.window_series", {"role": "martes", "per_prompt": "3"}, 9, 9 * typed + 120),
        ("legs_pt2_pt4.transcribe_pages", {"mode": "tool"}, 12, 12 * typed + 120),
        ("legs_pt5.embed_window", {"batches": "6"}, 6, 6 * embed + 120),
        ("legs_pt5.throughput", {"batches": "4"}, 4, 4 * embed + 120),
        ("legs_pt5.nan_and_dimension", {"fixtures": "20"}, 20, 20 * embed + 120),
        # raw POSTs: one request each (livesupport.RAW_LEGS passes raw=True)
        ("legs_pt5.crop_recall", {}, 10, 10 * 600 + 120),
    ]
    for leg, args, calls, seconds in cases:
        budget = leg_budget(leg, args)
        assert (budget.calls, budget.basis, budget.seconds) == (calls, f"{leg}={calls}", seconds)
    assert {leg for leg, *_ in cases} == set(LEG_CALLS)
    unlisted = leg_budget("legs_pt1.facts", {})
    assert (unlisted.calls, unlisted.basis) == (2, "unlisted_leg")
    assert unlisted.seconds == 2 * typed + 120 == 10929.0


def test_leg_budgets_come_from_the_leg_arguments() -> None:
    assert leg_budget("legs_pt1.series", {"n": "20"}).seconds == 108210.0
    assert leg_budget("legs_pt1.series", {"n": "20"}).basis == "legs_pt1.series=20"
    assert leg_budget("legs_pt5.throughput", {"batches": "4"}).seconds == 7320.0
    assert leg_budget("legs_pt5.embed_window", {"batches": "6"}).calls == 6
    assert leg_budget("legs_pt5.nan_and_dimension", {"fixtures": "20"}).calls == 20
    from martes.llm import package_prompt_registry

    registry = package_prompt_registry()
    ingestion = sum(1 for p in registry.ids() if registry.get(p).role == "ingestion")
    window = leg_budget("legs_pt1.window_series", {"role": "ingestion", "per_prompt": "5"})
    assert window.calls == 5 * ingestion
    pinned = leg_budget(
        "legs_pt1.window_series",
        {"role": "ingestion", "per_prompt": "5", "prompts": ",".join(M0_INGESTION_PROMPTS)},
    )
    assert pinned.calls == 5 * len(M0_INGESTION_PROMPTS) == 30  # the set, not the live role
    from martes.fixtures.loader import package_fixture_manifest

    truth = json.loads(package_fixture_manifest().load("vision.ground_truth.pt4").text())
    assert leg_budget("legs_pt2_pt4.transcribe_pages", {"mode": "tool"}).calls == len(
        truth["pages"]
    )
    crops = json.loads(package_fixture_manifest().load("vision.crops_truth").text())
    assert leg_budget("legs_pt5.crop_recall", {}).calls == 1 + len(crops["crops"])
    raw = leg_budget("legs_pt5.crop_recall", {})
    assert (raw.requests_per_call, raw.backoff_per_call_s) == (1, 0.0)
    assert raw.seconds == raw.calls * 600 + 120
    assert all(
        leg_budget(leg, {"batches": "1", "fixtures": "1"}).requests_per_call == 3
        for leg in ("legs_pt5.embed_window", "legs_pt5.throughput", "legs_pt5.nan_and_dimension")
    )
    unlisted = leg_budget("legs_pt1.facts", {})
    assert (unlisted.calls, unlisted.basis) == (UNLISTED_LEG_CALLS, "unlisted_leg")
    assert set(LEG_CALLS) >= {"legs_pt1.series", "legs_pt2_pt4.transcribe_pages"}


@pytest.mark.parametrize(
    ("leg", "args"),
    [
        ("legs_pt1.series", {}),
        ("legs_pt1.series", {"n": "zero"}),
        ("legs_pt1.series", {"n": "0"}),
        ("legs_pt5.throughput", {}),
        ("legs_pt1.window_series", {"role": "no-such-role", "per_prompt": "5"}),
    ],
)
def test_a_listed_leg_without_its_count_is_refused(leg: str, args: dict[str, str]) -> None:
    with pytest.raises(RunnerRefused) as caught:
        leg_budget(leg, args)
    assert caught.value.reason_code == "leg_budget_arg_missing"


def test_bind_legs_passes_the_budget_to_run_leg() -> None:
    seen: list[dict[str, Any]] = []

    class Harness:
        case_id = "PT-2"

        def run_leg(self, launcher: Any, leg: str, **kwargs: Any) -> Any:
            seen.append({"leg": leg, **kwargs})
            return type("R", (), {"report": {"ok": True}})()

    call = bind_legs(Harness(), object(), Path("/layer"))  # type: ignore[arg-type]
    assert call("legs_pt6.harness_children", "pt6", {}) == {"ok": True}
    budget = seen[0]["budget"]
    assert isinstance(budget, LegBudget) and budget.basis == "unlisted_leg"
    assert seen[0]["layer"] == Path("/layer") and seen[0]["label"] == "pt6"


def test_the_harness_threads_the_budget_to_the_launcher(tmp_path: Path) -> None:
    budget = LegBudget.daemon_calls(20, basis="legs_pt1.series=20")
    captured: dict[str, Any] = {}
    run_leg: Any = harness_module.LiveHarness.run_leg
    one_off: Any = harness_module.LiveHarness._one_off

    class Stub:
        step_id, run_id, staging, _counter = "S-19", RUN, tmp_path, 0
        diagnostics: list[Any] = []

        def container_path(self, path: Path) -> str:
            return "/staging/" + path.name

        def _one_off(self, launcher: Any, service: str, command: Any, **kwargs: Any) -> Any:
            captured.update(kwargs)
            raise RunnerRefused("stop_here")

    with pytest.raises(RunnerRefused):
        run_leg(Stub(), object(), "legs_pt1.series", label="pt2", args={"n": "20"}, budget=budget)
    assert captured["budget"] is budget

    class Launcher:
        def run(self, *args: Any, **kwargs: Any) -> Any:
            captured["run"] = kwargs
            raise RunnerRefused("stop_here")

    class OneOff:
        case_id = "PT-2"

        def _name(self, label: str) -> str:
            return NAME

    with pytest.raises(RunnerRefused):
        one_off(
            OneOff(),
            Launcher(),
            "test-runner",
            ["x"],
            label="pt2",
            profiles=(),
            credentials=(),
            budget=budget,
        )
    assert captured["run"]["budget"] is budget


# ---------------------------------------------------------------------- the launcher side


class TimingOut(FakeDocker):
    """``FakeDocker`` that records timeouts and times out the command ``expire`` matches."""

    def __init__(self, expire: Any, listing: bytes = b"") -> None:
        super().__init__(
            {
                "martes-engine:m0": image_id("1"),
                "martes-test-runner:m0": image_id("2"),
                "martes-otlp-receiver:m0": image_id("3"),
                "martes-qdrant:m0": image_id("4"),
            }
        )
        self.timeouts: list[float] = []
        self.expire = expire
        self.answers.append((lambda c: c[1] == "ps", (0, listing, b"")))

    def __call__(
        self,
        argv: Sequence[str],
        env: Mapping[str, str],
        timeout: float,
        *,
        input: bytes | None = None,  # noqa: A002
    ) -> CommandResult:
        self.timeouts.append(timeout)
        if self.expire(tuple(argv)):
            self.calls.append(tuple(argv))
            raise subprocess.TimeoutExpired(list(argv), timeout)
        return super().__call__(argv, env, timeout, input=input)


def _is_run(call: tuple[str, ...]) -> bool:
    return "run" in call and "--name" in call


def _launcher(canary: CanaryEnvironment, docker: FakeDocker, **kw: Any) -> ComposeLauncher:
    return ComposeLauncher(canary, runner=docker, base_environ=BASE, run_id=RUN, **kw)


def test_a_budgeted_run_carries_its_budget_and_container(canary: CanaryEnvironment) -> None:
    budget = LegBudget.daemon_calls(20, basis="legs_pt1.series=20")
    docker = TimingOut(lambda c: False)
    with _launcher(canary, docker) as launcher:
        inv = launcher.run("test-runner", ["true"], name=NAME, credentials=(), budget=budget)
        assert (inv.timeout, inv.budget_basis, inv.container) == (108210.0, budget.basis, NAME)
        plain = launcher.run("test-runner", ["true"], name=NAME, credentials=())
        assert (plain.timeout, plain.budget_basis) == (600.0, "launcher_default")
        launcher.execute(inv)
    assert docker.timeouts == [120.0, 108210.0]  # the image check, then the budgeted run


def test_a_timeout_stops_and_removes_exactly_the_runs_container(
    canary: CanaryEnvironment, tmp_path: Path
) -> None:
    listing = f"{OWN}\t{NAME}\n{OTHER}\t{NAME}-2\n{'c' * 64}\tmartes-19-other\n".encode()
    docker = TimingOut(_is_run, listing)
    session = ProvingSession(step_id="S-19", run_id=RUN, canary=canary)
    env = {**BASE, EVIDENCE_ENV: str(tmp_path)}
    budget = LegBudget(1, 1, 1.0, 0.0, "legs_pt1.series=1")
    with session.launcher(runner=docker, base_environ=env) as launcher:
        inv = launcher.run("test-runner", ["true"], name=NAME, credentials=(), budget=budget)
        with pytest.raises(CommandTimeout) as caught:
            launcher.execute(inv)
    assert caught.value.reason_code == COMMAND_TIMEOUT == "command_timed_out"
    assert caught.value.name == NAME and caught.value.budget_s == 1.0
    after = docker.calls[docker.calls.index(inv.argv) + 1 :]
    assert after == [
        (
            "docker",
            "ps",
            "--all",
            "--no-trunc",
            "--filter",
            "label=com.docker.compose.project=martes",
            "--filter",
            f"name=^{NAME}$",
            "--format",
            "{{.ID}}\t{{.Names}}",
        ),
        ("docker", "stop", "--time", "10", OWN),
        ("docker", "rm", "--force", OWN),
    ]
    assert all(OTHER not in c and "c" * 64 not in c for c in docker.calls)
    assert [s.get("returncode") for s in caught.value.cleanup] == [0, 0, 0]
    assert caught.value.cleanup_ok is True and caught.value.pins_changed is None
    lines = [
        json.loads(x) for x in (tmp_path / "commands" / f"{RUN}.jsonl").read_text().splitlines()
    ]
    (timed,) = [line for line in lines if line["refused"] == "command_timed_out"]
    assert timed["container"] == NAME and timed["budget_s"] == 1.0
    assert timed["budget_basis"] == "legs_pt1.series=1"
    assert [step["argv"][1] for step in timed["cleanup"]] == ["ps", "stop", "rm"]
    assert [step["returncode"] for step in timed["cleanup"]] == [0, 0, 0]
    assert timed["returncode"] is None
    assert timed["cleanup_ok"] is True and timed["pins_changed"] is None
    assert {line["argv"][1] for line in lines if line["refused"] is None} >= {"ps", "stop", "rm"}
    assert all(line["cleanup_ok"] is None for line in lines if line is not timed)
    record = session.record.as_dict()
    assert record["cleanup_ok"] is True
    assert record["timeouts"] == [
        {
            "reason": "command_timed_out",
            "container": NAME,
            "budget_s": 1.0,
            "budget_basis": "legs_pt1.series=1",
            "cleanup_ok": True,
            "pins_changed": None,
        }
    ]


def test_a_timeout_with_no_container_left_records_none_found(canary: CanaryEnvironment) -> None:
    docker = TimingOut(_is_run, b"")
    with _launcher(canary, docker) as launcher:
        inv = launcher.run("test-runner", ["true"], name=NAME, credentials=())
        with pytest.raises(CommandTimeout) as caught:
            launcher.execute(inv)
    assert caught.value.cleanup[-1] == {"found": 0}
    assert caught.value.cleanup_ok is True  # listed fine, nothing left
    assert not any(c[1] in ("stop", "rm") for c in docker.calls)


def test_a_command_without_a_container_needs_no_cleanup(canary: CanaryEnvironment) -> None:
    docker = TimingOut(lambda c: "up" in c)
    with _launcher(canary, docker) as launcher:
        with pytest.raises(CommandTimeout) as caught:
            launcher.execute(launcher.compose(["up", "-d", "qdrant"]))
    assert caught.value.cleanup == () and caught.value.name == "compose"
    assert caught.value.cleanup_ok is True and caught.value.container is None
    assert not any(c[1] in ("ps", "stop", "rm") for c in docker.calls)


def test_a_container_outside_the_run_is_never_cleaned(canary: CanaryEnvironment) -> None:
    docker = TimingOut(_is_run, f"{OWN}\tmartes-19-someone-else\n".encode())
    with _launcher(canary, docker) as launcher:
        inv = launcher.run("test-runner", ["true"], name="martes-19-someone-else", credentials=())
        with pytest.raises(CommandTimeout) as caught:
            launcher.execute(inv)
    assert caught.value.cleanup == ({"skipped": "container_not_run_scoped"},)
    assert caught.value.cleanup_ok is False
    assert not any(c[1] in ("ps", "stop", "rm") for c in docker.calls)


@pytest.mark.parametrize(
    "name",
    [f"martes-19-x{RUN}-pt2-1", f"martes-19-{RUN}x-pt2-1", f"martes-19-pt2-1-{RUN}"],
)
def test_the_run_scope_needs_the_hyphenated_run_id(canary: CanaryEnvironment, name: str) -> None:
    """K06: a name that merely contains the run id (not as ``-<run id>-``) is not this run's."""
    assert RUN in name and f"-{RUN}-" not in name
    docker = TimingOut(_is_run, f"{OWN}\t{name}\n".encode())
    with _launcher(canary, docker) as launcher:
        inv = launcher.run("test-runner", ["true"], name=name, credentials=())
        with pytest.raises(CommandTimeout) as caught:
            launcher.execute(inv)
    assert caught.value.cleanup == ({"skipped": "container_not_run_scoped"},)
    assert caught.value.cleanup_ok is False
    assert not any(c[1] in ("ps", "stop", "rm") for c in docker.calls)


@pytest.mark.parametrize(
    "listing",
    [
        b"garbage\n",
        f"{OWN}\t{NAME},alias\n".encode(),
        f"{OWN}\t{NAME} \n".encode(),
        f"{OWN} {NAME}\n".encode(),
        f"\n{OWN}\t{NAME}-2\n\n".encode(),
        f"{OWN}\t{NAME}-2\n \n{OTHER}\t{NAME}x\nnoise\n".encode(),
    ],
)
def test_a_listing_naming_no_container_exactly_fails_closed(
    canary: CanaryEnvironment, listing: bytes
) -> None:
    """R10-1: non-blank output with no exact-name line is ``unparsed_listing``, not none."""
    docker = TimingOut(_is_run, listing)
    with _launcher(canary, docker) as launcher:
        inv = launcher.run("test-runner", ["true"], name=NAME, credentials=())
        with pytest.raises(CommandTimeout) as caught:
            launcher.execute(inv)
        assert launcher.halt.stopped
    lines = sum(1 for line in listing.splitlines() if line.strip())
    assert caught.value.cleanup[-1] == {"unparsed_listing": lines}
    assert lines in (1, 3)
    assert caught.value.cleanup_ok is False
    assert not any(c[1] in ("stop", "rm") for c in docker.calls)


def test_blank_listing_lines_still_mean_none_found(canary: CanaryEnvironment) -> None:
    docker = TimingOut(_is_run, b"\n  \n\t\n")
    with _launcher(canary, docker) as launcher:
        inv = launcher.run("test-runner", ["true"], name=NAME, credentials=())
        with pytest.raises(CommandTimeout) as caught:
            launcher.execute(inv)
        assert not launcher.halt.stopped
    assert caught.value.cleanup[-1] == {"found": 0} and caught.value.cleanup_ok is True


def test_a_launcher_without_a_run_id_refuses_cleanup(canary: CanaryEnvironment) -> None:
    """R9-7: with no run id nothing can scope the clean-up, so it touches nothing."""
    docker = TimingOut(_is_run, f"{OWN}\t{NAME}\n".encode())
    with ComposeLauncher(canary, runner=docker, base_environ=BASE) as launcher:
        inv = launcher.run("test-runner", ["true"], name=NAME, credentials=())
        with pytest.raises(CommandTimeout) as caught:
            launcher.execute(inv)
    assert caught.value.cleanup == ({"skipped": CLEANUP_NO_RUN_ID},)
    assert CLEANUP_NO_RUN_ID == "no_run_id" and caught.value.cleanup_ok is False
    assert not any(c[1] in ("ps", "stop", "rm") for c in docker.calls)


def test_a_cleanup_step_that_times_out_is_recorded(canary: CanaryEnvironment) -> None:
    docker = TimingOut(lambda c: _is_run(c) or c[1] == "stop", f"{OWN}\t{NAME}\n".encode())
    with _launcher(canary, docker) as launcher:
        inv = launcher.run("test-runner", ["true"], name=NAME, credentials=())
        with pytest.raises(CommandTimeout) as caught:
            launcher.execute(inv)
    steps: Any = caught.value.cleanup
    assert steps[1]["timed_out"] is True and steps[1]["argv"][1] == "stop"
    assert steps[2]["argv"] == ["docker", "rm", "--force", OWN] and steps[2]["returncode"] == 0
    assert caught.value.cleanup_ok is False  # R9-5: a failed stop is flagged


class Failing(TimingOut):
    """``TimingOut`` whose ``fail`` commands exit 1 (and are recorded)."""

    def __init__(self, fail: str, listing: bytes) -> None:
        super().__init__(_is_run, listing)
        self.answers.insert(0, (lambda c: c[1] == fail, (1, b"", b"")))


@pytest.mark.parametrize("fail", ["ps", "stop", "rm"])
def test_a_failed_cleanup_step_is_flagged(
    canary: CanaryEnvironment, tmp_path: Path, fail: str
) -> None:
    """R9-5: a failed listing, stop or rm leaves ``cleanup_ok`` false, in the exception, the
    command's evidence line and the session's run record (and stops the session, fixL6b)."""
    docker = Failing(fail, f"{OWN}\t{NAME}\n".encode())
    session = ProvingSession(step_id="S-19", run_id=RUN, canary=canary)
    env = {**BASE, EVIDENCE_ENV: str(tmp_path)}
    with session.launcher(runner=docker, base_environ=env) as launcher:
        inv = launcher.run("test-runner", ["true"], name=NAME, credentials=())
        with pytest.raises(CommandTimeout) as caught:
            launcher.execute(inv)
    assert caught.value.cleanup_ok is False
    steps = [s["argv"][1] for s in caught.value.cleanup]  # type: ignore[index]
    assert steps == (["ps"] if fail == "ps" else ["ps", "stop", "rm"])
    lines = [
        json.loads(x) for x in (tmp_path / "commands" / f"{RUN}.jsonl").read_text().splitlines()
    ]
    (timed,) = [line for line in lines if line["refused"] == "container_cleanup_failed"]
    assert timed["cleanup_ok"] is False
    record = session.record.as_dict()
    assert record["cleanup_ok"] is False and record["timeouts"][0]["cleanup_ok"] is False


def test_two_listed_containers_of_one_name_touch_nothing(canary: CanaryEnvironment) -> None:
    """R9-4: the listing must name exactly one container; two is ambiguous."""
    docker = TimingOut(_is_run, f"{OWN}\t{NAME}\n{OTHER}\t{NAME}\n".encode())
    with _launcher(canary, docker) as launcher:
        inv = launcher.run("test-runner", ["true"], name=NAME, credentials=())
        with pytest.raises(CommandTimeout) as caught:
            launcher.execute(inv)
    assert caught.value.cleanup[-1] == {"ambiguous": 2}
    assert caught.value.cleanup_ok is False
    assert not any(c[1] in ("stop", "rm") for c in docker.calls)


def test_a_listing_line_with_a_bad_id_is_ambiguous(canary: CanaryEnvironment) -> None:
    docker = TimingOut(_is_run, f"notanid\t{NAME}\n{image_id('1')}\t{NAME}\n".encode())
    with _launcher(canary, docker) as launcher:
        inv = launcher.run("test-runner", ["true"], name=NAME, credentials=())
        with pytest.raises(CommandTimeout) as caught:
            launcher.execute(inv)
    assert caught.value.cleanup[-1] == {"ambiguous": 2}
    assert not any(c[1] in ("stop", "rm") for c in docker.calls)


def test_one_listed_container_with_a_bad_id_is_not_touched(canary: CanaryEnvironment) -> None:
    docker = TimingOut(_is_run, f"{image_id('1')}\t{NAME}\n{OTHER}\t{NAME}-2\n".encode())
    with _launcher(canary, docker) as launcher:
        inv = launcher.run("test-runner", ["true"], name=NAME, credentials=())
        with pytest.raises(CommandTimeout) as caught:
            launcher.execute(inv)
    assert caught.value.cleanup[-1] == {"id_unreadable": 1}
    assert caught.value.cleanup_ok is False
    assert not any(c[1] in ("stop", "rm") for c in docker.calls)


PINS = {
    "engine": image_id("1"),
    "test_runner": image_id("2"),
    "otlp_receiver": image_id("3"),
    "qdrant": image_id("4"),
}


@pytest.mark.parametrize("retag", [False, True])
def test_the_pin_check_runs_after_a_timeout(
    canary: CanaryEnvironment, tmp_path: Path, retag: bool
) -> None:
    """R9-6: a guarded command that times out is cleaned up first, then its pins are checked;
    a changed pin breaches the guard and stops the session."""
    docker = TimingOut(lambda c: False, f"{OWN}\t{NAME}\n".encode())

    def expire(call: tuple[str, ...]) -> bool:
        if not _is_run(call):
            return False
        if retag:
            docker.tags["martes-test-runner:m0"] = image_id("9")
        return True

    docker.expire = expire
    guard = PinGuard(PINS)
    session = ProvingSession(step_id="S-19", run_id=RUN, canary=canary)
    env = {**BASE, EVIDENCE_ENV: str(tmp_path)}
    with session.launcher(runner=docker, base_environ=env, pin_guard=guard) as launcher:
        inv = launcher.run("test-runner", ["true"], name=NAME, credentials=())
        assert inv.guarded
        with pytest.raises(CommandTimeout) as caught:
            launcher.execute(inv)
    changed = ["test_runner"] if retag else []
    assert caught.value.pins_changed == tuple(changed)
    after = [c[1:3] for c in docker.calls[docker.calls.index(inv.argv) + 1 :]]
    assert after[:3] == [("ps", "--all"), ("stop", "--time"), ("rm", "--force")]
    assert after[3:] == [("image", "ls")] * 4  # the after-run check, once clean-up is done
    assert guard.breached == tuple(changed)
    lines = [
        json.loads(x) for x in (tmp_path / "commands" / f"{RUN}.jsonl").read_text().splitlines()
    ]
    (timed,) = [line for line in lines if line["refused"] == "command_timed_out"]
    assert timed["pins_changed"] == changed and timed["cleanup_ok"] is True
    record = session.record.as_dict()
    assert record["timeouts"][0]["pins_changed"] == changed
    if retag:
        assert record["stopped"]["reason"] == "image_changed_during_run"
        assert record["stopped"]["image_kinds"] == ["test_runner"]
    else:
        assert record["stopped"] is None


def test_a_run_record_refuses_a_timeout_summary_without_its_flag() -> None:
    record = RunRecord(run_id=RUN, step_id="S-19", key_ids={})
    assert record.as_dict()["timeouts"] == [] and record.cleanup_ok is True
    with pytest.raises(RunnerRefused) as caught:
        record.note_timeout({"container": NAME})
    assert caught.value.reason_code == "timeout_summary_invalid"
    with pytest.raises(RunnerRefused):
        record.note_timeout({"container": NAME, "cleanup_ok": "yes"})
    record.note_timeout({"container": NAME, "cleanup_ok": True})
    record.note_timeout({"container": None, "cleanup_ok": False})
    record.note_timeout({"container": NAME, "cleanup_ok": True})
    assert record.cleanup_ok is False and record.as_dict()["cleanup_ok"] is False


def test_the_pt4_page_count_is_read_from_the_truth(monkeypatch: pytest.MonkeyPatch) -> None:
    import martes.fixtures.loader as loader

    class Manifest:
        def load(self, fixture_id: str) -> Any:
            assert fixture_id == "vision.ground_truth.pt4"
            text = json.dumps({"pages": [{}, {}, {}]})
            return type("F", (), {"text": lambda self: text})()

    monkeypatch.setattr(loader, "package_fixture_manifest", lambda: Manifest())
    assert leg_budget("legs_pt2_pt4.transcribe_pages", {}).calls == 3
