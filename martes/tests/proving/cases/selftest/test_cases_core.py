"""Offline proof of the S-13 core: authorisation, outcomes, layers, harness, dispatcher, hosts.

No live call: container runs are answered by a recording ``CommandRunner`` from constructed,
recorded-shape results, and nothing reaches docker, the daemon or the network.
"""

from __future__ import annotations

import asyncio
import json
import os
import socket
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest
from cases_selftest_support import RecordingRunner

import proving.cases.__main__ as dispatcher
from martes.llm.listen import ListenReport
from proving.cases.authorise import LIVE_STEP_ENV, NotAuthorised, authorise
from proving.cases.catalog import CATALOG, DAEMON_LANE_STEPS, case, cases_for_step
from proving.cases.harness import (
    CONTAINER_TESTS,
    IMAGE_REFERENCES,
    PINS_ENV,
    ContainerRun,
    ImagePins,
    LiveHarness,
    container_lines,
    container_path,
    record_host_outcome,
)
from proving.cases.hostcheck import judge_listen
from proving.cases.legs import LegContext, leg
from proving.cases.listeners import CaptureListener, wildcard_bound
from proving.cases.outcome import NOT_RUN_PREFIX, CaseOutcome, OutcomeInvalid, settle
from proving.cases.site import LayerRefused, dumps, loads, with_overrides, write_layer
from proving.runner.canary_env import CanaryEnvironment
from proving.runner.compose import DEFAULT_SECRETS_FILE, SECRETS_FILE_STEPS, CommandResult
from proving.runner.errors import RunnerRefused
from proving.runner.session import ProvingSession

ENGINE_ID = "sha256:" + "a" * 64
RUNNER_ID = "sha256:" + "b" * 64
QDRANT_ID = "sha256:" + "d" * 64


# ---------------------------------------------------------------- authorisation


def test_unset_or_invalid_step_is_not_authorised() -> None:
    spec = case("PT-0")
    for env in ({}, {LIVE_STEP_ENV: ""}, {LIVE_STEP_ENV: "s-15"}, {LIVE_STEP_ENV: "S-1"}):
        with pytest.raises(NotAuthorised):
            authorise(spec, env)


def test_a_case_runs_only_in_its_own_steps() -> None:
    assert authorise(case("PT-0"), {LIVE_STEP_ENV: "S-15"}).step_id == "S-15"
    with pytest.raises(NotAuthorised, match="belongs to S-15"):
        authorise(case("PT-0"), {LIVE_STEP_ENV: "S-16"})
    for step in DAEMON_LANE_STEPS:
        assert authorise(case("A15"), {LIVE_STEP_ENV: step}).case_id == "A15"


def test_daemon_mutating_cases_run_only_in_s18() -> None:
    mutating = [s for s in CATALOG.values() if s.daemon_mutating]
    assert mutating and all(len(s.steps) == 1 for s in mutating)
    for spec in mutating:
        own = spec.steps[0]
        assert authorise(spec, {LIVE_STEP_ENV: own}).step_id == own
        for step in ("S-18", "S-70", "S-15", "S-17", "S-19", "S-01"):
            if step == own:
                continue
            with pytest.raises(NotAuthorised, match="daemon_mutating"):
                authorise(spec, {LIVE_STEP_ENV: step})


def test_cases_for_step_partitions_the_catalog() -> None:
    steps = {s for spec in CATALOG.values() for s in spec.steps}
    covered = {c.case_id for step in steps for c in cases_for_step(step)}
    assert covered == set(CATALOG)


# ---------------------------------------------------------------- outcomes


def test_outcome_invariants() -> None:
    with pytest.raises(OutcomeInvalid):
        CaseOutcome("PT-0", "holds", calls=(), failures=())
    with pytest.raises(OutcomeInvalid):
        CaseOutcome("PT-0", "fails", calls=("x",), failures=())
    with pytest.raises(OutcomeInvalid):
        CaseOutcome("PT-0", "not_run", calls=(), failures=())
    with pytest.raises(OutcomeInvalid):
        CaseOutcome.judged("PT-0", calls=("Upper Case",), failures=())
    assert CaseOutcome.judged("PT-0", calls=(), failures=()).failures == ("no_real_call_observed",)


def test_settle_never_turns_a_non_pass_into_a_pass() -> None:
    with pytest.raises(pytest.fail.Exception):
        settle(CaseOutcome.judged("PT-0", calls=("x",), failures=("y",)))
    with pytest.raises(pytest.skip.Exception, match=NOT_RUN_PREFIX):
        settle(CaseOutcome.not_run("PT-1.a", "deepseek tag absent (CP-U1)"))
    held = CaseOutcome.judged("PT-0", calls=("x",), failures=())
    assert settle(held) is held


# ---------------------------------------------------------------- site layers


def test_layer_overrides_and_round_trip(tmp_path: Path) -> None:
    base: dict[str, Any] = {
        "log_level": "info",
        "models": {"embedding": {"tag": "t", "digest": "d"}},
    }
    layer = with_overrides(
        base, {"models.embedding.digest": "sha256:" + "0" * 64, "models.embedding.tag": None}
    )
    assert base["models"]["embedding"]["tag"] == "t"
    assert layer["models"]["embedding"] == {"digest": "sha256:" + "0" * 64}
    path = write_layer(layer, tmp_path / "l.toml")
    assert loads(path.read_text()) == layer
    assert oct(path.stat().st_mode & 0o777) == "0o644"
    with pytest.raises(FileExistsError):
        write_layer(layer, path)


@pytest.mark.parametrize("bad", [{"a b": 1}, {"x": 1.5}, {"s": "line\nbreak"}, {"l": [1, 2]}])
def test_layer_writer_refuses_what_it_cannot_write(bad: dict[str, Any]) -> None:
    with pytest.raises(LayerRefused):
        dumps(bad)


def test_override_cannot_cross_a_value() -> None:
    with pytest.raises(LayerRefused):
        with_overrides({"a": 1}, {"a.b": 2})


# ---------------------------------------------------------------- harness (recording runner)


@pytest.fixture
def pins(tmp_path: Path) -> Path:
    path = tmp_path / "pins.json"
    path.write_text(
        json.dumps({"engine": ENGINE_ID, "test_runner": RUNNER_ID, "qdrant": QDRANT_ID})
    )
    return path


@pytest.fixture
def host_env(pins: Path, tmp_path: Path) -> dict[str, str]:
    site = write_layer({"log_level": "info"}, tmp_path / "site.toml")
    return {
        LIVE_STEP_ENV: "S-15",
        PINS_ENV: str(pins),
        "MARTES_SITE_CONFIG": str(site),
        "PATH": os.environ.get("PATH", ""),
        "HOME": str(tmp_path),
    }


@pytest.fixture
def recording_runner() -> RecordingRunner:
    """The fake answers ``docker image ls <tag>`` with the ``pins`` fixture's id per tag (H-1)."""
    return RecordingRunner(
        image_ids={
            "martes-engine:m0": ENGINE_ID,
            "martes-test-runner:m0": RUNNER_ID,
            "martes-qdrant:m0": QDRANT_ID,
        }
    )


def _images(runner: RecordingRunner, engine: str = ENGINE_ID) -> None:
    runner.answer(lambda a: "image" in a and "martes-engine:m0" in a, 0, engine.encode() + b"\n")
    runner.answer(
        lambda a: "image" in a and "martes-test-runner:m0" in a, 0, RUNNER_ID.encode() + b"\n"
    )


def _result_line(command: str, **fields: Any) -> bytes:
    """A ``martes.result/1`` line as the product's own emitter writes it."""
    import contextlib
    import io

    from martes.obs import emit_result

    buffer = io.StringIO()
    with contextlib.redirect_stdout(buffer):
        emit_result(command, fields)
    return buffer.getvalue().encode()


def test_image_pins_load_and_refuse(tmp_path: Path) -> None:
    good = tmp_path / "p.json"
    good.write_text(json.dumps({"engine": ENGINE_ID, "test_runner": RUNNER_ID}))
    assert ImagePins.load(good).pin("engine") == ENGINE_ID
    docs: list[object] = [{"engine": ENGINE_ID}, {"engine": "latest", "test_runner": RUNNER_ID}, []]
    for doc in docs:
        bad = tmp_path / "bad.json"
        bad.write_text(json.dumps(doc))
        with pytest.raises(RunnerRefused):
            ImagePins.load(bad)


def test_harness_refuses_without_pins_or_with_a_mismatched_authorisation(
    host_env: dict[str, str], tmp_path: Path
) -> None:
    spec = case("N3-1")
    authorisation = authorise(spec, host_env)
    env = {k: v for k, v in host_env.items() if k != PINS_ENV}
    with pytest.raises(RunnerRefused, match="image_pins_unset"):
        with LiveHarness.open(spec, authorisation, environ=env, staging_root=tmp_path):
            pass
    with pytest.raises(RunnerRefused, match="authorisation_mismatch"):
        with LiveHarness.open(case("N3-2"), authorisation, environ=host_env, staging_root=tmp_path):
            pass


def test_harness_engine_run_names_logs_and_removes_the_container(
    host_env: dict[str, str], tmp_path: Path, recording_runner: RecordingRunner
) -> None:
    spec = case("N3-1")
    _images(recording_runner)
    line = _result_line("pt0_leg", mode="deny", refused=True)
    recording_runner.answer(lambda a: "logs" in a, 0, b"2026-11-27T10:00:00.123456789Z " + line)
    recording_runner.answer(lambda a: "run" in a, 0, line)
    authorisation = authorise(spec, host_env)
    with LiveHarness.open(
        spec, authorisation, runner=recording_runner, environ=host_env, staging_root=tmp_path
    ) as h:
        canary_values = [v for _n, v in h.session.canary.items()]
        with h.launcher(site=h.layer("t", {})) as launcher:
            assert h.record_images(launcher, ("engine",)) == {"engine": True}
            run = h.run_program(launcher, "prog_pt0", ["deny", "--run-id", h.run_id], label="t")
        assert run.fields("pt0_leg", mode="deny") == {"mode": "deny", "refused": True}
        outcome = h.conclude(
            spec, CaseOutcome.judged(spec.case_id, calls=("x",), failures=()), image="engine"
        )
        assert outcome.status == "holds"
        record_path = h.session.record_path()
    argvs = [argv for argv, _env in recording_runner.calls]
    joined = "\n".join(" ".join(a) for a in argvs)
    assert not any(value in joined for value in canary_values)
    names = [a[a.index("--name") + 1] for a in argvs if "--name" in a]
    assert names and all(n.startswith("martes-15-") for n in names)
    assert any(a[-2:] == ("rm", names[0]) for a in argvs)
    assert any("logs" in a and names[0] in a for a in argvs)
    record = json.loads(record_path.read_text())
    assert record["results"][0]["credited"] is True
    assert len({kind for s in h.streams for kind in [s.kind]}) == 2


def test_a_pass_on_a_superseded_image_is_a_failure(
    host_env: dict[str, str], tmp_path: Path, recording_runner: RecordingRunner
) -> None:
    spec = case("N3-1")
    with LiveHarness.open(
        spec,
        authorise(spec, host_env),
        runner=recording_runner,
        environ=host_env,
        staging_root=tmp_path,
    ) as h:
        site = h.layer("t", {})  # the base site's read, on the pinned images
        _images(recording_runner, engine="sha256:" + "c" * 64)
        with h.launcher(site=site) as launcher:
            assert h.record_images(launcher, ("engine",)) == {"engine": False}
        held = CaseOutcome.judged(spec.case_id, calls=("x",), failures=())
        outcome = h.conclude(spec, held, image="engine")
    assert outcome.failures == ("result_on_superseded_digest",)


def test_harness_launcher_passes_only_named_variables(
    host_env: dict[str, str], tmp_path: Path, recording_runner: RecordingRunner
) -> None:
    spec = case("N3-3")
    with LiveHarness.open(
        spec,
        authorise(spec, host_env),
        runner=recording_runner,
        environ={**host_env, "MARTES_MP_KEY": "real-looking-value-not-canary"},
        staging_root=tmp_path,
    ) as h:
        with h.launcher(site=h.layer("t", {})) as launcher:
            h.run_leg(launcher, "legs_n3.config_limbs", label="t", layer=h.layer("u", {}))
    argv, env = recording_runner.commands()[-3]
    assert "test-runner" in argv
    assert env.get("MARTES_MP_KEY", "").startswith("CANARY-")
    assert env["MARTES_PROVING_STEP"] == "S-15"
    assert "MARTES_SECRETS_FILE" not in env
    assert any(a.startswith(str(CONTAINER_TESTS / "staging")) for a in argv)


def _secrets_harness_env(host_env: dict[str, str], step: str) -> dict[str, str]:
    return {**host_env, LIVE_STEP_ENV: step}


@pytest.mark.parametrize(("case_id", "step"), [("PT-3", "S-20"), ("DOCTOR", "S-26")])
def test_secrets_file_reaches_the_engine_as_a_path_for_secrets_file_steps_only(
    host_env: dict[str, str],
    tmp_path: Path,
    recording_runner: RecordingRunner,
    case_id: str,
    step: str,
) -> None:
    # The exact current set: S-20/S-26 (the original PT-3/DOCTOR engine runs),
    # S-67 (PT-3's live sibling run, which uses the real Materials Project key),
    # S-73/S-74/S-75 (the live triage steps), and S-56 (C-3 Route A: the pinned-evidence
    # fetch re-hosted into a keyed engine one-off, driver amendment 2). Exact equality on
    # purpose: a widened set must never pass this check as a superset.
    assert frozenset({"S-20", "S-26", "S-56", "S-67", "S-73", "S-74", "S-75"}) == SECRETS_FILE_STEPS
    spec = case(case_id)
    env = {**_secrets_harness_env(host_env, step), "MARTES_MP_KEY": "CANARY-" + "m" * 40}
    with LiveHarness.open(
        spec, authorise(spec, env), runner=recording_runner, environ=env, staging_root=tmp_path
    ) as h:
        site = h.layer("t", {})
        with h.launcher(site=site) as plain:
            assert plain.secrets_file is None
            h.run_cli(plain, ["doctor"], label="plain")
        _argv, plain_env = recording_runner.commands()[-3]
        assert "MARTES_SECRETS_FILE" not in plain_env
        with h.launcher(site=site, secrets_file=True) as keyed:
            assert keyed.secrets_file == DEFAULT_SECRETS_FILE
            h.run_cli(keyed, ["doctor"], label="keyed", credentials=())
        argv, keyed_env = recording_runner.commands()[-3]
    assert "engine" in argv
    assert keyed_env["MARTES_SECRETS_FILE"] == str(DEFAULT_SECRETS_FILE)
    assert "MARTES_MP_KEY" not in keyed_env  # a canary would override the file's value
    assert "MARTES_MP_KEY" not in " ".join(argv)


@pytest.mark.parametrize(
    ("case_id", "step"), [("PT-0", "S-15"), ("N3-1", "S-15"), ("F-07", "S-17"), ("PT-9", "S-24")]
)
def test_secrets_file_is_refused_outside_secrets_file_steps(
    host_env: dict[str, str],
    tmp_path: Path,
    recording_runner: RecordingRunner,
    case_id: str,
    step: str,
) -> None:
    spec = case(case_id)
    assert step in spec.steps and step not in SECRETS_FILE_STEPS
    env = _secrets_harness_env(host_env, step)
    with LiveHarness.open(
        spec, authorise(spec, env), runner=recording_runner, environ=env, staging_root=tmp_path
    ) as h:
        site = h.layer("t", {})  # the base site's one model-list read runs here (fixL1)
        sent = len(recording_runner.calls)
        with pytest.raises(RunnerRefused, match="secrets_file_not_authorised"):
            h.launcher(site=site, secrets_file=True)
        with h.launcher(site=site) as plain:
            assert plain.secrets_file is None
    assert len(recording_runner.calls) == sent


def test_save_logs_refuses_a_stream_holding_a_real_credential(
    host_env: dict[str, str], tmp_path: Path, recording_runner: RecordingRunner
) -> None:
    real = "real-credential-value-0123456789abcdef"
    recording_runner.answer(lambda a: "run" in a, 0, b"leaked " + real.encode() + b"\n")
    spec = case("N3-1")
    with LiveHarness.open(
        spec,
        authorise(spec, host_env),
        runner=recording_runner,
        environ={**host_env, "MARTES_MP_KEY": real},
        staging_root=tmp_path,
    ) as h:
        with h.launcher(site=h.layer("t", {})) as launcher:
            h.run_cli(launcher, ["config", "show"], label="t")
        with pytest.raises(RunnerRefused, match="stream_holds_credential"):
            h.save_logs(tmp_path / "logs")
        h.record.observe("n3-1", {"status": "not_run"})


def test_container_lines_and_paths(tmp_path: Path) -> None:
    stamped = b"2026-11-27T10:00:00.1Z a\n2026-11-27T10:00:01Z b"
    assert container_lines(stamped) == b"a\nb"
    staged = tmp_path / "S-15" / "run" / "legs" / "x.json"
    assert container_path(staged, staging_root=tmp_path) == str(
        CONTAINER_TESTS / "staging" / "S-15" / "run" / "legs" / "x.json"
    )
    with pytest.raises(ValueError):
        container_path(Path("/elsewhere/x.json"), staging_root=tmp_path)


def test_container_run_fields_requires_a_unique_line() -> None:
    line = _result_line("doctor", record="check", check="policy_hash")
    other = _result_line("doctor", record="check", check="store")
    result = CommandResult(("docker",), 0, line + other, b"", 1.0, 2.0)
    run = ContainerRun(name="martes-15-x", result=result, logs=None)
    assert run.fields("doctor", check="policy_hash") == {"record": "check", "check": "policy_hash"}
    assert run.fields("doctor", record="check") is None
    assert run.fields("absent") is None


def test_record_host_outcome_writes_an_observation(tmp_path: Path) -> None:
    spec = case("A15")
    authorisation = authorise(spec, {LIVE_STEP_ENV: "S-17"})
    outcome = CaseOutcome.judged("A15", calls=("host:listen_listing",), failures=())
    path = record_host_outcome(spec, authorisation, outcome, staging_root=tmp_path, environ={})
    record = json.loads(path.read_text())
    assert record["observations"]["a15"]["status"] == "holds"
    assert record["step_id"] == "S-17"


def test_image_references_are_the_compose_images() -> None:
    compose = (Path(__file__).resolve().parents[4] / "deploy" / "compose.yaml").read_text()
    for reference in IMAGE_REFERENCES.values():
        assert reference in compose


# ---------------------------------------------------------------- the leg dispatcher


@pytest.fixture
def canary_env(monkeypatch: pytest.MonkeyPatch) -> dict[str, str]:
    env = CanaryEnvironment.generate().as_environment()
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setattr(dispatcher, "install_logging", lambda **_kw: None)
    return env


def _dispatch(tmp_path: Path, function: Any, *, step: str = "S-15") -> tuple[int, Any]:
    out = tmp_path / "report.json"
    code = dispatcher.main(
        ["legs_x.f", "--step", step, "--run-id", "p15dispatch", "--out", str(out), "--arg", "a=b"]
    )
    return code, json.loads(out.read_text()) if out.exists() else None


def test_dispatcher_refuses_without_the_matching_step(
    tmp_path: Path, canary_env: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(LIVE_STEP_ENV, "S-16")
    monkeypatch.setattr(dispatcher, "resolve_leg", lambda name: leg(lambda ctx: {"ran": True}))
    assert _dispatch(tmp_path, None) == (
        2,
        {"stage": "authorisation", "refused": "step_not_authorised"},
    )


def test_dispatcher_refuses_a_non_canary_environment(
    tmp_path: Path, canary_env: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(LIVE_STEP_ENV, "S-15")
    monkeypatch.setenv("MARTES_MP_KEY", "not-a-canary")
    monkeypatch.setattr(dispatcher, "resolve_leg", lambda name: leg(lambda ctx: {"ran": True}))
    code, report = _dispatch(tmp_path, None)
    assert (code, report) == (2, {"stage": "session", "refused": "credential_not_canary"})
    assert "not-a-canary" not in json.dumps(report)


def test_dispatcher_reports_a_partial_canary_set_by_reason(
    tmp_path: Path, canary_env: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """T2: the S-17 egress legs got one credential; the session refused before the leg ran."""
    monkeypatch.setenv(LIVE_STEP_ENV, "S-15")
    for name in [n for n in canary_env if n != "MARTES_MP_KEY"]:
        monkeypatch.delenv(name)
    monkeypatch.setattr(dispatcher, "resolve_leg", lambda name: leg(lambda ctx: {"ran": True}))
    code, report = _dispatch(tmp_path, None)
    assert (code, report) == (2, {"stage": "session", "refused": "canary_values_not_distinct"})


def test_dispatcher_reports_an_import_failure_by_type(
    tmp_path: Path, canary_env: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(LIVE_STEP_ENV, "S-15")

    def broken(name: str) -> Any:
        raise ImportError("cannot import name")

    monkeypatch.setattr(dispatcher, "resolve_leg", broken)
    code, report = _dispatch(tmp_path, None)
    assert code == 1
    assert report == {"stage": "resolve", "error_type": "ImportError", "reason_code": "leg_raised"}


def test_dispatcher_runs_sync_and_async_legs(
    tmp_path: Path, canary_env: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(LIVE_STEP_ENV, "S-15")
    seen: dict[str, Any] = {}

    async def async_leg(ctx: LegContext) -> Mapping[str, Any]:
        seen["args"] = dict(ctx.args)
        await asyncio.sleep(0)
        return {"ran": "async"}

    monkeypatch.setattr(dispatcher, "resolve_leg", lambda name: leg(async_leg))
    assert _dispatch(tmp_path, None) == (0, {"ran": "async"})
    assert seen["args"] == {"a": "b"}


def test_dispatcher_replaces_a_report_holding_a_canary(
    tmp_path: Path, canary_env: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(LIVE_STEP_ENV, "S-15")
    value = canary_env["MARTES_OPENALEX_KEY"]
    monkeypatch.setattr(dispatcher, "resolve_leg", lambda name: leg(lambda ctx: {"v": value}))
    code, report = _dispatch(tmp_path, None)
    assert (code, report) == (3, {"refused": "report_holds_secret"})


def test_dispatcher_reports_a_raising_leg_by_type_only(
    tmp_path: Path, canary_env: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(LIVE_STEP_ENV, "S-15")
    secret = canary_env["MARTES_MP_KEY"]

    def raising(ctx: LegContext) -> Mapping[str, Any]:
        raise RuntimeError(f"failure carrying {secret}")

    monkeypatch.setattr(dispatcher, "resolve_leg", lambda name: leg(raising))
    code, report = _dispatch(tmp_path, None)
    assert code == 1
    assert report == {"error_type": "RuntimeError", "reason_code": "leg_raised", "stage": "leg"}


def test_resolve_leg_admits_registered_legs_only() -> None:
    assert dispatcher.resolve_leg("legs_pt0.echo") is not None
    for name in ("legs_pt0.ENGINE_DATA", "legs_pt0.json", "../x.y", "legs_pt0"):
        with pytest.raises(RunnerRefused):
            dispatcher.resolve_leg(name)


def test_leg_context_writes_a_new_layer_per_call(
    tmp_path: Path, canary_env: dict[str, str]
) -> None:
    base = write_layer({"log_level": "info"}, tmp_path / "base.toml")
    session = ProvingSession.inside("S-15", "p15ctx", environ=canary_env)
    ctx = LegContext(session=session, args={}, layer=base, scratch=tmp_path / "s")
    first = ctx.site_layer({"log_level": "debug"})
    second = ctx.site_layer()
    assert first != second
    assert loads(first.read_text())["log_level"] == "debug"
    assert ctx.data_directory().root.stat().st_mode & 0o777 == 0o700


# ---------------------------------------------------------------- host checks and listeners


def _report(addresses: tuple[str, ...], port: int = 11434) -> ListenReport:
    from martes.llm.listen import non_loopback

    return ListenReport(port=port, addresses=addresses, non_loopback=non_loopback(addresses))


def test_listen_judge() -> None:
    assert judge_listen("A15", _report(("127.0.0.1",))).status == "holds"
    assert judge_listen("A15", _report(("127.0.0.1", "::1"))).status == "holds"
    wildcard = judge_listen("A15", _report(("0.0.0.0",)))  # noqa: S104 - a listing, not a bind
    assert wildcard.failures == ("non_loopback_listener",)
    assert judge_listen("A15", _report(())).failures == ("no_listener_on_port",)
    assert "listing_port_mismatch" in judge_listen("A15", _report(("127.0.0.1",), 1)).failures
    assert judge_listen("A15", None).failures == ("listing_unavailable", "no_real_call_observed")


def test_capture_listener_counts_and_answers_nothing() -> None:
    with CaptureListener(hold_seconds=0.5) as listener:
        assert listener.port != 11434
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as conn:
            conn.settimeout(2.0)
            conn.connect(("127.0.0.1", listener.port))
            conn.sendall(b"twelve bytes")
            conn.settimeout(1.0)
            assert conn.recv(16) == b""
    assert listener.tally.connections == 1
    assert listener.tally.bytes_received == 12
    with pytest.raises(ValueError):
        CaptureListener(host="0.0.0.0")  # noqa: S104 - the refusal under test


def test_wildcard_bound_exists_only_inside_the_block() -> None:
    with wildcard_bound() as port:
        assert port != 11434
        probe = socket.socket()
        with pytest.raises(OSError):
            probe.bind(("0.0.0.0", port))  # noqa: S104 - the port is held
        probe.close()


# ---------------------------------------------------------------- S28-02 count, S28-05 build entry


def test_count_real_key_frames_every_stream_and_staging_file_on_the_secrets_launcher(
    host_env: dict[str, str], tmp_path: Path, recording_runner: RecordingRunner
) -> None:
    spec = case("PT-3")
    env = _secrets_harness_env(host_env, "S-20")
    counted = _result_line(
        "real_key_count", outcome="counted", matches=0, frames=4, files=2, bytes=900
    )
    recording_runner.answer(lambda a: "-T" in a, 0, counted)
    recording_runner.answer(lambda a: "run" in a, 0, b"leg output\n")
    with LiveHarness.open(
        spec, authorise(spec, env), runner=recording_runner, environ=env, staging_root=tmp_path
    ) as h:
        site = h.layer("t", {})
        with h.launcher(site=site, secrets_file=True) as launcher:
            h.run_cli(launcher, ["doctor"], label="leg", credentials=())
            count = h.count_real_key(launcher, receiver_ran=False)
        with h.launcher(site=site) as plain, pytest.raises(RunnerRefused, match="secrets_file"):
            h.count_real_key(plain, receiver_ran=False)
    assert count.clean and count.receiver_ran is False and count.frames == 4
    ((argv, payload),) = recording_runner.inputs
    assert "-T" in argv and "engine" in argv
    assert payload.startswith(b"MARTES-RKC/1\n") and b"leg output" in payload
    assert any(a[-2:] == ("rm", argv[argv.index("--name") + 1]) for a, _e in recording_runner.calls)


def test_harness_execute_sends_service_verbs_only_and_never_builds(
    host_env: dict[str, str], tmp_path: Path, recording_runner: RecordingRunner
) -> None:
    spec = case("N3-1")
    with LiveHarness.open(
        spec,
        authorise(spec, host_env),
        runner=recording_runner,
        environ=host_env,
        staging_root=tmp_path,
    ) as h:
        with h.launcher(site=h.layer("t", {})) as launcher:
            for verb in (["build"], ["run", "engine"], ["config"], []):
                with pytest.raises(RunnerRefused, match="harness_subcommand_refused"):
                    h.execute(launcher, verb)
            h.execute(launcher, ["up", "-d", "--wait", "qdrant"])
    up = [a for a, _e in recording_runner.calls if "up" in a]
    assert len(up) == 1 and "--no-build" in up[0] and "build" not in up[0]


def test_no_case_builds_an_image_or_composes_a_run() -> None:
    import re

    roots = [
        Path(__file__).resolve().parents[1],
        Path(__file__).resolve().parents[4] / "tests" / "live",
    ]
    sources = [p for root in roots for p in root.rglob("*.py") if "selftest" not in p.parts]
    pattern = re.compile(r"""(compose|execute)\(\s*(launcher,\s*)?\[\s*["'](build|run)["']""")
    assert not [p.name for p in sources if pattern.search(p.read_text())]
    assert not [p.name for p in sources if re.search(r"\.build\(", p.read_text())]


def _ps(argv: tuple[str, ...]) -> bool:
    return argv[1:2] == ("ps",) and "label=com.docker.compose.service=otlp-receiver" in argv


@pytest.mark.parametrize(
    ("returncode", "stdout", "state", "reason"),
    [
        (0, b"", "not_running", None),
        (0, b"a" * 64 + b"\texited\n", "not_running", None),
        (0, b"b" * 64 + b"\trunning\n", "running", None),
        (1, b"", "unobservable", "service_state_unreadable"),
        (0, b"not-an-id\trunning\n", "unobservable", "service_state_unreadable"),
    ],
)
def test_observe_receiver_reads_the_runner_listing_by_ids_and_states_only(
    host_env: dict[str, str],
    tmp_path: Path,
    recording_runner: RecordingRunner,
    returncode: int,
    stdout: bytes,
    state: str,
    reason: str | None,
) -> None:
    """S28-02 (R1-02): running / not running / unobservable, never assumed absent."""
    spec = case("PT-3")
    env = _secrets_harness_env(host_env, "S-20")
    recording_runner.answer(_ps, returncode, stdout)
    with LiveHarness.open(
        spec, authorise(spec, env), runner=recording_runner, environ=env, staging_root=tmp_path
    ) as h:
        with h.launcher(site=h.layer("t", {}), secrets_file=True) as launcher:
            seen = h.observe_receiver(launcher)
    assert (seen.state, seen.reason) == (state, reason)
    (argv,) = [a for a, _e in recording_runner.calls if _ps(a)]
    assert "inspect" not in argv and "config" not in argv
    assert argv[-2:] == ("--format", "{{.ID}}\t{{.State}}")
