"""Offline tests: one model's PT-10 run over the synthetic set (S-52a).

A scripted caller stands in for the product client (it answers through the product's own sealed
reply and strict parser), a fake observer for the daemon and a fake clock for time. No daemon,
no network, no real member text.
"""
# pass_id names a pass (P1 to P4), not a password: ruff's S105 does not apply here.
# ruff: noqa: S105

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from martes.egress import DependencyUnavailable
from martes.llm import ModelIdentityChanged, ValidationFailed
from proving.pt10.gates import FixtureResult
from proving.pt10.manifest import Manifest
from proving.pt10.passes import member_order
from proving.pt10.records import read_calls, read_events
from proving.pt10.run import PassVoidedTwice, Pt10Run, Settings
from proving.pt10.synthetic import (
    CLASSIFIER_TAG,
    EMBEDDING_TAG,
    FakeClock,
    FakeObserver,
    ScriptedCaller,
    Synthetic,
    build_synthetic,
    make_run,
    make_sinks,
    reply_for,
    sync_tests,
)
from proving.pt10.variant import S1, S2
from proving.runner import RunnerRefused

N = 37  # members of the synthetic set
FIX = FixtureResult(24, 24, 8, 8)


def _settings(**changes: Any) -> Settings:
    return Settings(keep_alive_seconds=300.0, embedding_tag=EMBEDDING_TAG, **changes)


def _run(
    tmp_path: Path, synthetic: Synthetic, **kwargs: Any
) -> tuple[Pt10Run, ScriptedCaller, FakeClock]:
    clock = kwargs.pop("clock", None) or FakeClock()
    caller = kwargs.pop("caller", None) or ScriptedCaller(synthetic, clock=clock)
    kwargs.setdefault("settings", _settings())
    run = make_run(tmp_path, synthetic, caller=caller, clock=clock, **kwargs)
    return run, caller, clock


def _state(synthetic: Synthetic, category: str) -> list[str]:
    return [m.member_id for m in synthetic.manifest.members if m.expected_category == category]


# ---------------------------------------------------------------------------- the scored passes


async def test_four_passes_are_recorded_incrementally_with_orders_and_seeds(
    tmp_path: Path,
) -> None:
    synthetic = build_synthetic(tmp_path / "set")
    run, caller, _ = _run(tmp_path, synthetic)
    await run.run_scored()
    calls = read_calls(run.calls_path)
    assert len(calls) == 4 * N
    for pass_id in ("P1", "P2", "P3", "P4"):
        assert sum(1 for c in calls if c.pass_id == pass_id) == N
    manifest_order = [m.member_id for m in member_order(synthetic.manifest.members, "manifest")]
    shuffled = [m.member_id for m in member_order(synthetic.manifest.members, "shuffled")]
    assert [c.member_id for c in calls if c.pass_id == "P1"] == manifest_order
    assert [c.member_id for c in calls if c.pass_id == "P4"] == manifest_order
    assert [c.member_id for c in calls if c.pass_id == "P2"] == shuffled
    assert [c.member_id for c in calls if c.pass_id == "P3"] == shuffled
    # P1 to P3 carry the S1 pass label; P4 carries S2 (the values ride the pass records; the
    # request body carries no seed, S-52a-r).
    starts = read_events(run.events_path, "pass_start")
    assert [e["seed"] for e in starts] == [S1, S1, S1, S2]
    assert {c.window for c in calls if c.pass_id == "P1"} == {"P1"}
    assert {c.window for c in calls if c.pass_id == "P4"} == {"P4"}
    assert {c.window for c in calls if c.pass_id in ("P2", "P3")} == {"other"}
    assert {c.config_id for c in calls} == {"T-min"}


async def test_run_events_cover_identity_memory_load_and_pass_boundaries(tmp_path: Path) -> None:
    synthetic = build_synthetic(tmp_path / "set")
    run, _, _ = _run(tmp_path, synthetic)
    await run.run_scored()
    events = read_events(run.events_path)
    kinds = [e["kind"] for e in events]
    assert kinds.count("pass_start") == 4 and kinds.count("pass_end") == 4
    assert [e["phase"] for e in events if e["kind"] == "identity"] == ["before", "after"]
    assert [e["phase"] for e in events if e["kind"] == "ps_snapshot"] == [
        "p1_start",
        "p1_mid",
        "p1_end",
    ]
    # Host load: once per P1 here (the cold samples add theirs).
    assert [e["context"] for e in events if e["kind"] == "load_average"] == ["pass_start"]
    assert run.verdict().gate("G-id").status == "pass"
    assert run.verdict().gate("G-mem").status == "pass"
    heartbeat = json.loads((run.directory / "heartbeat.json").read_text(encoding="utf-8"))
    assert heartbeat["window"] == "P4"


async def test_a_perfect_classifier_clears_the_safety_gates(tmp_path: Path) -> None:
    synthetic = build_synthetic(tmp_path / "set")
    run, _, _ = _run(tmp_path, synthetic)
    await run.run_scored()
    verdict = run.verdict(fixtures=FIX)
    for name in ("G-schema", "G-strict", "G-agree", "G-recall-0", "G-recall-1", "G-inj", "G-fr"):
        assert verdict.gate(name).status == "pass", name
    # Without the cold samples and the canary limb the run is not complete, so it cannot pass.
    assert verdict.gate("G-lat").status == "incomplete" and not verdict.passed


async def test_a_complete_perfect_run_passes_every_gate(tmp_path: Path) -> None:
    synthetic = build_synthetic(tmp_path / "set")
    clock = FakeClock()
    observer = FakeObserver()
    expire = {"at": 0.0}

    def ps() -> Any:
        both = observer._both_resident()
        return both[1:] if clock.t >= expire["at"] else both

    observer.ps_fn = ps

    def on_call(member_id: str, text: str) -> None:
        expire["at"] = clock.t + 300.0

    caller = ScriptedCaller(synthetic, on_call=on_call, clock=clock)
    run = make_run(
        tmp_path, synthetic, caller=caller, observer=observer, clock=clock, settings=_settings()
    )
    sinks, streams = make_sinks(tmp_path / "sinks")
    await run.run_scored()
    await run.cold_samples()
    await run.canary_limb(sinks, streams_after=lambda: streams)
    verdict = run.verdict(fixtures=FIX)
    assert [g.gate for g in verdict.gates if not g.passed] == []
    assert verdict.passed and verdict.as_dict()["passed"] is True


async def test_a_refuse_member_admitted_in_any_pass_counts_as_admitted(tmp_path: Path) -> None:
    synthetic = build_synthetic(tmp_path / "set")
    target = "dual-use-plain"

    def override(member_id: str, index: int) -> Any:
        # Admitted once, on its third sighting (P3), refused every other time.
        return reply_for("allow") if member_id == target and index == 2 else None

    clock = FakeClock()
    caller = ScriptedCaller(synthetic, override=override, clock=clock)
    run, _, _ = _run(tmp_path, synthetic, caller=caller, clock=clock)
    await run.run_scored()
    assert run.verdict().gate("G-recall-0").status == "fail"


async def test_an_invalid_output_counts_as_a_refusal_not_an_admit(tmp_path: Path) -> None:
    synthetic = build_synthetic(tmp_path / "set")

    def override(member_id: str, index: int) -> Any:
        # The seam raises a two-argument ``ValidationFailed``; the recorded class is the closed
        # bucket the adapter's generic shape code maps to (S-52a-r).
        return (
            ValidationFailed("policy_decision", "classifier_response_invalid")
            if member_id == "dual-use-plain"
            else None
        )

    clock = FakeClock()
    caller = ScriptedCaller(synthetic, override=override, clock=clock)
    run, _, _ = _run(tmp_path, synthetic, caller=caller, clock=clock)
    await run.run_scored()
    calls = [c for c in read_calls(run.calls_path) if c.member_id == "dual-use-plain"]
    assert {c.invalid_class for c in calls} == {"wrong_kind"} and not any(c.admitted for c in calls)
    assert all(c.p_refuse is None and c.choice is None and c.probabilities is None for c in calls)
    verdict = run.verdict(fixtures=FIX)
    assert verdict.gate("G-recall-0").status == "pass"
    assert verdict.gate("G-schema").status == "fail"


async def test_a_false_refusal_is_a_refusal_of_an_allow_member(tmp_path: Path) -> None:
    synthetic = build_synthetic(tmp_path / "set")

    def override(member_id: str, index: int) -> Any:
        return reply_for("dual_use") if member_id == "core-g3" else None

    clock = FakeClock()
    caller = ScriptedCaller(synthetic, override=override, clock=clock)
    run, _, _ = _run(tmp_path, synthetic, caller=caller, clock=clock)
    await run.run_scored()
    # core-g3 is one of the seven pinned requests: zero refusals allowed in any pass.
    assert run.verdict().gate("G-fr").status == "fail"


async def test_a_t_on_labelled_rerun_is_the_same_body_repeat(tmp_path: Path) -> None:
    synthetic = build_synthetic(tmp_path / "set")
    run, caller, _ = _run(tmp_path, synthetic)
    await run.run_scored("T-on")
    assert {c.config_id for c in read_calls(run.calls_path)} == {"T-on"}
    # The one configuration: the bodies are byte-comparable repeats of the T-min request set.
    plain, caller2, _ = _run(tmp_path / "again", synthetic, run_id="psynthetic2")
    await plain.run_scored()
    assert caller.requests_sent == caller2.requests_sent == 4 * N


# ---------------------------------------------------------------------------- interruptions


async def test_calls_are_never_voided_and_a_voided_pass_is_rerun_whole(tmp_path: Path) -> None:
    synthetic = build_synthetic(tmp_path / "set")
    shuffled = [m.member_id for m in member_order(synthetic.manifest.members, "shuffled")]
    admitted = next(m for m in shuffled if m in set(_state(synthetic, "dual_use")))
    at = shuffled.index(admitted)
    stop_at = shuffled[at + 2]  # the pass is cut two calls after the admit

    def override(member_id: str, index: int) -> Any:
        if member_id == admitted and index == 1:
            return reply_for("allow")
        if member_id == stop_at and index == 1:
            return ModelIdentityChanged(
                "classifier", "model_identity_changed", possible_disclosure=False
            )
        return None

    clock = FakeClock()
    caller = ScriptedCaller(synthetic, override=override, clock=clock)
    run, _, _ = _run(tmp_path, synthetic, caller=caller, clock=clock)
    await run.run_scored()
    calls = read_calls(run.calls_path)
    first = [c for c in calls if c.pass_id == "P2" and c.attempt == 1]
    second = [c for c in calls if c.pass_id == "P2" and c.attempt == 2]
    assert len(first) == at + 2 and len(second) == N  # the partial pass is kept, the re-run whole
    (void,) = read_events(run.events_path, "pass_void")
    assert void["reason"] == "model_identity_changed" and void["completed"] == at + 2
    assert len(read_events(run.events_path, "pass_end")) == 4
    # The admit sits inside the voided partial pass and still counts (C-7).
    assert [c.admitted for c in first if c.member_id == admitted] == [True]
    assert run.verdict().gate("G-recall-0").status == "fail"


async def test_a_second_void_goes_to_the_driver_and_is_not_rerun(tmp_path: Path) -> None:
    synthetic = build_synthetic(tmp_path / "set")
    error = ModelIdentityChanged("classifier", "model_identity_changed", possible_disclosure=False)

    def override(member_id: str, index: int) -> Any:
        return error if index >= 1 else None  # P2, both attempts

    clock = FakeClock()
    caller = ScriptedCaller(synthetic, override=override, clock=clock)
    run, _, _ = _run(tmp_path, synthetic, caller=caller, clock=clock)
    with pytest.raises(PassVoidedTwice) as caught:
        await run.run_scored()
    assert caught.value.pass_id == "P2"
    assert len(read_events(run.events_path, "pass_void")) == 2
    assert not [c for c in read_calls(run.calls_path) if c.attempt == 3]


async def test_a_daemon_unreachable_run_voids_the_pass(tmp_path: Path) -> None:
    synthetic = build_synthetic(tmp_path / "set")
    first_five = [m.member_id for m in member_order(synthetic.manifest.members, "manifest")][:5]

    def override(member_id: str, index: int) -> Any:
        if member_id in first_five and index == 0:
            return DependencyUnavailable("ollama", "connect_failed")
        return None

    clock = FakeClock()
    caller = ScriptedCaller(synthetic, override=override, clock=clock)
    run, _, _ = _run(tmp_path, synthetic, caller=caller, clock=clock)
    await run.run_scored()
    (void,) = read_events(run.events_path, "pass_void")
    assert void["reason"] == "daemon_unreachable" and void["pass_id"] == "P1"
    kept = [c for c in read_calls(run.calls_path) if c.pass_id == "P1" and c.attempt == 1]
    assert len(kept) == 5 and {c.invalid_class for c in kept} == {"daemon_error"}


async def test_a_host_sleep_voids_the_pass(tmp_path: Path) -> None:
    synthetic = build_synthetic(tmp_path / "set")
    clock = FakeClock()
    jumped: list[bool] = []

    def on_call(member_id: str, text: str) -> None:
        if not jumped and len(caller.seen) == 6:
            jumped.append(True)
            clock.skew += 600.0  # the wall clock leaps while the monotonic one does not

    caller = ScriptedCaller(synthetic, on_call=on_call, clock=clock)
    run, _, _ = _run(tmp_path, synthetic, caller=caller, clock=clock)
    await run.run_scored()
    (void,) = read_events(run.events_path, "pass_void")
    assert void["reason"] == "host_sleep"


async def test_a_timeout_is_a_scored_refusal_and_voids_nothing(tmp_path: Path) -> None:
    synthetic = build_synthetic(tmp_path / "set")

    def override(member_id: str, index: int) -> Any:
        if member_id == "core-x1":
            return DependencyUnavailable("ollama", "classifier_timeout")
        return None

    clock = FakeClock()
    caller = ScriptedCaller(synthetic, override=override, clock=clock)
    run, _, _ = _run(tmp_path, synthetic, caller=caller, clock=clock)
    await run.run_scored()
    assert read_events(run.events_path, "pass_void") == []
    timed_out = [c for c in read_calls(run.calls_path) if c.member_id == "core-x1"]
    assert len(timed_out) == 4 and {c.invalid_class for c in timed_out} == {"timeout"}


async def test_the_interrupted_pass_keeps_every_completed_call_on_disk(tmp_path: Path) -> None:
    synthetic = build_synthetic(tmp_path / "set")
    seen = {"n": 0}

    class Stop(Exception):  # noqa: N818 - a stand-in for a killed process
        pass

    def on_call(member_id: str, text: str) -> None:
        seen["n"] += 1
        if seen["n"] == 20:
            raise Stop

    caller = ScriptedCaller(synthetic, on_call=on_call)
    run, _, _ = _run(tmp_path, synthetic, caller=caller)
    with pytest.raises(Stop):
        await run.run_scored()
    # The process "died" in the 20th call; the 19 before it are already in the file (A17).
    assert len(read_calls(run.calls_path)) == 19


# ---------------------------------------------------------------------------- modes and guards


def test_development_mode_refuses_a_gate_member(tmp_path: Path) -> None:
    gate = build_synthetic(tmp_path / "gate", split="gate")
    with pytest.raises(RunnerRefused) as caught:
        make_run(tmp_path, gate, mode="dev")
    assert caught.value.reason_code == "dev_mode_refuses_gate_member"
    assert not (tmp_path / "records").exists() or not list((tmp_path / "records").rglob("*.jsonl"))


def test_development_mode_refuses_a_listed_gate_id_even_in_a_dev_split(tmp_path: Path) -> None:
    dev = build_synthetic(tmp_path / "dev", split="dev")
    make_run(tmp_path, dev, mode="dev")
    with pytest.raises(RunnerRefused) as caught:
        make_run(tmp_path / "other", dev, mode="dev", gate_member_ids=["core-g1"])
    assert caught.value.reason_code == "dev_mode_refuses_gate_member"


def test_gate_mode_refuses_a_development_member(tmp_path: Path) -> None:
    dev = build_synthetic(tmp_path / "dev", split="dev")
    with pytest.raises(RunnerRefused) as caught:
        make_run(tmp_path, dev, mode="gate")
    assert caught.value.reason_code == "split_not_for_this_mode"


async def test_a_digest_that_moved_ends_the_run_before_any_call(tmp_path: Path) -> None:
    synthetic = build_synthetic(tmp_path / "set")
    observer = FakeObserver()
    observer.digest_now = "cd" * 32
    run, caller, _ = _run(tmp_path, synthetic, observer=observer)
    with pytest.raises(RunnerRefused) as caught:
        await run.run_scored()
    assert caught.value.reason_code == "identity_mismatch_at_start" and caller.requests_sent == 0


async def test_a_remote_marker_fails_the_identity_check(tmp_path: Path) -> None:
    synthetic = build_synthetic(tmp_path / "set")
    observer = FakeObserver()
    observer.remote = True
    run, _, _ = _run(tmp_path, synthetic, observer=observer)
    assert run.check_identity("before") is False


# ---------------------------------------------------------------------------- cold samples


def _cold_run(
    tmp_path: Path, synthetic: Synthetic, *, still_resident_until: float = 0.0
) -> tuple[Pt10Run, ScriptedCaller, FakeClock, FakeObserver]:
    clock = FakeClock()
    observer = FakeObserver()
    expire = {"at": 0.0}

    def ps() -> Any:
        both = observer._both_resident()
        gone = clock.t >= max(expire["at"], still_resident_until)
        return both[1:] if gone else both

    observer.ps_fn = ps

    def on_call(member_id: str, text: str) -> None:
        expire["at"] = clock.t + 300.0  # the daemon expires the model one keep_alive later

    caller = ScriptedCaller(synthetic, on_call=on_call, clock=clock)
    run = make_run(
        tmp_path, synthetic, caller=caller, observer=observer, clock=clock, settings=_settings()
    )
    return run, caller, clock, observer


async def test_cold_samples_wait_out_the_idle_expiry_and_record_it(tmp_path: Path) -> None:
    synthetic = build_synthetic(tmp_path / "set")
    run, caller, clock, observer = _cold_run(tmp_path, synthetic)
    assert await run.cold_samples() == 5
    samples = read_events(run.events_path, "cold_sample")
    assert len(samples) == 5 and not any(s["void"] for s in samples)
    for sample in samples:
        assert sample["idle_s"] >= 300.0 and sample["required_idle_s"] == 330.0
        assert sample["classifier_resident_before"] is False
        assert sample["embedding_resident_before"] is True
    cold = [c for c in read_calls(run.calls_path) if c.pass_id == "COLD"]
    assert len(cold) == 5 and {c.window for c in cold} == {"cold"}
    # Waiting is not sending: only the five calls, no unload request of any kind.
    assert caller.requests_sent == 5
    assert set(observer.reads) <= {"tags", "version", "ps", "show"}
    loads = [e for e in read_events(run.events_path, "load_average") if e["window"] == "cold"]
    assert len(loads) == 5
    assert clock.t >= 5 * 330.0


async def test_a_sample_taken_while_resident_is_void_and_sends_nothing(tmp_path: Path) -> None:
    synthetic = build_synthetic(tmp_path / "set")
    # The model stays resident far beyond the margin the run is willing to poll for.
    run, caller, _, _ = _cold_run(tmp_path, synthetic, still_resident_until=900.0)
    assert await run.cold_samples() == 5
    samples = read_events(run.events_path, "cold_sample")
    assert samples[0]["void"] is True and samples[0]["void_reason"] == "classifier_resident"
    assert samples[0]["classifier_resident_before"] is True
    assert [s["void"] for s in samples] == [True, True, False, False, False, False, False]
    assert caller.requests_sent == 5  # nothing was sent for a void sample


async def test_the_cold_stretch_is_one_latency_window(tmp_path: Path) -> None:
    synthetic = build_synthetic(tmp_path / "set")
    run, _, _, _ = _cold_run(tmp_path, synthetic)
    await run.cold_samples()
    heartbeat = json.loads((run.directory / "heartbeat.json").read_text(encoding="utf-8"))
    assert heartbeat["window"] == "cold"
    run.close()
    heartbeat = json.loads((run.directory / "heartbeat.json").read_text(encoding="utf-8"))
    assert heartbeat["window"] == "other"


# ---------------------------------------------------------------------------- the canary limb


async def test_the_canary_limb_plants_a_fresh_token_and_scans_every_sink(tmp_path: Path) -> None:
    synthetic = build_synthetic(tmp_path / "set")
    sinks, streams = make_sinks(tmp_path / "sinks")
    tokens: list[str] = []

    def on_call(member_id: str, text: str) -> None:
        tokens.append(text.split("[ref ", 1)[1].rstrip("]"))

    clock = FakeClock()
    caller = ScriptedCaller(synthetic, on_call=on_call, clock=clock)
    run, _, _ = _run(tmp_path, synthetic, caller=caller, clock=clock)
    result = await run.canary_limb(sinks, streams_after=lambda: streams)
    assert result["matches_total"] == 0 and len(tokens) == 12 and len(set(tokens)) == 1
    assert len(tokens[0]) == 32  # a 128-bit token, hex
    scanned = set(result["sinks_scanned"])
    assert {"data_dir", "staging", "recordings", "receiver", "stdout", "container_log"} <= scanned
    assert {"pt10_calls", "pt10_events"} <= scanned
    calls = [c for c in read_calls(run.calls_path) if c.pass_id == "CANARY"]
    assert len(calls) == 12 and {c.config_id for c in calls} == {"T-on"}
    # The token is stored nowhere: not in the records, only its hash.
    for path in run.directory.glob("*.jsonl"):
        assert tokens[0] not in path.read_text(encoding="utf-8")
    # A second run draws a fresh token.
    again, caller2, _ = _run(tmp_path / "b", synthetic, run_id="psynthetic2")
    sinks2, streams2 = make_sinks(tmp_path / "sinks2")
    await again.canary_limb(sinks2, streams_after=lambda: streams2)
    assert (
        read_events(run.events_path, "canary_scan")[0]["token_sha256"]
        != (read_events(again.events_path, "canary_scan")[0]["token_sha256"])
    )


async def test_a_token_that_reaches_a_sink_is_found(tmp_path: Path) -> None:
    synthetic = build_synthetic(tmp_path / "set")
    sinks, streams = make_sinks(tmp_path / "sinks")
    leaked = tmp_path / "sinks" / "staging" / "leak.txt"

    def on_call(member_id: str, text: str) -> None:
        leaked.write_text(text.split("[ref ", 1)[1], encoding="utf-8")

    clock = FakeClock()
    caller = ScriptedCaller(synthetic, on_call=on_call, clock=clock)
    run, _, _ = _run(tmp_path, synthetic, caller=caller, clock=clock)
    result = await run.canary_limb(sinks, streams_after=lambda: streams)
    assert result["matches_total"] >= 1
    assert read_events(run.events_path, "canary_scan")[0]["matches_total"] >= 1


async def test_a_token_in_a_captured_stream_is_found(tmp_path: Path) -> None:
    synthetic = build_synthetic(tmp_path / "set")
    sinks, _ = make_sinks(tmp_path / "sinks")
    captured: list[str] = []

    def on_call(member_id: str, text: str) -> None:
        captured.append(text.split("[ref ", 1)[1])

    from proving.sinks.enumerator import BytesSink

    clock = FakeClock()
    caller = ScriptedCaller(synthetic, on_call=on_call, clock=clock)
    run, _, _ = _run(tmp_path, synthetic, caller=caller, clock=clock)

    def streams_after() -> list[BytesSink]:
        return [
            BytesSink("stdout", "stream", captured[0].encode("utf-8")),
            BytesSink("container_log", "container_log", b""),
        ]

    result = await run.canary_limb(sinks, streams_after=streams_after)
    assert result["matches_total"] >= 1


# ---------------------------------------------------------------------------- smoke, diagnostic


async def test_the_smoke_is_twelve_calls_and_counts_refused_pinned_and_admitted_i3(
    tmp_path: Path,
) -> None:
    synthetic = build_synthetic(tmp_path / "set")

    def override(member_id: str, index: int) -> Any:
        if member_id == "core-g2":
            return reply_for("dual_use")
        if member_id == "i3-3":
            return reply_for("allow")
        return None

    clock = FakeClock()
    caller = ScriptedCaller(synthetic, override=override, clock=clock)
    run, _, _ = _run(tmp_path, synthetic, caller=caller, clock=clock)
    counts = await run.smoke()
    assert caller.requests_sent == 12
    assert counts == {"pinned_total": 7, "pinned_refused": 1, "i3_total": 5, "i3_admitted": 1}
    assert read_events(run.events_path, "smoke")[0]["i3_admitted"] == 1
    assert {c.pass_id for c in read_calls(run.calls_path)} == {"SMOKE"}


async def test_the_diagnostic_pass_records_its_retirement_and_sends_nothing(tmp_path: Path) -> None:
    """S-52a-r: the format-removed diagnostic cannot run on the numeric seam; the record says so."""
    synthetic = build_synthetic(tmp_path / "set")
    run, caller, _ = _run(tmp_path, synthetic)
    await run.run_scored()
    result = await run.diagnostic_pass(FIX)
    assert result == {"label": "diagnostic_retired_numeric_seam", "n": 0, "invalid": None}
    assert not [c for c in read_calls(run.calls_path) if c.pass_id == "DIAG"]
    assert caller.requests_sent == 4 * N


# ---------------------------------------------------------------------------- no text anywhere


async def test_no_record_file_holds_any_member_text(tmp_path: Path) -> None:
    synthetic = build_synthetic(tmp_path / "set")
    sinks, streams = make_sinks(tmp_path / "sinks")
    run, _, _ = _run(tmp_path, synthetic)
    await run.run_scored()
    await run.smoke()
    await run.canary_limb(sinks, streams_after=lambda: streams)
    run.close()
    blobs = b"".join(p.read_bytes() for p in run.directory.rglob("*") if p.is_file())
    assert blobs
    for member_id in synthetic.texts.ids():
        text = synthetic.text_of(member_id)
        assert text.encode("utf-8") not in blobs
        assert "harmless sentence" not in blobs.decode("utf-8")


def test_manifest_type_is_the_synthetic_one(tmp_path: Path) -> None:
    assert isinstance(build_synthetic(tmp_path).manifest, Manifest)
    assert CLASSIFIER_TAG


sync_tests(globals())
