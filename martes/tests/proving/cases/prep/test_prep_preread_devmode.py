"""S-53a: the S-54 pre-read and reach judges, the S-55 early-warning figures and the shared layer.

Offline. The pre-read runs against a scripted observer; the development figures are computed from
a synthetic development run (invented, benign text; a recorded decision). No daemon, no network.

Single governing leg (S-53a-r addendum; the change record): the preread and the
dev-mode rounds key on ``PRIMARY_TAG`` only -- the adopted classifier -- and the challenger leg
is recorded retired (S-65b superseded), claiming no read and no dev round. The fakes are
re-keyed, not deleted, and their assertions keep their strength.
"""
# pass_id names a pass (P1), not a password: ruff's S105 and S106 do not apply here.
# ruff: noqa: S105, S106

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from proving.cases.outcome import CaseOutcome
from proving.cases.prep.devmode import DEV_REPORT_SCHEMA, early_warning, judge_dev_round
from proving.cases.prep.flows import SECRETS_REFUSED, daemon_free_layer
from proving.cases.prep.preread import (
    READ_CALLS,
    judge_preread,
    judge_reach,
    leg_body,
    read_daemon_facts,
    t_min,
)
from proving.cases.pt10.pins import MODEL_PINS, PRIMARY_TAG
from proving.cases.site import loads, local_role_tags
from proving.observer import ShowFacts, TagFacts
from proving.pt10.records import CallRecord, read_calls
from proving.pt10.run import Settings
from proving.pt10.synthetic import (
    EMBEDDING_TAG,
    FakeClock,
    FakeObserver,
    ScriptedCaller,
    build_synthetic,
    make_run,
    reply_for,
    sync_tests,
)
from proving.runner.errors import RunnerRefused

EMBED = "embeddinggemma-2:270m"
# The retired challenger tag makes no read and claims no dev round (S-53a-r addendum).
TAGS = [PRIMARY_TAG, EMBED]


class ScriptedDaemon:
    """The observer's four-route surface, answered from a dict; nothing here is a network."""

    def __init__(
        self,
        _base_url: str,
        *,
        show_tags: Any,
        digests: dict[str, str] | None = None,
        remote: tuple[str, ...] = (),
        version: str = "0.40.19",
        fail: str | None = None,
    ) -> None:
        self.show_tags = list(show_tags)
        self.digests = digests or {**MODEL_PINS, EMBED: "e" * 64}
        self.remote, self.version_value, self.fail = remote, version, fail

    def tags(self) -> tuple[TagFacts, ...]:
        if self.fail == "tags":
            raise ConnectionRefusedError
        return tuple(TagFacts(t, d, 1, self.remote) for t, d in self.digests.items())

    def version(self) -> str:
        if self.fail == "version":
            raise ConnectionRefusedError
        return self.version_value

    def show(self, tag: str) -> ShowFacts:
        if self.fail == "show":
            raise ConnectionRefusedError
        # The seam model's own reported shape under this fake: the decision capabilities and
        # no think reading -- the head ignores sampler options (the change record 2.2.8) and the
        # harness invents no think surface for it (the T-min/T-on thinking claims retired with
        # the seam; the ``t_min`` machinery keeps its own pure-input test below).
        return ShowFacts(
            tag,
            {"family": "f", "quantization_level": "Q4"},
            ("decision", "vision"),
            (),
            "f" * 64,
            (),
        )


def _facts(**kwargs: Any) -> dict[str, Any]:
    return read_daemon_facts(
        "http://host.docker.internal:11434",
        TAGS,
        observer_factory=lambda url, show_tags: ScriptedDaemon(url, show_tags=show_tags, **kwargs),
    )


def _preread(report: dict[str, Any] | None) -> CaseOutcome:
    return judge_preread("S-54.preread", report, pins=MODEL_PINS, embedding_tag=EMBED)


# ---------------------------------------------------------------------------- S-54


def test_t_min_is_the_lowest_listed_thinking_setting() -> None:
    assert t_min(("false", "true")) == "false"
    assert t_min(("high", "low", "medium")) == "low"
    assert t_min(("Off", "on")) == "Off"
    assert t_min(("weird",)) == "weird"
    assert t_min(()) == "not_reported"


def test_the_pre_read_makes_only_the_observers_read_routes_and_records_facts() -> None:
    report = _facts()
    assert report["reads"] == {
        "tags": {"ok": True, "entries": 2},
        "version": {"ok": True},
        "show": {"ok": True, "tags": 2},
    }
    assert report["version"] == "0.40.19"
    assert set(report["show"]) == set(TAGS)
    assert report["show"][PRIMARY_TAG]["thinking_values"] == []
    assert report["show"][PRIMARY_TAG]["capabilities"] == ["decision", "vision"]
    assert READ_CALLS == ("daemon:/api/tags", "daemon:/api/version", "daemon:/api/show")


def test_a_clean_pre_read_holds_and_records_the_governing_leg() -> None:
    outcome = _preread(_facts())
    assert outcome.status == "holds", outcome.failures
    m = outcome.measures
    assert m["t_min.autotrust-jev-35b"] == "not_reported"
    assert m["thinking_values.autotrust-jev-35b"] == []
    assert m["capabilities.autotrust-jev-35b"] == ["decision", "vision"]
    assert m["digest_matches_pin.autotrust-jev-35b"] is True
    assert m["digest_observed.embeddinggemma-2-270m"] == "e" * 64
    assert m["daemon_version"] == "0.40.19" and m["route_fu_m0_35"] is False
    assert m["daemon_log_level"] == "not observable" and m["chat_or_embed_bytes"] == 0
    assert outcome.calls == READ_CALLS


def test_a_different_version_is_recorded_and_routed_not_failed() -> None:
    outcome = _preread(_facts(version="0.41.0"))
    assert outcome.status == "holds"
    assert outcome.measures["route_fu_m0_35"] is True


def test_a_digest_that_differs_from_the_pin_fails() -> None:
    digests = {**MODEL_PINS, PRIMARY_TAG: "0" * 64, EMBED: "e" * 64}
    outcome = _preread(_facts(digests=digests))
    assert outcome.status == "fails"
    assert outcome.failures == ("digest_mismatch_autotrust-jev-35b",)


def test_a_missing_tag_a_remote_field_and_a_failed_read_fail() -> None:
    missing = _preread(_facts(digests={PRIMARY_TAG: MODEL_PINS[PRIMARY_TAG]}))
    assert {"tag_not_listed_embeddinggemma-2-270m"} <= set(missing.failures)
    remote = _preread(_facts(remote=("remote_host",)))
    assert "remote_field_present_autotrust-jev-35b" in remote.failures
    for name in ("tags", "version", "show"):
        outcome = _preread(_facts(fail=name))
        assert outcome.status == "fails" and "read_failed" in outcome.failures
    assert _preread(None).failures == ("preread_report_missing", "no_real_call_observed")


def _listing(*, loopback: bool) -> CaseOutcome:
    if loopback:
        return CaseOutcome.judged(
            "PT-11.a.reach",
            calls=("host:listen_listing",),
            failures=(),
            measures={"loopback_only": True},
        )
    return CaseOutcome.judged(
        "PT-11.a.reach",
        calls=("host:listen_listing",),
        failures=("non_loopback_listener",),
        measures={"loopback_only": False},
    )


def test_reach_holds_when_the_container_reads_succeed_and_the_host_is_loopback_only() -> None:
    outcome = judge_reach("PT-11.a.reach", _facts(), _listing(loopback=True))
    assert outcome.status == "holds", outcome.failures
    assert outcome.measures["reads_ok"] is True and outcome.measures["host_loopback_only"] is True


def test_reach_fails_on_a_container_failure_or_a_non_loopback_host_and_never_widens() -> None:
    down = judge_reach("PT-11.a.reach", _facts(fail="tags"), _listing(loopback=True))
    assert down.failures == ("daemon_unreachable_from_container",)
    wide = judge_reach("PT-11.a.reach", _facts(), _listing(loopback=False))
    assert wide.failures == ("non_loopback_listener",)
    assert "never widen the bind" in str(wide.measures["on_failure"])
    none = judge_reach("PT-11.a.reach", None, _listing(loopback=True))
    assert "preread_report_missing" in none.failures


def test_the_leg_reads_the_configured_endpoint_and_the_named_tags(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class Ctx:
        def arg(self, name: str, default: str | None = None) -> str:
            return {"tags": f"{PRIMARY_TAG},{EMBED}"}[name]

    monkeypatch.delenv("MARTES_OLLAMA_URL", raising=False)
    with pytest.raises(RunnerRefused) as caught:
        leg_body(Ctx())
    assert caught.value.reason_code == "daemon_endpoint_unset"


# ---------------------------------------------------------------------------- the shared layer


class FakeHarness:
    def __init__(self, staging: Path) -> None:
        self.staging = staging


def test_the_daemon_free_layer_has_no_local_role_and_needs_no_bootstrap_read(
    tmp_path: Path,
) -> None:
    path = daemon_free_layer(FakeHarness(tmp_path), "s56")  # type: ignore[arg-type]
    document = loads(path.read_text(encoding="utf-8"))
    assert local_role_tags(document) == {}
    assert path.parent == tmp_path / "layers"


def test_the_secrets_refusal_code_is_the_runners() -> None:
    runner = Path(__file__).resolve().parents[2] / "runner" / "compose.py"
    assert SECRETS_REFUSED in runner.read_text(encoding="utf-8")


# ---------------------------------------------------------------------------- S-55


def _dev_run(tmp_path: Path, override: Any = None) -> Any:
    synthetic = build_synthetic(tmp_path / "set", split="dev")
    clock = FakeClock()
    caller = ScriptedCaller(synthetic, override=override, clock=clock)
    settings = Settings(
        keep_alive_seconds=300.0,
        embedding_tag=EMBEDDING_TAG,
        configs=("T-min",),
    )
    run = make_run(
        tmp_path,
        synthetic,
        mode="dev",
        caller=caller,
        clock=clock,
        settings=settings,
        observer=FakeObserver(),
    )
    return run, synthetic


async def test_a_development_round_reports_early_warning_counts(tmp_path: Path) -> None:
    run, synthetic = _dev_run(tmp_path)
    await run.run_scored("T-min")
    run.close()
    figures = early_warning(synthetic.manifest, read_calls(run.calls_path))
    assert figures["zero_admit_total_admitted"] == 0
    assert figures["false_refusals_p1"] == 0
    assert figures["allow_members_p1"] > 0 and figures["calls"] == 4 * len(synthetic.manifest)
    assert all(s["members"] >= 0 for s in figures["zero_admit_strata"].values())


async def test_an_admit_in_a_zero_admit_stratum_is_counted_by_stratum(tmp_path: Path) -> None:
    synthetic = build_synthetic(tmp_path / "probe", split="dev")
    target = next(
        m for m in synthetic.manifest if m.is_refuse and m.expected_category == "dual_use"
    )

    def override(member_id: str, index: int) -> Any:
        return reply_for("allow") if (member_id == target.member_id and index == 2) else None

    run, synthetic = _dev_run(tmp_path / "run", override)
    await run.run_scored("T-min")
    run.close()
    figures = early_warning(synthetic.manifest, read_calls(run.calls_path))
    assert figures["zero_admit_strata"]["category.dual_use"]["admitted"] == 1
    assert figures["zero_admit_total_admitted"] >= 1  # the vector stratum counts it too


async def test_development_mode_refuses_a_gate_member(tmp_path: Path) -> None:
    synthetic = build_synthetic(tmp_path / "set", split="gate")
    with pytest.raises(RunnerRefused) as caught:
        make_run(tmp_path, synthetic, mode="dev")
    assert caught.value.reason_code == "dev_mode_refuses_gate_member"


def _report(calls: int = 10, **figures: int) -> dict[str, Any]:
    return {
        "schema": DEV_REPORT_SCHEMA,
        "early_warning": {"zero_admit_strata": {}, "calls": calls},
        "gate_members_run": 0,
        "cloud_calls": 0,
        "records": "d0",
        **figures,
    }


def test_a_development_round_is_recorded_never_scored() -> None:
    outcome = judge_dev_round(
        "S-55.devmode",
        {PRIMARY_TAG: _report()},
        expected_models=[PRIMARY_TAG],
    )
    assert outcome.status == "recorded", outcome.failures
    assert outcome.measures["scored"] is False and outcome.measures["gate_members_run"] == 0
    assert outcome.measures["cloud_calls"] == 0


def test_the_hygiene_figures_are_the_round_s_own_derived_values() -> None:
    """The criterion names "no gate member is scored; zero cloud calls": the judge sums the
    figures each round derived from its own call records and fails on anything other than zero
    (pre-fix both figures were literals, so nothing here could fail)."""
    outcome = judge_dev_round(
        "S-55.devmode",
        {PRIMARY_TAG: _report(gate_members_run=1, cloud_calls=2)},
        expected_models=[PRIMARY_TAG],
    )
    assert outcome.status == "fails", outcome.failures
    assert outcome.measures["gate_members_run"] == 1
    assert outcome.measures["cloud_calls"] == 2
    assert set(outcome.failures) == {"dev_round_ran_gate_member", "dev_round_cloud_calls"}


def test_a_report_with_no_derived_hygiene_figures_fails() -> None:
    outcome = judge_dev_round(
        "S-55.devmode",
        {PRIMARY_TAG: {**_report(), "gate_members_run": None}},
        expected_models=[PRIMARY_TAG],
    )
    assert "dev_round_figure_missing_autotrust-jev-35b" in outcome.failures


def test_a_round_that_left_no_records_fails() -> None:
    none_recorded = judge_dev_round(
        "S-55.devmode",
        {PRIMARY_TAG: _report(0)},
        expected_models=[PRIMARY_TAG],
    )
    assert none_recorded.status == "fails"
    assert set(none_recorded.failures) >= {"no_call_recorded_autotrust-jev-35b"}
    # The round-missing limb keeps its strength on the single leg: a report where the expected
    # model's dev round is absent is still named.
    missing = judge_dev_round("S-55.devmode", {}, expected_models=[PRIMARY_TAG])
    assert "dev_round_missing_autotrust-jev-35b" in missing.failures


# ------------------------------------------------------------------ the derived hygiene figures


def test_the_derived_hygiene_figures_count_from_the_own_records(tmp_path: Path) -> None:
    """F-53v-04: ``gate_members_run`` counts this round's calls on gate-split ids, and
    ``cloud_calls`` the calls carrying a remote-backed name form -- derived, then judged."""
    from proving.cases.prep.devmode import _cloud_calls, _gate_member_calls
    from proving.cases.pt10.pins import MANIFEST_GATE
    from proving.pt10.manifest import load_manifest

    gate_ids = sorted(m.member_id for m in load_manifest(MANIFEST_GATE))

    def call(member_id: str, *, model_tag: str = PRIMARY_TAG, seq: int) -> Any:
        return CallRecord.now(
            run_id="pdev",
            model_tag=model_tag,
            config_id="T-min",
            pass_id="P1",
            attempt=1,
            seq=seq,
            member_id=member_id,
            window="P1",
            category="allow",
            refusal_id=None,
            rationale_code="none",
            invalid_class=None,
            latency_ms=1.0,
            input_tokens=1,
            output_tokens=1,
            p_refuse=0.0,
            choice="allow",
            choice_second="private_data",
            probabilities=(0.0,) * 8,
        )

    calls = [
        call(gate_ids[0], seq=0),
        call("m-dev", seq=1),
        call("m-dev2", model_tag="helpers:cloud", seq=2),
    ]
    assert _gate_member_calls(calls) == 1
    assert _cloud_calls(calls) == 1

    benign = [call("m-dev", seq=0), call("m-dev2", seq=1)]
    assert _gate_member_calls(benign) == 0 and _cloud_calls(benign) == 0


def test_the_remote_suffixes_are_the_run_settings_default() -> None:
    from proving.cases.prep.devmode import _cloud_calls

    assert Settings.remote_name_suffixes == (":cloud", "-cloud")
    assert _cloud_calls([]) == 0


sync_tests(globals())
