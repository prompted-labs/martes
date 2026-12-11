"""Offline self-tests for the PT-1 judges and host runs (plan S-13). Scripted legs; no daemon."""

from __future__ import annotations

from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from cases_selftest_support import BracketedLog

from martes.llm.roles import CHAT_PATH
from proving.cases.counts import DAEMON_LOG_ENV, daemon_log_observer, format_utc
from proving.cases.pt1 import (
    SERIES_CALLS,
    collect_typed_output,
    judge_forced_tool,
    judge_native_output,
    judge_pt1_a,
    judge_typed_output,
    martes_prompts,
    role_prompts,
    run_pt1_a,
    run_pt1_b,
    run_pt1_c,
    run_pt1_d,
    run_pt1_e,
    series_stats,
)

TAG = "deepseek-v4.1-flash:cloud"
NOW = datetime(2026, 11, 27, 10, 15, 0, tzinfo=UTC)
WRITE_UP = "martes.prompt.write_up"
QUERY_SPEC = "martes.prompt.query_spec"


def facts(listed: bool = True, **over: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "endpoint_id": "daemon",
        "chat_path": CHAT_PATH,
        "api_key_literal": "martes-holds-no-key",
        "daemon_version": "0.13.0",
        "pydantic_ai_version": "1.2.3",
        "pydantic_ai_harness_version": "0.68.0",
        "roles": [
            {
                "role": "martes",
                "locality": "remote",
                "tag": TAG,
                "listed": listed,
                "remote_model": "x",
                "remote_host": "y",
                "digest": None,
            },
            {
                "role": "embedding",
                "locality": "local",
                "tag": "embeddinggemma-2:270m",
                "listed": True,
                "remote_model": None,
                "remote_host": None,
                "digest": "sha256:" + "a" * 64,
            },
        ],
    }
    return {**base, **over}


def series(
    prompt: str,
    mode: str = "tool",
    *,
    valid: int = 20,
    retries: int = 0,
    stopped: str | None = None,
    n: int = SERIES_CALLS,
    zone: int = 20,
) -> dict[str, Any]:
    calls = [
        {"index": i, "valid": i <= valid, "retries": 2 if i > valid else retries}
        for i in range(1, n + 1)
    ]
    return {
        "role": "martes",
        "prompt_id": prompt,
        "mode": mode,
        "requested": SERIES_CALLS,
        "stopped": stopped,
        "calls": calls,
        "window": {"zone": [{"model_tag": TAG, "count": zone}]},
    }


class Script:
    """A scripted LegCall: answers by leg name (and optionally label), records the calls."""

    def __init__(self, answers: Mapping[str, Any]) -> None:
        self.answers = dict(answers)
        self.calls: list[tuple[str, str, dict[str, str]]] = []

    def __call__(self, leg: str, label: str, args: Mapping[str, str]) -> Any:
        self.calls.append((leg, label, dict(args)))
        answer = self.answers.get(leg)
        return answer(label, dict(args)) if callable(answer) else answer


# ------------------------------------------------------------------ PT-1 (a)


def test_pt1_a_holds_with_every_fact_and_a_real_call() -> None:
    outcome = judge_pt1_a(facts(), "ollama signin; tag pulled once")
    assert outcome.status == "holds" and outcome.calls
    assert outcome.measures["auth"] == "daemon sign-in; martes holds no key"
    assert outcome.measures["pydantic_ai_version"] == "1.2.3"
    assert outcome.measures["tags"] == [{"role": "martes", "tag": TAG, "listed": True}]


@pytest.mark.parametrize(
    ("over", "method", "failure"),
    [
        ({"endpoint_id": "other"}, "m", "endpoint_not_the_daemon_zone"),
        # the failing value is the deleted native chat path; the rule's subject is the martes
        # role's chat path (the classifier is on /v1 too since the seam moved, S-85)
        ({"chat_path": "/api/chat"}, "m", "martes_chat_path_not_chat_completions"),
        ({"api_key_literal": "real"}, "m", "auth_literal_not_the_fixed_non_secret"),
        ({"pydantic_ai_version": ""}, "m", "pydantic_ai_version_unrecorded"),
        ({}, None, "deepseek_method_unrecorded"),
        ({}, "   ", "deepseek_method_unrecorded"),
    ],
)
def test_pt1_a_falsifiers(over: dict[str, Any], method: str | None, failure: str) -> None:
    outcome = judge_pt1_a(facts(**over), method)
    assert outcome.status == "fails" and failure in outcome.failures


def test_pt1_a_without_a_call_never_holds() -> None:
    outcome = judge_pt1_a(facts(daemon_version=None), "m")
    assert outcome.status == "fails" and "no_real_call_observed" in outcome.failures


def test_pt1_a_remote_tag_must_be_the_cloud_form() -> None:
    roles = facts()["roles"]
    roles[0]["tag"] = "deepseek-v4.1-flash"
    assert "remote_tag_not_cloud_martes" in judge_pt1_a(facts(roles=roles), "m").failures


def test_pt1_a_not_run_without_the_deepseek_tag() -> None:
    outcome = judge_pt1_a(facts(listed=False), "m")
    assert outcome.status == "not_run" and "CP-U1" in (outcome.reason or "")


def test_pt1_a_leg_problems_fail() -> None:
    assert judge_pt1_a(None, "m").failures[0] == "leg_report_missing"
    assert judge_pt1_a({"refused": "x"}, "m").status == "fails"
    run = run_pt1_a(Script({"legs_pt1.facts": facts()}), "note")
    assert run.status == "holds"


# ------------------------------------------------------------------ PT-1 (b)


def test_series_stats_and_the_bar() -> None:
    assert series_stats(series(WRITE_UP)).meets_bar
    stats = series_stats(series(WRITE_UP, valid=19))
    assert stats.valid == 19 and stats.mean_retries == 0.1 and stats.meets_bar
    assert series_stats(series(WRITE_UP, valid=18)).meets_bar is False
    assert series_stats(series(WRITE_UP, retries=2)).meets_bar is False  # mean 2.0 > 1.0
    assert series_stats(series(WRITE_UP, retries=1)).meets_bar is True  # mean exactly 1.0
    assert series_stats(series(WRITE_UP, n=19)).meets_bar is False
    assert series_stats(series(WRITE_UP, stopped="ModelUnavailable")).meets_bar is False


def test_typed_output_holds_per_contract_in_tool_mode() -> None:
    reports = {p: [series(p)] for p in martes_prompts()}
    outcome = judge_typed_output("PT-1.b", reports, martes_prompts())
    assert outcome.status == "holds" and outcome.calls == (f"daemon:{CHAT_PATH}",)
    assert {c["mode_recorded"] for c in outcome.measures["contracts"]} == {"tool"}


def test_typed_output_prompted_fallback_records_prompted_mode() -> None:
    reports = {WRITE_UP: [series(WRITE_UP, valid=10), series(WRITE_UP, "prompted")]}
    outcome = judge_typed_output("PT-1.b", reports, [WRITE_UP])
    assert outcome.status == "holds"
    assert outcome.measures["contracts"][0]["mode_recorded"] == "prompted"


def test_typed_output_fails_when_both_modes_miss_or_prompted_never_ran() -> None:
    both = {WRITE_UP: [series(WRITE_UP, valid=10), series(WRITE_UP, "prompted", valid=10)]}
    assert (
        "write_up_bar_missed_in_both_modes"
        in judge_typed_output("PT-1.b", both, [WRITE_UP]).failures
    )
    only_tool = {WRITE_UP: [series(WRITE_UP, valid=10)]}
    assert (
        "write_up_prompted_fallback_not_run"
        in judge_typed_output("PT-1.b", only_tool, [WRITE_UP]).failures
    )


def test_typed_output_stopped_series_and_missing_contract_fail() -> None:
    stopped = {WRITE_UP: [series(WRITE_UP, valid=3, stopped="DependencyRateLimited", n=3)]}
    out = judge_typed_output("PT-1.b", stopped, [WRITE_UP])
    assert (
        out.status == "fails"
        and "write_up_tool_series_stopped_dependencyratelimited" in out.failures
    )
    assert (
        "query_spec_not_run"
        in judge_typed_output("PT-1.b", stopped, [WRITE_UP, QUERY_SPEC]).failures
    )
    broken = {WRITE_UP: [{"error_type": "LegMissing"}]}
    assert (
        "write_up_leg_raised_leg_raised"
        in judge_typed_output("PT-1.b", broken, [WRITE_UP]).failures
    )


def test_typed_output_without_a_zone_call_never_holds() -> None:
    reports = {WRITE_UP: [series(WRITE_UP, zone=0)]}
    out = judge_typed_output("PT-1.b", reports, [WRITE_UP])
    assert out.status == "fails" and "no_real_call_observed" in out.failures


def test_collect_runs_prompted_only_when_the_tool_bar_is_missed() -> None:
    def answer(label: str, args: dict[str, str]) -> dict[str, Any]:
        good = args["mode"] == "prompted" or args["prompt_id"] == WRITE_UP
        return series(args["prompt_id"], args["mode"], valid=20 if good else 5)

    script = Script({"legs_pt1.series": answer})
    out = collect_typed_output(script, "martes", [WRITE_UP, QUERY_SPEC], label="t")
    assert [r["mode"] for r in out[WRITE_UP]] == ["tool"]
    assert [r["mode"] for r in out[QUERY_SPEC]] == ["tool", "prompted"]
    assert all(a["n"] == "20" and a["role"] == "martes" for _, _, a in script.calls)


def test_collect_does_not_retry_in_the_other_mode_after_a_stop() -> None:
    script = Script(
        {
            "legs_pt1.series": lambda _label, a: series(
                a["prompt_id"], a["mode"], stopped="ModelUnavailable"
            )
        }
    )
    out = collect_typed_output(script, "martes", [WRITE_UP], label="t")
    assert len(out[WRITE_UP]) == 1


def test_run_pt1_b_is_not_run_without_deepseek_and_checks_the_roles() -> None:
    script = Script({"legs_pt1.facts": facts(listed=False)})
    assert run_pt1_b(script).status == "not_run"
    assert [leg for leg, _, _ in script.calls] == ["legs_pt1.facts"]
    full = Script(
        {
            "legs_pt1.facts": facts(),
            "legs_pt1.series": lambda _label, a: series(a["prompt_id"], a["mode"]),
        }
    )
    assert run_pt1_b(full).status == "holds"
    assert set(martes_prompts()) == {WRITE_UP, QUERY_SPEC}
    assert role_prompts("ingestion") and not set(role_prompts("ingestion")) & set(martes_prompts())


# ------------------------------------------------------------------ PT-1 (c)


def window(**over: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "path": CHAT_PATH,
        "started_at": format_utc(NOW),
        "ended_at": format_utc(NOW + timedelta(seconds=4)),
        "zone": [{"model_tag": TAG, "count": 5}],
        "ledger": [{"model_tag": TAG, "count": 5}],
        "ledger_rows": 5,
        "ledger_ok": 5,
        "ledger_failed": 0,
        "dod3_rows_checked": 5,
        "dod3_missing": [],
        "role": "martes",
        "model_tag": TAG,
        "prompts": 2,
        "calls": 5,
        "valid": 5,
        "stopped": None,
    }
    return {**base, **over}


def gin(moment: datetime, method: str, path: str) -> str:
    stamp = moment.strftime("%Y/%m/%d - %H:%M:%S")
    return f'[GIN] {stamp} | 200 | 1ms | 127.0.0.1 | {method} "{path}"'


def gin_log(tmp_path: Path, count: int, script: Any) -> tuple[Any, Any]:
    """The daemon log of one bracketed window: ``count`` chat lines between the brackets the
    real ``bracketed_leg_call`` sends around the counted leg."""
    log = BracketedLog(
        tmp_path / f"server-{count}.log",
        NOW - timedelta(seconds=5),
        NOW + timedelta(seconds=9),
        between=[gin(NOW + timedelta(seconds=i % 4), "POST", CHAT_PATH) for i in range(count)],
    )
    observer = daemon_log_observer({DAEMON_LOG_ENV: str(log.path)}, utc_offset=timedelta(0))
    return log.wrap(script, case_id="PT-1.c"), observer


def test_pt1_c_holds_only_on_equal_terms(tmp_path: Path) -> None:
    script = Script({"legs_pt1.facts": facts(), "legs_pt1.window_series": window()})
    outcome = run_pt1_c(*gin_log(tmp_path, 5, script))
    assert outcome.status == "holds" and outcome.calls == (f"daemon:{CHAT_PATH}",)
    assert script.calls[-1][2] == {"role": "martes", "per_prompt": "5"}
    short = run_pt1_c(
        *gin_log(
            tmp_path,
            4,
            Script({"legs_pt1.facts": facts(), "legs_pt1.window_series": window()}),
        )
    )
    assert (
        short.status == "fails" and "daemon_access_lines_differ_from_zone_counter" in short.failures
    )


def test_pt1_c_other_limbs(tmp_path: Path) -> None:
    assert run_pt1_c(Script({"legs_pt1.facts": facts(listed=False)}), None).status == "not_run"
    missing = Script({"legs_pt1.facts": facts(), "legs_pt1.window_series": None})
    assert run_pt1_c(missing, None).failures == ("leg_report_missing", "no_real_call_observed")
    unobservable = Script({"legs_pt1.facts": facts(), "legs_pt1.window_series": window()})
    out = run_pt1_c(unobservable, None)
    assert out.status == "holds" and out.measures["weakening"] == ["access_line_term_unobservable"]
    nothing = Script(
        {
            "legs_pt1.facts": facts(),
            "legs_pt1.window_series": window(
                zone=[], ledger=[], ledger_rows=0, dod3_rows_checked=0
            ),
        }
    )
    assert run_pt1_c(nothing, None).status == "fails"


# ------------------------------------------------------------------ PT-1 (d), (e)


def test_native_output_is_recorded_with_a_real_status() -> None:
    ok = judge_native_output(
        {
            "model_tag": TAG,
            "response_format": {
                "status": 200,
                "content_is_json_object": True,
                "content_matches_contract": True,
            },
        }
    )
    assert ok.status == "recorded" and ok.measures["native_output"] == "available"
    assert ok.measures["used_by_product"] is False
    assert (
        judge_native_output({"response_format": {"status": 200}}).measures["native_output"]
        == "accepted_not_conformant"
    )
    rejected = judge_native_output({"response_format": {"status": 400}})
    assert rejected.status == "recorded" and rejected.measures["native_output"] == "rejected"


def test_native_output_upstream_error_or_no_status_fails() -> None:
    assert judge_native_output({"response_format": {"status": 503}}).failures == (
        "probe_upstream_error",
    )
    none = judge_native_output({"response_format": {}})
    assert none.status == "fails" and "no_real_call_observed" in none.failures
    assert judge_native_output(None).status == "fails"


def probe(
    status: int, names: list[str] | None = None, *, tool_calls: bool = False
) -> dict[str, Any]:
    return {"status": status, "tool_call_names": names or [], "tool_calls": tool_calls}


@pytest.mark.parametrize(
    ("forced", "none", "classification", "mode"),
    [
        (probe(200, ["final_result"], tool_calls=True), probe(200), "accepted", "tool"),
        (
            probe(200, ["final_result"], tool_calls=True),
            probe(200, ["final_result"], tool_calls=True),
            "ignored",
            "tool",
        ),
        (probe(200), probe(200), "ignored", "tool"),
        (probe(400), probe(200), "rejected", "prompted"),
        (probe(422), probe(400), "rejected", "prompted"),
    ],
)
def test_forced_tool_classification(
    forced: dict[str, Any], none: dict[str, Any], classification: str, mode: str
) -> None:
    outcome = judge_forced_tool({"model_tag": TAG, "forced": forced, "none": none})
    assert outcome.status == "recorded"
    assert outcome.measures["forced_tool_parameter"] == classification
    assert outcome.measures["product_output_mode"] == mode


def test_forced_tool_upstream_errors_and_missing_calls_fail() -> None:
    out = judge_forced_tool({"forced": probe(429), "none": probe(200)})
    assert out.status == "fails" and "forced_probe_upstream_error" in out.failures
    out = judge_forced_tool({"forced": probe(200), "none": probe(500)})
    assert "none_probe_upstream_error" in out.failures
    empty = judge_forced_tool({"forced": {}, "none": {}})
    assert empty.status == "fails" and "no_real_call_observed" in empty.failures


def test_probe_runs_need_the_deepseek_tag() -> None:
    absent = Script({"legs_pt1.facts": facts(listed=False)})
    assert run_pt1_d(absent).status == "not_run" and run_pt1_e(absent).status == "not_run"
    d = Script(
        {"legs_pt1.facts": facts(), "legs_pt1.native_probe": {"response_format": {"status": 200}}}
    )
    assert run_pt1_d(d).status == "recorded"
    e = Script(
        {
            "legs_pt1.facts": facts(),
            "legs_pt1.tool_probe": {"forced": probe(400), "none": probe(200)},
        }
    )
    assert run_pt1_e(e).measures["forced_tool_parameter"] == "rejected"
    lost = Script({"legs_pt1.facts": facts(), "legs_pt1.native_probe": None})
    assert run_pt1_d(lost).status == "fails"
