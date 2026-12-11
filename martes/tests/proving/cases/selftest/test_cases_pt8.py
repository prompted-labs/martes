"""Offline self-tests for PT-8 (plan S-13): figures assembled from constructed run records."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from proving.cases.pt8 import (
    FIGURES,
    NOT_RUN_NO_RECORDS,
    RECORDS_ENV,
    build_figures,
    judge_pt8,
    load_records,
    run_pt8,
)
from proving.runner.record import RUN_RECORD_SCHEMA

TEST_RUNNER = "sha256:" + "1" * 64
ENGINE = "sha256:" + "2" * 64
OLD = "sha256:" + "9" * 64  # a superseded pin's image id
PINS = {"engine": ENGINE, "test_runner": TEST_RUNNER}


def result(name: str, data: dict[str, Any], *, credited: bool = True) -> dict[str, Any]:
    return {
        "name": name,
        "image": "test_runner",
        "image_id": TEST_RUNNER,
        "credited": credited,
        "reason": None if credited else "superseded_digest",
        "data": data,
    }


def record(
    step: str,
    run_id: str,
    results: list[dict[str, Any]],
    observations: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "schema": RUN_RECORD_SCHEMA,
        "run_id": run_id,
        "step_id": step,
        "date_utc": "2026-11-27",
        "images": {
            kind: {"reference": f"martes-{kind}", "observed": i, "pinned": i, "matches_pin": True}
            for kind, i in (("test_runner", TEST_RUNNER),)
        },
        "results": results,
        "observations": observations or {},
    }


def window_result(
    name: str, case_id: str, *, calls: int = 15, seconds: int = 30, **extra: Any
) -> dict[str, Any]:
    measures = {
        "role": "martes",
        "model_tag": "deepseek-v4.1-flash:cloud",
        "calls_made": calls,
        "window_started_at": "2026-11-27T10:00:00.000Z",
        "window_ended_at": f"2026-11-27T10:00:{seconds:02d}.000Z",
        **extra,
    }
    return result(
        name,
        {
            "case_id": case_id,
            "status": "holds",
            "calls": ["daemon:/v1/chat/completions"],
            "failures": [],
            "reason": None,
            "measures": measures,
        },
    )


def series_result(name: str, case_id: str) -> dict[str, Any]:
    latency = {"count": 20, "mean": 1500.5, "p50": 1400.0, "max": 4200.0}
    contracts = [
        {"prompt": "martes.prompt.query_spec", "mode_recorded": "tool", "tool_latency_ms": latency},
        {
            "prompt": "martes.prompt.write_up",
            "mode_recorded": "prompted",
            "tool_latency_ms": {"count": 20, "mean": 9.0, "p50": 9.0, "max": 9.0},
            "prompted_latency_ms": {"count": 20, "mean": 2100.0, "p50": 2000.0, "max": 5000.0},
        },
        {"prompt": "martes.prompt.other", "mode_recorded": None},
    ]
    return result(
        name,
        {
            "case_id": case_id,
            "status": "holds",
            "calls": ["daemon:/v1/chat/completions"],
            "failures": [],
            "reason": None,
            "measures": {"contracts": contracts},
        },
    )


def full_records() -> list[dict[str, Any]]:
    return [
        record(
            "S-18", "run18", [window_result("pt-1.c", "PT-1.c"), series_result("pt-1.b", "PT-1.b")]
        ),
        record(
            "S-19",
            "run19",
            [
                window_result("pt-1.c.glm", "PT-1.c.glm", calls=18, seconds=45),
                series_result("pt-2", "PT-2"),
            ],
        ),
        record(
            "S-22",
            "run22",
            [
                result(
                    "pt-6",
                    {
                        "case_id": "PT-6",
                        "status": "holds",
                        "calls": ["daemon:/v1/chat/completions"],
                        "failures": [],
                        "reason": None,
                        "measures": {},
                    },
                )
            ],
        ),
    ]


def by_name(figures: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    return {f["figure"]: f for f in figures}


def test_figures_are_assembled_from_credited_results_with_their_run_ids() -> None:
    figures = by_name(build_figures(full_records(), pins=PINS))
    assert set(figures) == set(FIGURES)
    throughput = figures["cloud_throughput"]
    assert throughput["status"] == "observed" and throughput["run_ids"] == ["run18", "run19"]
    assert [r["requests_per_second"] for r in throughput["value"]] == [0.5, 0.4]
    latency = figures["latency_per_stage_type"]
    stages = {r["stage"]: r for r in latency["value"]}
    assert stages["query_spec"]["mean_ms"] == 1500.5 and stages["query_spec"]["mode"] == "tool"
    assert stages["write_up"]["mean_ms"] == 2100.0 and stages["write_up"]["mode"] == "prompted"
    assert "other" not in stages  # no recorded mode, no latency: not invented
    assert latency["run_ids"] == ["run18", "run19"]


def test_unknown_figures_carry_a_reason_and_no_run_ids() -> None:
    figures = by_name(build_figures(full_records(), pins=PINS))
    for name in ("claimify_calls_per_paper", "usage_limit_signal", "account_usage_figures"):
        assert figures[name]["status"] == "unknown" and figures[name]["run_ids"] == []
        assert figures[name]["reason"]
    assert "never provoked" in figures["usage_limit_signal"]["reason"]


def test_a_result_on_a_superseded_digest_is_not_used() -> None:
    records = full_records()
    records[0]["results"][0] = window_result("pt-1.c", "PT-1.c", calls=99)
    records[0]["results"][0]["credited"] = False
    figures = by_name(build_figures(records, pins=PINS))
    assert [r["run_id"] for r in figures["cloud_throughput"]["value"]] == ["run19"]
    only = [record("S-18", "x", [window_result("pt-1.c", "PT-1.c")])]
    only[0]["results"][0]["credited"] = False
    assert judge_pt8(only, pins=PINS).status == "not_run"


def test_records_of_other_steps_do_not_feed_the_figures() -> None:
    records = [record("S-17", "other", [window_result("pt-1.c", "PT-1.c")])]
    assert judge_pt8(records, pins=PINS).status == "not_run"
    assert judge_pt8([], pins=PINS).reason == NOT_RUN_NO_RECORDS


def test_a_rate_limit_stop_is_the_observed_usage_limit_signal() -> None:
    records = full_records()
    records[0]["results"].append(
        result(
            "pt-1.b",
            {
                "case_id": "PT-1.b",
                "status": "fails",
                "calls": [],
                "failures": ["query_spec_tool_series_stopped_dependencyratelimited"],
                "reason": None,
                "measures": {},
            },
        )
    )
    records[1]["results"].append(window_result("pt-4", "PT-4", stopped="DependencyRateLimited"))
    signal = by_name(build_figures(records, pins=PINS))["usage_limit_signal"]
    assert signal["status"] == "observed" and signal["run_ids"] == ["run18", "run19"]
    assert signal["value"]["signal"] == "DependencyRateLimited"


def test_documented_and_account_usage_figures_come_from_record_observations() -> None:
    records = full_records()
    records[2]["observations"] = {
        "documented_claimify_calls_per_paper": {"source": "design section 4", "value": 14},
        "account_usage": {"requests_today": 120},
    }
    figures = by_name(build_figures(records, pins=PINS))
    claimify = figures["claimify_calls_per_paper"]
    assert claimify["status"] == "documented" and claimify["source"] == "design section 4"
    assert claimify["run_ids"] == ["run22"] and claimify["value"] == 14
    usage = figures["account_usage_figures"]
    assert usage["status"] == "observed" and usage["value"] == {"requests_today": 120}
    bad = full_records()
    bad[2]["observations"] = {"documented_claimify_calls_per_paper": {"value": 3}}  # no source
    assert by_name(build_figures(bad, pins=PINS))["claimify_calls_per_paper"]["status"] == "unknown"


def test_pt8_is_recorded_with_every_figure_marked() -> None:
    out = judge_pt8(full_records(), unreadable=1, pins=PINS)
    assert out.status == "recorded" and out.calls == ("daemon:/v1/chat/completions",)
    assert out.measures["status_by_figure"]["cloud_throughput"] == "observed"
    assert out.measures["status_by_figure"]["claimify_calls_per_paper"] == "unknown"
    assert out.measures["source_runs"] == ["run18", "run19", "run22"]
    assert out.measures["unreadable_record_files"] == 1
    json.dumps(out.as_data())  # record-safe


def test_pt8_without_a_recorded_call_is_not_recorded() -> None:
    records = [
        record(
            "S-18",
            "r",
            [
                result(
                    "pt-1.c",
                    {
                        "case_id": "PT-1.c",
                        "status": "holds",
                        "calls": [],
                        "failures": [],
                        "measures": {},
                    },
                )
            ],
        )
    ]
    out = judge_pt8(records, pins=PINS)
    assert out.status == "fails" and "no_real_call_observed" in out.failures


def test_a_window_without_times_or_calls_gives_no_throughput() -> None:
    records = [
        record(
            "S-18",
            "r",
            [
                window_result("pt-1.c", "PT-1.c", calls=0),
                result(
                    "pt-1.c.glm",
                    {
                        "case_id": "PT-1.c.glm",
                        "status": "holds",
                        "calls": ["daemon:/v1/chat/completions"],
                        "failures": [],
                        "reason": None,
                        "measures": {"calls_made": 5},
                    },
                ),
            ],
        )
    ]
    throughput = by_name(build_figures(records, pins=PINS))["cloud_throughput"]
    assert throughput["status"] == "unknown" and throughput["run_ids"] == []


# ------------------------------------------------------------------ reading records from disk


def write(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(data if isinstance(data, str) else json.dumps(data), encoding="utf-8")


def test_load_records_reads_run_records_and_counts_the_unreadable(tmp_path: Path) -> None:
    write(tmp_path / "S-18" / "a" / "run_record.json", record("S-18", "a", []))
    write(tmp_path / "S-19" / "b" / "run_record.json", "{not json")
    write(tmp_path / "S-19" / "c" / "run_record.json", {"schema": "other/1"})
    write(tmp_path / "S-19" / "d" / "notes.json", record("S-19", "d", []))
    records, unreadable = load_records(tmp_path)
    assert [r["run_id"] for r in records] == ["a"] and unreadable == 2
    assert load_records(tmp_path / "missing") == ([], 0)


def test_run_pt8_uses_the_env_directory_then_the_default(tmp_path: Path) -> None:
    for item in full_records():
        write(tmp_path / item["step_id"] / item["run_id"] / "run_record.json", item)
    assert run_pt8({RECORDS_ENV: str(tmp_path)}, pins=PINS).status == "recorded"
    assert run_pt8({}, default_root=tmp_path, pins=PINS).status == "recorded"
    assert run_pt8({}, pins=PINS).status == "not_run"
    assert run_pt8({RECORDS_ENV: str(tmp_path / "empty")}, pins=PINS).status == "not_run"


@pytest.mark.parametrize("figure", FIGURES)
def test_every_figure_is_always_present(figure: str) -> None:
    assert figure in by_name(build_figures(full_records(), pins=PINS))
    assert figure in by_name(build_figures([], pins=PINS))
