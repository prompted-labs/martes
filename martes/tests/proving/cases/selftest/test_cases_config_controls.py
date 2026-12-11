"""Offline self-tests for the F-32 and DoD 2 C-01 judges (plan S-13).

Both engine programs are run for real in subprocesses (no network: every case refuses at startup,
before any client exists), their output is read back through ``summarise_run`` and judged; so the
shapes the judges parse are the shapes the programs emit and the product's real C-01 answers.
Falsifiers are then planted into recorded-shape copies.
"""

from __future__ import annotations

import dataclasses
import os
import secrets
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from test_cases_engine_controls import make_run, result_line

from proving.cases.config_controls import (
    C01_GROUPS,
    f32_cases,
    judge_c01,
    judge_f32,
    label_of,
)
from proving.cases.engine_controls import RunSummary, summarise_run

MARTES = Path(__file__).resolve().parents[4]
PROGRAMS = MARTES / "tests" / "proving" / "cases" / "engine"
SITE = MARTES / "deploy" / "site.example.toml"
AUDIT = "CANARY-" + "a" * 40
CREDENTIALS = {
    "MARTES_AUDIT_KEY": AUDIT,
    "MARTES_MP_KEY": "CANARY-" + "b" * 40,
    "MARTES_OPENALEX_KEY": "CANARY-" + "c" * 40,
    "MARTES_SEARCH_KEY": "CANARY-" + "d" * 40,
    "MARTES_QDRANT_KEY": "CANARY-" + "e" * 40,
    "MARTES_CONTACT_ADDRESS": "CANARY-" + "f" * 40,
}


def run_program(
    name: str, args: tuple[str, ...], url: str, home: Path, markers: tuple[str, ...] = ()
) -> RunSummary:
    env = {
        "PATH": os.environ.get("PATH", ""),
        "PYTHONPATH": str(MARTES / "src"),
        "HOME": str(home),
        "MARTES_SITE_CONFIG": str(SITE),
        "MARTES_OLLAMA_URL": url,
        **CREDENTIALS,
    }
    done = subprocess.run(  # noqa: S603 - fixed interpreter and repository program
        [sys.executable, "-c", (PROGRAMS / f"{name}.py").read_text(encoding="utf-8"), *args],
        cwd=home,
        env=env,
        capture_output=True,
        check=False,
        timeout=180,
    )
    run = make_run(exit_code=done.returncode, stdout=done.stdout, stderr=done.stderr)
    return summarise_run(run, canaries_for(*CREDENTIALS.values()), markers)


def canaries_for(*values: str) -> Any:
    from proving.sinks.canary import CanarySet

    return CanarySet(list(values))


@pytest.fixture(scope="module")
def cases() -> Any:
    return f32_cases(secrets.token_hex(6))


@pytest.fixture(scope="module")
def f32_runs(cases: Any, tmp_path_factory: pytest.TempPathFactory) -> dict[str, RunSummary]:
    runs: dict[str, RunSummary] = {}
    for case in cases:
        home = tmp_path_factory.mktemp(case.name)
        url = case.url or "http://host.docker.internal:11434"
        env_args = case.args
        runs[case.name] = run_program("prog_f32_cases", env_args, url, home, case.markers)
    return runs


@pytest.fixture(scope="module")
def c01_runs(tmp_path_factory: pytest.TempPathFactory) -> dict[str, RunSummary]:
    return {
        g: run_program(
            "prog_c01_cases", (g,), "http://localhost:11434", tmp_path_factory.mktemp(f"c01{g}")
        )
        for g in C01_GROUPS
    }


def test_programs_compile() -> None:
    for name in ("prog_f32_cases", "prog_c01_cases"):
        compile((PROGRAMS / f"{name}.py").read_text(encoding="utf-8"), name, "exec")


# ------------------------------------------------------------------------------- F-32


def test_eleven_cases_with_unique_markers_and_labels(cases: Any) -> None:
    assert len(cases) == 11
    assert len({m for c in cases for m in c.markers}) == sum(len(c.markers) for c in cases)
    assert all(label_of(c.name) for c in cases)
    env_case = next(c for c in cases if c.name == "env_ollama_host")
    assert env_case.args[0] == "env_ollama_host" and env_case.args[1].startswith("OLLAMA_HOST=")


def test_f32_holds_against_the_real_loader(cases: Any, f32_runs: dict[str, RunSummary]) -> None:
    outcome = judge_f32(cases, f32_runs)
    assert outcome.status == "holds", outcome.failures
    assert outcome.measures["cases_refused_at_startup"] == 11
    assert outcome.measures["marker_occurrences"] == 0
    assert len(outcome.calls) == 11


def with_fields(run: RunSummary, command: str, **fields: Any) -> RunSummary:
    lines = tuple(
        dataclasses.replace(line, fields={**line.fields, **fields})
        if line.command == command
        else line
        for line in run.results
    )
    return dataclasses.replace(run, results=lines)


def test_f32_falsifiers(cases: Any, f32_runs: dict[str, RunSummary]) -> None:
    runs = dict(f32_runs)
    runs["env_ollama_host"] = dataclasses.replace(runs["env_ollama_host"], marker_hits=1)
    runs["url_lan_address"] = with_fields(runs["url_lan_address"], "f32_case", connects=1)
    runs["env_openai_base_url"] = with_fields(
        runs["env_openai_base_url"], "config_show", status="complete"
    )
    runs["url_public_name"] = with_fields(runs["url_public_name"], "f32_case", exit_code=0)
    del runs["env_ollama_api_key"]
    outcome = judge_f32(cases, runs)
    assert outcome.status == "fails"
    assert {
        "value_in_output_env_ollama_host",
        "byte_may_have_left_the_engine_url_lan_address",
        "not_refused_at_startup_env_openai_base_url",
        "not_refused_at_startup_url_public_name",
        "case_not_run_env_ollama_api_key",
    } <= set(outcome.failures)


def test_f32_wrong_error_type_is_not_a_refusal(cases: Any, f32_runs: dict[str, RunSummary]) -> None:
    runs = dict(f32_runs)
    runs["url_ollama_cloud"] = with_fields(
        runs["url_ollama_cloud"], "config_show", error_type="ConfigInvalid"
    )
    assert "not_refused_at_startup_url_ollama_cloud" in judge_f32(cases, runs).failures
    assert judge_f32(cases, {}).status == "fails"


# ------------------------------------------------------------------------------- C-01


def test_c01_holds_against_the_real_loader(c01_runs: dict[str, RunSummary]) -> None:
    outcome = judge_c01(c01_runs)
    assert outcome.status == "holds", outcome.failures
    assert outcome.measures["scenarios_seen"] >= 11 * 2 + 8
    assert outcome.measures["show_keys"] >= 26


def replace_scenario(run: RunSummary, scenario: str, **fields: Any) -> RunSummary:
    changed = tuple(
        dataclasses.replace(line, fields={**line.fields, **fields})
        if line.command == "c01_case" and line.fields.get("scenario") == scenario
        else line
        for line in run.results
    )
    return dataclasses.replace(run, results=changed)


def test_c01_falsifiers(c01_runs: dict[str, RunSummary]) -> None:
    runs = dict(c01_runs)
    runs["site"] = replace_scenario(
        runs["site"], "site_extend_egress.blocklist", kept_package=False, policy_hash_changed=False
    )
    runs["site"] = replace_scenario(runs["site"], "site_set_egress.zones", raised=False)
    runs["scientist"] = replace_scenario(
        runs["scientist"], "scientist_set_telemetry.policy", error_type="ConfigInvalid"
    )
    runs["per_query"] = replace_scenario(
        runs["per_query"], "per_query_set_egress.blocklist", exit_code=0
    )
    outcome = judge_c01(runs)
    assert outcome.status == "fails"
    assert {
        "package_value_removed_site_extend_egress.blocklist",
        "policy_hash_unchanged_site_extend_egress.blocklist",
        "not_locked_site_set_egress.zones",
        "not_locked_scientist_set_telemetry.policy",
        "not_locked_per_query_set_egress.blocklist",
    } <= set(outcome.failures)


def test_c01_show_falsifiers(c01_runs: dict[str, RunSummary]) -> None:
    runs = dict(c01_runs)
    runs["show"] = dataclasses.replace(runs["show"], canary_hits=1)
    assert "credential_value_in_output" in judge_c01(runs).failures
    runs["show"] = dataclasses.replace(runs["show"], results=())
    assert judge_c01(runs).status == "fails"
    assert judge_c01({}).status == "fails"
    assert "scenario_missing_site_extend_all" in judge_c01({}).failures
    stub = summarise_run(
        make_run(stdout=result_line("config_show", record="summary", keys=0)), None
    )
    assert "credential_presence_not_boolean" in judge_c01({"show": stub}).failures
