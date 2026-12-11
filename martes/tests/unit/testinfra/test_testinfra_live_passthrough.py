"""fixL8 offline tests: the operator passthrough of ``live`` (S-18 PT-1 (a) defect).

``plan_live`` passes exactly ``MARTES_PROVING_DEEPSEEK_METHOD`` (for ``PT-1.a``) and
``MARTES_PROVING_RECORDS`` (for ``PT-8``) from the operator's environment to pytest. Each is
passed only when set and only when a selected case reads it, and only after its value check.
Nothing else is passed, and neither reaches a container.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from test_testinfra_live_entry import HOST, TAGS, Pytest, _paths
from testinfra_helpers import FakeDocker

from proving.cases.catalog import CATALOG
from proving.runner import CanaryEnvironment, ComposeLauncher, RunnerRefused
from proving.runner.__main__ import live, plan_live
from proving.runner.live_env import (
    DEEPSEEK_METHOD_VARIABLE,
    LIVE_PASSTHROUGH,
    MAX_METHOD,
    RECORDS_VARIABLE,
    check_method,
    check_records,
    live_passthrough,
)

NOTE = "ollama pull deepseek-v4.1-flash:cloud under a recorded decision (2026-11-28)"


def _records(tmp_path: Path) -> Path:
    directory = tmp_path / "pin7" / "run_records"
    directory.mkdir(parents=True)
    return directory


# ---------------------------------------------------------------------- plan_live


def test_s18_passes_the_method_note_and_nothing_else(tmp_path: Path) -> None:
    pins, _, evidence = _paths(tmp_path)
    environ = {
        **HOST,
        DEEPSEEK_METHOD_VARIABLE: NOTE,
        RECORDS_VARIABLE: str(_records(tmp_path)),  # S-18 runs no PT-8: not passed
        "MARTES_PROVING_OTHER": "x",
    }
    plan = plan_live("S-18", pins=pins, evidence=evidence, environ=environ)
    assert plan.env[DEEPSEEK_METHOD_VARIABLE] == NOTE
    assert RECORDS_VARIABLE not in plan.env and "MARTES_PROVING_OTHER" not in plan.env
    assert set(plan.env) == {
        "PATH",
        "HOME",
        "DOCKER_CONTEXT",
        "MARTES_PROVING_STEP",
        "MARTES_PROVING_PINS",
        "MARTES_PROVING_EVIDENCE",
        "PYTHONPATH",
        DEEPSEEK_METHOD_VARIABLE,
    }
    for secret in ("MARTES_MP_KEY", "OPENAI_API_KEY", "MARTES_SECRETS_FILE", "COMPOSE_ENV_FILES"):
        assert secret not in plan.env


def test_a_run_without_pt1_a_does_not_pass_the_note(tmp_path: Path) -> None:
    pins, _, evidence = _paths(tmp_path)
    environ = {**HOST, DEEPSEEK_METHOD_VARIABLE: NOTE}
    plan = plan_live("S-18", pins=pins, evidence=evidence, environ=environ, cases=["PT-1.b"])
    assert DEEPSEEK_METHOD_VARIABLE not in plan.env
    with_a = plan_live("S-18", pins=pins, evidence=evidence, environ=environ, cases=["PT-1.a"])
    assert with_a.env[DEEPSEEK_METHOD_VARIABLE] == NOTE


def test_s25_passes_the_records_directory(tmp_path: Path) -> None:
    pins, _, evidence = _paths(tmp_path)
    records = _records(tmp_path)
    environ = {**HOST, RECORDS_VARIABLE: str(records), DEEPSEEK_METHOD_VARIABLE: NOTE}
    plan = plan_live("S-25", pins=pins, evidence=evidence, environ=environ)
    assert plan.env[RECORDS_VARIABLE] == str(records)
    assert DEEPSEEK_METHOD_VARIABLE not in plan.env


def test_unset_variables_are_not_invented(tmp_path: Path) -> None:
    pins, _, evidence = _paths(tmp_path)
    plan = plan_live("S-18", pins=pins, evidence=evidence, environ=HOST)
    assert DEEPSEEK_METHOD_VARIABLE not in plan.env and RECORDS_VARIABLE not in plan.env


def test_a_bad_value_refuses_the_whole_run(tmp_path: Path) -> None:
    pins, _, evidence = _paths(tmp_path)
    environ = {**HOST, DEEPSEEK_METHOD_VARIABLE: "line one\nline two"}
    with pytest.raises(RunnerRefused) as caught:
        plan_live("S-18", pins=pins, evidence=evidence, environ=environ)
    assert caught.value.reason_code == "live_passthrough_invalid"
    assert caught.value.name == f"{DEEPSEEK_METHOD_VARIABLE}:not_printable_ascii"
    assert "line one" not in str(caught.value)


def test_live_hands_the_note_to_pytest_but_never_to_docker(
    tmp_path: Path, canary: CanaryEnvironment
) -> None:
    pins, _, evidence = _paths(tmp_path)
    environ = {**HOST, DEEPSEEK_METHOD_VARIABLE: NOTE}
    plan = plan_live("S-18", pins=pins, evidence=evidence, environ=environ)
    docker = FakeDocker(TAGS)
    runner = Pytest()
    live(plan, runner=docker, pytest_runner=runner)
    assert runner.calls[0][1][DEEPSEEK_METHOD_VARIABLE] == NOTE
    assert docker.envs and all(DEEPSEEK_METHOD_VARIABLE not in env for env in docker.envs)
    child = ComposeLauncher(canary, base_environ={**plan.env, RECORDS_VARIABLE: "/r"})
    env = child.child_environment()
    assert DEEPSEEK_METHOD_VARIABLE not in env and RECORDS_VARIABLE not in env


# ---------------------------------------------------------------------- the value checks


def test_the_method_length_bound_is_200_by_value() -> None:
    """R13-4 (L11): the bound is pinned by value, equal to the case's own truncation, so a
    loosened bound fails here: 200 characters pass, 201 and 2000 are refused."""
    from proving.cases import pt1

    assert MAX_METHOD == 200 == pt1._MAX_METHOD
    note = ("pulled once; " * 200)[:2000]
    assert check_method(note[:200], HOST) == note[:200]
    for length in (201, 202, 1000, 2000):
        with pytest.raises(RunnerRefused) as caught:
            check_method(note[:length], HOST)
        assert caught.value.name == f"{DEEPSEEK_METHOD_VARIABLE}:length"


@pytest.mark.parametrize(
    "value",
    [
        NOTE,
        "m",
        ("pulled once; " * 20)[:200],
        "tag 4ac3801a8d7e pulled; digest prefix only",
        "a" * 31 + " short tokens are fine",
    ],
)
def test_a_good_method_note_is_passed_unchanged(value: str) -> None:
    assert check_method(value, HOST) == value


@pytest.mark.parametrize(
    ("value", "rule"),
    [
        ("", "length"),
        ("x" * 201, "length"),
        (("pulled once; " * 20)[:201], "length"),
        ("pulled once; " * 200, "length"),
        ("   ", "blank"),
        ("two\nlines", "not_printable_ascii"),
        ("tab\there", "not_printable_ascii"),
        ("café", "not_printable_ascii"),
        ("nul\x00", "not_printable_ascii"),
        ("key " + "A" * 32, "key_shaped"),
        ("sk-" + "0123456789abcdefghijklmnopqrstuv", "key_shaped"),
        ("a" * 64, "key_shaped"),
        ("see CANARY-abc", "canary"),
    ],
)
def test_a_bad_method_note_is_refused(value: str, rule: str) -> None:
    with pytest.raises(RunnerRefused) as caught:
        check_method(value, HOST)
    assert (caught.value.reason_code, caught.value.name) == (
        "live_passthrough_invalid",
        f"{DEEPSEEK_METHOD_VARIABLE}:{rule}",
    )


@pytest.mark.parametrize(
    "note",
    ["pulled with my secret phrase", "pulled with my%20secret%20phrase"],
)
def test_a_note_holding_a_credential_value_is_refused(note: str) -> None:
    environ = {**HOST, "OPENAI_API_KEY": "my secret phrase"}
    with pytest.raises(RunnerRefused) as caught:
        check_method(note, environ)
    assert caught.value.name == f"{DEEPSEEK_METHOD_VARIABLE}:credential_value"
    assert check_method("pulled with no secret", environ) == "pulled with no secret"


def test_an_uncheckable_credential_refuses_the_note() -> None:
    with pytest.raises(RunnerRefused) as caught:
        check_method(NOTE, {"OPENAI_API_KEY": "short"})
    assert caught.value.name == f"{DEEPSEEK_METHOD_VARIABLE}:credential_uncheckable"


def test_a_good_records_directory_is_passed(tmp_path: Path) -> None:
    records = _records(tmp_path)
    assert check_records(str(records), HOST) == str(records)


@pytest.mark.parametrize(
    ("make", "rule"),
    [
        (lambda t: "relative/records", "not_absolute"),
        (lambda t: "", "path_invalid"),
        (lambda t: str(t) + "/a\nb", "path_invalid"),
        (lambda t: "/" + "x" * 4096, "path_invalid"),
        (lambda t: str(t / "pin7" / ".." / "pin7"), "parent_segment"),
        (lambda t: str(t / "missing"), "not_a_directory"),
        (lambda t: str(t / "file.json"), "not_a_directory"),
        (lambda t: str(t / "prod.env"), "sensitive_name"),
        (lambda t: str(t / ".env.d" / "records"), "sensitive_name"),
        (lambda t: str(t / "id_rsa"), "sensitive_name"),
    ],
)
def test_a_bad_records_value_is_refused(tmp_path: Path, make: Any, rule: str) -> None:
    (tmp_path / "pin7").mkdir()
    (tmp_path / "file.json").write_text("{}", encoding="utf-8")
    (tmp_path / "prod.env").mkdir()
    (tmp_path / ".env.d" / "records").mkdir(parents=True)
    (tmp_path / "id_rsa").mkdir()
    value = make(tmp_path)
    with pytest.raises(RunnerRefused) as caught:
        check_records(value, HOST)
    assert (caught.value.reason_code, caught.value.name) == (
        "live_passthrough_invalid",
        f"{RECORDS_VARIABLE}:{rule}",
    )


# ---------------------------------------------------------------------- the allowlist itself


def test_the_allowlist_is_exactly_the_two_variables_the_cases_read() -> None:
    from proving.cases.catalog import m1_specs
    from proving.cases.pt1 import DEEPSEEK_METHOD_ENV
    from proving.cases.pt8 import RECORDS_ENV

    assert DEEPSEEK_METHOD_VARIABLE == DEEPSEEK_METHOD_ENV == "MARTES_PROVING_DEEPSEEK_METHOD"
    assert RECORDS_VARIABLE == RECORDS_ENV == "MARTES_PROVING_RECORDS"
    # RECORDS widened to the doctor limb at S-53b (FU-M0-41): the S-26/S-76 credit floor reads
    # the operator records directory the same way PT-8 does, through the same records check.
    assert [(e.variable, sorted(e.cases)) for e in LIVE_PASSTHROUGH] == [
        (DEEPSEEK_METHOD_VARIABLE, ["PT-1.a"]),
        (RECORDS_VARIABLE, ["PT-8", "S-76.doctor"]),
    ]
    catalog_ids = set(CATALOG) | {spec.case_id for spec in m1_specs()}
    for entry in LIVE_PASSTHROUGH:
        assert entry.cases <= catalog_ids


def test_s76_doctor_passes_the_records_directory(tmp_path: Path) -> None:
    """FU-M0-41: a selected ``S-76.doctor`` case reads the records directory, so the
    variable is passed (checked as always); an unrelated step still does not receive it."""
    pins, _, evidence = _paths(tmp_path)
    records = _records(tmp_path)
    environ = {**HOST, RECORDS_VARIABLE: str(records)}
    plan = plan_live("S-76", pins=pins, evidence=evidence, environ=environ,
                     cases=["S-76.doctor"])
    assert plan.env[RECORDS_VARIABLE] == str(records)
    no_doctor = plan_live(
        "S-67", pins=pins, evidence=evidence, environ=environ, cases=["S-67.pt3"]
    )
    assert RECORDS_VARIABLE not in no_doctor.env


def test_live_passthrough_reads_only_the_allowlist() -> None:
    environ = {
        **HOST,
        DEEPSEEK_METHOD_VARIABLE: NOTE,
        "MARTES_PROVING_DEEPSEEK_METHODS": NOTE,
        "MARTES_PROVING_PINS": "/p",
    }
    assert live_passthrough(environ, ["PT-1.a", "PT-1.b"]) == {DEEPSEEK_METHOD_VARIABLE: NOTE}
    assert live_passthrough(environ, ["PT-1.b"]) == {}
    assert live_passthrough({}, ["PT-1.a", "PT-8"]) == {}
