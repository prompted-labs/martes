"""S-13 conformance: every listed case exists, carries its pinned criterion, is correctly marked,
collects offline, and is reported NOT RUN without the runner's explicit live authorisation.

The collection and run checks start a child pytest over ``tests/live`` with the
``cases_selftest_netguard`` plugin (no network, no docker, no ollama) and an environment holding
no credential and no proving variable. ``MARTES_PROVING_STEP`` is either unset or ``S-01``, a
step no case belongs to: no case is ever authorised here.
"""

from __future__ import annotations

import ast
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Final

import pytest

from proving.cases.catalog import CATALOG, REQUIRED_CASES, CaseSpec
from proving.runner.canary_env import CREDENTIAL_VARIABLES, SECRETS_FILE_VARIABLE

MARTES: Final = Path(__file__).resolve().parents[4]
TESTS: Final = MARTES / "tests"
LIVE: Final = TESTS / "live"
SELFTEST: Final = Path(__file__).resolve().parent


def _normalised(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip()


def _function(spec: CaseSpec) -> ast.FunctionDef | None:
    path = MARTES / spec.test_file
    if not path.is_file():
        return None
    tree = ast.parse(path.read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == spec.test_name:
            return node
    return None


def _marks(node: ast.FunctionDef) -> set[str]:
    marks: set[str] = set()
    for decorator in node.decorator_list:
        target = decorator.func if isinstance(decorator, ast.Call) else decorator
        if (
            isinstance(target, ast.Attribute)
            and isinstance(target.value, ast.Attribute)
            and target.value.attr == "mark"
        ):
            marks.add(target.attr)
    return marks


SPECS: Final = sorted(CATALOG.values(), key=lambda s: s.case_id)


def test_catalog_is_exactly_the_required_list() -> None:
    assert sorted(CATALOG) == sorted(REQUIRED_CASES)
    assert len(set(REQUIRED_CASES)) == len(REQUIRED_CASES)
    assert len({s.test for s in SPECS}) == len(SPECS)


@pytest.mark.parametrize("spec", SPECS, ids=[s.case_id for s in SPECS])
def test_case_exists_with_its_pinned_criterion_and_marks(spec: CaseSpec) -> None:
    node = _function(spec)
    assert node is not None, f"{spec.test} does not exist"
    docstring = ast.get_docstring(node) or ""
    assert _normalised(spec.criterion) in _normalised(docstring), "criterion not in docstring"
    marks = _marks(node)
    assert "live" in marks
    assert ("daemon_mutating" in marks) == spec.daemon_mutating
    assert any(a.arg == "live_case" for a in node.args.args), "no live authorisation fixture"


def test_every_live_test_function_is_a_catalog_case() -> None:
    nodes = {s.test for s in SPECS}
    for path in sorted(LIVE.glob("test_*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in tree.body:
            if isinstance(node, ast.FunctionDef) and node.name.startswith("test_"):
                assert f"{path.relative_to(MARTES).as_posix()}::{node.name}" in nodes


def test_test_basenames_are_unique_across_the_tree() -> None:
    names = [p.name for p in TESTS.rglob("test_*.py") if "__pycache__" not in p.parts]
    duplicates = sorted({n for n in names if names.count(n) > 1})
    assert duplicates == []


def _child_env(step: str | None) -> dict[str, str]:
    blocked = {*CREDENTIAL_VARIABLES, SECRETS_FILE_VARIABLE}
    env = {
        k: v
        for k, v in os.environ.items()
        if k not in blocked and not k.startswith("MARTES_") and not k.startswith("PYTEST_")
    }
    env["PYTHONPATH"] = os.pathsep.join([str(MARTES / "src"), str(SELFTEST)])
    if step is not None:
        env["MARTES_PROVING_STEP"] = step
    return env


def _pytest(*args: str, step: str | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603 - this interpreter running pytest; fixed arguments
        [sys.executable, "-m", "pytest", "-p", "no:cacheprovider", "-p", "cases_selftest_netguard",
         "-q", "-rs", *args],
        cwd=MARTES,
        env=_child_env(step),
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )  # fmt: skip


def test_live_cases_collect_offline() -> None:
    done = _pytest("--collect-only", "-m", "live", "tests/live")
    assert done.returncode == 0, done.stdout[-2000:] + done.stderr[-2000:]
    collected = [line for line in done.stdout.splitlines() if "::" in line]
    assert sorted(collected) == sorted(s.test for s in SPECS)


def test_offline_lanes_collect_no_live_case() -> None:
    done = _pytest("--collect-only", "-m", "not live and not daemon_mutating", "tests/live")
    assert done.returncode in (0, 5), done.stdout[-2000:]
    assert not [line for line in done.stdout.splitlines() if "::" in line]


@pytest.mark.parametrize("step", [None, "S-01"])
def test_unauthorised_live_cases_are_not_run_and_make_no_call(step: str | None) -> None:
    done = _pytest("-m", "live", "tests/live", step=step)
    assert done.returncode == 0, done.stdout[-3000:] + done.stderr[-2000:]
    summary = done.stdout.strip().splitlines()[-1]
    assert re.fullmatch(rf"{len(SPECS)} skipped in [0-9.]+s", summary), summary
    reasons = [line for line in done.stdout.splitlines() if line.startswith("SKIPPED")]
    assert len(reasons) == len(SPECS)
    assert all(": NOT RUN: " in line for line in reasons)
