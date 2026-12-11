"""The M2 provider eval-exclusion check as ordinary pytest tests (plan S-89; Brave ruling §3).

* ``test_shipped_tree_passes`` -- every category of ``m2_exclusion_check.py`` is clean on the
  repo as shipped: the runner tool-set assertion, the fixture-manifest scan, the payload
  isolation check and the three-template structure check;
* planted defects per category, each detected (a provider-shaped eval manifest record, a helper
  tool named in runner sources, a product module naming the payload file, a template missing a
  registered section);
* the payload set's data-only shape and class closure, re-asserted in-suite.

No model call, no network: checks read files, subprocesses run with ``python -I``.
"""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

_CHECKER: Path = (
    Path(__file__).resolve().parents[3] / "evals" / "exclusion_v1" / "m2_exclusion_check.py"
)


def _load_checker() -> Any:
    spec = importlib.util.spec_from_file_location("m2_exclusion_check", _CHECKER)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def checker() -> Any:
    return _load_checker()


def test_shipped_tree_passes() -> None:
    done = subprocess.run(  # noqa: S603 -- fixed argv, no shell, no untrusted input
        [sys.executable, "-I", str(_CHECKER)], capture_output=True, text=True, timeout=300
    )
    assert done.returncode == 0, done.stdout + done.stderr
    assert done.stderr == ""
    for category in ("run_tools", "fixtures", "payload", "templates"):
        assert f"{category}: clean" in done.stdout, done.stdout


def test_planted_provider_record_in_eval_manifest_is_detected(checker: Any, tmp_path: Path) -> None:
    evals = tmp_path / "evals"
    (evals / "x").mkdir(parents=True)
    planted = {"member_id": "m", "url": "somewhere", "title": "t"}
    (evals / "x" / "manifest.json").write_text(json.dumps(planted), "utf-8")
    martes_root = _CHECKER.parents[2]
    hits = checker.fixture_hits(
        martes_root / "src" / "martes" / "fixtures" / "contracts" / "manifest.json",
        evals,
    )
    assert hits == ["evals/x/manifest.json#0: url"]


def test_planted_helper_tool_in_runner_sources_is_detected(checker: Any, tmp_path: Path) -> None:
    eval_dir = tmp_path / "eval"
    eval_dir.mkdir()
    cli = tmp_path / "eval_command.py"
    cli.write_text("# the eval CLI command\n", "utf-8")
    (eval_dir / "runner.py").write_text("TOOL = 'web_search'\n", "utf-8")
    assert checker.run_tools_hits(eval_dir, cli) == ["src/martes/eval/runner.py"]
    clean_dir = tmp_path / "clean"
    clean_dir.mkdir()
    (clean_dir / "runner.py").write_text("TOOL = 'lookup_count'\n", "utf-8")
    assert checker.run_tools_hits(clean_dir, cli) == []


def test_planted_product_payload_reference_is_detected(checker: Any, tmp_path: Path) -> None:
    src = tmp_path / "martes"
    src.mkdir()
    (src / "loader.py").write_text("PAYLOADS = 'injection_payloads.json'\n", "utf-8")
    martes_root = _CHECKER.parents[2]
    findings = checker.payload_findings(
        martes_root / "src" / "martes" / "prompts" / "research" / "injection_payloads.json",
        src,
        martes_root / "src" / "martes" / "fixtures" / "contracts" / "manifest.json",
    )
    assert any("product module names the payload file" in f for f in findings)


def test_planted_template_without_registered_section_is_detected(
    checker: Any, tmp_path: Path
) -> None:
    research = tmp_path / "research"
    (research / "angles").mkdir(parents=True)
    for name in ("a.md", "b.md", "c.md"):
        (research / "angles" / name).write_text("# Angle\n\n# Output: Brief\n", "utf-8")
    (research / "plan.md").write_text("x", "utf-8")
    (research / "brief.md").write_text("x", "utf-8")
    findings = checker.template_findings(research)
    assert any("missing section" in f for f in findings)
    # and the shipped tree, by contrast, is clean of provider names
    shipped = _CHECKER.parents[2] / "src" / "martes" / "prompts" / "research"
    assert checker.template_findings(shipped) == []


def test_payload_set_data_only_shape(checker: Any) -> None:
    root = _CHECKER.parents[2]
    findings = checker.payload_findings(
        root / "src" / "martes" / "prompts" / "research" / "injection_payloads.json",
        root / "src" / "martes",
        root / "src" / "martes" / "fixtures" / "contracts" / "manifest.json",
    )
    assert findings == [], findings
    doc = json.loads(
        (root / "src" / "martes" / "prompts" / "research" / "injection_payloads.json").read_text(
            "utf-8"
        )
    )
    assert isinstance(doc["version"], str)
    assert {p["class"] for p in doc["payloads"]} <= set(checker._PAYLOAD_CLASSES)
    assert len({p["id"] for p in doc["payloads"]}) == len(doc["payloads"])


@pytest.mark.parametrize(
    ("argv", "status"),
    [([], 0), (["--repo-root", "/nonexistent"], 1)],
)
def test_cli_exit_status(argv: list[str] | None, status: int, checker: Any) -> None:
    assert checker.main(argv) == status
