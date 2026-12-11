"""M4 triage live cases: FX-1, FX-2/FX-4 and F-PQ11/F-SQ1 over the pinned-request run.

**Authored-not-run.** Written before the M4 code exists and collected but never run on
``m4-prebuild``: each case takes the ``live_case`` authorisation fixture, so an unauthorised
session skips it with ``NOT RUN`` before any call. EV4 sets the proving step and runs them under
``live``.

Each case drives the shipped CLI (``martes triage``) with the proving session's configuration
and reads the run's own evidence: the final ``martes.result/1`` record on stdout (D2-1) and the
``result.json`` it names (``result/3``). Shapes below follow the design record; a shape that
differs as-built is a BM finding, not a silent pass.
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any, cast

import pytest

MARTES_ROOT = Path(__file__).resolve().parents[2]  # martes/
CASES = ("M4-TR-1", "M4-TR-2", "M4-TR-3")
M4_MODULES = ("martes.orchestrate.triage", "martes.fusion")


def _module_file(name: str) -> Path:
    base = MARTES_ROOT / "src" / Path(*name.split("."))
    return base.with_suffix(".py") if base.with_suffix(".py").is_file() else base / "__init__.py"


def _code_present() -> bool:
    """True when every M4 entry point exists on disk.

    The check is a file test, never an import: the shipped package ``__init__`` files import
    heavyweight modules, and an in-flight sibling step can leave the tree transiently
    unimportable. A collection guard must not depend on the code it is guarding.
    """
    return all(_module_file(name).is_file() for name in M4_MODULES)



from martes.cli import run  # noqa: E402
from martes.config.loader import ConfigSources, load_config  # noqa: E402
from martes.state.datadir import DB_FILE_NAME  # noqa: E402
from proving.cases.authorise import Authorisation  # noqa: E402
from proving.cases.catalog import case  # noqa: E402


def _run(capsys: pytest.CaptureFixture[str], *argv: str) -> tuple[int, list[dict[str, Any]]]:
    code = run(list(argv))
    records: list[dict[str, Any]] = []
    for line in capsys.readouterr().out.splitlines():
        try:
            value = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(value, dict):
            records.append(value)
    return code, records


def _final(records: list[dict[str, Any]], command: str) -> dict[str, Any]:
    for record in reversed(records):
        if record.get("command") == command and "result_path" in record:
            return cast("dict[str, Any]", record)
    raise AssertionError(f"no {command!r} result record on stdout: {records!r}")


def _result(records: list[dict[str, Any]], command: str) -> dict[str, Any]:
    value = cast(
        "dict[str, Any]",
        json.loads(Path(str(_final(records, command)["result_path"])).read_text("utf-8")),
    )
    assert isinstance(value, dict)
    return value


def _db() -> sqlite3.Connection:
    return sqlite3.connect(load_config(ConfigSources()).data_dir / DB_FILE_NAME)


@pytest.mark.live
def test_m4_tr_1_paper_evidence_reaches_the_shortlist(
    live_case: Authorisation, capsys: pytest.CaptureFixture[str]
) -> None:
    """FX-1: shortlisted candidates with at least one ``clm_``/``val_`` citation.

    Design §8 FX-1: the design is wrong if the count is 0 while at least one seed paper is
    published under ``oxide_dielectric``. Fails red on a run whose every candidate cites only
    ``db:`` ids.
    """
    assert case("M4-TR-1").case_id == live_case.case_id
    code, records = _run(capsys, "triage")
    assert code == 0
    result = _result(records, "triage")
    cited = [
        candidate
        for candidate in result.get("candidates", [])
        if any(str(item).startswith(("clm_", "val_")) for item in candidate.get("evidence_ids", []))
    ]
    assert cited, "FX-1: no shortlisted candidate cites a claim or value id"


@pytest.mark.live
def test_m4_tr_2_polymorph_share_and_profile_filter(
    live_case: Authorisation, capsys: pytest.CaptureFixture[str]
) -> None:
    """FX-2 and FX-4: the polymorph-ambiguous share stays at or below 0.5, and no DOI ends
    ``published_under_other_profile``.

    Design §8 FX-2 (share > 0.5 means composition-only identity is wrong) and FX-4 (at least one
    such DOI on the UD-1 run makes W-2 a defect). Fails red when either bound is crossed.
    """
    assert case("M4-TR-2").case_id == live_case.case_id
    code, records = _run(capsys, "triage")
    assert code == 0
    result = _result(records, "triage")
    coverage = result.get("coverage", {})
    cells = coverage.get("cells", [])
    reasons = {str(cell.get("reason_code")) for cell in cells}
    assert "published_under_other_profile" not in reasons, "FX-4: a DOI ended under another profile"
    paper = [cell for cell in cells if cell.get("source") == "paper"]
    ambiguous = [
        cell for cell in paper if "polymorph_ambiguous" in cell.get("match_classes", [])
    ]
    assert not paper or len(ambiguous) / len(paper) <= 0.5, "FX-2: polymorph share is above 0.5"


@pytest.mark.live
def test_m4_tr_3_stdout_result_discipline_and_store_query_rows(
    live_case: Authorisation, capsys: pytest.CaptureFixture[str]
) -> None:
    """F-PQ11 and F-SQ1: stdout carries exactly one ``triage`` result record and every other
    line validates as ``martes.log/1``; the run records at least one graph and one claims
    ``store_query`` row after interpret.

    Design §4.17.5 (F-PQ11, O-PO2-2) and §4.3 (F-SQ1). Fails red if progress escapes as a bare
    record, or if a store read was never recorded.
    """
    assert case("M4-TR-3").case_id == live_case.case_id
    code, records = _run(capsys, "triage")
    assert code == 0
    finals = [record for record in records if record.get("command") == "triage"]
    assert len(finals) == 1, f"F-PQ11: {len(finals)} result records on stdout"
    for record in records:
        if record.get("command") == "triage":
            continue
        assert record.get("schema") == "martes.log/1", (
            "F-PQ11: a non-result line is not a log record"
        )
    run_id = str(_result(records, "triage").get("run_id", ""))
    with _db() as connection:
        rows = connection.execute(
            "SELECT store, COUNT(*) FROM store_query WHERE run_id = ? GROUP BY store", (run_id,)
        ).fetchall()
    counts = {str(store): int(count) for store, count in rows}
    assert counts.get("graph", 0) >= 1, "F-SQ1: no graph store_query row"
    assert counts.get("claims", 0) >= 1, "F-SQ1: no claims store_query row"
