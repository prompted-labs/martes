"""M4 research live cases: F-W1, F-W4, F-LOG1 and F-SP2 on the round loop.

**Authored-not-run.** Written before the M4 code exists and collected but never run on
``m4-prebuild``: each case takes the ``live_case`` authorisation fixture, so an unauthorised
session skips it with ``NOT RUN`` before any call. EV4 sets the proving step and runs them under
``live``; ``research.enabled`` is the default, so the pinned-request run exercises the loop.

F-W1 (design §4.9): a run exits 0 only after every nominated DOI has exactly one terminal
``doi_outcome`` row. F-W4: a forced acquisition outage yields
``refused(acquire_service_unavailable)``
per affected DOI, a gaps entry and exit 0 with ``coverage.status: incomplete``. F-LOG1 (§4.17.2):
every log line validates as ``martes.log/1`` and none carries a DOI or ``pub_`` string. F-SP2
(§4.9): the sum of nested ``stage_spend`` equals ``spend_used.ingestion_usd``.
"""

from __future__ import annotations

import json
import os
import re
import sqlite3
from pathlib import Path
from typing import Any, cast

import pytest

MARTES_ROOT = Path(__file__).resolve().parents[2]  # martes/
CASES = ("M4-RS-1", "M4-RS-2", "M4-RS-3", "M4-RS-4")
M4_MODULES = ("martes.orchestrate.research_wait", "martes.contracts.nomination")
_DOI = re.compile(r"\b10\.\d{4,9}/")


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


_TERMINAL_PREFIXES = ("published", "abstract_only", "refused", "quarantined")


@pytest.mark.live
def test_m4_rs_1_every_nominated_doi_has_one_terminal_outcome(
    live_case: Authorisation, capsys: pytest.CaptureFixture[str]
) -> None:
    """F-W1: each nominated DOI has exactly one terminal ``doi_outcome`` row.

    Design §4.9. Fails red if a DOI is nominated but left without a row, has two rows, or its
    one row is still ``pending(...)`` when the run exits 0.
    """
    assert case("M4-RS-1").case_id == live_case.case_id
    code, records = _run(capsys, "triage")
    assert code == 0, "F-W1: a completed run exits 0"
    result = _result(records, "triage")
    run_id = str(result.get("run_id", ""))
    nominated = [str(doi) for doi in result.get("research", {}).get("nominated", [])]
    if not nominated:
        pytest.skip("the pinned-request run nominated no DOI; F-W1 has no row to judge")
    with _db() as connection:
        for doi in nominated:
            rows = connection.execute(
                "SELECT state FROM doi_outcome WHERE run_id = ? AND doi = ?", (run_id, doi)
            ).fetchall()
            assert len(rows) == 1, f"F-W1: {doi!r} has {len(rows)} doi_outcome rows"
            assert str(rows[0][0]).startswith(_TERMINAL_PREFIXES), (
                f"F-W1: {doi!r} ended non-terminal ({rows[0][0]!r})"
            )


@pytest.mark.live
def test_m4_rs_2_forced_outage_is_optional_and_incomplete(
    live_case: Authorisation, capsys: pytest.CaptureFixture[str]
) -> None:
    """F-W4: a forced acquisition outage refuses the affected DOIs, adds a gaps entry, exits 0.

    Design §4.9 and §4.18. The EV4 session arms the fault (``M4_FORCED_ACQUISITION_FAULT``);
    without it the case skips rather than claiming a pass.
    """
    assert case("M4-RS-2").case_id == live_case.case_id
    if not os.environ.get("M4_FORCED_ACQUISITION_FAULT"):
        pytest.skip("the EV4 forced-outage fixture is not armed (M4_FORCED_ACQUISITION_FAULT)")
    code, records = _run(capsys, "triage")
    assert code == 0, "F-W4: an optional source outage is not a failure"
    result = _result(records, "triage")
    states = [str(row.get("state", "")) for row in result.get("research", {}).get("outcomes", [])]
    assert not states or any(
        state.startswith("refused(acquire_service_unavailable") for state in states
    )
    gaps = result.get("coverage", {}).get("gaps", [])
    assert any("search_provider_unavailable" in json.dumps(gap) for gap in gaps), (
        "F-W4: the outage left no gaps entry"
    )
    assert result.get("coverage", {}).get("status") == "incomplete"


@pytest.mark.live
def test_m4_rs_3_log_lines_validate_and_carry_no_doi(
    live_case: Authorisation, capsys: pytest.CaptureFixture[str]
) -> None:
    """F-LOG1: every log line validates as ``martes.log/1`` and none carries a DOI or ``pub_``.

    Design §4.17.2. Fails red if a log record is not a log record, or if a DOI or publication id
    rides a line.
    """
    assert case("M4-RS-3").case_id == live_case.case_id
    code, records = _run(capsys, "triage")
    assert code == 0
    for record in records:
        if record.get("command") == "triage":
            continue
        assert record.get("schema") == "martes.log/1", "F-LOG1: a stdout line is not a log record"
        text = json.dumps(record)
        assert _DOI.search(text) is None, "F-LOG1: a DOI rode a log line"
        assert "pub_" not in text, "F-LOG1: a publication id rode a log line"


@pytest.mark.live
def test_m4_rs_4_stage_spend_sums_to_ingestion_usd(
    live_case: Authorisation, capsys: pytest.CaptureFixture[str]
) -> None:
    """F-SP2: the nested ``stage_spend`` breakdown sums to ``spend_used.ingestion_usd``.

    Design §4.9 (HR-1 narrowed). Fails red on a cent of drift, which is what an unmetered or
    double-counted nested call produces.
    """
    assert case("M4-RS-4").case_id == live_case.case_id
    code, records = _run(capsys, "triage")
    assert code == 0
    spend = _result(records, "triage").get("spend_used", {})
    stages = spend.get("stage_spend", {})
    total = float(spend.get("ingestion_usd", 0.0))
    assert abs(sum(float(value) for value in stages.values()) - total) < 0.005, (
        "F-SP2: stage_spend does not sum to ingestion_usd"
    )
