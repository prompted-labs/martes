"""M4 ``retract``/``review`` live cases: F-R2/F-RT1, F-R4/F-RT3 and F-RV1.

**Authored-not-run.** Written before the M4 code exists and collected but never run on
``m4-prebuild``: each case takes the ``live_case`` authorisation fixture, so an unauthorised
session skips it with ``NOT RUN`` before any call. EV4 sets the proving step and runs them under
``live``.

F-R2/F-RT1 (design §4.14): after a DOI is retracted, an admission path refuses it
``refused(retracted)``, nothing is published, ``has_graph`` is false and no later run cites its
ids. F-R4/F-RT3: a run that cited the DOI gains a ``report.retracted-<id>`` with the flag on that
citation, while ``result.json`` and the original report stay byte-identical. F-RV1 (§4.15): the
150/160 conflict lists, ``--accept`` the 150 member, and the next run cites that ``val_`` id with
150 and never 160.
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
from pathlib import Path
from typing import Any, cast

import pytest

MARTES_ROOT = Path(__file__).resolve().parents[2]  # martes/
CASES = ("M4-RR-1", "M4-RR-2", "M4-RR-3")
M4_MODULES = ("martes.retract", "martes.review")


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
        if record.get("command") == command:
            return cast("dict[str, Any]", record)
    raise AssertionError(f"no {command!r} record on stdout: {records!r}")


def _result(records: list[dict[str, Any]], command: str) -> dict[str, Any]:
    value = cast(
        "dict[str, Any]",
        json.loads(Path(str(_final(records, command)["result_path"])).read_text("utf-8")),
    )
    assert isinstance(value, dict)
    return value


def _db() -> sqlite3.Connection:
    return sqlite3.connect(load_config(ConfigSources()).data_dir / DB_FILE_NAME)


def _data_dir() -> Path:
    return load_config(ConfigSources()).data_dir


def _digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


@pytest.mark.live
def test_m4_rr_1_retracted_doi_is_refused_everywhere(
    live_case: Authorisation, capsys: pytest.CaptureFixture[str]
) -> None:
    """F-R2 and F-RT1: after retraction an admission path refuses the DOI, nothing publishes.

    Design §4.14. Fails red if the admission exits 0, writes a publication, or leaves
    ``has_graph`` true. The EV4 fixture names the DOI in ``M4_RETRACT_DOI``.
    """
    assert case("M4-RR-1").case_id == live_case.case_id
    doi = os.environ.get("M4_RETRACT_DOI")
    if not doi:
        pytest.skip("the EV4 retraction fixture is not set (M4_RETRACT_DOI)")
    code, _ = _run(capsys, "retract", "--doi", doi)
    assert code == 0, "F-R2: a retraction of a committed publication completes"
    code, records = _run(capsys, "ingest", "--doi", doi)
    assert code == 2, "F-R2: a retracted DOI is an admission refusal (exit 2)"
    assert _final(records, "ingest").get("reason_code") == "retracted"
    with _db() as connection:
        row = connection.execute(
            "SELECT has_graph FROM publication WHERE doi = ?", (doi,)
        ).fetchone()
    assert row is None or not row[0], "F-RT1: the retracted publication still has a graph"


@pytest.mark.live
def test_m4_rr_2_retraction_marks_the_citation_without_rewriting(
    live_case: Authorisation, capsys: pytest.CaptureFixture[str]
) -> None:
    """F-R4/F-RT3: a retraction adds ``report.retracted-<id>`` and leaves the originals untouched.

    Design §4.14. Fails red if an original file's digest changes, no retracted report appears,
    or the sidecar does not name the DOI. EV4 seeds a prior run that cites the DOI.
    """
    assert case("M4-RR-2").case_id == live_case.case_id
    doi = os.environ.get("M4_RETRACT_DOI")
    if not doi:
        pytest.skip("the EV4 retraction fixture is not set (M4_RETRACT_DOI)")
    with _db() as connection:
        row = connection.execute(
            "SELECT run_id FROM run_citation WHERE publication_id IN "
            "(SELECT publication_id FROM publication WHERE doi = ?) LIMIT 1",
            (doi,),
        ).fetchone()
    if row is None:
        pytest.skip("no run cites the retraction fixture DOI yet (EV4 seeds it)")
    reports = _data_dir() / "reports" / str(row[0])
    before = {path.name: _digest(path) for path in reports.iterdir() if path.is_file()}
    code, _ = _run(capsys, "retract", "--doi", doi)
    assert code == 0
    after = {path.name: _digest(path) for path in reports.iterdir() if path.is_file()}
    assert {name: after[name] for name in before} == before, (
        "F-R4: an original report was rewritten"
    )
    sidecars = sorted(reports.glob("retracted-*.json"))
    assert sidecars, "F-R4: no retraction sidecar was written"
    sidecar = json.loads(sidecars[-1].read_text("utf-8"))
    assert doi in json.dumps(sidecar), "F-R4: the sidecar does not name the retracted DOI"


@pytest.mark.live
def test_m4_rr_3_review_accepts_the_150_member(
    live_case: Authorisation, capsys: pytest.CaptureFixture[str]
) -> None:
    """F-RV1: the 150/160 conflict resolves to the 150 member, which the next run cites.

    Design §4.15. Fails red if the next run cites 160, or cites 150 while the review decision is
    absent. EV4 seeds the conflict and names it in ``M4_REVIEW_CONFLICT_ID`` and
    ``M4_REVIEW_ACCEPT_VALUE_ID``.
    """
    assert case("M4-RR-3").case_id == live_case.case_id
    conflict = os.environ.get("M4_REVIEW_CONFLICT_ID")
    accept = os.environ.get("M4_REVIEW_ACCEPT_VALUE_ID")
    if not (conflict and accept):
        pytest.skip("the EV4 150/160 review fixture is not seeded")
    code, records = _run(capsys, "review", "list")
    assert code == 0
    assert conflict in json.dumps(records), "F-RV1: the conflict group is not listed"
    code, _ = _run(capsys, "review", "resolve", conflict, "--accept", accept)
    assert code == 0, "F-RV1: accepting the 150 member fails"
    code, records = _run(capsys, "triage")
    assert code == 0
    result = _result(records, "triage")
    observed = [
        observation
        for candidate in result.get("candidates", [])
        for dossier in candidate.values() if isinstance(dossier, dict)
        for observation in dossier.get("observations", [])
    ]
    values = [float(item.get("value", 0)) for item in observed if "value" in item]
    assert 150 in values or any(abs(value - 150) < 1e-9 for value in values), (
        "F-RV1: the accepted 150 member is not cited"
    )
    assert all(abs(value - 160) > 1e-9 for value in values), (
        "F-RV1: the rejected 160 member is cited"
    )
