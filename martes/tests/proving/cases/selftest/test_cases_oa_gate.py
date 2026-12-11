"""The O-SEC-3 gate-conformance check (the change record §4).

This is the review's own check of the **delivered** gate — it does not read or trust
``tests/unit/m3/test_oa_gate.py``. The observations are gathered by
:func:`proving.cases.f49_legs.oa_gate_report` at both seams (the ingestion call and the vision
transcription) and judged by :func:`proving.cases.f49_legs.oa_gate_failures`.

The four falsifiers, the openness-first rule, the row-is-the-job's-own property, exit 6 and the
counter's closed shape each redden when the behaviour regresses — proven by the red-run plants in
the run record.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from proving.cases.f49_legs import oa_gate_failures, oa_gate_report


@pytest.fixture(scope="module")
def report(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    return oa_gate_report(tmp_path_factory.mktemp("oa_gate"))


def test_the_gate_conformance_holds_with_no_named_failure(report: dict[str, Any]) -> None:
    assert oa_gate_failures(report) == []


def test_every_condition_row_refuses_or_allows_with_zero_or_one_transport(
    report: dict[str, Any],
) -> None:
    rows = {row["label"]: row for row in report["condition"]}
    assert set(rows) == {
        "any_closed_row",
        "any_non_open_status",
        "oa_location_null_licence_with_attestation",
        "operator_local_no_attestation",
        "operator_local_bare_boolean",
        "operator_local_complete_attestation_licence_null",
        "attested_operator_local_closed",
    }
    # Five refusals reach no transport; the one allow reaches exactly one.
    refused = [row for row in rows.values() if row["expected"] != "allow"]
    assert len(refused) == 6
    assert all(row["transport_calls"] == 0 for row in refused)
    assert all(row["observed"] == row["expected"] for row in refused)
    allow = rows["operator_local_complete_attestation_licence_null"]
    assert allow["observed"] == "allow" and allow["transport_calls"] == 1


def test_openness_outranks_a_complete_attestation(report: dict[str, Any]) -> None:
    row = next(r for r in report["condition"] if r["label"] == "attested_operator_local_closed")
    assert row["observed"] == "oa_status_not_open"
    assert row["transport_calls"] == 0


def test_the_seam_reads_the_jobs_own_row_not_the_newest_for_the_doi(report: dict[str, Any]) -> None:
    own = report["row_is_jobs_own"]
    # The newer row exists and is what a newest-for-DOI read would pick...
    assert own["newest_for_doi"] == own["row_b_job"]
    # ...but the seam returns the named job's own row, and the verdict follows it.
    assert own["seam_a_job"] == own["row_a_job"]
    assert own["verdict_a"] == "oa_status_not_open"
    assert own["stage_a_transcriber_calls"] == 0
    assert own["seam_b_job"] == own["row_b_job"]
    assert own["verdict_b"] == "allow"
    assert own["stage_b_transcriber_calls"] == 1


def test_the_vision_seam_makes_no_call_on_a_refusal(report: dict[str, Any]) -> None:
    seam = report["markdown_seam"]
    assert seam["refused"]["reason"] == "oa_status_not_open"
    assert seam["refused"]["transcriber_calls"] == 0
    assert seam["allowed"]["transcriber_calls"] == 1
