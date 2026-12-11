"""S-31: the M1 alert set (the plan record, DoD 8) and the F-13 key, checked as data.

These tests check the registry file, not the runtime. The C-23 evaluator that fires the rows is
built later; here we check that every row of design T-8's alert table is either pinned with a
key, a default, a domain, a comparison, a window, an aggregation and a forced-crossing method, or
listed absent with a reason.
"""

from __future__ import annotations

import json
import re
from importlib.resources import files
from typing import Any, cast

_SHA256 = re.compile(r"^[0-9a-f]{64}$")

# Design T-8 "Alerts" table (the design record, the blessed M0 design): the twelve rows.
T8_ROWS = frozenset(
    {
        "validator failure rate",
        "output retry rate per step",
        "refusal rate per category",
        "classifier_unavailable count",
        "egress denials per zone",
        "quarantined jobs",
        "review-queue depth",
        "spend fraction",
        "quota-paused jobs",
        "model identity changes",
        "lock-wait time",
        "failed export batches",
    }
)

ABSENT_IDS = frozenset({"quarantined_jobs", "review_depth", "quota_paused"})


def _load() -> dict[str, Any]:
    text = files("martes.obs.schema").joinpath("m1_alerts.json").read_text(encoding="utf-8")
    return cast(dict[str, Any], json.loads(text))


def test_window_is_the_design_default() -> None:
    data = _load()
    assert data["window"]["key"] == "alerts.window_runs"
    assert data["window"]["default"] == 20


def test_alert_rows_are_the_nine_m1_producers() -> None:
    rows = _load()["alerts"]
    assert len(rows) == 9
    assert {row["id"] for row in rows} == {
        "validator_failure_rate",
        "retry_rate",
        "refusal_rate",
        "classifier_unavailable",
        "egress_denials",
        "spend_fraction",
        "model_identity_changes",
        "lock_wait_seconds",
        "export_failures",
    }


def test_every_alert_row_is_complete() -> None:
    for row in _load()["alerts"]:
        assert row["key"] == f"alerts.{row['id']}", row["id"]
        assert row["absent"] is False, row["id"]
        assert row["source"] in {"design", "chosen"}, row["id"]
        assert row["source_detail"].strip(), row["id"]
        assert row["aggregation"].strip(), row["id"]
        assert row["t8_row"] in T8_ROWS, row["id"]
        assert row["domain"]["type"] in {"number", "integer"}, row["id"]
        # The default must lie inside its own domain, so the pinned default is a legal value.
        domain = row["domain"]
        assert domain["minimum"] <= row["default"], row["id"]
        if "maximum" in domain:
            assert row["default"] <= domain["maximum"], row["id"]


def test_forced_crossing_is_configuration_only_and_fake_free() -> None:
    method = _load()["forced_crossing"]
    assert method["config_only"] is True
    assert method["fake"] is False
    # Forcing uses the domain minimum, so a crossing is a real evaluation against a real value.
    assert "minimum of its domain" in method["method"]


def test_the_only_design_sourced_default_is_the_pt1_validity_bar() -> None:
    rows = {row["id"]: row for row in _load()["alerts"]}
    design = [row_id for row_id, row in rows.items() if row["source"] == "design"]
    assert design == ["validator_failure_rate"]
    assert rows["validator_failure_rate"]["default"] == 0.05
    assert "PT-1 (b)" in rows["validator_failure_rate"]["source_detail"]


def test_absent_rows_are_listed_with_reasons_not_stubbed() -> None:
    absent = _load()["absent"]
    assert {row["id"] for row in absent} == ABSENT_IDS
    for row in absent:
        assert row["t8_row"] in T8_ROWS
        assert row["key"] == f"alerts.{row['id']}"
        assert "not stubbed" in row["reason"]
    # Every T-8 row is either evaluated or absent with a reason: none is missing.
    covered = {row["t8_row"] for row in _load()["alerts"]} | {row["t8_row"] for row in absent}
    assert covered == T8_ROWS


def test_no_alert_key_is_defined_twice() -> None:
    data = _load()
    keys = [row["key"] for row in data["alerts"]] + [row["key"] for row in data["absent"]]
    assert len(keys) == len(set(keys))


def test_f13_key_is_two_of_twenty_one_with_the_per_request_rule() -> None:
    f13 = _load()["f13"]
    (key,) = f13["keys"]
    assert key["key"] == "f13.withheld_writeup_max"
    assert key["default"] == 2
    run_set = f13["run_set"]
    assert run_set["runs"] == 21
    assert run_set["requests"] == 7
    assert run_set["runs_per_request"] == 3
    assert run_set["requests"] * run_set["runs_per_request"] == run_set["runs"]
    assert any("all 3 of its runs" in rule for rule in f13["rules"])
    assert any("never replaced" in rule for rule in f13["rules"])


def test_cited_document_hashes_are_well_formed() -> None:
    for name, doc in _load()["documents"].items():
        assert _SHA256.match(doc["sha256"]), name
