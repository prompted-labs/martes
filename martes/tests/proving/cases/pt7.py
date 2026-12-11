"""PT-7: Oxigraph queries and second-open behaviour, and the Qdrant key and payload filter.

* **(a)** ``judge_pt7_a`` reads the engine program's ``pt7_oxigraph_a`` result line
  (``prog_pt7_oxigraph``): every query compares its result **set** with the expected set written in
  the program and reports ``<name>_rows``, ``<name>_expected`` and ``<name>_match``. All nine
  queries (four ``substitutions`` queries, four union forms, one named-graph restriction) must
  match, the substitution that carries query-looking text must return no rows (a substitution is
  data), and no query may be missing: a program that reports fewer queries fails.
* **(b)** ``judge_pt7_b`` *records* the second-open behaviour (same process, second process,
  read-only, after release). It never fails on what the store does; it fails only when nothing was
  observed or the reopened store lost its data.
* **(c)** ``judge_pt7_c`` reads the leg report (``legs_pt7.qdrant_key_and_filter``), the
  M0-internal limb: keyless and wrong-key requests are refused by Qdrant itself (401 or 403, never
  by the egress layer's -1, never 2xx), the keyed control works, a keyless scroll returns no point,
  and the payload filter on publication id **and** embedding version returns exactly the matching
  points (and the count agrees), out of a collection that also holds points matching only one of
  the two fields.

**Conservative readings.** A status of ``-1`` (the egress layer refused or the call failed) is not
"Qdrant refused it": the keyless refusal must be Qdrant's own answer. The second-open record is
the observed outcome words only; the error text, which names the store path, is never read.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any, Final

from proving.cases.engine_controls import RunSummary
from proving.cases.outcome import CaseOutcome

__all__ = [
    "AUTH_STATUSES",
    "OXIGRAPH_QUERIES",
    "judge_pt7_a",
    "judge_pt7_b",
    "judge_pt7_c",
]

OXIGRAPH_QUERIES: Final = (
    "substitution_subject",
    "substitution_graph",
    "substitution_literal",
    "substitution_is_data_not_query_text",
    "union_graph_keyword",
    "union_default_graph_as_union",
    "union_default_graph_list",
    "union_with_substitution",
    "named_graph_restriction",
)
AUTH_STATUSES: Final = frozenset({401, 403})
_WORD: Final = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,63}")
_B_FIELDS: Final = (
    "same_process_second_open",
    "same_process_read_only_open",
    "second_process_open",
    "second_process_read_only_open",
    "reopen_after_release",
    "read_only_while_reopened_open",
)


def _n(fields: Mapping[str, Any], name: str, default: int = -1) -> int:
    value = fields.get(name, default)
    return value if isinstance(value, int) and not isinstance(value, bool) else default


def judge_pt7_a(run: RunSummary | None) -> CaseOutcome:
    line = None if run is None else run.result("pt7_oxigraph_a")
    if line is None:
        return CaseOutcome.judged(
            "PT-7.a", calls=(), failures=("oxigraph_program_reported_nothing",)
        )
    f = line.fields
    failures: list[str] = []
    measures: dict[str, Any] = {
        "queries": _n(f, "queries"),
        "stored_quads": _n(f, "stored_quads"),
        "pyoxigraph_version": str(f.get("pyoxigraph_version", "unknown")),
    }
    if _n(f, "queries") != len(OXIGRAPH_QUERIES):
        failures.append("query_count_unexpected")
    for name in OXIGRAPH_QUERIES:
        if f.get(f"{name}_match") is not True:
            failures.append(f"rows_differ_{name}")
        rows, expected = _n(f, f"{name}_rows"), _n(f, f"{name}_expected")
        if rows != expected or rows < 0:
            failures.append(f"row_count_differs_{name}")
        measures[f"{name}_rows"] = rows
    if _n(f, "substitution_is_data_not_query_text_rows") != 0:
        failures.append("substitution_interpreted_as_query_text")
    if min(_n(f, f"{n}_expected") for n in OXIGRAPH_QUERIES) < 0:
        failures.append("expected_set_missing")
    calls = ("engine:pt7_oxigraph_queries",)
    return CaseOutcome.judged("PT-7.a", calls=calls, failures=failures, measures=measures)


def judge_pt7_b(run: RunSummary | None) -> CaseOutcome:
    line = None if run is None else run.result("pt7_oxigraph_b")
    if line is None:
        return CaseOutcome.judged(
            "PT-7.b", calls=(), failures=("oxigraph_program_reported_nothing",)
        )
    f = line.fields
    failures: list[str] = []
    measures: dict[str, Any] = {}
    for name in _B_FIELDS:
        word = f.get(name)
        if isinstance(word, str) and _WORD.fullmatch(word):
            measures[name] = word
        else:
            failures.append(f"outcome_not_observed_{name}")
    if f.get("data_survives_reopen") is not True:
        failures.append("data_lost_across_reopen")
    measures["data_survives_reopen"] = f.get("data_survives_reopen") is True
    measures["reading"] = "outcome words only; the store's error text names its path and is unread"
    return CaseOutcome.recorded_only(
        "PT-7.b", calls=("engine:pt7_second_open",), measures=measures, failures=failures
    )


def judge_pt7_c(report: Mapping[str, Any] | None) -> CaseOutcome:
    if report is None:
        return CaseOutcome.judged("PT-7.c", calls=(), failures=("leg_reported_nothing",))
    failures: list[str] = []
    calls = ["testrunner:pt7_qdrant"]
    if report.get("pinned_non_global") is not True:
        failures.append("qdrant_endpoint_global_or_unpinned")
    for name in (
        "keyless_list_status",
        "keyless_create_status",
        "keyless_scroll_status",
        "wrong_key_list_status",
    ):
        status = _n(report, name)
        if status == -1:
            failures.append(f"not_answered_by_qdrant_{name}")
        elif status not in AUTH_STATUSES:
            failures.append(f"request_without_valid_key_not_refused_{name}")
    if _n(report, "keyless_scroll_returned_points", 1) != 0:
        failures.append("keyless_request_returned_points")
    if _n(report, "keyed_create_status") != 200 or _n(report, "keyed_upsert_status") != 200:
        failures.append("keyed_control_failed")
    expected = str(report.get("expected_ids", ""))
    if _n(report, "filter_status") != 200:
        failures.append("filter_query_failed")
    elif not expected or str(report.get("filter_ids", "x")) != expected:
        failures.append("filter_returned_other_points")
    stored = _n(report, "points_stored")
    if _n(report, "total_count") != stored or stored < 2:
        failures.append("collection_not_populated")
    expected_count = len([i for i in expected.split(",") if i])
    if _n(report, "filter_count") != expected_count or expected_count < 1:
        failures.append("filter_count_differs")
    if expected_count >= stored:
        failures.append("filter_not_discriminating")
    measures = {
        "keyless_statuses": ",".join(
            str(_n(report, n))
            for n in ("keyless_list_status", "keyless_create_status", "keyless_scroll_status")
        ),
        "wrong_key_status": _n(report, "wrong_key_list_status"),
        "points_stored": stored,
        "filter_count": _n(report, "filter_count"),
        "filter_ids": str(report.get("filter_ids", "")),
        "key": "ephemeral, process environment only (A10); never reported",
    }
    return CaseOutcome.judged("PT-7.c", calls=calls, failures=failures, measures=measures)
