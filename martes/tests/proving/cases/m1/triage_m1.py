"""The S-73 credited triage case (DoD 5, 6; F-13; whole-system DoD 2; S-53b).

Every triage run is one engine one-off of ``engine/prog_m1_triage.py``, mode ``triage``: the real
``run_triage`` with the site layer the harness wrote; the request text is the pinned product
request read by the program, in the engine, from the eval files (MF-3; a recorded decision).
The program's result line carries the run's figures; the master result file sits in the engine
data directory
(``reports/``), from which the same program's ``rerank`` and ``predicate`` modes read.

The case: 3 runs for each of the 7 pinned requests (21 runs; the first UD-1 run is the DoD 5
credited run); the DoD 5 predicate on every master result; ``rerank`` from the stored snapshot
(F-02; the recomputed hash, with the truncation gap recorded); F-03 (every run on the one
recorded pin -- the harness's image records are the evidence and the judge reads them); the
ranker judge against the CP-F2 bundle's pinned members, after the database-version check (A-1:
each member pass or fail, any miss routed; pins never re-authored); and the withheld rate
against the F-13 key: 2 of 21, and no pinned request withheld in all 3 runs. A run that fails
for infrastructure reasons is replaced once and both are recorded (``infra_replace``); a
withheld run is never replaced.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any, Final

from proving.cases.outcome import CaseOutcome

__all__ = [
    "PINNED_REQUESTS",
    "TRIAGE_SCHEMA",
    "judge_s73",
    "judge_s74",
    "withheld_report",
]

PINNED_REQUESTS: Final = ("ud1", "g1", "g2", "g3", "g4", "g5", "g6")
TRIAGE_SCHEMA: Final = "martes.m1.triage/1"
RUNS_PER_REQUEST: Final = 3
WITHHELD_BUDGET: Final = 2


def withheld_report(runs: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """The F-13 figures over the 21 runs: the withheld count and, per request, its 3 states."""
    per_request: dict[str, list[bool]] = {}
    for run in runs:
        state = str(run.get("writeup_state", ""))
        per_request.setdefault(str(run.get("request_key")), []).append(state == "withheld")
    withheld_count = sum(sum(1 for w in states if w) for states in per_request.values())
    return {
        "runs": len(runs),
        "withheld_runs": withheld_count,
        "withheld_in_all_3": sorted(
            key for key, states in per_request.items() if states and all(states)
        ),
        "per_request_withheld": {k: sum(states) for k, states in sorted(per_request.items())},
    }


def judge_s73(
    case_id: str,
    runs: Sequence[Mapping[str, Any]],
    predicates: Sequence[Mapping[str, Any]] = (),
    reranks: Sequence[Mapping[str, Any]] = (),
    ranker: Sequence[Mapping[str, Any]] = (),
    *,
    expected_runs: int = len(PINNED_REQUESTS) * RUNS_PER_REQUEST,
    version_pin: str = "",
) -> CaseOutcome:
    """The credited triage's judge over the run reports and the two script reports.

    ``runs`` are the per-run report fields (one per triage one-off, the infrastructure
    replacements included); ``predicates`` the DoD 5 predicate reports per master result;
    ``reranks`` the F-02 rerank reports; ``ranker`` the per-request ranker-judge reports. The
    database-version pin check is the judge's, on every master's source versions, against
    ``version_pin`` (empty: the pin was not supplied to the case -- a recorded route to the
    review, not a silent pass (S-73's success criterion runs the check; CP-F2 names the pin)).
    """
    failures: list[str] = []
    completed = [run for run in runs if run.get("error_type") in (None, "")]
    broken = [run for run in runs if run.get("error_type")]
    if len(completed) != expected_runs:
        failures.append(f"triage_runs_{len(completed)}_of_{expected_runs}")
    for run in broken:
        if run.get("replaced", False) is not True:
            failures.append(
                f"triage_run_{run.get('label')}_error_{run.get('reason_code') or 'none'}"
            )
    for run in completed:
        if int(run.get("exit_code", -1)) != 0:
            failures.append(f"triage_run_{run.get('label')}_exit_{run.get('exit_code')}")
    # the DoD 5 predicate: every master result's flags.
    for report in predicates:
        path = str(report.get("master_path", ""))
        for flag in report.get("failed_flags", []):
            failures.append(
                f"dod5_{flag}"
                + ("_" + _slug(path) if flag in ("citations_reference_stored_rows",) else "")
            )
        if report.get("hold") is not True:
            failures.append(f"dod5_predicate_hold_{_slug(path)}")
    # F-02 and the database-version rule.
    for report in reranks:
        equal = report.get("rank_list_hash") == report.get("rerank_hash")
        recovered = report.get("rerank_truncated_providers") == [] and report.get(
            "rerank_candidate_set_complete"
        )
        if not equal and recovered:
            failures.append(f"f02_hash_differs_{report.get('label', 'run')}")
        if not equal and not recovered:
            failures.append(f"f02_hash_differs_with_truncation_{report.get('label', 'run')}")
    versions = {
        str(version)
        for run in completed
        for version in (run.get("source_versions") or {}).values()
        if version
    }
    if version_pin:
        if versions and versions != {version_pin}:
            failures.append("database_version_moved")
    else:
        failures.append("database_version_pin_absent")
    # the ranker judge (A-1: pass or fail per member; never re-authored).
    for entry in ranker:
        label = str(entry.get("request_key"))
        for name, holds in sorted((entry.get("checks") or {}).items()):
            if holds is False:
                failures.append(f"ranker_{label}_{name}")
    withheld = withheld_report(completed)
    if withheld["withheld_runs"] > WITHHELD_BUDGET:
        failures.append(f"f13_withheld_{withheld['withheld_runs']}_of_{withheld['runs']}")
    for key in withheld["withheld_in_all_3"]:
        failures.append(f"f13_withheld_all_3_{key}")
    measures: dict[str, Any] = {
        "runs": len(runs),
        "completed": len(completed),
        "replaced": sum(1 for run in runs if run.get("replaced")),
        "withheld": withheld,
        "database_versions": sorted(versions),
    }
    return CaseOutcome.judged(
        case_id,
        calls=("engine:m1_triage",) if completed else (),
        failures=failures,
        measures=measures,
    )


def _slug(text: str) -> str:
    keep = "abcdefghijklmnopqrstuvwxyz0123456789"
    return "".join(c if c.lower() in keep else "-" for c in text.lower())[:40] or "run"


# ------------------------------------------------------------------ S-74


def judge_s74(
    case_id: str,
    runs: Sequence[Mapping[str, Any]],
    render_report: Mapping[str, Any] | None = None,
    scientist_note: str = "",
) -> CaseOutcome:
    """DoD 7: the layer-grid runs each show a visible recorded change with a run id; the six
    style x format renders of one master hold (F-39: the HTML render is non-empty and no render
    carries the request text); the scientist-layer runs are recorded, never assumed.

    ``runs`` are the per-change run reports of the site and per-query grid; ``render_report`` is
    ``prog_m1_triage render``'s single report over one master (six renders inside it). The
    scientist-layer runs are unmountable today -- the engine service has no scientist-file mount
    and no env var reaches ``ConfigSources.scientist_path`` -- so the case fails closed when the
    scientist note is missing rather than silently passing a reduced grid.
    """
    failures: list[str] = []
    by_layer: dict[str, int] = {}
    for run in runs:
        layer = str(run.get("layer", ""))
        by_layer[layer] = by_layer.get(layer, 0) + 1
        if run.get("error_type") or int(run.get("exit_code", -1)) != 0:
            failures.append(f"layer_run_{run.get('label')}_error")
        if not run.get("changed", False):
            failures.append(f"layer_run_{run.get('label')}_no_visible_change")
    for layer in ("site", "per_query"):
        if by_layer.get(layer, 0) < 1:
            failures.append(f"layer_{layer}_runs_absent_{by_layer}")
    if render_report is None:
        failures.append("render_report_missing")
    else:
        if int(render_report.get("renders", -1)) != 6:
            failures.append(f"render_count_{render_report.get('renders', -1)}")
        if int(render_report.get("html_bytes", 0)) <= 0:
            failures.append("f39_html_render_empty")
        if int(render_report.get("request_text_hits", -1)) != 0:
            failures.append(f"f39_request_text_in_{render_report.get('request_text_hits', '?')}")
    if by_layer.get("scientist", 0) < 1:
        # the DoD 7 grid needs 12 runs; the runner cannot mount a scientist layer (no scientist
        # file in the engine container, no env var reaches scientist_path): the missing runs are
        # a recorded failure with the route, never a silent reduction of the grid.
        failures.append("layer_scientist_runs_not_run_12_run_grid_incomplete")
    if not scientist_note:
        failures.append("layer_scientist_note_unrecorded")
    measures: dict[str, Any] = {
        "layer_runs": by_layer,
        "render_byte_lengths": dict(render_report.get("byte_lengths", {})) if render_report else {},
        "scientist_note": scientist_note or "unrecorded",
    }
    return CaseOutcome.judged(
        case_id,
        calls=("engine:m1_triage",) if runs else (),
        failures=failures,
        measures=measures,
    )
