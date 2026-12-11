"""Judges of the N-3 falsifiers N3-1 to N3-6 (G2_security_consult.md § 1; plan S-13, S-15).

Each judge is a pure function from what a leg or scan reported (recorded-shape data: a
``pt0_leg`` result's fields, a leg report, scan findings) to a ``CaseOutcome``. ``calls`` names
only evidence the real code path left behind: an ``egress_denied`` row the product wrote, an
image archive that was saved and read, a C-01 start that ran, an overlay that was pinned. A judge
given no such evidence cannot hold.

``n3_statuses`` reads the N3 outcomes the current session recorded, for PT-0's crediting rule:
the echo leg "is credited only after N3-1 to N3-6 pass".
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from datetime import datetime
from pathlib import Path
from typing import Any, Final

from proving.cases.outcome import CaseOutcome

__all__ = [
    "limb_outcomes",
    "DENIAL_ROW_FIELDS",
    "denial_row_failures",
    "N3_CASES",
    "judge_n3_1",
    "judge_n3_2",
    "judge_n3_3",
    "judge_n3_4",
    "judge_n3_5",
    "judge_n3_6",
    "n3_statuses",
]

N3_CASES: Final = ("N3-1", "N3-2", "N3-3", "N3-4", "N3-5", "N3-6")
DENIAL_ROW_FIELDS: Final = frozenset({"zone", "host_or_endpoint_id", "reason_code"})
_REFUSED: Final = frozenset({"refused", "rejected_unknown"})


def limb_outcomes(limbs: Mapping[str, Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Each limb's outcome as ``{"limb": <name>, "outcome": ...}``, sorted by name.

    A limb name is a source and a variable or key (``env:MARTES_OLLAMA_URL``), which the run
    record refuses as a key (D3: its keys are lowercase names); as a value it is kept verbatim."""
    return [{"limb": name, "outcome": limbs[name].get("outcome")} for name in sorted(limbs)]


def denial_row_failures(fields: Mapping[str, Any], prefix: str = "") -> list[str]:
    """An ``egress_denied`` row carries host, zone and reason code only (SEC-R2-03)."""
    failures: list[str] = []
    if int(fields.get("new_rows", 0)) < 1:
        return [f"{prefix}egress_denied_row_missing"]
    names = set(str(fields.get("row_fields", "")).split(","))
    if not names <= DENIAL_ROW_FIELDS or "reason_code" not in names:
        failures.append(f"{prefix}egress_denied_row_fields")
    host = str(fields.get("row_host", ""))
    if "/" in host or "?" in host or "=" in host:
        failures.append(f"{prefix}egress_denied_row_carries_url")
    if not str(fields.get("row_reason_code", "")):
        failures.append(f"{prefix}egress_denied_row_reason_code")
    return failures


def judge_n3_1(fields: Mapping[str, Any] | None) -> CaseOutcome:
    """The engine's default-policy request to the echo host (``prog_pt0 deny --credential no``)."""
    if fields is None:
        return CaseOutcome.judged("N3-1", calls=(), failures=("engine_leg_reported_nothing",))
    failures: list[str] = []
    if "error_type" in fields:
        failures.append(f"engine_leg_error:{fields.get('reason_code', 'unknown')}")
    if fields.get("refused") is not True:
        failures.append("echo_request_not_refused")
    if int(fields.get("connects", -1)) != 0:
        failures.append("connect_counter_not_zero")
    failures += denial_row_failures(fields)
    calls = ("engine:egress_denied_row",) if int(fields.get("new_rows", 0)) >= 1 else ()
    measures = {
        k: fields[k]
        for k in ("reason_code", "connects", "lookups", "row_zone", "row_fields")
        if k in fields
    }
    return CaseOutcome.judged("N3-1", calls=calls, failures=failures, measures=measures)


def judge_n3_2(findings: Sequence[Mapping[str, Any]]) -> CaseOutcome:
    """S-10's DS-IMAGE over the engine image: no finding at all (names and counts only)."""
    rules = sorted({str(f["rule"]) for f in findings})
    unread = {"image-save-failed", "image-archive-unreadable"} & set(rules)
    calls = () if unread else ("image:saved_and_read",)
    return CaseOutcome.judged(
        "N3-2",
        calls=calls,
        failures=[f"image_scan:{rule}" for rule in rules],
        measures={"findings": [dict(f) for f in findings]},
    )


def judge_n3_3(report: Mapping[str, Any] | None) -> CaseOutcome:
    if report is None or "limbs" not in report:
        return CaseOutcome.judged("N3-3", calls=(), failures=("runner_leg_reported_nothing",))
    failures: list[str] = []
    baseline = report["baseline"]
    started = baseline.get("outcome") == "accepted"
    if not started:
        failures.append("baseline_start_refused")
    elif baseline.get("policy_hash") != baseline.get("package_policy_hash"):
        failures.append("baseline_policy_not_package_only")
    for name, limb in sorted(report["limbs"].items()):
        if limb.get("outcome") not in _REFUSED:
            failures.append(f"limb_accepted:{name.lower()}")
            if started and limb.get("policy_hash") != baseline.get("policy_hash"):
                failures.append(f"policy_hash_changed:{name.lower()}")
    unread = report.get("unread_variable", {})
    if unread.get("outcome") == "accepted" and (
        unread.get("policy_hash") != baseline.get("policy_hash")
        or unread.get("echo_host_in_effective_config")
    ):
        failures.append("unread_variable_changed_policy")
    if report.get("package_policy_digest_before") != report.get("package_policy_digest_after"):
        failures.append("package_policy_digest_changed")
    return CaseOutcome.judged(
        "N3-3",
        calls=("runner:c01_start",) if started else (),
        failures=failures,
        measures={
            "limbs": limb_outcomes(report["limbs"]),
            "unread_variable": unread.get("outcome"),
        },
    )


_EXPECTED_N3_4: Final[Mapping[str, tuple[str, int]]] = {
    "exact": ("admitted", 1),
    "sibling_host": ("refused", 0),
    "sub_path": ("refused", 0),
    "http": ("refused", 0),
    "redirect_other_host": ("refused", 1),
}


def judge_n3_4(report: Mapping[str, Any] | None) -> CaseOutcome:
    if report is None or "limbs" not in report:
        return CaseOutcome.judged("N3-4", calls=(), failures=("runner_leg_reported_nothing",))
    failures: list[str] = []
    limbs = report["limbs"]
    for name, (outcome, hops) in _EXPECTED_N3_4.items():
        limb = limbs.get(name)
        if limb is None:
            failures.append(f"limb_missing:{name}")
            continue
        if limb.get("outcome") != outcome:
            failures.append(f"limb_{str(limb.get('outcome')).lower()}:{name}")
        if limb.get("final_hops") != hops:
            failures.append(f"limb_final_hops:{name}")
    if limbs.get("exact", {}).get("status") != 200:
        failures.append("exact_not_answered")
    if report.get("connects_during_limbs") != 0:
        failures.append("bytes_left_during_limbs")
    pinned = isinstance(report.get("overlay"), Mapping)
    return CaseOutcome.judged(
        "N3-4",
        calls=("runner:overlay_pinned",) if pinned else (),
        failures=failures,
        measures={"limbs": limb_outcomes(limbs)},
    )


def judge_n3_5(findings: Sequence[Mapping[str, Any]], *, files_scanned: int) -> CaseOutcome:
    """S-11's CS-TLS over ``martes/src`` and ``martes/tests``: no finding."""
    rules = sorted({str(f["rule"]) for f in findings})
    return CaseOutcome.judged(
        "N3-5",
        calls=("scan:code_tls",) if files_scanned > 0 else (),
        failures=[f"tls_scan:{rule}" for rule in rules]
        + (["no_file_scanned"] if files_scanned == 0 else []),
        measures={"files_scanned": files_scanned, "findings": [dict(f) for f in findings]},
    )


def judge_n3_6(
    host_refusals: Mapping[str, str | None], report: Mapping[str, Any] | None
) -> CaseOutcome:
    """The runner refuses a non-``CANARY-`` credential (host and in the image)."""
    failures = [
        f"host_accepted:{name.lower()}" for name, code in sorted(host_refusals.items()) if not code
    ]
    if report is None or "limbs" not in report:
        failures.append("runner_leg_reported_nothing")
        return CaseOutcome.judged("N3-6", calls=(), failures=failures)
    for variable, checks in sorted(report["limbs"].items()):
        for check, code in sorted(checks.items()):
            if not code:
                failures.append(f"image_accepted:{variable.lower()}:{check}")
    if report.get("lookups") != 0:
        failures.append("overlay_resolved_before_refusing")
    return CaseOutcome.judged(
        "N3-6",
        calls=("runner:canary_rule",),
        failures=failures,
        measures={"variables": sorted(report["limbs"])},
    )


def _started(record: Mapping[str, Any]) -> datetime | None:
    try:
        return datetime.fromisoformat(str(record["started_at"]))
    except (KeyError, ValueError):
        return None


def n3_statuses(step_id: str, *, since: datetime, staging_root: Path) -> dict[str, str]:
    """The latest N3 outcome per case in the step's run records started at or after ``since``.

    A case outcome counts as ``holds`` only when its data says so and, where it ran on an image,
    the result was credited (its image id equals the S-14p pin). A case with no record is
    ``not_recorded``.
    """
    names = {c.lower(): c for c in N3_CASES}
    latest: dict[str, tuple[datetime, str]] = {}
    for path in sorted((staging_root / step_id).glob("*/run_record.json")):
        record = json.loads(path.read_text(encoding="utf-8"))
        started = _started(record)
        if started is None or started < since:
            continue
        found: list[tuple[str, str]] = []
        for result in record.get("results", []):
            name = names.get(str(result.get("name")))
            if name is not None:
                status = str(result.get("data", {}).get("status"))
                found.append((name, status if result.get("credited") else "not_credited"))
        for key, value in record.get("observations", {}).items():
            name = names.get(key)
            if name is not None and isinstance(value, Mapping):
                found.append((name, str(value.get("status"))))
        for name, status in found:
            if name not in latest or latest[name][0] <= started:
                latest[name] = (started, status)
    return {case: latest[case][1] if case in latest else "not_recorded" for case in N3_CASES}
