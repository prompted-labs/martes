"""PT-1 (S-18): the judges and the host-side runs of PT-1 (a) to (e).

Every judge is a pure function from recorded-shape inputs (a leg's JSON report, an
``AccessObservation``) to a ``CaseOutcome``; it holds only on evidence a real call left (a status
code, a counter delta, a ledger row). The ``run_*`` functions drive the legs through a ``LegCall``
(the live tests bind it to ``LiveHarness.run_leg``; the self-tests to constructed reports).

**CP-U1.** The deepseek tag is required. When the daemon does not list the ``martes`` role's tag,
PT-1 is *not run* (never passed): ``not_run``, with the reason.

**PT-1 (b)'s bar** (the design record's PT-1 (b), reused by PT-2): for each contract, 20 live
tool-output calls; pass at >= 19/20 valid within the retry limit and a mean of <= 1.0 retries. A
call is valid when ``DaemonClient.chat`` returned a typed output within its limit; its retries are
the output retries (``requests - 1``); a call that exhausted the limit counts the limit
(``OUTPUT_RETRIES``), so the mean is taken over all 20 calls (the conservative reading). Otherwise
the same bar applies in prompted mode, and a pass there records prompted mode for the contract.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Final

from martes.llm import NO_KEY, package_prompt_registry
from proving.cases.counts import (
    AccessObservation,
    LegCall,
    call_label,
    equality_from_report,
    judge_equality,
    leg_failure,
)
from proving.cases.outcome import CaseOutcome
from proving.cases.passcontent import refusal_tally, refused_code
from proving.sinks.daemon_log import DaemonLogObserver

__all__ = [
    "BAR_MEAN_RETRIES",
    "BAR_VALID",
    "DEEPSEEK_METHOD_ENV",
    "SERIES_CALLS",
    "SeriesStats",
    "collect_typed_output",
    "judge_native_output",
    "judge_pt1_a",
    "judge_forced_tool",
    "judge_typed_output",
    "latency_ms",
    "martes_prompts",
    "role_prompts",
    "run_pt1_a",
    "run_pt1_b",
    "run_pt1_c",
    "run_pt1_d",
    "run_pt1_e",
    "run_window_case",
    "series_stats",
]

SERIES_CALLS: Final = 20
BAR_VALID: Final = 19
BAR_MEAN_RETRIES: Final = 1.0
DEEPSEEK_METHOD_ENV: Final = "MARTES_PROVING_DEEPSEEK_METHOD"
"""The operator's one-line note of the method that made the deepseek tag present (CP-U1).

The case reads it from its own process environment by this name only (``test_live_pt1``). It
reaches that process only if the runner passes it through. That passthrough belongs to the
runner owner (S-12b; ``live`` passes it, allowlisted and value-checked, since fixL8 4df4c32), not
to this case; ``deepseek_method_unrecorded`` is what PT-1 (a) records while it is not passed. No
case-side change is needed for it."""
CHAT_PATH: Final = "/v1/chat/completions"
_PREFIX: Final = "martes.prompt."
_MAX_METHOD: Final = 200
NOT_RUN_NO_DEEPSEEK: Final = "the deepseek tag is not listed by the daemon (CP-U1): PT-1 is not run"


def role_prompts(role: str) -> tuple[str, ...]:
    """The prompt ids bound to ``role`` in the package prompt index, sorted."""
    registry = package_prompt_registry()
    return tuple(sorted(p for p in registry.ids() if registry.get(p).role == role))


def martes_prompts() -> tuple[str, ...]:
    return role_prompts("martes")


def _short(prompt_id: str) -> str:
    return prompt_id.removeprefix(_PREFIX)


def _clean_method(method: str | None) -> str | None:
    if method is None:
        return None
    cleaned = "".join(ch if ch.isprintable() else " " for ch in method).strip()
    return cleaned[:_MAX_METHOD] or None


def _listed(report: Mapping[str, Any], role: str) -> bool:
    for entry in report.get("roles", []):
        if entry.get("role") == role:
            return bool(entry.get("listed"))
    return False


def _zone_total(window: Mapping[str, Any]) -> int:
    return sum(int(z["count"]) for z in window.get("zone", []))


# ------------------------------------------------------------------ PT-1 (a)


def judge_pt1_a(report: Mapping[str, Any] | None, method: str | None) -> CaseOutcome:
    """PT-1 (a): endpoint, auth, exact ``:cloud`` tags, the deepseek method, the SDK version."""
    case_id = "PT-1.a"
    problem = leg_failure(report)
    if problem is not None or report is None:
        return CaseOutcome.judged(case_id, calls=(), failures=[problem or "leg_report_missing"])
    if not _listed(report, "martes"):
        return CaseOutcome.not_run(case_id, NOT_RUN_NO_DEEPSEEK)
    failures: list[str] = []
    if report.get("endpoint_id") != "daemon":
        failures.append("endpoint_not_the_daemon_zone")
    # The martes role's chat path, exactly. The classifier's own bound path is also on /v1 since
    # the seam moved to /v1/systemone (S-85), so the label names this rule's subject (the
    # martes role's path) instead of a blanket "/v1" prefix the old name suggested.
    if report.get("chat_path") != CHAT_PATH:
        failures.append("martes_chat_path_not_chat_completions")
    if report.get("api_key_literal") != NO_KEY:
        failures.append("auth_literal_not_the_fixed_non_secret")
    tags: list[dict[str, Any]] = []
    for entry in report.get("roles", []):
        if entry.get("locality") == "remote":
            tag = entry.get("tag")
            tags.append({"role": entry["role"], "tag": tag, "listed": bool(entry.get("listed"))})
            if not isinstance(tag, str) or not tag.endswith(":cloud"):
                failures.append(f"remote_tag_not_cloud_{entry['role']}")
    if not report.get("pydantic_ai_version"):
        failures.append("pydantic_ai_version_unrecorded")
    recorded = _clean_method(method)
    if recorded is None:
        failures.append("deepseek_method_unrecorded")
    calls = [call_label("/api/version")] if report.get("daemon_version") else []
    return CaseOutcome.judged(
        case_id,
        calls=calls,
        failures=failures,
        measures={
            "endpoint": "the martes chat path is /v1/chat/completions on the daemon",
            "auth": "daemon sign-in; martes holds no key",
            "tags": tags,
            "deepseek_method": recorded,
            "pydantic_ai_version": report.get("pydantic_ai_version"),
            "pydantic_ai_harness_version": report.get("pydantic_ai_harness_version"),
            "daemon_version": report.get("daemon_version"),
        },
    )


def run_pt1_a(call: LegCall, method: str | None) -> CaseOutcome:
    return judge_pt1_a(call("legs_pt1.facts", "pt1a", {}), method)


# ------------------------------------------------------------------ PT-1 (b) and PT-2


@dataclass(frozen=True)
class SeriesStats:
    requested: int
    calls: int
    valid: int
    mean_retries: float
    stopped: str | None

    @property
    def meets_bar(self) -> bool:
        return (
            self.requested == SERIES_CALLS
            and self.calls == SERIES_CALLS
            and self.stopped is None
            and self.valid >= BAR_VALID
            and self.mean_retries <= BAR_MEAN_RETRIES
        )


def series_stats(report: Mapping[str, Any]) -> SeriesStats:
    calls = list(report.get("calls", []))
    retries = [int(c.get("retries", 0)) for c in calls]
    return SeriesStats(
        requested=int(report.get("requested", 0)),
        calls=len(calls),
        # F2: a refused call is invalid, whatever else it says; it stays in ``calls``
        valid=sum(1 for c in calls if c.get("valid") and refused_code(c) is None),
        mean_retries=round(sum(retries) / len(retries), 3) if retries else 0.0,
        stopped=report.get("stopped"),
    )


def latency_ms(report: Mapping[str, Any]) -> dict[str, Any]:
    """Count, mean, median and maximum of the per-call durations a series reported (ms)."""
    values = sorted(
        float(c["duration_ms"]) for c in report.get("calls", []) if c.get("duration_ms") is not None
    )
    if not values:
        return {"count": 0, "mean": None, "p50": None, "max": None}
    middle = len(values) // 2
    p50 = values[middle] if len(values) % 2 else (values[middle - 1] + values[middle]) / 2
    return {
        "count": len(values),
        "mean": round(sum(values) / len(values), 3),
        "p50": round(p50, 3),
        "max": round(values[-1], 3),
    }


def judge_typed_output(
    case_id: str,
    reports: Mapping[str, Sequence[Mapping[str, Any]]],
    prompts: Sequence[str],
) -> CaseOutcome:
    """The PT-1 (b) bar per contract (``reports``: prompt id -> tool report, then prompted).

    A contract passes in tool mode, or else in prompted mode (recorded for it). A contract with no
    report, a leg that produced none, a series that stopped early, or a miss in both modes fails.
    """
    failures: list[str] = []
    rows: list[dict[str, Any]] = []
    zone = 0
    for prompt_id in prompts:
        short = _short(prompt_id)
        runs = list(reports.get(prompt_id, ()))
        if not runs:
            failures.append(f"{short}_not_run")
            continue
        usable = [r for r in runs if leg_failure(r) is None]
        for r in runs:
            problem = leg_failure(r)
            if problem is not None:
                failures.append(f"{short}_{problem}")
        by_mode = {str(r.get("mode")): r for r in usable}
        row: dict[str, Any] = {"prompt": prompt_id, "mode_recorded": None}
        for mode, r in by_mode.items():
            stats = series_stats(r)
            zone += _zone_total(r.get("window", {}))
            row[f"{mode}_valid"] = stats.valid
            row[f"{mode}_calls"] = stats.calls
            row[f"{mode}_mean_retries"] = stats.mean_retries
            row[f"{mode}_meets_bar"] = stats.meets_bar
            row[f"{mode}_latency_ms"] = latency_ms(r)
            tally = refusal_tally(r.get("calls", []))
            row[f"{mode}_pass_content_refused"] = tally["pass_content_refused"]
            row[f"{mode}_pass_content_codes"] = tally["pass_content_codes"]
            if stats.stopped:
                failures.append(f"{short}_{mode}_series_stopped_{stats.stopped.lower()}")
        tool, prompted = by_mode.get("tool"), by_mode.get("prompted")
        if tool is not None and series_stats(tool).meets_bar:
            row["mode_recorded"] = "tool"
        elif prompted is not None and series_stats(prompted).meets_bar:
            row["mode_recorded"] = "prompted"
        elif tool is not None and prompted is not None:
            failures.append(f"{short}_bar_missed_in_both_modes")
        elif tool is not None and series_stats(tool).stopped is None:
            failures.append(f"{short}_prompted_fallback_not_run")
        rows.append(row)
    calls = [call_label(CHAT_PATH)] if zone > 0 else []
    return CaseOutcome.judged(
        case_id, calls=calls, failures=failures, measures={"contracts": rows, "bar": _bar()}
    )


def _bar() -> dict[str, Any]:
    return {
        "calls": SERIES_CALLS,
        "valid_at_least": BAR_VALID,
        "mean_retries_at_most": BAR_MEAN_RETRIES,
    }


def collect_typed_output(
    call: LegCall, role: str, prompts: Sequence[str], *, label: str
) -> dict[str, list[Mapping[str, Any]]]:
    """Run each prompt's tool series; run the prompted series only when the tool bar is missed.

    A series that stopped on a missing tag, a signed-out daemon or a usage limit is not retried in
    the other mode (the usage limit is observed, never provoked).
    """
    out: dict[str, list[Mapping[str, Any]]] = {}
    for prompt_id in prompts:
        short = _short(prompt_id).replace("_", "")
        runs: list[Mapping[str, Any]] = []
        out[prompt_id] = runs
        for mode in ("tool", "prompted"):
            args = {"role": role, "prompt_id": prompt_id, "mode": mode, "n": str(SERIES_CALLS)}
            report = call("legs_pt1.series", f"{label}{short}{mode}", args)
            runs.append(report if report is not None else {"error_type": "LegMissing"})
            if leg_failure(report) is not None:
                break
            assert report is not None
            stats = series_stats(report)
            if stats.stopped is not None or stats.meets_bar:
                break
    return out


def run_pt1_b(call: LegCall) -> CaseOutcome:
    facts = call("legs_pt1.facts", "pt1b0", {})
    problem = leg_failure(facts)
    if problem is not None or facts is None:
        return CaseOutcome.judged("PT-1.b", calls=(), failures=[problem or "leg_report_missing"])
    if not _listed(facts, "martes"):
        return CaseOutcome.not_run("PT-1.b", NOT_RUN_NO_DEEPSEEK)
    prompts = martes_prompts()
    reports = collect_typed_output(call, "martes", prompts, label="pt1b")
    return judge_typed_output("PT-1.b", reports, prompts)


# ------------------------------------------------------------------ PT-1 (c)


def run_pt1_c(
    call: LegCall,
    observer: DaemonLogObserver | None,
    *,
    step_id: str = "S-18",
    per_prompt: int = 5,
) -> CaseOutcome:
    """PT-1 (c) on the deepseek tag (see ``run_window_case``)."""
    return run_window_case(
        call,
        observer,
        case_id="PT-1.c",
        role="martes",
        step_id=step_id,
        per_prompt=per_prompt,
        not_run_reason=NOT_RUN_NO_DEEPSEEK,
    )


def run_window_case(
    call: LegCall,
    observer: DaemonLogObserver | None,
    *,
    case_id: str,
    role: str,
    step_id: str,
    per_prompt: int,
    not_run_reason: str,
    prompts: Sequence[str] | None = None,
) -> CaseOutcome:
    """The count equality over one exclusive window of calls on ``role`` (CP-D1 item 3).

    The window is this case's own: ``per_prompt`` live calls on each prompt of ``role``, made by
    one leg process, and nothing else on ``/v1`` (the exclusive-window precondition the serial
    daemon lane provides). The zone counter and the ledger rows are read in that process; the
    access lines are read from the daemon log afterwards.

    ``prompts`` pins the window's prompt set by identity; when it is ``None`` the leg enumerates
    whatever the role currently binds. PT-1 (c).glm passes its pinned six (M0's), so a prompt a
    later milestone registers under the role does not silently enter -- or, with no fixture,
    break -- that window.
    """
    facts = call("legs_pt1.facts", f"{case_id.lower().replace('.', '')}0", {})
    problem = leg_failure(facts)
    if problem is not None or facts is None:
        return CaseOutcome.judged(case_id, calls=(), failures=[problem or "leg_report_missing"])
    if not _listed(facts, role):
        return CaseOutcome.not_run(case_id, not_run_reason)
    args = {"role": role, "per_prompt": str(per_prompt)}
    if prompts is not None:
        args["prompts"] = ",".join(prompts)
    report = call(
        "legs_pt1.window_series",
        case_id.lower().replace(".", ""),
        args,
    )
    problem = leg_failure(report)
    if problem is not None or report is None:
        return CaseOutcome.judged(case_id, calls=(), failures=[problem or "leg_report_missing"])
    equality, observation = equality_from_report(step_id, report, observer=observer)
    return judge_equality(
        case_id,
        equality,
        report,
        models=(str(report["model_tag"]),),
        extra=_window_extra(report, observation),
    )


def _window_extra(report: Mapping[str, Any], observation: AccessObservation) -> dict[str, Any]:
    return {
        "role": report.get("role"),
        "model_tag": report.get("model_tag"),
        "calls_made": report.get("calls"),
        "calls_valid": report.get("valid"),
        # F2: refused calls stay in calls_made; a refused attempt sent no POST, so no term has it
        "pass_content_refused": report.get("pass_content_refused"),
        "pass_content_codes": report.get("pass_content_codes"),
        "stopped": report.get("stopped"),
        "window_started_at": report.get("started_at"),
        "window_ended_at": report.get("ended_at"),
        "model_field_in_access_lines": observation.model_field_present,
        "log_resolution_seconds": (
            None if observation.resolution is None else observation.resolution.total_seconds()
        ),
        "precondition_recorded": "no other client uses /v1 on the daemon in the window",
        "reply_names": report.get("reply_names_artifact"),
    }


# ------------------------------------------------------------------ PT-1 (d) and (e)

_UPSTREAM_ERROR: Final = frozenset({408, 425, 429, 500, 502, 503, 504})


def judge_native_output(report: Mapping[str, Any] | None) -> CaseOutcome:
    """PT-1 (d): whether the daemon's ``/v1`` honours a ``response_format`` JSON schema.

    Recorded, not used. The status code is the evidence of the call; an upstream error means the
    availability was not observed, which fails the record.
    """
    case_id = "PT-1.d"
    problem = leg_failure(report)
    if problem is not None or report is None:
        return CaseOutcome.judged(case_id, calls=(), failures=[problem or "leg_report_missing"])
    reply = report.get("response_format", {})
    status = int(reply.get("status", 0))
    failures = ["probe_upstream_error"] if status in _UPSTREAM_ERROR or status == 0 else []
    accepted = status == 200
    return CaseOutcome.recorded_only(
        case_id,
        calls=[call_label(CHAT_PATH)] if status else [],
        failures=failures,
        measures={
            "native_output": "available"
            if accepted and reply.get("content_matches_contract")
            else ("accepted_not_conformant" if accepted else "rejected"),
            "status_code": status,
            "content_is_json_object": bool(reply.get("content_is_json_object")),
            "content_matches_contract": bool(reply.get("content_matches_contract")),
            "finish_reason": reply.get("finish_reason"),
            "used_by_product": False,
            "model_tag": report.get("model_tag"),
        },
    )


def judge_forced_tool(report: Mapping[str, Any] | None) -> CaseOutcome:
    """PT-1 (e): the forced-tool parameter: ``ignored``, ``accepted`` or ``rejected``.

    * ``rejected`` -- the daemon answers the forced request with a client error;
    * ``ignored`` -- it answers 200 without the named tool call, or calls a tool when told
      ``none`` (so the parameter has no effect);
    * ``accepted`` -- it answers 200 with exactly the named tool call and honours ``none``.

    A server error or a rate limit on either probe is not an observation and fails the record.
    If rejected, the product's mode for the contract is prompted output.
    """
    case_id = "PT-1.e"
    problem = leg_failure(report)
    if problem is not None or report is None:
        return CaseOutcome.judged(case_id, calls=(), failures=[problem or "leg_report_missing"])
    forced, none = report.get("forced", {}), report.get("none", {})
    f_status, n_status = int(forced.get("status", 0)), int(none.get("status", 0))
    failures: list[str] = []
    if f_status in _UPSTREAM_ERROR or f_status == 0:
        failures.append("forced_probe_upstream_error")
    if n_status in _UPSTREAM_ERROR or n_status == 0:
        failures.append("none_probe_upstream_error")
    if 400 <= f_status < 500 and f_status != 429:
        classification = "rejected"
    elif f_status == 200 and "final_result" in forced.get("tool_call_names", []):
        classification = "accepted" if not none.get("tool_calls") else "ignored"
    else:
        classification = "ignored"
    return CaseOutcome.recorded_only(
        case_id,
        calls=[call_label(CHAT_PATH)] if f_status or n_status else [],
        failures=failures,
        measures={
            "forced_tool_parameter": classification,
            "forced_status_code": f_status,
            "none_status_code": n_status,
            "forced_returned_named_tool_call": "final_result" in forced.get("tool_call_names", []),
            "none_returned_tool_call": bool(none.get("tool_calls")),
            "product_output_mode": "prompted" if classification == "rejected" else "tool",
            "model_tag": report.get("model_tag"),
        },
    )


def _probe_run(
    call: LegCall, case_id: str, leg: str, label: str
) -> Mapping[str, Any] | CaseOutcome:
    facts = call("legs_pt1.facts", f"{label}0", {})
    problem = leg_failure(facts)
    if problem is not None or facts is None:
        return CaseOutcome.judged(case_id, calls=(), failures=[problem or "leg_report_missing"])
    if not _listed(facts, "martes"):
        return CaseOutcome.not_run(case_id, NOT_RUN_NO_DEEPSEEK)
    return call(leg, label, {}) or {"error_type": "LegMissing"}


def run_pt1_d(call: LegCall) -> CaseOutcome:
    got = _probe_run(call, "PT-1.d", "legs_pt1.native_probe", "pt1d")
    return got if isinstance(got, CaseOutcome) else judge_native_output(got)


def run_pt1_e(call: LegCall) -> CaseOutcome:
    got = _probe_run(call, "PT-1.e", "legs_pt1.tool_probe", "pt1e")
    return got if isinstance(got, CaseOutcome) else judge_forced_tool(got)
