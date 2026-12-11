"""F-48: robots conformance, the UA limb and the arXiv fetch pacing (D3).

The judge reads one report from ``proving.cases.runner.legs_f48`` / ``proving.cases.f48_legs``
— names, counts, durations and status only — and holds each of the nine limbs against the pin
in the change record § 2.2 and the security record § 6.1.

**A limb not run is a fail.** Unlike a case whose pin marks a limb optional, F-48's pin makes
every limb required. A missing limb is therefore recorded ``fails`` and named as a failure —
never left ``not_run`` and never excused as inapplicable — so the outcome can only be ``holds``
when all nine limbs produced their evidence.

Pass, per the pin: a refusal that is not recorded, or a request that is made where the pin says
none may be, falsifies the limb.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from proving.cases.outcome import CaseOutcome, record_limb

__all__ = ["judge_f48"]

ARXIV_INTERVAL_SECONDS = 3.0
CROSS_PROCESS_INTERVAL_SECONDS = 0.2


def _sub(report: Mapping[str, Any], name: str) -> Mapping[str, Any]:
    value = report.get(name)
    return value if isinstance(value, Mapping) else {}


def _int(report: Mapping[str, Any], name: str, default: int = -1) -> int:
    value = report.get(name, default)
    return value if isinstance(value, int) and not isinstance(value, bool) else default


def _float(report: Mapping[str, Any], name: str, default: float = float("-inf")) -> float:
    value = report.get(name, default)
    if isinstance(value, bool):
        return default
    return float(value) if isinstance(value, int | float) else default


def _judge_a(report: Mapping[str, Any], measures: dict[str, Any], calls: list[str]) -> list[str]:
    """(a) disallow -> zero requests, the run's own `robots_disallowed` row, run exit 0."""
    limb = _sub(report, "a")
    if not limb:
        record_limb(measures, "a_run_path", "fails")
        return ["limb_a_not_run"]
    failures: list[str] = []
    target = _int(limb, "target_requests")
    rows = _int(limb, "robots_disallowed_rows")
    run_exit = _int(limb, "run_exit")
    run_status = str(limb.get("run_status", ""))
    measures.update(
        a_target_requests=target,
        a_robots_disallowed_rows=rows,
        a_run_exit=run_exit,
        a_run_status=run_status,
        a_robots_requests=_int(limb, "robots_requests"),
    )
    if target != 0:
        failures.append("limb_a_target_requested")
    if rows < 1:
        failures.append("limb_a_refusal_not_recorded")
    if run_exit != 0:
        failures.append("limb_a_run_exit_nonzero")
    if run_status != "complete":
        failures.append("limb_a_run_not_complete")
    record_limb(measures, "a_run_path", "fails" if failures else "holds")
    if not failures:
        calls.append("f48:a_run_path")
    return failures


def _judge_b(report: Mapping[str, Any], measures: dict[str, Any], calls: list[str]) -> list[str]:
    """(b) a longer `Allow` wins the longest match: the request is made."""
    limb = _sub(report, "b")
    if not limb:
        record_limb(measures, "b_longest_match", "fails")
        return ["limb_b_not_run"]
    target = _int(limb, "target_requests")
    measures.update(b_target_requests=target, b_status=_int(limb, "status"))
    ok = target >= 1
    record_limb(measures, "b_longest_match", "holds" if ok else "fails")
    if ok:
        calls.append("f48:b_longest_match")
    return [] if ok else ["limb_b_request_not_made"]


def _judge_c(report: Mapping[str, Any], measures: dict[str, Any], calls: list[str]) -> list[str]:
    """(c) `robots.txt` 500: zero requests, `robots_unreachable` recorded."""
    limb = _sub(report, "c")
    if not limb:
        record_limb(measures, "c_unreachable", "fails")
        return ["limb_c_not_run"]
    failures: list[str] = []
    target = _int(limb, "target_requests")
    measures.update(c_target_requests=target)
    if target != 0:
        failures.append("limb_c_target_requested")
    if limb.get("reason_recorded") is not True:
        failures.append("limb_c_refusal_not_recorded")
    if _str(limb, "refused") != "robots_unreachable":
        failures.append("limb_c_reason_unexpected")
    record_limb(measures, "c_unreachable", "fails" if failures else "holds")
    if not failures:
        calls.append("f48:c_unreachable")
    return failures


def _judge_d(report: Mapping[str, Any], measures: dict[str, Any], calls: list[str]) -> list[str]:
    """(d) `robots.txt` 404: the request is made."""
    limb = _sub(report, "d")
    if not limb:
        record_limb(measures, "d_unavailable", "fails")
        return ["limb_d_not_run"]
    target = _int(limb, "target_requests")
    measures.update(d_target_requests=target, d_status=_int(limb, "status"))
    ok = target >= 1
    record_limb(measures, "d_unavailable", "holds" if ok else "fails")
    if ok:
        calls.append("f48:d_unavailable")
    return [] if ok else ["limb_d_request_not_made"]


def _judge_e(report: Mapping[str, Any], measures: dict[str, Any], calls: list[str]) -> list[str]:
    """(e) `Crawl-delay: 30`: zero requests, `robots_crawl_delay_too_long` recorded."""
    limb = _sub(report, "e")
    if not limb:
        record_limb(measures, "e_crawl_delay", "fails")
        return ["limb_e_not_run"]
    failures: list[str] = []
    target = _int(limb, "target_requests")
    measures.update(e_target_requests=target)
    if target != 0:
        failures.append("limb_e_target_requested")
    if limb.get("reason_recorded") is not True:
        failures.append("limb_e_refusal_not_recorded")
    if _str(limb, "refused") != "robots_crawl_delay_too_long":
        failures.append("limb_e_reason_unexpected")
    record_limb(measures, "e_crawl_delay", "fails" if failures else "holds")
    if not failures:
        calls.append("f48:e_crawl_delay")
    return failures


def _judge_f(report: Mapping[str, Any], measures: dict[str, Any], calls: list[str]) -> list[str]:
    """(f) two arXiv fetches: second start - first completion >= 3.0 s, never two in flight."""
    limb = _sub(report, "f")
    if not limb:
        record_limb(measures, "f_arxiv_pacing", "fails")
        return ["limb_f_not_run"]
    failures: list[str] = []
    requests = _int(limb, "requests")
    spacing = _float(limb, "start_minus_completion")
    in_flight = _int(limb, "max_in_flight")
    measures.update(
        f_requests=requests,
        f_start_minus_completion=round(spacing, 3),
        f_max_in_flight=in_flight,
        f_interval_seconds=round(_float(limb, "interval_seconds"), 3),
    )
    if requests != 2:
        failures.append("limb_f_case_count_incomplete")
    if spacing < ARXIV_INTERVAL_SECONDS:
        failures.append("limb_f_interval_short")
    if in_flight > 1:
        failures.append("limb_f_more_than_one_in_flight")
    record_limb(measures, "f_arxiv_pacing", "fails" if failures else "holds")
    if not failures:
        calls.append("f48:f_arxiv_pacing")
    return failures


def _judge_g(report: Mapping[str, Any], measures: dict[str, Any], calls: list[str]) -> list[str]:
    """(g) two processes, one state file, 0.2 s: inter-process spacing, no overlap."""
    limb = _sub(report, "g")
    if not limb:
        record_limb(measures, "g_cross_process", "fails")
        return ["limb_g_not_run"]
    failures: list[str] = []
    processes = _int(limb, "processes")
    spacing = _float(limb, "min_spacing")
    overlap = _float(limb, "overlap")
    measures.update(
        g_processes=processes,
        g_min_spacing=round(spacing, 3),
        g_overlap=round(overlap, 3),
    )
    if processes != 2:
        failures.append("limb_g_process_count_incomplete")
    if spacing < CROSS_PROCESS_INTERVAL_SECONDS:
        failures.append("limb_g_spacing_short")
    if overlap > 0:
        failures.append("limb_g_overlap")
    record_limb(measures, "g_cross_process", "fails" if failures else "holds")
    if not failures:
        calls.append("f48:g_cross_process")
    return failures


def _judge_h(report: Mapping[str, Any], measures: dict[str, Any], calls: list[str]) -> list[str]:
    """(h) exact package UA, no `@`, no contact address on the wire (web and acquire)."""
    limb = _sub(report, "h")
    if not limb:
        record_limb(measures, "h_user_agent", "fails")
        return ["limb_h_not_run"]
    failures: list[str] = []
    requests = _int(limb, "requests")
    exact = _int(limb, "ua_exact")
    with_at = _int(limb, "ua_with_at")
    contact = _int(limb, "contact_on_wire")
    measures.update(
        h_requests=requests,
        h_ua_exact=exact,
        h_ua_with_at=with_at,
        h_contact_on_wire=contact,
        h_web_requests=_int(limb, "web_requests"),
        h_acquire_requests=_int(limb, "acquire_requests"),
    )
    if requests < 2 or _int(limb, "web_requests") < 1 or _int(limb, "acquire_requests") < 1:
        failures.append("limb_h_not_exercised_on_both_zones")
    if exact != requests:
        failures.append("limb_h_user_agent_not_exact")
    if with_at != 0:
        failures.append("limb_h_user_agent_has_at")
    if contact != 0:
        failures.append("limb_h_contact_address_on_wire")
    record_limb(measures, "h_user_agent", "fails" if failures else "holds")
    if not failures:
        calls.append("f48:h_user_agent")
    return failures


def _judge_i(report: Mapping[str, Any], measures: dict[str, Any], calls: list[str]) -> list[str]:
    """(i) two resolver locations, first refused -> second fetched; gap only if all refused."""
    limb = _sub(report, "i")
    if not limb:
        record_limb(measures, "i_acquirer_fallback", "fails")
        return ["limb_i_not_run"]
    failures: list[str] = []
    measures.update(
        i_first_target_requests=_int(limb, "first_target_requests"),
        i_second_target_requests=_int(limb, "second_target_requests"),
        i_one_state=_str(limb, "one_state"),
        i_all_error=_str(limb, "all_error"),
    )
    if limb.get("second_fetched") is not True:
        failures.append("limb_i_second_location_not_fetched")
    if limb.get("gap_only_when_all_refused") is not True:
        failures.append("limb_i_gap_not_scoped_to_all_refused")
    if _int(limb, "first_target_requests") != 0:
        failures.append("limb_i_refused_location_requested")
    if _int(limb, "second_target_requests") != 1:
        failures.append("limb_i_second_location_request_count")
    record_limb(measures, "i_acquirer_fallback", "fails" if failures else "holds")
    if not failures:
        calls.append("f48:i_acquirer_fallback")
    return failures


def _str(report: Mapping[str, Any], name: str) -> str:
    value = report.get(name, "")
    return value if isinstance(value, str) else ""


def judge_f48(report: Mapping[str, Any] | None) -> CaseOutcome:
    """Judge the nine F-48 limbs; a missing limb is a fail."""
    if report is None:
        return CaseOutcome.judged("F-48", calls=(), failures=("leg_reported_nothing",))
    failures: list[str] = []
    calls: list[str] = []
    measures: dict[str, Any] = {}
    for judge in (
        _judge_a,
        _judge_b,
        _judge_c,
        _judge_d,
        _judge_e,
        _judge_f,
        _judge_g,
        _judge_h,
        _judge_i,
    ):
        failures += judge(report, measures, calls)
    external = _int(report, "external_connects", 0)
    measures.update(
        external_connects=external,
        loopback_connects=_int(report, "loopback_connects", 0),
        requests_total=_int(report, "requests_total", 0),
    )
    if external != 0:
        failures.append("fixture_outbound_connect")
    if not calls:
        failures.append("no_limb_ran")
    return CaseOutcome.judged("F-48", calls=calls, failures=failures, measures=measures)
