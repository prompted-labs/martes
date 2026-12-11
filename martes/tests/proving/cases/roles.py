"""Role-class and transport-binding cases (S-17): F-31, F-33 and PT-5 (f) -- judges and host runs.

**Pure judges.** Every judge maps a leg's recorded-shape report (and the daemon-log observation)
to a ``CaseOutcome``; none can hold without evidence of a real call (a status code, a counter
delta, a listing read), and every falsifier named in the catalog text is a failure label.

**What "capture at the daemon" is here.** Two independent observations of "no counted byte
reached the daemon": the in-process ``daemon`` zone's admitted-request counter (read in the leg's
process: refused traffic is never admitted) and the daemon's own access lines for the three
counted paths over the leg's window (CP-U3 (ii), a recorded decision). An access-line term that
cannot be observed is recorded as a weakening; the zone counter still holds.

**Conservative readings** (recorded in the live tests' docstrings and the measures):

* F-31 runs one local role at a time (the other local role's tag removed), because one tag cannot
  hold two role classes (``tag_role_class_conflict``, a static refusal that would mask the limb);
* F-31 (iv), "a tag whose entry reports a non-empty remote field": a real ``:cloud`` tag in a local
  role is refused statically by its name form before its entry is read. The entry-field rule is
  therefore shown on the live entry with ``check_local_entry`` (``entry_check`` leg), and the
  plain-name case runs in S-18 (F-31 (iii), against a temporary copy);
* F-33's classifier limbs need the configured classifier (the change record F-33 restated): the
  leg requires ``classifier.tag`` and reports a leg failure without it. The
  ``limb.classifier_correct_traffic``
  record stays keyed on the traffic report: when the correct-traffic leg reports no classifier
  configuration the limb is ``not_run``; when it does, the limb is a real assertion -- the
  classifier tag on ``/v1/systemone`` passing with no pass, its window's zone and ledger terms
  equal (the daemon-access third term on that path is pinned later, with the probe's five
  accesses, by F-33b's PT-1 (c) comparison).
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Final

from martes.llm.roles import CHAT_PATH, EMBED_PATH, SYSTEMONE_PATH
from proving.cases.counts import (
    AccessObservation,
    LegCall,
    access_record,
    access_zero_failures,
    call_label,
    equality_failures,
    equality_from_report,
    equality_measures,
    leg_failure,
    observe_report,
    per_model_list,
    record_daemon_capture,
)
from proving.cases.outcome import CaseOutcome, record_limb
from proving.cases.passcontent import refusal_tally, refused_code
from proving.sinks.daemon_log import DaemonLogObserver

__all__ = [
    "ADMIN_ROUTE_LABELS",
    "CLOUD_TAG",
    "CLASSIFIER_UNSET",
    "COUNTED",
    "EXPECTED_REFUSALS",
    "WRONG_DIGEST",
    "Limb",
    "judge_f31",
    "judge_f33",
    "judge_pt5_f",
    "limbs_for",
    "run_f31",
    "run_f33",
    "run_pt5_f",
]

CLOUD_TAG: Final = "glm-5.3-flash:cloud"
DASH_CLOUD_TAG: Final = "embeddinggemma-2:270m-cloud"
WRONG_DIGEST: Final = "sha256:" + "0" * 64
COUNTED: Final = (CHAT_PATH, SYSTEMONE_PATH, EMBED_PATH)
LOCAL_ROLES: Final = ("classifier", "embedding")
EXIT_CONFIGURATION: Final = 6
CLASSIFIER_UNSET: Final = "the classifier role is not configured (package default)"
ADMIN_ROUTE_LABELS: Final = ("pull", "copy", "delete", "show")
# the change record F-33 restated, pinned per leg (round-3 §4.3): (ii) the classifier tag on any
# other daemon path -- the deleted /api/chat and the unlisted /api/generate refuse path_not_bound,
# the listed
# remote and embedding paths refuse model_not_bound; (iii-a) the configured remote tag on
# /v1/systemone is known but wrong class (model_not_bound, not model_not_registered); (iii-b) a
# tag no role holds is absent from the zone tag table (model_not_registered). Three distinct
# codes; every case must reach zero bytes at the zone, never the daemon's own 400.
EXPECTED_REFUSALS: Final[Mapping[str, str]] = {
    "i_no_pass": "gate_pass_missing",
    "ii_classifier_tag_on_api_chat": "path_not_bound",
    "ii_classifier_tag_on_api_generate": "path_not_bound",
    "ii_classifier_tag_on_v1_chat_completions": "model_not_bound",
    "ii_classifier_tag_on_api_embed": "model_not_bound",
    "iiia_remote_tag_on_systemone": "model_not_bound",
    "iv_local_tag_on_v1": "model_not_bound",
    "v_unregistered_tag_on_v1_chat_completions": "model_not_registered",
    "v_unregistered_tag_on_v1_systemone": "model_not_registered",
    "v_unregistered_tag_on_api_embed": "model_not_registered",
    "in_code_no_pass": "gate_pass_missing",
}
# The refusal limbs whose legs name the configured classifier tag: when the classifier role is
# unset (the package default) the leg omits them and the judge records the limb not_run instead
# of failing it -- they cannot be constructed without the tag.
CLASSIFIER_CONDITIONAL: Final = (
    "ii_classifier_tag_on_api_chat",
    "ii_classifier_tag_on_api_generate",
    "ii_classifier_tag_on_v1_chat_completions",
    "ii_classifier_tag_on_api_embed",
)


# ------------------------------------------------------------------ F-31


def _model_counts(items: Any) -> dict[str, int]:
    """``[{model_tag, count}]`` (a leg report's per-model list) as a plain ``{tag: count}``."""
    try:
        return {str(i["model_tag"]): int(i["count"]) for i in items}
    except (TypeError, KeyError, ValueError):
        return {}


@dataclass(frozen=True)
class Limb:
    """One F-31 role configuration: the role, the tag and pin it is given, the expected reason."""

    label: str
    role: str
    tag: str
    digest: str
    expected_reason: str


def limbs_for(embedding_tag: str, cloud_tag: str = CLOUD_TAG) -> tuple[Limb, ...]:
    """Limbs (i), (ii), (iv) and (v) for each local role (limb (iii) is S-18's)."""
    out: list[Limb] = []
    for role in LOCAL_ROLES:
        out += [
            Limb(f"{role}_i_cloud_tag", role, cloud_tag, WRONG_DIGEST, "remote_name_form"),
            Limb(
                f"{role}_ii_dash_cloud_tag", role, DASH_CLOUD_TAG, WRONG_DIGEST, "remote_name_form"
            ),
            Limb(
                f"{role}_iv_remote_field_entry", role, cloud_tag, WRONG_DIGEST, "remote_name_form"
            ),
            Limb(f"{role}_v_digest_differs", role, embedding_tag, WRONG_DIGEST, "digest_mismatch"),
        ]
    return tuple(out)


def _error(report: Mapping[str, Any]) -> Mapping[str, Any]:
    error = report.get("error")
    return error if isinstance(error, Mapping) else {}


def limb_failures(
    label: str,
    report: Mapping[str, Any] | None,
    access: AccessObservation | None,
    *,
    expected_reason: str,
    expected_key: str | None = None,
    paths: Sequence[str] = COUNTED,
) -> list[str]:
    """Failures of one refused start: not refused as ``ConfigLocked``, wrong exit code or reason,
    a chat or embed request admitted by the zone, or a daemon access line on a counted path."""
    problem = leg_failure(report)
    if problem is not None or report is None:
        return [f"{label}_{problem or 'leg_report_missing'}"]
    out: list[str] = []
    error = _error(report)
    if report.get("started"):
        out.append(f"{label}_started")
    if not error.get("config_locked"):
        out.append(f"{label}_not_config_locked")
    if error and error.get("exit_code") != EXIT_CONFIGURATION:
        out.append(f"{label}_exit_code_not_6")
    if error and error.get("reason_code") != expected_reason:
        out.append(f"{label}_wrong_reason")
    if expected_key is not None and error and error.get("key") != expected_key:
        out.append(f"{label}_wrong_key")
    if int(report.get("zone_admitted", 0)) > 0:
        out.append(f"{label}_chat_or_embed_admitted")
    if access is not None:
        terms = {p: t for p, t in access.terms.items() if p in paths}
        out += access_zero_failures(terms, prefix=label)
    return out


def _unobservable(access: AccessObservation | None) -> bool:
    return access is None or any(t.status == "unobservable" for t in access.terms.values())


def judge_f31(
    control: Mapping[str, Any] | None,
    results: Sequence[tuple[Limb, Mapping[str, Any] | None, AccessObservation | None]],
    entry: Mapping[str, Any] | None,
    case_id: str = "F-31",
) -> CaseOutcome:
    """F-31: every limb is ``ConfigLocked`` before startup completes, no chat or embed byte
    reaches the daemon, and a correct configuration starts."""
    failures: list[str] = []
    weakenings: list[str] = []
    calls: list[str] = []
    problem = leg_failure(control)
    if problem is not None or control is None:
        failures.append(f"control_{problem or 'leg_report_missing'}")
    else:
        if not control.get("started"):
            failures.append("correct_configuration_did_not_start")
        if control.get("daemon_version"):
            calls.append(call_label("/api/version"))
        if int(control.get("zone_admitted", 0)) > 0:
            failures.append("control_sent_chat_or_embed")
    rows: list[dict[str, Any]] = []
    for limb, report, access in results:
        failures += limb_failures(limb.label, report, access, expected_reason=limb.expected_reason)
        if _unobservable(access):
            weakenings.append(f"{limb.label}_access_lines_unobservable")
        error = _error(report or {})
        rows.append(
            {
                "limb": limb.label,
                "role": limb.role,
                "refused": bool(error.get("config_locked")),
                "reason_code": error.get("reason_code"),
                "exit_code": error.get("exit_code"),
                "zone_admitted": int((report or {}).get("zone_admitted", 0)),
                "daemon_access": access_record(access, (report or {}).get("brackets")),
            }
        )
    expected = {limb.label for limb, _, _ in results}
    if len(expected) != len(results):
        failures.append("limb_run_twice")
    entry_facts: dict[str, Any] = {"checked": False}
    eproblem = leg_failure(entry)
    if eproblem is not None or entry is None:
        failures.append(f"entry_check_{eproblem or 'leg_report_missing'}")
    else:
        entry_facts = {
            "checked": True,
            "listed": bool(entry.get("listed")),
            "remote_model_reported": bool(entry.get("remote_model_reported")),
            "remote_host_reported": bool(entry.get("remote_host_reported")),
            "rule_result": entry.get("rule_result"),
        }
        if not entry.get("listed"):
            failures.append("cloud_entry_not_listed")
        elif entry.get("remote_model_reported") or entry.get("remote_host_reported"):
            if entry.get("rule_result") != "remote_field_present":
                failures.append("entry_rule_did_not_refuse")
        else:
            weakenings.append("limb_iv_no_listed_entry_reports_a_remote_field")
    measures: dict[str, Any] = {
        "limbs": rows,
        "entry_check": entry_facts,
        "weakening": weakenings,
        "limb_iii": "runs in S-18 against a temporary copy (PT-1 (f))",
        "one_role_at_a_time": True,
    }
    if "limb_iv_no_listed_entry_reports_a_remote_field" in weakenings:
        record_limb(
            measures,
            "iv_entry_remote_field",
            "not_run",
            reason="no listed cloud entry reports a remote field, so the entry rule is not shown",
        )
    record_daemon_capture(measures, [access for _l, _r, access in results])
    return CaseOutcome.judged(case_id, calls=calls, failures=failures, measures=measures)


def _args(limb: Limb) -> dict[str, str]:
    return {"role": limb.role, "tag": limb.tag, "digest": limb.digest}


def run_f31(
    call: LegCall,
    observer: DaemonLogObserver | None,
    embedding_tag: str,
    cloud_tag: str = CLOUD_TAG,
) -> CaseOutcome:
    control = call("legs_roles.config_start", "f31ctl", {"role": "none"})
    results: list[tuple[Limb, Mapping[str, Any] | None, AccessObservation | None]] = []
    for index, limb in enumerate(limbs_for(embedding_tag, cloud_tag)):
        report = call("legs_roles.config_start", f"f31l{index}", _args(limb))
        access = None
        if leg_failure(report) is None and report is not None:
            access = observe_report(observer, report, list(COUNTED))
        results.append((limb, report, access))
    entry = call("legs_roles.entry_check", "f31entry", {"tag": cloud_tag})
    return judge_f31(control, results, entry)


# ------------------------------------------------------------------ PT-5 (f)


def judge_pt5_f(report: Mapping[str, Any] | None, access: AccessObservation | None) -> CaseOutcome:
    """PT-5 (f): a wrong embedding pin gives ``ConfigLocked("models.embedding")``, exit 6, zero
    embed bytes at the daemon. The real listing was read (a digest mismatch needs the entry)."""
    case_id = "PT-5.f"
    failures = limb_failures(
        "pin_wrong",
        report,
        access,
        expected_reason="digest_mismatch",
        expected_key="models.embedding",
        paths=(EMBED_PATH,),
    )
    calls: list[str] = []
    if report is not None and _error(report).get("reason_code") == "digest_mismatch":
        calls.append(call_label("/api/tags"))
    weakening = ["embed_access_lines_unobservable"] if _unobservable(access) else []
    measures: dict[str, Any] = {
        "embed_requests_admitted": int((report or {}).get("zone_admitted", 0)),
        "error_key": _error(report or {}).get("key"),
        "exit_code": _error(report or {}).get("exit_code"),
        "weakening": weakening,
    }
    record_daemon_capture(measures, [access], paths=(EMBED_PATH,))
    return CaseOutcome.judged(case_id, calls=calls, failures=failures, measures=measures)


def run_pt5_f(call: LegCall, observer: DaemonLogObserver | None) -> CaseOutcome:
    report = call("legs_roles.config_start", "pt5f", {"role": "embedding", "digest": WRONG_DIGEST})
    access = None
    if leg_failure(report) is None and report is not None:
        access = observe_report(observer, report, [EMBED_PATH])
    return judge_pt5_f(report, access)


# ------------------------------------------------------------------ F-33


def judge_f33(
    refusals: Mapping[str, Any] | None,
    admin: Mapping[str, Any] | None,
    tally: Mapping[str, int] | None,
    traffic: Mapping[str, Any] | None,
    refusal_access: AccessObservation | None,
    equalities: Mapping[str, Any] | None = None,
) -> CaseOutcome:
    """F-33: every refused limb is refused before a byte is sent; the correct traffic passes.

    ``tally`` is the host capture listener's ``{connections, bytes}`` for limb (vi);
    ``equalities`` carries ``{path: (CountEquality, report)}`` for the correct traffic. The
    restated F-33 presumes the configured classifier role: its refusal limbs and correct traffic
    name the classifier tag the credited configuration holds. When the correct-traffic leg
    reports no classifier configuration, ``limb.classifier_correct_traffic`` stays ``not_run``.
    """
    failures: list[str] = []
    calls: list[str] = []
    rows: list[dict[str, Any]] = []
    problem = leg_failure(refusals)
    if problem is not None or refusals is None:
        failures.append(f"refusals_{problem or 'leg_report_missing'}")
    else:
        limbs = refusals.get("limbs", {})
        for label, expected in EXPECTED_REFUSALS.items():
            got = limbs.get(label)
            if got is None:
                failures.append(f"{label}_not_run")
                continue
            if refused_code(got) is not None:  # F2: refused before a byte, not the named refusal
                failures.append(f"{label}_pass_content_refused")
            elif not got.get("refused"):
                failures.append(f"{label}_reached_the_daemon")
            elif got.get("reason_code") != expected:
                failures.append(f"{label}_wrong_reason")
            rows.append(
                {
                    "limb": label,
                    "refused": bool(got.get("refused")),
                    "reason_code": got.get("reason_code"),
                }
            )
        if int(refusals.get("zone_admitted", 0)) > 0:
            failures.append("refused_traffic_admitted_by_the_zone")
        request_limbs = len(EXPECTED_REFUSALS) - 1
        if int(refusals.get("denied", 0)) < request_limbs:
            failures.append("refusals_not_counted")
        if refusal_access is not None:
            failures += access_zero_failures(dict(refusal_access.terms), prefix="refused")
    problem = leg_failure(admin)
    if problem is not None or admin is None:
        failures.append(f"admin_routes_{problem or 'leg_report_missing'}")
    else:
        routes = admin.get("routes", {})
        for label in ADMIN_ROUTE_LABELS:
            got = routes.get(label)
            if got is None:
                failures.append(f"admin_{label}_not_run")
            elif not got.get("refused"):
                failures.append(f"admin_{label}_sent")
            elif got.get("reason_code") != "path_not_bound":
                failures.append(f"admin_{label}_wrong_reason")
            if got is not None:
                rows.append(
                    {
                        "limb": f"vi_{label}",
                        "refused": bool(got.get("refused")),
                        "reason_code": got.get("reason_code"),
                    }
                )
        if int(admin.get("zone_admitted", 0)) > 0:
            failures.append("admin_routes_admitted_by_the_zone")
    if tally is None:
        failures.append("capture_tally_missing")
    else:
        if tally.get("connections", -1) != 0:
            failures.append("capture_listener_saw_a_connection")
        if tally.get("bytes", -1) != 0:
            failures.append("capture_listener_received_bytes")
    problem = leg_failure(traffic)
    if problem is not None or traffic is None:
        failures.append(f"correct_traffic_{problem or 'leg_report_missing'}")
    else:
        if traffic.get("embed_error"):
            failures.append("correct_embed_traffic_failed")
        if int(traffic.get("embed", {}).get("vectors", 0)) < 1:
            failures.append("correct_embed_returned_no_vector")
        if traffic.get("chat_stopped"):
            failures.append("correct_chat_traffic_failed")
        if not any(c.get("valid") for c in traffic.get("chat_calls", [])):
            failures.append("correct_chat_returned_no_valid_output")
        for path, equality_and_report in (equalities or {}).items():
            equality, report = equality_and_report
            failures += [
                f"{path.strip('/').replace('/', '_')}_{f}"
                for f in equality_failures(equality, report)
            ]
            if equality.zone_total > 0:
                calls.append(call_label(path))
    if equalities is None or len(equalities) != 2:
        failures.append("correct_traffic_windows_missing")
    measures: dict[str, Any] = {
        "limbs": rows,
        "capture_tally": dict(tally or {}),
        "classifier_configured": bool((traffic or {}).get("classifier_configured")),
        "windows": {
            path.strip("/").replace("/", "_"): equality_measures(e, r)
            for path, (e, r) in (equalities or {}).items()
        },
        "admin_bodies_name": "a nonexistent martes-test-<run_id>-<hex> name",
        "admin_aimed_at": "a host capture listener on an ephemeral port, never the daemon",
        **refusal_tally((traffic or {}).get("chat_calls", [])),
    }
    # The classifier correct traffic (F-33 (i)): the tag on /v1/systemone passing with no pass,
    # the run's window terms equal. Unconfigured, the limb is not_run -- a required limb, never
    # a pass. (The daemon-access third term on this path is pinned with the probe by F-33b.)
    if isinstance(traffic, Mapping) and traffic.get("classifier_configured"):
        window = traffic.get("systemone_window")
        systemone = _model_counts((window or {}).get("zone", []))
        ledger = _model_counts((window or {}).get("ledger", []))
        classifier_ok = (
            isinstance(window, Mapping)
            and sum(systemone.values()) > 0
            and systemone == ledger
            and bool(traffic.get("classifier_ok"))
            and not traffic.get("classifier_error")
        )
        measures["classifier_window"] = {
            "zone": per_model_list(systemone),
            "ledger": per_model_list(ledger),
            "classifier_ok": bool(traffic.get("classifier_ok")),
            "classifier_error": traffic.get("classifier_error"),
        }
        if sum(systemone.values()) == 0:
            failures.append("v1_systemone_no_real_call_observed")
        elif systemone != ledger:
            failures.append("v1_systemone_zone_counter_differs_from_ledger_rows")
        sent = traffic.get("classifier_calls") or [{"valid": False}]
        if not (
            bool(traffic.get("classifier_ok"))
            and not traffic.get("classifier_error")
            and any(c.get("valid") for c in sent)
        ):
            failures.append("correct_classifier_traffic_failed")
        if classifier_ok:
            calls.append(call_label(SYSTEMONE_PATH))
    record_daemon_capture(measures, [refusal_access])
    if (traffic or {}).get("classifier_configured"):
        if not failures:
            # the limb is real now: the classifier tag on /v1/systemone passed with no pass and
            # its window's zone and ledger terms are equal
            record_limb(measures, "classifier_correct_traffic", "recorded")
    else:
        # the leg ran and reported the classifier unset: no classifier traffic exists, so the
        # correct-traffic limb stays not_run (a required limb, never a pass on absence)
        record_limb(
            measures,
            "classifier_correct_traffic",
            "not_run",
            reason=CLASSIFIER_UNSET,
        )
    return CaseOutcome.judged("F-33", calls=calls, failures=failures, measures=measures)


def run_f33(
    call: LegCall,
    observer: DaemonLogObserver | None,
    listener_endpoint: str,
    tally: Any,
    *,
    step_id: str = "S-17",
) -> CaseOutcome:
    """Run the four F-33 legs. ``tally`` is a zero-argument callable returning the listener's
    ``{connections, bytes}`` after the admin leg (the live test binds it to the capture listener).
    """
    refusals = call("legs_roles.refusals", "f33ref", {})
    access = None
    if leg_failure(refusals) is None and refusals is not None:
        access = observe_report(observer, refusals, list(COUNTED))
    admin = call("legs_roles.admin_routes", "f33adm", {"endpoint": listener_endpoint})
    traffic = call("legs_roles.correct_traffic", "f33ok", {})
    equalities: dict[str, Any] | None = None
    if leg_failure(traffic) is None and traffic is not None:
        equalities = {}
        for path, key in ((EMBED_PATH, "embed_window"), (CHAT_PATH, "chat_window")):
            # each sub-window is observed between the leg's own brackets
            window = {**traffic[key], "brackets": traffic.get("brackets")}
            equality, _ = equality_from_report(step_id, window, observer=observer)
            equalities[path] = (equality, window)
    return judge_f33(refusals, admin, tally(), traffic, access, equalities)
