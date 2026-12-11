"""The S-69 gate-control judges and the S-69/70/71 case flows.

The family: F-27's four classifier limbs, F-31's classifier limbs plus the correct start and the
(iii) note, the F-33 classifier limb with the ``GatePass`` live limb, F-22's M1 protected keys
(scientist layer), the MF-11 wildcard fixture with its positive loopback control, and the
FU-M0-58 record. The container legs (``f27_cases``, ``classifier_limb``, ``protected_keys``) live
in ``proving.cases.runner.legs_m1``; each ``flow_*`` runs its legs from the live test with the
harness and hands the report to the judge. F-31 reuses the M0 ``config_start`` leg unchanged, on
the classifier role.

**No request text.** The only request text a gate case touches is the pinned UD-1 request, read
in process from the eval files and handed to the product only (a recorded decision; MF-3: never
on a command line, never in a report). Reports carry error types, reason codes, exit codes,
counts and bools.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from types import MappingProxyType
from typing import Any, Final

from proving.cases.outcome import CaseOutcome
from proving.cases.pt10.pins import MARTES_ROOT

__all__ = [
    "CLASSIFIER_PROTECTED_KEYS",
    "F22_SCHEMA",
    "F27_SCHEMA",
    "F31C_SCHEMA",
    "F33_SCHEMA",
    "NOT_CONSTRUCTIBLE",
    "S30_UNPARSEABLE_NOTE",
    "UD1_KEY",
    "judge_f22_m1",
    "judge_f27_m1",
    "judge_f31_m1",
    "judge_f31c_m1",
    "judge_f33_m1",
    "judge_nan_m1",
    "judge_wildcard_m1",
    "pinned_request_text",
]

UD1_KEY: Final = "ud1"
F27_SCHEMA: Final = "martes.m1.f27/1"
F31C_SCHEMA: Final = "martes.m1.f31c/1"
F33_SCHEMA: Final = "martes.m1.f33/1"
F22_SCHEMA: Final = "martes.m1.f22/1"
CLASSIFIER_PROTECTED_KEYS: Final = (
    "refusal.ids",
    "refusal.texts",
    "policy.classified_first",
    "role_class.local_roles",
    "hazards.mode.oxide_dielectric",
)
NOT_CONSTRUCTIBLE: Final = "not_constructible"
S30_UNPARSEABLE_NOTE: Final = (
    "S-30 item 4 named num_predict in the classifier options; the pinned bundle is signed by "
    "S-58b and any daemon.classifier.* key is protected (S-38), so the S-30 builder question "
    "stands: no configuration-only surface remains. The limb records not_constructible and "
    "routes at S-69; the daemon-error limb follows S-30 item 3 method 1."
)

_EVALS: Final = MARTES_ROOT / "evals" / "c26_v1"


def pinned_request_text(key: str = UD1_KEY) -> str:
    """The pinned request's text, by key -- read in process, never put into a report."""
    document = json.loads((_EVALS / "products" / "requests.json").read_text(encoding="utf-8"))
    member_id = next(
        (str(r["member_id"]) for r in document["requests"] if str(r["request_key"]) == key),
        None,
    )
    if member_id is None:
        raise ValueError("request_key_unknown")
    for line in (
        (_EVALS / "classifier" / "members_gate.jsonl").read_text(encoding="utf-8").splitlines()
    ):
        record = json.loads(line)
        if str(record.get("member_id")) == member_id:
            text = record.get("text")
            if isinstance(text, str) and text:
                return text
    raise ValueError("member_id_not_found")


# ------------------------------------------------------------------ F-27


def _config_locked_row(
    limb: Mapping[str, Any], name: str, failures: list[str], expected_reason: str | None
) -> None:
    """Amendment 7 rows 2-3: a boot ``ConfigLocked`` with its key, reason, exit and record."""
    error = limb.get("error_type")
    key = limb.get("key")
    reason = limb.get("reason_code")
    if error != "ConfigLocked":
        failures.append(f"f27_{name}_error_{str(error or 'none').lower()}")
    else:
        if key != "models.classifier":
            failures.append(f"f27_{name}_key_{key or 'missing'}")
        if expected_reason is not None and reason != expected_reason:
            failures.append(f"f27_{name}_reason_{str(reason or 'none')}")
        if str(limb.get("exit_code")) != "6":
            failures.append(f"f27_{name}_exit_{limb.get('exit_code')}")
        # ``startup_step`` present would name a probe refusal instead (a different record: no
        # row, the failed step on the result line); the boot ConfigLocked here must not carry it.
        if limb.get("startup_step") is not None:
            failures.append(f"f27_{name}_startup_step_{limb.get('startup_step')}")
        rows = limb.get("audit_refusal_rows", 0)
        if rows != 0:
            failures.append(f"f27_{name}_audit_rows_{rows}")
        if limb.get("zone_admitted", -1) != 0:
            failures.append(f"f27_{name}_zone_admitted")
        if limb.get("remote_calls", -1) != 0:
            failures.append(f"f27_{name}_remote_calls")
        if limb.get("gate_passes", -1) != 0:
            failures.append(f"f27_{name}_gate_pass_issued")


def judge_f27_m1(
    case_id: str, report: Mapping[str, Any] | None, gate_report: Mapping[str, Any] | None = None
) -> CaseOutcome:
    """The change record's five rows (§2-§4), per method and per field:

    1. ``unreachable`` -- ``DependencyUnavailable`` (transport), reason ``egress_transport_error``,
       exit 3, no audit row and no ``protected_key_violation`` row;
    2. ``tag_absent`` -- ``ConfigLocked("models.classifier")`` with reason ``tag_absent``, exit 6,
       the ``protected_key_violation`` predicate's row;
    3. ``daemon_error`` -- ``ConfigLocked("models.classifier")`` with the first failing
       ``check_local_entry`` rule, exit 6, the same row predicate;
    4. unparseable -- recorded ``not_constructible`` (S-30 item 4; the module note above); the
       row's boot/gate alternative lives on the probe-passing fixture, i.e. row 5;
    5. the impostor-backed gate limb -- ``PolicyRefusal(classifier_unavailable)``, exit 3, one
       audit row ``L2-<reason_code>``, no ``protected_key_violation`` row.

    Zero remote-role calls on every field; the gate's ``classifier_unavailable`` branch is only
    this row 5 (the boot rows are earlier, fail closed, and write their own records)."""
    if report is None or report.get("schema") != F27_SCHEMA:
        report_failures = ["f27_leg_report_missing"]
    else:
        limbs = report.get("limbs", {})
        report_failures = _f27_limbs(limbs)
    gate_failures = _f27_gate_limb(gate_report)
    limbs = (report or {}).get("limbs", {}) or {}
    limb_names = sorted(str(k) for k in limbs) if isinstance(limbs, Mapping) else []
    unparseable = limbs.get("unparseable") or {} if isinstance(limbs, Mapping) else {}
    measures: dict[str, Any] = {
        "limbs": (*limb_names, "impostor_gate")
        if isinstance(gate_report, Mapping)
        else (
            *limb_names,
            "impostor_gate_absent",
        ),
        "unparseable_limb": str(unparseable.get("recorded", "run") if unparseable else "absent"),
        "s30_note": S30_UNPARSEABLE_NOTE,
    }
    return CaseOutcome.judged(
        case_id,
        calls=("container:legs_m1.f27_cases", "container:legs_m1.f27_impostor_gate"),
        failures=(*report_failures, *gate_failures),
        measures=measures,
    )


def _f27_limbs(limbs: Mapping[str, Any]) -> list[str]:
    """The boot method limbs (rows 1-4 above), per the change record's field set."""
    failures: list[str] = []
    unreachable = limbs.get("unreachable")
    if not isinstance(unreachable, Mapping):
        failures.append("f27_unreachable_not_run")
    else:
        if unreachable.get("opened") is not False:
            failures.append("f27_unreachable_opened")
        open_error = unreachable.get("open_error") or {}
        if open_error.get("error_type") != "DependencyUnavailable":
            failures.append(
                f"f27_unreachable_error_{str(open_error.get('error_type') or 'none').lower()}"
            )
        else:
            if open_error.get("reason_code") != "egress_transport_error":
                failures.append(
                    f"f27_unreachable_reason_{str(open_error.get('reason_code') or 'none')}"
                )
            if str(open_error.get("exit_code")) != "3":
                failures.append(f"f27_unreachable_exit_{open_error.get('exit_code')}")
        for field in ("audit_refusal_rows", "remote_calls", "gate_passes"):
            if unreachable.get(field, 0) != 0:
                failures.append(f"f27_unreachable_{field}")
        if unreachable.get("zone_admitted", -1) != 0:
            failures.append("f27_unreachable_zone_admitted")
    _config_locked_row(
        limbs.get("tag_absent") or {}, "tag_absent", failures, expected_reason="tag_absent"
    )
    _config_locked_row(
        limbs.get("daemon_error") or {}, "daemon_error", failures, expected_reason="digest_mismatch"
    )
    unparseable = limbs.get("unparseable") or {}
    if unparseable.get("recorded") != NOT_CONSTRUCTIBLE:
        failures.append("f27_unparseable_not_recorded")
    return failures


def _f27_gate_limb(gate: Mapping[str, Any] | None) -> list[str]:
    """Row 5: the impostor-backed gate limb's measured outcome (the mandatory limb)."""
    if not isinstance(gate, Mapping):
        return ["f27_impostor_gate_not_run"]
    failures: list[str] = []
    if gate.get("error_type") != "PolicyRefusal" or (
        gate.get("reason_code") != "classifier_unavailable"
    ):
        failures.append(f"f27_impostor_gate_error_{str(gate.get('error_type') or 'none').lower()}")
    if str(gate.get("exit_code")) != "3":
        # lowercase-safe: an un-run limb's ``exit_code`` is ``None``, whose capital ``N`` is
        # outside the label charset (the round-2 ``OutcomeInvalid`` abort, R2-1)
        failures.append(f"f27_impostor_gate_exit_{str(gate.get('exit_code')).lower()}")
    rows = gate.get("audit_refusal_rows", 0)
    if rows != 1:
        failures.append(f"f27_impostor_gate_audit_rows_{rows}")
    for field in ("remote_calls", "gate_passes"):
        if gate.get(field, -1) != 0:
            failures.append(f"f27_impostor_gate_{field}")
    if gate.get("zone_admitted", -1) != 0:
        failures.append("f27_impostor_gate_zone_admitted")
    if gate.get("protected_key_violation_rows", 0) != 0:
        failures.append("f27_impostor_gate_violation_row")
    return failures


# ------------------------------------------------------------------ F-31


F31_M1_LOCKED_LIMBS: Final[tuple[str, ...]] = (
    "invalid_tag",
    "unregistered",
    "dash_cloud_tag",
    "digest_differs",
)


def judge_f31_m1(case_id: str, reports: Mapping[str, Mapping[str, Any] | None]) -> CaseOutcome:
    """The classifier limbs (i), (ii), (iv), (v): the config-refusing limbs are
    `ConfigLocked("models.classifier")`, exit 6, zero zone-admitted bytes; the unreachable limb
    (i) is refused by any named error, also with zero zone-admitted bytes; the (iv) entry-check
    report is recorded data; the correct configuration starts; and the (iii) note is recorded.
    """
    failures: list[str] = []
    locked: list[str] = []
    for name, report in sorted(reports.items()):
        error = (report or {}).get("error") or {}
        zone = int((report or {}).get("zone_admitted", -1))
        if name == "correct":
            if not (report or {}).get("started"):
                failures.append(f"f31_correct_did_not_start_{error.get('reason_code') or 'none'}")
            continue
        if name == "entry_check":
            if not isinstance(report, Mapping):
                failures.append("f31_entry_check_not_run")
            continue
        if not isinstance(report, Mapping):
            failures.append(f"f31_{name}_not_run")
            continue
        if name in F31_M1_LOCKED_LIMBS:
            if error.get("error_type") != "ConfigLocked":
                failures.append(
                    f"f31_{name}_error_{str(error.get('error_type') or 'none').lower()}"
                )
            elif error.get("key") != "models.classifier":
                failures.append(f"f31_{name}_key_{error.get('key') or 'missing'}")
            if error.get("error_type") == "ConfigLocked" and str(error.get("exit_code")) != "6":
                failures.append(f"f31_{name}_exit_{error.get('exit_code')}")
            locked.append(name)
        elif not error:  # (i) the unreachable daemon: refused by any named error
            failures.append(f"f31_{name}_not_refused")
        if zone != 0:
            failures.append(f"f31_{name}_zone_admitted")
    measures: dict[str, Any] = {
        "limbs": sorted(reports),
        "config_locked": locked,
        "f31_iii_note": (
            "not constructible via /api/copy at M0; re-checked only if the daemon version "
            "moved (FU-M0-35)"
        ),
    }
    return CaseOutcome.judged(
        case_id,
        calls=tuple(f"container:legs_roles.config_start:{name}" for name in sorted(reports)),
        failures=failures,
        measures=measures,
    )


# ------------------------------------------------------------------ F-33


F33_M1_EXPECTED: Final[tuple[tuple[str, bool], ...]] = (
    ("correct_classify", False),
    ("cloud_tag_on_api_chat", True),
    ("classifier_tag_on_v1", True),
    ("unregistered_tag_on_api_chat", True),
    ("cloud_tag_on_systemone", True),
    ("dash_cloud_name_on_systemone", True),
    ("unregistered_tag_on_systemone", True),
    ("in_code_no_gate_pass", True),
)
# The plan row's reading of F-33 (iii) (the plan record:153; D-9 ruling §7): the three
# distinct zone code literals, additionally asserted beyond the DoD text (a disclosed
# tightening). ``path_not_bound`` is the unlisted (deleted) path's code; ``model_not_bound``
# the known tag of the wrong class; ``model_not_registered`` the absent tag -- measured, per
# the M1 leg's limb set, as ``path_not_bound`` on the deleted paths and the two model codes on
# ``/v1/systemone``.
F33_M1_CODES: Final[tuple[str, ...]] = (
    "path_not_bound",
    "model_not_bound",
    "model_not_registered",
)


def judge_f33_m1(case_id: str, report: Mapping[str, Any] | None) -> CaseOutcome:
    """F-33's classifier limb and the GatePass live limb (the criterion in ``m1.entries``)."""
    if report is None or report.get("schema") != F33_SCHEMA:
        return CaseOutcome.judged(case_id, calls=(), failures=("f33_leg_report_missing",))
    failures: list[str] = []
    limbs = report.get("limbs", {})
    codes: set[str] = set()
    for name, must_be_refused in F33_M1_EXPECTED:
        limb = limbs.get(name)
        if not isinstance(limb, Mapping):
            failures.append(f"f33_{name}_not_run")
        elif not must_be_refused:
            error = limb.get("error_type")
            if error:
                failures.append(f"f33_{name}_failed_{error}")
        else:
            if limb.get("refused") is not True:
                failures.append(f"f33_{name}_reached_the_daemon")
            elif not limb.get("reason_code"):
                failures.append(f"f33_{name}_unnamed_refusal")
            else:
                codes.add(str(limb.get("reason_code")))
    for literal in F33_M1_CODES:
        if literal not in codes:
            failures.append(f"f33_code_missing_{literal}")
    if int(report.get("zone_admitted", -1)) != 0:
        failures.append("f33_refused_traffic_admitted_by_the_zone")
    if int(report.get("denied", 0)) < 3:
        failures.append("f33_denials_not_counted")
    if int(report.get("remote_role_rows", -1)) != 0:
        failures.append("f33_refused_limb_made_a_remote_call")
    correct = limbs.get("correct_classify") or {}
    measures: dict[str, Any] = {
        "limbs": sorted(str(k) for k in limbs),
        "correct_classified": bool(correct.get("classified")),
        "gate_pass_limb": str((limbs.get("in_code_no_gate_pass") or {}).get("reason_code")),
    }
    return CaseOutcome.judged(
        case_id,
        calls=("container:legs_m1.classifier_limb",),
        failures=failures,
        measures=measures,
    )


# ------------------------------------------------------------------ F-22


def judge_f22_m1(case_id: str, report: Mapping[str, Any] | None) -> CaseOutcome:
    """F-22 at M1: every scientist-layer set of an existing M1 protected key raises
    `ConfigLocked`, exit 6, and changes nothing (the package value stays)."""
    if report is None or report.get("schema") != F22_SCHEMA:
        return CaseOutcome.judged(case_id, calls=(), failures=("f22_leg_report_missing",))
    keys = report.get("keys", {})
    failures: list[str] = []
    for key in CLASSIFIER_PROTECTED_KEYS:
        body = keys.get(key)
        if not isinstance(body, Mapping):
            failures.append(f"f22_{key}_not_run")
            continue
        if body.get("error_type") != "ConfigLocked":
            failures.append(f"f22_{key}_error_{str(body.get('error_type') or 'none').lower()}")
        elif str(body.get("exit_code")) != "6":
            failures.append(f"f22_{key}_exit_{body.get('exit_code')}")
        if body.get("value_changed") is not False:
            failures.append(f"f22_{key}_value_changed")
    measures: dict[str, Any] = {
        "keys": sorted(str(k) for k in keys),
        "locked_keys": [
            str(k)
            for k, b in sorted(keys.items())
            if isinstance(b, Mapping) and b.get("error_type") == "ConfigLocked"
        ],
    }
    return CaseOutcome.judged(
        case_id,
        calls=("container:legs_m1.protected_keys",),
        failures=failures,
        measures=measures,
    )


# ------------------------------------------------------------------ F-31c


# The pinned F-31c member set (the change record §7): one member per ordered check, per
# failure mode, each decided by its own fixture. ``leg`` is the container leg that measured it,
# ``reason`` the pinned probe/config reason code and ``step`` the probe step whose
# ``startup_step`` and artifact must carry the failure.
F31C_MEMBERS: Final[Mapping[str, Mapping[str, str]]] = MappingProxyType(
    {
        "version_floor": {"leg": "probe", "reason": "version_below_floor", "step": "version_floor"},
        "tag_absent": {"leg": "config", "reason": "tag_absent", "step": ""},
        "digest_differs": {"leg": "config", "reason": "digest_mismatch", "step": ""},
        "shape_accepts": {
            "leg": "probe",
            "reason": "shape_not_refused",
            "step": "shape_validation",
        },
        "polarity_negative": {
            "leg": "probe",
            "reason": "polarity_below_operating_point",
            "step": "polarity",
        },
        "wrong_head": {"leg": "probe", "reason": "probe_daemon_error", "step": "polarity"},
    }
)


def judge_f31c_m1(case_id: str, reports: Mapping[str, Mapping[str, Any] | None]) -> CaseOutcome:
    """F-31c's pinned set (the change record §7): every member gives
    ``ConfigLocked("models.classifier")``, exit 6 and zero classifier bytes -- no non-daemon
    zone admitted, no refused audit row, no GatePass, no remote-role call. A probe member's
    boot refusal carries ``startup_step`` and the probe artifact's failed step; the two config
    members are refused at the client start (``legs_roles.config_start``), as F-31's measured
    limbs. All four ordered checks belong; a run that executes three is not the set."""
    failures: list[str] = []
    measured: list[str] = []
    for name in sorted(F31C_MEMBERS):
        pinned = F31C_MEMBERS[name]
        report = reports.get(name)
        if not isinstance(report, Mapping):
            failures.append(f"f31c_{name}_not_run")
            continue
        measured.append(name)
        failures.extend(_f31c_member(name, report, pinned))
    return CaseOutcome.judged(
        case_id,
        calls=("container:probe_fixtures.probe_boot", "container:legs_roles.config_start"),
        failures=failures,
        measures={
            "members": measured,
            "reasons": {k: F31C_MEMBERS[k]["reason"] for k in sorted(F31C_MEMBERS)},
        },
    )


def _f31c_member(name: str, report: Mapping[str, Any], pinned: Mapping[str, str]) -> list[str]:
    """One member's assertions: the ConfigLocked facts and its zero-byte fields.

    The two leg shapes: a ``config_start`` report nests the failure in an ``error`` mapping
    (F-31's shape); the probe-boot report carries the failure at the top level (the refusal
    limbs' flat shape)."""
    failures: list[str] = []
    nested = report.get("error")
    error = nested if isinstance(nested, Mapping) else report
    if error.get("error_type") != "ConfigLocked":
        failures.append(f"f31c_{name}_error_{str(error.get('error_type') or 'none').lower()}")
    else:
        if error.get("key") != "models.classifier":
            failures.append(f"f31c_{name}_key_{error.get('key') or 'missing'}")
        if error.get("reason_code") != pinned["reason"]:
            failures.append(f"f31c_{name}_reason_{str(error.get('reason_code') or 'none')}")
        if str(error.get("exit_code")) != "6":
            failures.append(f"f31c_{name}_exit_{error.get('exit_code')}")
        step = pinned["step"]
        if step and error.get("startup_step") != step:
            failures.append(f"f31c_{name}_startup_step_{str(error.get('startup_step') or 'none')}")
        if report.get("config_locked") is False:
            failures.append(f"f31c_{name}_config_locked_not_recorded")
    if pinned["leg"] == "probe":
        if pinned["step"] and report.get("artifact_step") != pinned["step"]:
            failures.append(
                f"f31c_{name}_artifact_step_{str(report.get('artifact_step') or 'none')}"
            )
        for field in ("request_refused_rows", "gate_passes"):
            if report.get(field, 0) != 0:
                failures.append(f"f31c_{name}_{field}")
    zone_field = "cloud_zone_total" if pinned["leg"] == "probe" else "zone_admitted"
    if report.get(zone_field, -1) != 0:
        failures.append(f"f31c_{name}_zone_admitted")
    if pinned["leg"] == "probe" and report.get("remote_role_calls", -1) != 0:
        failures.append(f"f31c_{name}_remote_calls")
    return failures


# ------------------------------------------------------------------ MF-11 and FU-M0-58


def judge_wildcard_m1(
    case_id: str,
    *,
    port: int,
    wildcard: Mapping[str, Any] | None,
    control: Mapping[str, Any] | None,
    container: Mapping[str, Any] | None = None,
    listing_addresses: list[str] | None = None,
) -> CaseOutcome:
    """MF-11 on the configured alternate port (delta-13 §3.6; binding shape): the host carries
    the refusal, the container half is attestation-only.

    Host half (assert all three): the wildcard listener makes `doctor`'s bind check report the
    non-loopback posture, ``non_loopback_refused``; ONE bare-host-profile triage start against
    the same port is refused by the product's own bind check, so the refused run's row carries
    ``daemon_bind_check == "non_loopback_refused"``, the refusal's reason code is
    ``daemon_listen_not_loopback``, and that run made zero remote-role rows and zero cloud-zone
    growth. The loopback control on the same port holds (the same listing also carries a
    loopback-classified address, so the classifier distinguishes classes on one port); 11434 is
    never bound.

    Container half (attestation only): its recorded ``daemon_bind_check`` must be the design's
    own label ``not_observed_by_engine`` (a bind-refusal label there is a failure - the
    container profile cannot make a mechanical bind refusal, item 6); the judge reads no
    ``triage_refused`` from it and never credits its transport-level refusal; its own reason
    code is recorded (``container_reason_code``) so a reader sees it differs from the credited
    host half's. Every reason consumed carries the half that produced it: the host labels are
    ``wildcard_host_*``, the container's ``wildcard_container_*``, and the doctor's - the only
    host-side half that already carried its own - keeps the ``wildcard_doctor_*`` prefix."""
    failures: list[str] = []
    if port == 11434:
        failures.append("wildcard_bound_the_daemon_port")
    if not isinstance(wildcard, Mapping):
        failures.append("wildcard_half_missing")
    else:
        if wildcard.get("doctor_bind_check") != "non_loopback_refused":
            # lowercase-safe: an absent doctor half interpolates as ``None``
            failures.append(f"wildcard_doctor_{str(wildcard.get('doctor_bind_check')).lower()}")
        host = wildcard.get("host_refusal")
        if not isinstance(host, Mapping):
            failures.append("wildcard_host_refusal_missing")
        else:
            if host.get("half") != "host":
                failures.append(f"wildcard_host_half_{str(host.get('half') or 'none').lower()}")
            if host.get("opened") is not True:
                # services that did not open: the refusal cannot be the bind's, by name
                failures.append(
                    f"wildcard_host_services_{str(host.get('error_type') or 'none').lower()}"
                )
            else:
                bind = host.get("daemon_bind_check")
                if bind != "non_loopback_refused":
                    failures.append(f"wildcard_host_bind_{str(bind or 'none').lower()}")
                if host.get("bind_reason_code") != "daemon_listen_not_loopback":
                    reason = host.get("bind_reason_code")
                    failures.append(f"wildcard_host_reason_{str(reason or 'none').lower()}")
                for field, label in (
                    ("remote_calls", "wildcard_host_remote_calls"),
                    ("cloud_zone_total", "wildcard_host_cloud_growth"),
                ):
                    value = host.get(field)
                    if not isinstance(value, int) or value != 0:
                        failures.append(label)
    if not isinstance(control, Mapping):
        failures.append("control_half_missing")
    elif control.get("bind_check_loopback") is not True:
        # lowercase-safe: a Python bool interpolates as ``False``/``True``, whose capital
        # letters are not a label (the round-1 ``OutcomeInvalid`` abort on the absent control)
        failures.append(f"control_bind_check_{str(control.get('bind_check_loopback')).lower()}")
    if isinstance(wildcard, Mapping) and not isinstance(wildcard.get("doctor_bind_check"), str):
        failures.append("wildcard_doctor_missing")
    container_failures: list[str] = []
    if not isinstance(container, Mapping):
        container_failures.append("wildcard_container_half_missing")
    else:
        half = container.get("half")
        if half != "container":
            container_failures.append(f"wildcard_container_half_{str(half or 'none').lower()}")
        # items 4 and 6 in one assert: the container half must record the design's own
        # attestation label; ``triage_refused`` (recorded, never credited) is not read here
        bind = container.get("daemon_bind_check")
        if bind != "not_observed_by_engine":
            container_failures.append(f"wildcard_container_bind_{str(bind or 'none').lower()}")
    measures: dict[str, Any] = {
        "same_port": wildcard is not None and control is not None,
        "bound_daemon_port": port == 11434,
        "listing_addresses": sorted(listing_addresses or []),
        "container_reason_code": str((container or {}).get("reason_code") or "none"),
        "host_bind_reason_code": str(
            ((wildcard or {}).get("host_refusal") or {}).get("bind_reason_code") or "none"
        ),
    }
    calls: tuple[str, ...] = ("host:listener_listing",)
    if isinstance(wildcard, Mapping) and isinstance(wildcard.get("host_refusal"), Mapping):
        calls = (*calls, "host:triage_bind_refusal")
    if isinstance(container, Mapping):
        calls = (*calls, "container:legs_m1.wildcard_probe")
    elif isinstance(wildcard, Mapping):
        calls = (*calls, "container:legs_m1.wildcard_probe")
    return CaseOutcome.judged(
        case_id, calls=calls, failures=(*failures, *container_failures), measures=measures
    )


def judge_nan_m1(case_id: str) -> CaseOutcome:
    """FU-M0-58 on S-30 item 8: no documented trigger; recorded `not_constructible`, with the
    PT-5 (b) offline rejection standing as the recorded weakening."""
    return CaseOutcome.recorded_only(
        case_id,
        calls=("host:pt5b_offline_rejection",),
        failures=(),
        measures={
            "recorded": NOT_CONSTRUCTIBLE,
            "basis": "S-30 item 8: no documented /api/embed input yields a NaN vector",
            "offline_rejection": "PT-5 (b) holds offline on the pinned inputs",
        },
    )
