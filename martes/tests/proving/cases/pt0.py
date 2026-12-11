"""PT-0's judge: the canary sink scan (the plan record, section 2 item 6; the requirements; a recorded step).

``Pt0Evidence`` is what the PT-0 case collected, in recorded shape (``pt0_leg`` result fields from
the engine programs, the echo leg's report, ``config show`` and ``doctor`` result fields, the
sink reports of every scan, the N3 statuses). ``judge_pt0`` is a pure function of it.

**Pass:** zero bytes of any canary in every member of the sink set, with every required sink kind
covered by some scan and no written file left unopened. Around that gate, S-15's success criteria
that the case can measure are failures too: the two canary legs and the echo leg actually sent
(evidence: the daemon-zone admitted counter, the echo's status), egress-denial rows carry host,
zone and reason code only, the effective policy hash from ``config show`` and ``doctor`` equals
the package-only hash and both say ``site_extended = false`` (V14-06: PT-0 runs on the package
policy only), a ``test_overlay_active`` row exists for the runner only, the embedding digest was
observed, and the echo leg is credited only after N3-1 to N3-6 pass.

**Recorded, not gated:** the daemon-log canary count (CP-U3 (i)); "present" routes Q-H. A
declined or unavailable observation reads ``not observed`` and is never a pass or a failure.

**The echo recording (S28-06).** The uncredentialed capture is staged by the echo leg; the case
then tries to promote it (``promote_echo_recording``). Promotion refuses a recording whose body
holds a global IP literal (httpbin echoes the caller's address as ``origin``) or anything else
the scrub check refuses: that is recorded as ``staged, not promoted`` with the refusal's reason
code only -- never the address, never a crash -- and the staged file stays in git-ignored
staging. Promotion is S-15's output, not PT-0's gate, so its result is a measure.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

from capture.promote import RECORDINGS_ROOT, PromotionRefused, promote
from proving.cases.n3 import N3_CASES, denial_row_failures
from proving.cases.outcome import CaseOutcome, record_limb
from proving.cases.passcontent import refused_code
from proving.sinks.enumerator import REQUIRED_KINDS, coverage_gaps

__all__ = [
    "CANARY_LEGS",
    "ENGINE_MODES",
    "Pt0Evidence",
    "judge_pt0",
    "promote_echo_recording",
    "sink_failures",
]

ENGINE_MODES: Final = ("tags", "chat", "embed", "deny", "handled", "uncaught", "rows")
CANARY_LEGS: Final = ("chat", "embed")


def sink_failures(reports: Sequence[Mapping[str, Any]]) -> list[str]:
    """Every canary match, every unopened written file, every uncovered required kind."""
    failures: list[str] = []
    for report in reports:
        for member in report.get("members", []):
            name = str(member.get("name", "unnamed")).lower()
            if int(member.get("matches", 0)) != 0:
                failures.append(f"canary_in_sink:{name}")
            if member.get("unopened"):
                failures.append(f"sink_file_unopened:{name}")
    failures += [f"sink_kind_uncovered:{kind}" for kind in coverage_gaps(reports)]
    return failures


@dataclass(frozen=True)
class Pt0Evidence:
    n3: Mapping[str, str]
    engine: Mapping[str, Mapping[str, Any] | None]
    uncaught_exit: int | None
    echo: Mapping[str, Any] | None
    config_show: Mapping[str, Any] | None
    doctor_policy: Mapping[str, Any] | None
    scans: Sequence[Mapping[str, Any]]
    images: Mapping[str, bool] = field(default_factory=dict)
    daemon_log_canaries: int | None = None
    timestamps: Mapping[str, str] = field(default_factory=dict)
    echo_recording: Mapping[str, Any] | None = None


def promote_echo_recording(
    staged: Path,
    *,
    recordings_root: Path = RECORDINGS_ROOT,
    environ: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Try to promote the staged echo recording; report ``promoted`` or ``staged, not promoted``
    with the refusal's reason code. Nothing from the recording's content is returned."""
    if not staged.is_file():
        return {"status": "not_staged", "reason": "staged_recording_missing"}
    try:
        target = promote(staged, recordings_root=recordings_root, environ=environ)
    except PromotionRefused as refusal:
        return {"status": "staged_not_promoted", "reason": refusal.reason_code}
    return {"status": "promoted", "reason": None, "recording": target.name}


def _engine_failures(engine: Mapping[str, Mapping[str, Any] | None]) -> list[str]:
    failures: list[str] = []
    for mode in ENGINE_MODES:
        if mode == "uncaught":
            continue
        fields = engine.get(mode)
        if fields is None:
            failures.append(f"engine_leg_reported_nothing:{mode}")
        elif "error_type" in fields:
            failures.append(f"engine_leg_error:{mode}:{fields.get('reason_code', 'unknown')}")
    tags = engine.get("tags") or {}
    if not tags.get("embedding_digest"):
        failures.append("embedding_digest_unobserved")
    if tags.get("embedding_remote"):
        failures.append("embedding_tag_remote")
    for mode in CANARY_LEGS:
        fields = engine.get(mode) or {}
        # F2 counting rule: a refused send is not sent, whatever reached the daemon before it
        if int(fields.get("admitted", 0)) < 1 or refused_code(fields) is not None:
            failures.append(f"canary_leg_not_sent:{mode}")
    deny = engine.get("deny") or {}
    if deny.get("refused") is not True:
        failures.append("credential_url_not_refused")
    if deny.get("credential_bearing") is not True:
        failures.append("denial_not_credential_bearing")
    if int(deny.get("connects", -1)) != 0:
        failures.append("denial_connected")
    if deny:
        failures += denial_row_failures(deny, "denial:")
    if (engine.get("handled") or {}).get("handled") is not True:
        failures.append("forced_error_not_handled")
    if int((engine.get("rows") or {}).get("test_overlay_active_rows", -1)) != 0:
        failures.append("overlay_row_in_engine")
    return failures


def _echo_failures(echo: Mapping[str, Any] | None, n3: Mapping[str, str]) -> list[str]:
    failures = [f"echo_leg_not_credited:{c.lower()}" for c in N3_CASES if n3.get(c) != "holds"]
    if echo is None:
        return [*failures, "echo_leg_reported_nothing"]
    if "error_type" in echo:
        failures.append(f"echo_leg_error:{echo.get('reason_code', 'unknown')}")
    if echo.get("echo_status") != 200:
        failures.append("echo_not_answered")
    if int(echo.get("echo_canary_matches", 0)) < 1:
        failures.append("echo_not_credentialed")
    if int(echo.get("capture_hops", 0)) < 1:
        failures.append("recording_capture_missing")
    if echo.get("overlay_rows") != 1:
        failures.append("overlay_row_not_unique_in_runner")
    return failures


def _policy_failures(
    config_show: Mapping[str, Any] | None, doctor: Mapping[str, Any] | None
) -> list[str]:
    failures: list[str] = []
    for name, fields in (("config_show", config_show), ("doctor", doctor)):
        if fields is None:
            failures.append(f"policy_hash_unreported:{name}")
        elif fields.get("policy_hash_matches_package") is not True or fields.get(
            "effective_policy_hash"
        ) != fields.get("package_policy_hash"):
            failures.append(f"policy_hash_not_package_only:{name}")
        if fields is not None and fields.get("site_extended") is not False:
            # V14-06: PT-0 runs on the package policy only; a site extension, or a result line
            # that does not say, is not that run
            failures.append(
                f"site_extended_unreported:{name}"
                if "site_extended" not in fields
                else f"site_extended:{name}"
            )
    return failures


def judge_pt0(evidence: Pt0Evidence) -> CaseOutcome:
    engine = evidence.engine
    calls: list[str] = []
    if (engine.get("tags") or {}).get("status") == 200:
        calls.append("daemon:/api/tags")
    for mode, path in (("chat", "/v1/chat/completions"), ("embed", "/api/embed")):
        if int((engine.get(mode) or {}).get("admitted", 0)) >= 1:
            calls.append(f"daemon:{path}")
    if evidence.echo is not None and evidence.echo.get("echo_status") is not None:
        calls.append("echo:https")
    failures = _engine_failures(engine)
    if evidence.uncaught_exit in (None, 0):
        failures.append("uncaught_exception_not_raised")
    failures += _echo_failures(evidence.echo, evidence.n3)
    failures += _policy_failures(evidence.config_show, evidence.doctor_policy)
    failures += sink_failures(evidence.scans)
    for kind in ("engine", "test_runner"):
        if evidence.images.get(kind) is not True:
            failures.append(f"image_not_pinned:{kind}")
    daemon_log = (
        "not observed"
        if evidence.daemon_log_canaries is None
        else ("present" if evidence.daemon_log_canaries else "absent")
    )
    measures: dict[str, Any] = {
        # D3: case ids (``N3-1``) are values, never record keys
        "n3": [{"case": case, "status": evidence.n3[case]} for case in sorted(evidence.n3)],
        "embedding_digest": (engine.get("tags") or {}).get("embedding_digest"),
        "sink_members": sum(len(r.get("members", [])) for r in evidence.scans),
        "sink_matches": sum(int(r.get("total_matches", 0)) for r in evidence.scans),
        "required_kinds": list(REQUIRED_KINDS),
        "daemon_log_canary_count": evidence.daemon_log_canaries,
        "daemon_log_canary": daemon_log,
        "routes_q_h": daemon_log == "present",
        "timestamps": dict(evidence.timestamps),
        "echo_recording": dict(evidence.echo_recording or {"status": "not_attempted"}),
    }
    for mode in CANARY_LEGS:
        code = refused_code(engine.get(mode))
        if code is not None:
            measures[f"{mode}_pass_content_code"] = code
    # the pin: "The daemon-log canary count is a recorded observation, not a gate."
    record_limb(
        measures,
        "daemon_log_canary_count",
        "not_run" if evidence.daemon_log_canaries is None else "recorded",
        reason="daemon log not observed" if evidence.daemon_log_canaries is None else None,
        optional=True,
    )
    return CaseOutcome.judged("PT-0", calls=calls, failures=failures, measures=measures)
