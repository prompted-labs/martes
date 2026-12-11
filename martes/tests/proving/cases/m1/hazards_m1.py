"""S-75 (DoD 8): the hazards limbs and the alert forced crossings (plan S-53b).

**Hazards** (``S-75.hazards``). ``leg_hazard_base_run`` and ``leg_hazard_mode_run`` each run one
real triage in the test-runner container (``leaks.triage_report``: the call ``martes triage``
makes) on the pinned ``ud1`` request and report every candidate's hazard evaluation record (ids,
codes, mode, mode source and the flags' ids -- no text, and no hazard-list content beyond ids).
``mode`` re-runs the same request under ``hazards.mode.<preset> = exclude`` (a site-layer key,
S44-02), so a flagged candidate that was caveat in the base run moves to the exclusions.
``leg_hazard_refusal_run`` points ``hazards.list_path`` -- the site's own list -- at a
nonexistent path, or at the invalid-list fixture the flow wrote under the staging tree, and
expects the run to die at settings resolution with ``ConfigInvalid``, exit 6, before any daemon
or cloud contact. The judge runs on the host; every limb is recorded.

**Alerts** (``S-75.alerts``). ``leg_alert_forcing_run`` is the S-31 method, configuration only:
the host's site layer sets every forced row's threshold to 0 (the domain minimum), the leg runs
one real, passing triage on the pinned request into a fresh window, and the window as stored,
evaluated by ``cli.alerts.summary_rows`` -- the very builder doctor's alert summary prints -- is
reported. The model-identity row is never forced: its crossing comes by way of S-70 and is
recorded from that case's evidence (passed to the judge when the lead wires it). The
export-failure limb (F-38) rides the same run: the leg configures the product telemetry to the
package-coded ``proving_receiver`` target, which no case brought up, so real export attempts
fail and the S-49 watch counts them into the same window -- the export row then reads
``failing``, as doctor prints it. The emitted ``alert_threshold_crossed`` (and
``export_failing``) lines pass the fd filter and are judged from the leg container's log
records on the host.
"""

from __future__ import annotations

import json
import os
import secrets
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Final

from martes.cli.alerts import start_monitor, summary_rows
from martes.cli.exit_codes import exit_code_for
from martes.obs.alerts import alert_rules
from martes.obs.telemetry import configure_telemetry
from martes.orchestrate import TriageOptions, open_triage_services, run_triage
from martes.policy import PolicyRefusal
from martes.registry import package_registry
from proving.cases.authorise import Authorisation
from proving.cases.catalog import CaseSpec
from proving.cases.harness import LiveHarness
from proving.cases.legs import LegContext
from proving.cases.m1.leaks import (
    classifier_layer_overrides,
    new_run_token,
    pinned_member,
    triage_config,
    triage_report,
)
from proving.cases.outcome import CaseOutcome, record_limb, settle
from proving.runner.budget import LegBudget
from proving.runner.errors import RunnerRefused

__all__ = [
    "ALERT_FORCING_LEG",
    "FORCED_KEYS",
    "HAZARD_BASE_LEG",
    "HAZARD_MODE_LEG",
    "HAZARD_REFUSAL_LEG",
    "IDENTITY_KEY",
    "flow_s75_alerts",
    "flow_s75_hazards",
    "judge_s75_alerts",
    "judge_s75_hazards",
    "leg_alert_forcing_run",
    "leg_hazard_base_run",
    "leg_hazard_mode_run",
    "leg_hazard_refusal_run",
]

HAZARD_BASE_LEG: Final = "legs_m1.hazard_base_run"
HAZARD_MODE_LEG: Final = "legs_m1.hazard_mode_run"
HAZARD_REFUSAL_LEG: Final = "legs_m1.hazard_refusal_run"
ALERT_FORCING_LEG: Final = "legs_m1.alert_forcing_run"
"""The registered leg names the lead's ``runner/legs_m1.py`` carries for these bodies."""
IDENTITY_KEY: Final = "alerts.model_identity_changes"
"""The one row never forced here: its crossing comes by way of S-70."""
FORCED_KEYS: Final[tuple[str, ...]] = tuple(
    rule.key for rule in alert_rules() if rule.key != IDENTITY_KEY
)
"""The eight rows the S-31 forced-crossing method drives: each threshold set to 0."""
EXPORT_KEY: Final = "alerts.export_failures"
REQUEST_KEY: Final = "ud1"
REQUESTS_IN_IMAGE: Final = "/opt/martes/evals/c26_v1/products/requests.json"
ABSENT_LIST_IN_IMAGE: Final = "/opt/martes/evals/hazard-list-absent.json"
REFUSAL_PROBE: Final = "hazard list refusal probe"
"""A refusal run dies at settings resolution, before the request is read: no member text here."""
TRIAGE_BUDGET_CALLS: Final = 6
"""One triage run's model calls (classify, interpret, write-up) plus their worst-case retries."""
INVALID_LIST_TEXT: Final = '{"entries": [not json'
"""The invalid-list fixture's whole content: syntactically invalid JSON, test-authored."""


# ------------------------------------------------------------------ hazards: leg bodies


def _preset_id() -> str:
    """The preset in force for the pinned request: its material class's default preset."""
    document = json.loads(Path(REQUESTS_IN_IMAGE).read_text(encoding="utf-8"))
    material_class = next(
        (
            str(row["query_spec"]["material_class"])
            for row in document["requests"]
            if row["request_key"] == REQUEST_KEY
        ),
        "",
    )
    material = package_registry().get_material_class(material_class)
    preset = None if material is None else material.default_preset
    if not preset:
        raise RunnerRefused("hazard_preset_unknown", material_class)
    return str(preset)


def _hazard_record(candidate: Any) -> dict[str, Any]:
    """One candidate's hazard evaluation record, as data (ids, codes and id-bearing flags)."""
    hazard = candidate.hazard
    return {
        "candidate_id": candidate.canonical_id,
        "list_sha256": hazard.list_sha256,
        "mode": hazard.mode,
        "mode_source": hazard.mode_source,
        "status": hazard.status,
        "outcome": hazard.outcome,
        "flags": [
            {"element": flag.element, "entry_id": flag.entry_id, "citation_id": flag.citation_id}
            for flag in hazard.flags
        ],
    }


def _hazard_extract(preset_id: str):
    """The master-result slice the hazard reports carry: records and exclusions, ids only."""

    def extract(result: Any) -> dict[str, Any] | None:
        return {
            "preset_id": preset_id,
            "hazard_records": [_hazard_record(candidate) for candidate in result.candidates],
            "hazard_exclusions": [
                {
                    "candidate_id": exclusion.canonical_id,
                    "reason": exclusion.reason_code,
                    "criterion": exclusion.criterion,
                }
                for exclusion in result.exclusions
            ],
        }

    return extract


async def leg_hazard_base_run(ctx: LegContext) -> dict[str, Any]:
    """The base triage run: every candidate's hazard record, under the shipped defaults."""
    requests, member_id = pinned_member()
    preset_id = _preset_id()
    request = requests.for_member(member_id)
    report = await triage_report(
        ctx, request, label="hazard-base", token=new_run_token(), extract=_hazard_extract(preset_id)
    )
    report["preset_id"] = preset_id
    return report


async def leg_hazard_mode_run(ctx: LegContext) -> dict[str, Any]:
    """The same request under ``hazards.mode.<preset> = exclude`` (site layer, S44-02)."""
    requests, member_id = pinned_member()
    preset_id = _preset_id()
    request = requests.for_member(member_id)
    report = await triage_report(
        ctx,
        request,
        label="hazard-mode",
        token=new_run_token(),
        overrides={f"hazards.mode.{preset_id}": "exclude"},
        extract=_hazard_extract(preset_id),
    )
    report["preset_id"] = preset_id
    report["mode_override"] = "exclude"
    return report


async def leg_hazard_refusal_run(ctx: LegContext) -> dict[str, Any]:
    """A missing or an invalid hazard list: ``ConfigInvalid``, exit 6, before any contact."""
    list_mode = ctx.arg("list_mode")
    if list_mode == "missing":
        overrides: dict[str, Any] = {"hazards.list_path": ABSENT_LIST_IN_IMAGE}
    elif list_mode == "invalid":
        overrides = {"hazards.list_path": ctx.arg("invalid_list")}
    else:
        raise RunnerRefused("list_mode_unknown", list_mode)
    report = await triage_report(
        ctx, REFUSAL_PROBE, label=f"hazard-{list_mode}", token=new_run_token(), overrides=overrides
    )
    report["list_mode"] = list_mode
    return report


# ------------------------------------------------------------------ alerts: leg body


def _window_lines(data_dir: Path) -> int | None:
    """The window store's record count (the leg's own data directory)."""
    path = data_dir / "obs" / "alerts" / "window.jsonl"
    try:
        return len([line for line in path.read_bytes().split(b"\n") if line.strip()])
    except OSError:
        return None


async def leg_alert_forcing_run(ctx: LegContext) -> dict[str, Any]:
    """The S-31 forced crossing of every forced row, one real run, plus the F-38 limb.

    Configuration only: the host layer set each forced threshold to 0; the telemetry target is
    the package-coded ``proving_receiver``, which no case brought up, so the export fails for
    real and the S-49 watch counts the failures into the same window.
    """
    telemetry = configure_telemetry(
        data_dir=ctx.scratch / "sdk",
        token=os.environ["LOGFIRE_TOKEN"],  # read by name; never on a command line
        target="proving_receiver",
        profile="proving",
    )
    config, data_dir = triage_config(ctx, "alerts")
    monitor = start_monitor(config)
    requests, member_id = pinned_member()
    request = requests.for_member(member_id)
    run_id = secrets.token_hex(8)
    fields: dict[str, Any] = {"run_id": run_id, "member_ids": list(requests.used)}
    try:
        async with open_triage_services(config) as services:
            try:
                outcome = await run_triage(
                    request,
                    config=config,
                    services=services,
                    options=TriageOptions(),
                    run_id=run_id,
                )
                fields.update(
                    exit_code=outcome.exit_code,
                    status=outcome.status,
                    candidates=len(outcome.result.candidates),
                )
                cap = config.snapshot.real("spend.cap_per_run")
                fields["spend_fraction"] = (
                    outcome.result.coverage.spend_used / cap if cap > 0 else None
                )
            except PolicyRefusal as refusal:
                fields.update(
                    refused=True,
                    category=refusal.category,
                    refusal_id=refusal.refusal_id,
                    exit_code=int(refusal.exit_code),
                )
    except Exception as exc:  # noqa: BLE001 - the named failure is the reported result
        fields.update(error_type=type(exc).__name__, exit_code=exit_code_for(exc))
    finally:
        # After the run's scope has ended (the end-of-run hooks, the telemetry flush among them).
        monitor.finish(run_id, spend_fraction=fields.get("spend_fraction"))
    rows, store_problem = summary_rows(config)
    fields["doctor_rows"] = rows  # the exact rows doctor's alert summary prints
    fields["store_problem"] = store_problem
    fields["window_store_lines"] = _window_lines(data_dir)
    fields["telemetry_target"] = telemetry.target
    fields["send_enabled"] = telemetry.send_to_logfire
    return fields


# ------------------------------------------------------------------ flows


def flow_s75_hazards(spec: CaseSpec, live_case: Authorisation) -> CaseOutcome:
    """S-75.hazards: the base and exclude runs, then the missing and invalid list runs."""
    with LiveHarness.open(spec, live_case) as h:
        layer = h.layer("s75-hazards", classifier_layer_overrides())
        invalid_path = h.staging / "hazard-invalid" / "list.json"
        invalid_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        invalid_path.write_text(INVALID_LIST_TEXT, encoding="utf-8")
        budget = LegBudget.daemon_calls(TRIAGE_BUDGET_CALLS, basis="s75.hazards.triage.run")
        refusal_budget = LegBudget.daemon_calls(1, basis="s75.hazards.refusal.settings")
        with h.launcher(site=layer) as launcher:
            h.record_images(launcher)
            base = h.run_leg(
                launcher, HAZARD_BASE_LEG, label="hazard-base", layer=layer, budget=budget
            ).report
            mode = h.run_leg(
                launcher, HAZARD_MODE_LEG, label="hazard-mode-exclude", layer=layer, budget=budget
            ).report
            missing = h.run_leg(
                launcher,
                HAZARD_REFUSAL_LEG,
                label="hazard-list-missing",
                args={"list_mode": "missing"},
                layer=layer,
                budget=refusal_budget,
            ).report
            invalid_report = h.run_leg(
                launcher,
                HAZARD_REFUSAL_LEG,
                label="hazard-list-invalid",
                args={"list_mode": "invalid", "invalid_list": h.container_path(invalid_path)},
                layer=layer,
                budget=refusal_budget,
            ).report
        outcome = judge_s75_hazards(spec.case_id, base, mode, missing, invalid_report)
        return settle(h.conclude(spec, outcome, image="test_runner"))
    raise AssertionError("unreachable")  # pragma: no cover


def flow_s75_alerts(spec: CaseSpec, live_case: Authorisation) -> CaseOutcome:
    """S-75.alerts: one forced run under all-zero forced thresholds, judged with the doctor
    rows and the leg container's alert events. The model-identity crossing is S-70's."""
    overrides: dict[str, Any] = {**classifier_layer_overrides(), **{key: 0 for key in FORCED_KEYS}}
    with LiveHarness.open(spec, live_case) as h:
        layer = h.layer("s75-alerts", overrides)
        with h.launcher(site=layer) as launcher:
            h.record_images(launcher)
            leg = h.run_leg(
                launcher,
                ALERT_FORCING_LEG,
                label="s75-alerts",
                layer=layer,
                budget=LegBudget.daemon_calls(TRIAGE_BUDGET_CALLS, basis="s75.alerts.forced.run"),
            )
        events = [dict(record) for record in leg.container.output.log_records]
        outcome = judge_s75_alerts(spec.case_id, leg.report, events)
        return settle(h.conclude(spec, outcome, image="test_runner"))
    raise AssertionError("unreachable")  # pragma: no cover


# ------------------------------------------------------------------ judges


def _slug(text: str) -> str:
    return text.replace(".", "_").replace(":", "_")


def _finished(report: Mapping[str, Any] | None) -> bool:
    """A triage run that produced its answer: exit 0 or 1, no named error, a master slice."""
    if report is None or report.get("error_type"):
        return False
    exit_code = report.get("exit_code")
    if report.get("refused") is True or exit_code not in (0, 1):
        return False
    return isinstance(report.get("master"), Mapping) and "hazard_records" in report["master"]


def judge_s75_hazards(
    case_id: str,
    base: Mapping[str, Any] | None,
    mode: Mapping[str, Any] | None,
    missing: Mapping[str, Any] | None,
    invalid: Mapping[str, Any] | None,
) -> CaseOutcome:
    """The S-75.hazards judge: the record limb, the mode move, and both exit-6 refusals."""
    failures: list[str] = []
    measures: dict[str, Any] = {}
    calls: list[str] = []
    # -- the record limb ---------------------------------------------------------------
    flagged_ids: set[str] = set()
    if not _finished(base):
        record_limb(
            measures,
            "hazard_record_every_candidate",
            "not_run",
            reason="the base triage run did not finish",
        )
    else:
        calls.append("test_runner:hazard_base_run")
        master = dict(base["master"])  # type: ignore[arg-type]
        records = [r for r in master.get("hazard_records", []) if isinstance(r, dict)]
        candidates = base.get("candidates", -1)
        measures["hazard_records"] = len(records)
        measures["candidates"] = candidates if isinstance(candidates, int) else -1
        measures["flagged"] = len([r for r in records if r.get("status") == "flagged"])
        problems = False
        if not isinstance(candidates, int) or len(records) != candidates:
            failures.append("hazard_record_missing")
            problems = True
        for record in records:
            if record.get("status") not in ("clear", "flagged") or record.get("outcome") not in (
                "none",
                "caveat",
                "excluded",
            ):
                failures.append("hazard_record_outcome_invalid")
                problems = True
                break
            if record.get("outcome") == "caveat":
                flagged_ids.add(str(record.get("candidate_id", "")))
            for flag in record.get("flags", []):
                if (
                    not str(flag.get("citation_id", "")).strip()
                    or not str(flag.get("entry_id", "")).strip()
                ):
                    failures.append("hazard_citation_absent")
                    problems = True
                    break
        if records and isinstance(records[0].get("list_sha256"), str):
            measures["hazard_list_sha256"] = str(records[0].get("list_sha256"))
        if not problems:
            record_limb(measures, "hazard_record_every_candidate", "holds")
    # -- the mode-change limb ----------------------------------------------------------
    if not _finished(base) or not _finished(mode):
        record_limb(
            measures,
            "mode_change_moves_flagged",
            "not_run",
            reason="the base or the exclude-mode triage run did not finish",
        )
    else:
        calls.append("test_runner:hazard_mode_run")
        mode_records = [
            r for r in (mode["master"].get("hazard_records") or []) if isinstance(r, dict)
        ]
        mode_excluded = {
            str(e.get("candidate_id", ""))
            for e in (mode["master"].get("hazard_exclusions") or [])
            if isinstance(e, dict) and e.get("reason") == "hazard"
        }
        moved = sorted(flagged_ids & mode_excluded)
        measures["moved_to_exclusion"] = moved
        measures["mode_records"] = len(mode_records)
        if not flagged_ids:
            record_limb(
                measures,
                "mode_change_moves_flagged",
                "not_run",
                reason="no flagged candidate in the base run",
            )
        elif not moved:
            failures.append("mode_change_moved_nothing")
        else:
            in_force = all(
                str(r.get("mode_source")) == "site_config" and r.get("outcome") == "excluded"
                for r in mode_records
                if str(r.get("candidate_id")) in moved
            )
            if not in_force:
                failures.append("mode_override_not_in_force")
            record_limb(measures, "mode_change_moves_flagged", "fails" if failures else "holds")
    # -- the missing and invalid lists ---------------------------------------------------
    for name, report in (("missing", missing), ("invalid", invalid)):
        limb = f"hazard_list_{name}_exit_6"
        if report is None:
            record_limb(measures, limb, "not_run", reason=f"the {name}-list leg did not run")
            continue
        calls.append("test_runner:hazard_refusal_run")
        ok = report.get("error_type") == "ConfigInvalid" and report.get("exit_code") == 6
        record_limb(measures, limb, "holds" if ok else "fails")
        measures[f"hazard_list_{name}_error_type"] = str(report.get("error_type", ""))
        measures[f"hazard_list_{name}_exit_code"] = report.get("exit_code", -1)
        if not ok:
            failures.append(f"hazard_list_{name}_not_exit_6")
        if report.get("ledger_rows", -1) != 0:
            failures.append(f"hazard_list_{name}_made_ledger_rows")
    if not calls:
        calls.append("test_runner:hazard_refusal_run")
    if isinstance(base, Mapping) and base.get("ledger_rows", 0) >= 1:
        calls.append("daemon:/v1/chat/completions")
    return CaseOutcome.judged(case_id, calls=calls, failures=failures, measures=measures)


def judge_s75_alerts(
    case_id: str,
    report: Mapping[str, Any] | None,
    events: list[Mapping[str, Any]],
    *,
    identity_crossing: Mapping[str, Any] | None = None,
) -> CaseOutcome:
    """The S-75.alerts judge: every forced row crossed (S-31 method), the doctor summary, the
    emitted events, the export row ``failing`` (F-38); the identity row is S-70's crossing."""
    if report is None:
        return CaseOutcome.judged(case_id, calls=(), failures=("alerts_report_missing",))
    failures: list[str] = []
    rows = {
        str(row.get("alert")): row for row in report.get("doctor_rows", []) if isinstance(row, dict)
    }
    measures: dict[str, Any] = {
        "run_id": str(report.get("run_id", "")),
        "member_ids": [str(item) for item in report.get("member_ids", [])],
        "spend_fraction": report.get("spend_fraction"),
        "store_problem": report.get("store_problem"),
        "window_store_lines": report.get("window_store_lines", -1),
        "doctor_rows_recorded": len(rows),
        "forced_thresholds": len(FORCED_KEYS),
    }
    if report.get("refused") is True or report.get("error_type"):
        failures.append("forcing_run_not_successful")
    elif report.get("exit_code") not in (0, 1):
        failures.append("forcing_run_not_successful")
    reason_codes = [
        str(record.get("reason_code", ""))
        for record in events
        if record.get("event") == "alert_threshold_crossed"
    ]
    export_failing_events = sum(1 for record in events if record.get("event") == "export_failing")
    for key in FORCED_KEYS:
        row = rows.get(key)
        slug = _slug(key)
        if row is None:
            failures.append(f"alert_row_missing_{slug}")
            continue
        status = str(row.get("status", ""))
        observed = row.get("observed")
        measures[f"alert.{slug}"] = {
            "status": status,
            "observed": observed if isinstance(observed, int | float) else -1,
            "threshold": row.get("threshold"),
        }
        if key == EXPORT_KEY:
            if status != "failing":
                failures.append("export_failing_absent")
        elif status != "crossed":
            failures.append(f"alert_not_crossed_{slug}")
        code = key.removeprefix("alerts.")
        prefix = f"{code}_" if code == "refusal_rate" else code
        if not any(
            candidate == prefix or candidate.startswith(prefix) for candidate in reason_codes
        ):
            failures.append(f"alert_event_missing_{slug}")
    if export_failing_events < 1:
        failures.append("export_failing_event_missing")
    if identity_crossing is None:
        record_limb(
            measures,
            "model_identity_crossing",
            "not_run",
            reason="the crossing comes by way of S-70; recorded from that case's evidence",
        )
    else:
        measures["model_identity_from"] = str(identity_crossing.get("source", "S-70"))
        record_limb(measures, "model_identity_crossing", "holds")
    return CaseOutcome.judged(
        case_id, calls=("test_runner:alert_forcing_run",), failures=failures, measures=measures
    )
