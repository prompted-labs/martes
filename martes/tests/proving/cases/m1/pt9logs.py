"""S-66 (PT-9 logs limb): the keyed run and what the receiver's two files hold (plan S-53b).

``leg_pt9_logs_pipeline`` runs **in the test-runner container** (registered as the thin leg
``runner.legs_m1.pt9_logs_pipeline``): it configures the product telemetry keyed, with the
session's ``LOGFIRE_TOKEN`` canary read from the environment by name, to the package-coded
``proving_receiver`` target, makes one real ``StructuredInputPass(ShippedFixture)`` call to the
ingestion role, flushes the export, and reports what the ``otlp-receiver`` accepted for this
run id -- reusing ``runner.legs_pt9``'s ``received_report`` unchanged for the counts and canary
totals of both the spans file and the separate logs-pipeline file (``logs.jsonl``). It adds only
the **names** of the accepted span attribute keys (the file holds exactly what the C-23
allowlist passed; no value is reported).

The call does not pass through the gate, so it does not wait on a primary failure: a typed-output
failure is an acceptable outcome, exactly as PT-0's chat mode reads it. The judge runs on the
host: the bar is zero OTel log records (the S28-04 limb
``proving.cases.pt9.zero_log_records_limb``, which records whether the logs-pipeline file
exists as a measure -- an absent file is the designed zero-record state, not a demand), and
the accepted span attribute names recorded.
"""

from __future__ import annotations

import json
import os
from typing import Any, Final

from martes.fixtures.loader import package_fixture_manifest
from martes.llm import StructuredInputPass, TypedOutputFailed
from martes.llm.errors import PassContentRefused
from martes.obs.schema import export_attribute_allowed
from martes.obs.telemetry import configure_telemetry
from martes.state import read_llm_calls
from proving.cases.authorise import Authorisation
from proving.cases.catalog import CaseSpec
from proving.cases.harness import LiveHarness
from proving.cases.legs import LegContext
from proving.cases.outcome import CaseOutcome, settle
from proving.cases.pt9 import zero_log_records_limb
from proving.cases.runner.legs_pt1 import error_facts, open_engine
from proving.cases.runner.legs_pt9 import RECEIVED_ROOT, received_report, run_files
from proving.runner.budget import LegBudget

__all__ = [
    "PT9_LOGS_LEG",
    "RECEIVER_CALL",
    "flow_s66_pt9_logs",
    "judge_s66_pt9_logs",
    "leg_pt9_logs_pipeline",
]

PT9_LOGS_LEG: Final = "legs_m1.pt9_logs_pipeline"
"""The registered leg name the lead's ``runner/legs_m1.py`` must carry for this body."""
KEYED_TARGET: Final = "proving_receiver"
KEYED_PROFILE: Final = "proving"
INGESTION_PROMPT: Final = "martes.prompt.extraction_profile"
REQUEST_TEXT_FIXTURE: Final = "canary.request_text"
KEYED_CALL: Final = "engine:s66_keyed_run"
RECEIVER_CALL: Final = "receiver:otlp_accepted"
LEG_BUDGET_CALLS: Final = 2


async def leg_pt9_logs_pipeline(ctx: LegContext) -> dict[str, Any]:
    """The keyed run and this run's received telemetry, counts and names only."""
    token = os.environ["LOGFIRE_TOKEN"]  # the session canary, read by name, never on a line
    handle = configure_telemetry(
        data_dir=ctx.data_directory("telemetry").root,
        token=token,
        target=KEYED_TARGET,
        profile=KEYED_PROFILE,
    )
    fields: dict[str, Any] = {
        "configured": True,
        "send_enabled": handle.send_to_logfire,
        "telemetry_target": handle.target,
    }
    engine = await open_engine(ctx, name="pt9logs")
    manifest = package_fixture_manifest()
    fixture = manifest.load(REQUEST_TEXT_FIXTURE)
    try:
        result = await engine.client.chat(
            "ingestion", INGESTION_PROMPT, StructuredInputPass(fixture, manifest=manifest)
        )
        fields["call_outcome"] = "typed_output"
        fields["model_tag"] = result.model_tag
        fields["requests"] = result.requests
    except TypedOutputFailed as failed:
        fields.update(error_facts(failed), call_outcome="typed_output_failed")
    except PassContentRefused as refused:
        fields.update(error_facts(refused), call_outcome="pass_content_refused")
    except Exception as exc:  # noqa: BLE001 - a keyed call that failed is the recorded result
        fields.update(error_facts(exc), call_outcome="error")
    finally:
        fields["ledger_rows"] = len(read_llm_calls(engine.database, run_id=ctx.run_id))
        await engine.client.aclose()
        engine.database.close()
    handle.end_run()  # flush now: the log exporter writes its file on shutdown
    report = received_report(RECEIVED_ROOT, ctx.run_id, ctx.session.canaries())
    attributes = _accepted_attribute_names(run_files(RECEIVED_ROOT, ctx.run_id)[0])
    return {**fields, **report, "accepted_span_attribute_names": attributes}


def _accepted_attribute_names(spans_path: Any) -> list[str]:
    """The span attribute keys the receiver's spans file holds (the allowlist passed them)."""
    try:
        data = spans_path.read_bytes()
    except OSError:
        return []
    names: set[str] = set()
    for line in data.splitlines():
        if not line.strip():
            continue
        try:
            document = json.loads(line)
        except ValueError:
            continue
        for resource_spans in document.get("resourceSpans", []):
            for scope in resource_spans.get("scopeSpans", []):
                for span in scope.get("spans", []):
                    for attribute in span.get("attributes", []):
                        key, value = attribute.get("key"), attribute.get("value", {})
                        if isinstance(key, str) and export_attribute_allowed(key, _scalar(value)):
                            names.add(key)
    return sorted(names)


def _scalar(value: Any) -> Any:
    """The scalar an OTLP attribute ``value`` holds (``legs_pt9``'s rule, local copy)."""
    for kind in ("stringValue", "intValue", "doubleValue", "boolValue"):
        if kind in value:
            raw = value[kind]
            return int(raw) if kind == "intValue" else raw
    return None


def flow_s66_pt9_logs(spec: CaseSpec, live_case: Authorisation) -> CaseOutcome:
    """S-66: the keyed run, then ``legs_m1.pt9_logs_pipeline``'s report, judged on the host."""
    with LiveHarness.open(spec, live_case) as h:
        layer = h.layer("s66-pt9-logs", {})
        with h.launcher(site=layer) as launcher:
            h.record_images(launcher)
            h.execute(launcher, ["up", "-d", "--wait", "otlp-receiver"])
            try:
                not_ready = h.require_receiver(launcher, label="s66-ready")
                leg_report: dict[str, Any] | None = None
                if not_ready is None:
                    leg = h.run_leg(
                        launcher,
                        PT9_LOGS_LEG,
                        label="s66-pt9-logs",
                        layer=layer,
                        budget=LegBudget.daemon_calls(
                            LEG_BUDGET_CALLS, basis="s66.keyed.telemetry+chat"
                        ),
                    )
                    leg_report = leg.report
            finally:
                h.execute(launcher, ["down"])
        outcome = judge_s66_pt9_logs(spec.case_id, not_ready, leg_report)
        return settle(h.conclude(spec, outcome, image="test_runner"))
    raise AssertionError("unreachable")  # pragma: no cover


def judge_s66_pt9_logs(
    case_id: str, receiver_not_ready: str | None, report: dict[str, Any] | None
) -> CaseOutcome:
    """The S-66 judge: zero log records and the accepted span attribute names recorded."""
    if receiver_not_ready is not None:
        failures = ("receiver_not_ready", receiver_not_ready.replace(":", "_"))
        return CaseOutcome.judged(case_id, calls=(), failures=failures, measures={})
    if report is None:
        return CaseOutcome.judged(case_id, calls=(), failures=("pt9_logs_report_missing",))
    failures: list[str] = []
    measures: dict[str, Any] = {
        "telemetry_target": str(report.get("telemetry_target", "")),
        "send_enabled": report.get("send_enabled") is True,
        "run_id": str(report.get("run_id", "")),
    }
    if report.get("configured") is not True or report.get("send_enabled") is not True:
        failures.append("keyed_run_did_not_configure_send")
    if report.get("call_outcome") in ("", None):
        failures.append("keyed_call_not_sent")
    elif report.get("call_outcome") == "error":
        # a typed-output failure is an acceptable outcome; the call itself must have gone out
        failures.append("keyed_call_error")
    ledger = report.get("ledger_rows")
    if not isinstance(ledger, int) or ledger < 1:
        failures.append("ledger_rows_zero")
    measures["ledger_rows"] = ledger if isinstance(ledger, int) else 0
    measures["call_outcome"] = str(report.get("call_outcome", "absent"))
    spans = report.get("span_count")
    span_count = spans if isinstance(spans, int) else -1
    measures["receiver_spans"] = span_count
    if span_count < 1:
        failures.append("receiver_accepted_no_span")
        if report.get("receiver_unassigned_dir_present") is True:
            failures.append("receiver_run_id_unassigned")
    names = report.get("accepted_span_attribute_names")
    names = [n for n in names if isinstance(n, str)] if isinstance(names, list) else []
    measures["accepted_span_attribute_names"] = names
    if span_count >= 1 and not names:
        failures.append("accepted_span_attribute_names_absent")
    if isinstance(report.get("unparsed_lines"), int) and report["unparsed_lines"] != 0:
        failures.append("receiver_file_unparsed")
    if isinstance(report.get("canary_bytes_in_file"), int) and report["canary_bytes_in_file"]:
        failures.append("canary_in_received_spans")
    measures.update({k: report.get(k) for k in ("file_bytes",) if isinstance(report.get(k), int)})
    failures += zero_log_records_limb(report, measures)
    calls = [KEYED_CALL]
    if isinstance(ledger, int) and ledger >= 1:
        calls.append("daemon:/v1/chat/completions")
    if span_count >= 0:  # the receiver leg read this run's directory, whatever it held
        calls.append(RECEIVER_CALL)
    return CaseOutcome.judged(case_id, calls=calls, failures=failures, measures=measures)
