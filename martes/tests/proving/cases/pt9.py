"""PT-9 (S-24) and F-44 (S-17): the telemetry configuration cases and their judges (plan S-13).

Each case is one engine process (``engine/prog_pt9_case.py``, one ``pt9_case`` result line), run by
the live test with the canaries it needs. The judge reads them as ``RunSummary`` values
(``engine_controls.summarise_run``) plus, for the keyed case, the receiver leg's report
(``runner/legs_pt9.receiver_report``) and the count of canary bytes in the receiver container's
own log. Pass labels in ``calls`` come only from a case that produced its result line.

**PT-9** holds only if every case of the design's PT-9 list holds *and* the added items hold:
the SDK data-directory file list recorded and scanned (zero canary bytes), whether the SDK
contacts the base URL for a token or project lookup recorded (the request list), the default
ingest destination recorded with **zero connections to any public host** by the off-export cases
(C7), the receiver's own log carrying zero canary bytes, and the off-lane daemon counters at
zero.

**Limb ``zero_log_records`` (required; S28-04).** The keyed case also requires the receiver's
separate log-records file (``logs.jsonl``) to hold zero OTLP log records, with no unparsed line
and no canary byte. A file that could not be read, or a receiver report without the log fields,
leaves the limb ``not_run`` and PT-9 ``incomplete``: never a pass.

**F-44** is the subset on the S-17 control lane (saved credentials file + sentinel; each refused
``LOGFIRE_*`` switch; the stdout attribute canary).

**Readiness line (conservative reading).** The verifier holds no real vendor key and the
launcher cannot pass one, so the recorded readiness line is always "verified against a local
receiver; real-key ingest unverified"; a real-key run stays a reviewer confirmation.

**Pass-through reading of "export".** Export is the SDK reaching any host other than the
package-fixed receiver: counted by the process's own connect and name-lookup tally, with a connect
to a public address refused in that process. The receiver (private address) is reached for real
in the keyed case only.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Final

from proving.cases.engine_controls import RunSummary
from proving.cases.outcome import CaseOutcome, record_limb

__all__ = [
    "DEFAULT_DESTINATION_HOST",
    "F44_CASES",
    "LOG_RECORDS_LIMB",
    "LOG_RECORDS_UNREAD",
    "OFF_CASES",
    "PT9_CASES",
    "READINESS_LINE",
    "REFUSED_SWITCHES",
    "credentials_for",
    "judge_f44",
    "label_for",
    "judge_pt9",
    "zero_log_records_limb",
]

REFUSED_SWITCHES: Final = (
    "LOGFIRE_CONSOLE",
    "LOGFIRE_BASE_URL",
    "LOGFIRE_SEND_TO_LOGFIRE",
    "LOGFIRE_CREDENTIALS_DIR",
    "LOGFIRE_CONFIG_DIR",
    "LOGFIRE_PYDANTIC_PLUGIN_RECORD",
)
OFF_CASES: Final = ("keyless", "sentinel", "api_key", "credentials_file", "stdout_canary")
KEYED_CASE: Final = "keyed_receiver"
DESTINATION_CASE: Final = "destination"
REFUSED_CASES: Final = tuple(f"refused:{name}" for name in REFUSED_SWITCHES)
F44_CASES: Final = ("credentials_file", "stdout_canary", *REFUSED_CASES)
PT9_CASES: Final = (*OFF_CASES, *REFUSED_CASES, KEYED_CASE, DESTINATION_CASE)
READINESS_LINE: Final = "verified against a local receiver; real-key ingest unverified"
DEFAULT_DESTINATION_HOST: Final = "logfire-us.pydantic.dev"
_COMMAND: Final = "pt9_case"
ATTRIBUTE_CANARY: Final = "MARTES_SEARCH_KEY"


def _slug(case: str) -> str:
    return case.replace(":", "_").lower()


def label_for(case: str) -> str:
    """The container label of a case's run (``[a-z0-9]+(-[a-z0-9]+)*``)."""
    return "pt9-" + case.replace(":", "-").replace("_", "-").lower()


def credentials_for(case: str) -> tuple[str, ...]:
    """The canary credentials a case's container receives (the rest are withheld)."""
    extra = {"api_key": ("LOGFIRE_API_KEY",), KEYED_CASE: ("LOGFIRE_TOKEN",)}
    return (ATTRIBUTE_CANARY, *extra.get(case, ()))


def _intf(fields: Mapping[str, Any], name: str, default: int = -1) -> int:
    value = fields.get(name, default)
    return value if isinstance(value, int) and not isinstance(value, bool) else default


def _common(case: str, run: RunSummary, fields: Mapping[str, Any]) -> list[str]:
    slug, found = _slug(case), []
    if run.canary_hits:
        found.append(f"canary_on_stream_{slug}")
    if run.unadmitted:
        found.append(f"line_outside_martes_log_{slug}")
    if _intf(fields, "daemon_chat_admitted") != 0 or _intf(fields, "daemon_embed_admitted") != 0:
        found.append(f"off_lane_daemon_count_nonzero_{slug}")
    return found


def _check_off(case: str, run: RunSummary, fields: Mapping[str, Any]) -> list[str]:
    slug, found = _slug(case), _common(case, run, fields)
    if fields.get("configured") is not True or fields.get("refused") is True:
        return [*found, f"did_not_configure_{slug}"]
    if fields.get("send_enabled") is not False:
        found.append(f"export_not_disabled_{slug}")
    if not run.has_event("telemetry_export_disabled"):
        found.append(f"disabled_event_missing_{slug}")
    if _intf(fields, "connects") != 0 or _intf(fields, "public_connects_refused") != 0:
        found.append(f"export_attempted_{slug}")
    if str(fields.get("names_resolved", "")) or str(fields.get("http_requests", "")):
        found.append(f"export_lookup_or_request_{slug}")
    if _intf(fields, "sdk_dir_canary_bytes") != 0:
        found.append(f"canary_in_sdk_dir_{slug}")
    if case == "api_key" and fields.get("api_key_canary_present_after") is not False:
        found.append("api_key_not_cleared")
    if case == "credentials_file" and _intf(fields, "credentials_files_written") < 1:
        found.append("credentials_file_not_placed")
    return found


def _check_refused(case: str, run: RunSummary, fields: Mapping[str, Any]) -> list[str]:
    slug, found = _slug(case), _common(case, run, fields)
    if fields.get("configured") is True or fields.get("refused") is not True:
        found.append(f"started_with_refused_switch_{slug}")
    elif fields.get("error_type") != "TelemetryConfigError":
        found.append(f"refusal_not_a_config_error_{slug}")
    if _intf(fields, "connects") != 0:
        found.append(f"export_attempted_{slug}")
    return found


def _check_keyed(
    run: RunSummary,
    fields: Mapping[str, Any],
    receiver: Mapping[str, Any] | None,
    receiver_log_canary_hits: int | None,
) -> tuple[list[str], dict[str, Any]]:
    found = _common(KEYED_CASE, run, fields)
    measures: dict[str, Any] = {}
    if fields.get("configured") is not True or fields.get("send_enabled") is not True:
        found.append("keyed_run_did_not_configure_send")
    if _intf(fields, "public_connects_refused") != 0:
        found.append("keyed_run_reached_a_public_host")
    requests = [r for r in str(fields.get("http_requests", "")).split(" | ") if r]
    lookups = [r for r in requests if not r.endswith("/v1/traces")]
    measures.update(
        {
            "sdk_requests": len(requests),
            "sdk_lookup_requests": sorted(set(lookups)),
            "sdk_contacts_base_url_for_lookup": bool(lookups),
            "names_resolved_keyed": str(fields.get("names_resolved", "")),
        }
    )
    if receiver is None:
        return [*found, "receiver_report_missing"], measures
    spans = _intf(receiver, "span_count", 0)
    measures["receiver_spans"] = spans
    measures["receiver_events"] = _intf(receiver, "event_count", 0)
    measures["receiver_run_dir_present"] = receiver.get("receiver_run_dir_present") is True
    if spans < 1:
        found.append("receiver_accepted_no_span")
        if receiver.get("receiver_unassigned_dir_present") is True:
            # the receiver wrote to its sentinel directory: MARTES_RUN_ID was not this run's id
            found.append("receiver_run_id_unassigned")
    for field, label in (
        ("non_allowlisted_attribute_count", "non_allowlisted_attribute_exported"),
        ("body_attribute_count", "body_attribute_exported"),
        ("event_attribute_outside_pair_count", "exception_event_not_reduced"),
        ("resource_outside_allowlist_count", "resource_outside_allowlist"),
        ("canary_bytes_in_file", "canary_in_received_spans"),
        ("unparsed_lines", "receiver_file_unparsed"),
    ):
        if _intf(receiver, field, 1) != 0:
            found.append(label)
    if _intf(receiver, "event_count", 0) < 1 and spans >= 1:
        found.append("exception_event_missing")
    if receiver_log_canary_hits is None:
        found.append("receiver_log_unread")
    elif receiver_log_canary_hits:
        found.append("canary_in_receiver_log")
    measures["receiver_log_canary_bytes"] = receiver_log_canary_hits
    found += zero_log_records_limb(receiver, measures)
    return found, measures


LOG_RECORDS_LIMB: Final = "zero_log_records"
LOG_RECORDS_UNREAD: Final = "the receiver's log-records file was not read"


def zero_log_records_limb(
    receiver: Mapping[str, Any] | None, measures: dict[str, Any]
) -> list[str]:
    """The S28-04 limb over the receiver report's ``log_*`` fields; returns failure labels."""
    if receiver is None or receiver.get("log_file_read") is not True:
        if receiver is not None and "log_file_error" in receiver:
            measures["receiver_log_file_error"] = str(receiver["log_file_error"])
        record_limb(measures, LOG_RECORDS_LIMB, "not_run", reason=LOG_RECORDS_UNREAD)
        return []
    records = _intf(receiver, "log_record_count")
    measures["receiver_log_records"] = records
    measures["receiver_log_file_present"] = receiver.get("log_file_present") is True
    found: list[str] = []
    if records != 0:
        found.append("receiver_accepted_log_records" if records > 0 else "log_record_count_invalid")
    if _intf(receiver, "log_unparsed_lines", 1) != 0:
        found.append("receiver_log_file_unparsed")
    if _intf(receiver, "canary_bytes_in_log_file", 1) != 0:
        found.append("canary_in_received_logs")
    record_limb(measures, LOG_RECORDS_LIMB, "fails" if found else "holds")
    return found


def _grade(
    case_id: str,
    names: tuple[str, ...],
    runs: Mapping[str, RunSummary],
    *,
    receiver: Mapping[str, Any] | None = None,
    receiver_log_canary_hits: int | None = None,
) -> CaseOutcome:
    failures: list[str] = []
    calls: list[str] = []
    measures: dict[str, Any] = {"cases_required": len(names)}
    ran = 0
    public = 0
    for name in names:
        run = runs.get(name)
        line = None if run is None else run.result(_COMMAND)
        if run is None or line is None:
            failures.append(f"case_not_run_{_slug(name)}")
            continue
        fields = line.fields
        calls.append(f"engine:pt9_{_slug(name)}")
        ran += 1
        public += max(_intf(fields, "public_connects_refused", 0), 0)
        if name in OFF_CASES:
            failures += _check_off(name, run, fields)
            measures[f"sdk_file_count_{_slug(name)}"] = _intf(fields, "sdk_file_count", 0)
            if _intf(fields, "sdk_file_count", 0):
                measures[f"sdk_files_{_slug(name)}"] = str(fields.get("sdk_files", ""))
        elif name in REFUSED_CASES:
            failures += _check_refused(name, run, fields)
        elif name == KEYED_CASE:
            more, extra = _check_keyed(run, fields, receiver, receiver_log_canary_hits)
            failures += more
            measures.update(extra)
        elif name == DESTINATION_CASE:
            host = str(fields.get("default_destination_url", ""))
            measures["default_destination_url"] = host
            measures["default_target"] = str(fields.get("default_target", ""))
            measures["receiver_url"] = str(fields.get("receiver_url", ""))
            if DEFAULT_DESTINATION_HOST not in host:
                failures.append("default_destination_unrecorded_or_changed")
    measures["cases_run"] = ran
    measures["public_host_connect_attempts"] = public
    if public:
        failures.append("connection_to_public_host")
    return CaseOutcome.judged(case_id, calls=calls, failures=failures, measures=measures)


def judge_f44(runs: Mapping[str, RunSummary]) -> CaseOutcome:
    """F-44: any export, any start with a refused switch, or the canary on stdout falsifies."""
    return _grade("F-44", F44_CASES, runs)


def judge_pt9(
    runs: Mapping[str, RunSummary],
    receiver: Mapping[str, Any] | None,
    receiver_log_canary_hits: int | None,
) -> CaseOutcome:
    """PT-9: the design's list plus the PO-R4-02 additions; see the module docstring."""
    outcome = _grade(
        "PT-9",
        PT9_CASES,
        runs,
        receiver=receiver,
        receiver_log_canary_hits=receiver_log_canary_hits,
    )
    measures = dict(outcome.measures)
    measures["readiness_line"] = READINESS_LINE
    measures["real_key_supplied"] = False
    return CaseOutcome.judged(
        "PT-9", calls=outcome.calls, failures=outcome.failures, measures=measures
    )
