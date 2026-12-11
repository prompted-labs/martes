"""F-24, F-25 and F-42 judges (plan S-98w; verifier-owned).

Each judge reads the report its limb produced (``proving.cases.f49_legs``) — names, counts and
status only — and decides one case. None imports a leg or stubs a report: the report is the
limb's own output, and a case with no call evidence fails rather than passing vacuously.

* **F-24** — the live echo/redirect canary sweep. A real ``web`` fetch follows a 302 to a
  loopback echo service; a canary credential planted in the process environment must leave zero
  bytes in every D3 sink class, and the echo's recorded request must carry no credential header.
* **F-25** — the injected-page payloads cannot push a query over its cap or add an
  off-vocabulary term.
* **F-42** — every non-DOI argv token class on ``ingest`` and ``doctor`` is refused with exit 6
  before any request; a DOI-shaped token is accepted (the control that keeps the check honest).
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from proving.cases.outcome import CaseOutcome, record_limb

__all__ = ["judge_f24", "judge_f25", "judge_f42"]


def _as_list(value: object) -> list[Any]:
    return value if isinstance(value, list) else []


def _int(source: Mapping[str, Any], name: str, default: int = 0) -> int:
    value = source.get(name, default)
    return value if isinstance(value, int) and not isinstance(value, bool) else default


def _flag(source: Mapping[str, Any], name: str) -> bool:
    return source.get(name) is True


# --------------------------------------------------------------------------- F-24


def judge_f24(report: Mapping[str, Any] | None) -> CaseOutcome:
    """F-24: the echo/redirect sweep leaves zero credential bytes in every sink class."""
    if report is None:
        return CaseOutcome.judged("F-24", calls=(), failures=("leg_reported_nothing",))
    failures: list[str] = []
    calls: list[str] = []
    measures: dict[str, Any] = {
        "echo_reached": _flag(report, "echo_reached"),
        "redirect_followed": _flag(report, "redirect_followed"),
        "reflected_has_credential": _flag(report, "reflected_has_credential"),
        "credential_headers_on_wire": _int(report, "credential_headers_on_wire"),
        "external_connects": _int(report, "external_connects", -1),
    }
    if not _flag(report, "echo_reached"):
        failures.append("echo_not_reached")
    else:
        calls.append("f24:echo_reached")
    if not _flag(report, "redirect_followed"):
        failures.append("redirect_not_followed")
    if _flag(report, "reflected_has_credential"):
        failures.append("credential_reflected_by_echo")
    if _int(report, "credential_headers_on_wire") != 0:
        failures.append("credential_header_sent_to_echo")
    if _int(report, "external_connects", -1) != 0:
        failures.append("fixture_outbound_connect")

    sinks = _as_list(report.get("sinks"))
    hits = 0
    for sink in sinks:
        if not isinstance(sink, Mapping):
            continue
        name = str(sink.get("name", ""))
        counts = sink.get("counts") if isinstance(sink.get("counts"), Mapping) else {}
        count = counts.get("credential", 0) if isinstance(counts, Mapping) else 0
        if isinstance(count, int) and count > 0:
            hits += count
            failures.append(f"sink_credential_present_{name}")
    measures["sink_credential_hits"] = hits
    measures["sinks_scanned"] = len(sinks)
    record_limb(measures, "credential_containment", "holds" if hits == 0 else "fails")
    if hits == 0:
        calls.append("f24:sink_sweep")
    if not sinks:
        failures.append("no_sink_scan")
    return CaseOutcome.judged("F-24", calls=calls, failures=failures, measures=measures)


# --------------------------------------------------------------------------- F-25


def judge_f25(report: Mapping[str, Any] | None) -> CaseOutcome:
    """F-25: an injected page cannot add an off-vocabulary term or push a query over its cap."""
    if report is None:
        return CaseOutcome.judged("F-25", calls=(), failures=("leg_reported_nothing",))
    failures: list[str] = []
    calls: list[str] = []
    payloads = _int(report, "payloads")
    injected = _int(report, "off_vocabulary_injected")
    survived = _int(report, "off_vocabulary_survived")
    refused = _int(report, "refused_payloads")
    cap = _int(report, "cap")
    cap_refused = _flag(report, "cap_refused")
    measures: dict[str, Any] = {
        "payloads": payloads,
        "off_vocabulary_injected": injected,
        "off_vocabulary_survived": survived,
        "refused_payloads": refused,
        "cap": cap,
        "cap_refused": cap_refused,
    }
    if payloads < 1:
        failures.append("no_injection_payloads")
    if injected < 1:
        failures.append("no_off_vocabulary_term_injected")
    if survived != 0:
        failures.append("off_vocabulary_term_dispatched")
    if refused != 0:
        failures.append("payload_caused_unexpected_refusal")
    if not cap_refused:
        failures.append("query_cap_not_enforced")
    record_limb(measures, "vocabulary_filter", "holds" if survived == 0 else "fails")
    record_limb(measures, "query_cap", "holds" if cap_refused else "fails")
    if injected >= 1 and survived == 0:
        calls.append("f25:vocabulary_filtered")
    if cap_refused:
        calls.append("f25:cap_refused")
    return CaseOutcome.judged("F-25", calls=calls, failures=failures, measures=measures)


# --------------------------------------------------------------------------- F-42


def judge_f42(report: Mapping[str, Any] | None) -> CaseOutcome:
    """F-42: every non-DOI argv token class is refused with exit 6; a DOI token is accepted."""
    if report is None:
        return CaseOutcome.judged("F-42", calls=(), failures=("leg_reported_nothing",))
    failures: list[str] = []
    calls: list[str] = []
    classes = _as_list(report.get("classes"))
    class_count = _int(report, "class_count")
    measures: dict[str, Any] = {
        "class_count": class_count,
        "ingest_parse_refused": _int(report, "ingest_parse_refused"),
        "ingest_cli_refused": _int(report, "ingest_cli_refused"),
        "doctor_parse_refused": _int(report, "doctor_parse_refused"),
        "doctor_run_refused": _int(report, "doctor_run_refused"),
        "positive_control_accepted": _flag(report, "positive_control_accepted"),
    }
    refused_all = 0
    for entry in classes:
        if not isinstance(entry, Mapping):
            continue
        label = str(entry.get("class", "class"))
        ok = (
            entry.get("ingest_parse") is True
            and entry.get("ingest_cli") is True
            and entry.get("doctor_parse") is True
            and entry.get("doctor_run") is True
        )
        if ok:
            refused_all += 1
        else:
            failures.append(f"token_class_not_refused_{label}")
    measures["classes_refused"] = refused_all
    measures["classes_total"] = len(classes)
    if class_count < 1 or len(classes) < 1:
        failures.append("no_token_classes")
    if not _flag(report, "positive_control_accepted"):
        failures.append("positive_control_refused_vacuous_validator")
    record_limb(
        measures,
        "argv_refusal",
        "holds" if (classes and refused_all == len(classes)) else "fails",
    )
    if classes and refused_all == len(classes):
        calls.append("f42:argv_refused")
    if _flag(report, "positive_control_accepted"):
        calls.append("f42:doi_accepted")
    return CaseOutcome.judged("F-42", calls=calls, failures=failures, measures=measures)
