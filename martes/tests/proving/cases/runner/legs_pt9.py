"""PT-9 receiver leg (S-24): what the ``otlp-receiver`` accepted (plan S-13; consult C7).

Runs in the test-runner container, which mounts the receiver's ``otlp-received`` volume read-only
at ``/received``. The receiver writes **one directory per run**, ``/data/<MARTES_RUN_ID>/`` (deploy
S-10 fixL2), so this leg reads **only** ``/received/<run id>/`` for the leg's own run id: a missing
directory or file is zero records, another run's directory and any old top-level file are never
opened (``run_files``). ``receiver_report`` reads ``spans.jsonl`` (the collector's file exporter,
OTLP JSON lines) and reports **names and counts only**: how many spans, which attribute **names**
fall outside the C-23 export allowlist (``martes.obs.schema.export_attribute_allowed``, judged with
the exported value), which span-event attribute names are not ``error_type`` or ``reason_code``,
which names look like body attributes, the resource attribute names outside the allowlist's
``resource`` rule, and the canary bytes found anywhere in the file. No value is reported.

It also reads the receiver's **separate log-records file**, ``logs.jsonl`` (the collector's
``file/logs`` exporter, ``/data/<run id>/logs.jsonl`` in the receiver, so
``/received/<run id>/logs.jsonl`` here;
S28-04), and reports how many OTLP log records it holds, its unparsed lines and its canary bytes
(``summarise_logs``). No product code emits log records, so PT-9 requires zero. An absent file is
zero records (the file exporter creates it on its first write) and is recorded as absent; a file
that exists but cannot be read is reported unread, never as zero.
"""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any, Final

from martes.obs.schema import export_attribute_allowed, export_resource_attributes
from proving.cases.legs import LegContext, leg
from proving.runner.ids import check_run_id
from proving.sinks.canary import CanarySet

RECEIVED_ROOT: Final = Path("/received")
SPANS_FILE: Final = "spans.jsonl"
LOGS_FILE: Final = "logs.jsonl"
UNASSIGNED_RUN: Final = "unassigned"
"""The receiver's sentinel directory when ``MARTES_RUN_ID`` was not set (compose default)."""
WAIT_SECONDS: Final = 15.0
LOGS_SETTLE_SECONDS: Final = 2.0
"""After spans arrive, how long to let a log export of the same shutdown flush land."""
_EVENT_ALLOWED: Final = frozenset({"error_type", "reason_code"})


def _scalar(value: dict[str, Any]) -> Any:
    for kind in ("stringValue", "intValue", "doubleValue", "boolValue"):
        if kind in value:
            raw = value[kind]
            return int(raw) if kind == "intValue" else raw
    return None


def _attributes(items: list[dict[str, Any]] | None) -> dict[str, Any]:
    return {str(i.get("key")): _scalar(i.get("value", {})) for i in items or []}


def _wait(path: Path, seconds: float) -> bytes:
    """``path``'s bytes once they are non-empty, reading at least once; ``b""`` if absent."""
    deadline = time.monotonic() + seconds
    while True:
        try:
            data = path.read_bytes()
        except OSError:
            data = b""
        if data.strip() or time.monotonic() >= deadline:
            return data
        time.sleep(0.5)


def summarise_received(data: bytes) -> dict[str, Any]:
    """The report for ``spans.jsonl`` bytes (pure; unit-tested offline)."""
    spans = 0
    bad_attrs: set[str] = set()
    bad_event_attrs: set[str] = set()
    body_like: set[str] = set()
    bad_resource: set[str] = set()
    event_count = 0
    unparsed = 0
    allowed_resource = set(export_resource_attributes())
    for line in data.splitlines():
        if not line.strip():
            continue
        try:
            document = json.loads(line)
        except ValueError:
            unparsed += 1
            continue
        for resource_spans in document.get("resourceSpans", []):
            names = _attributes(resource_spans.get("resource", {}).get("attributes"))
            bad_resource |= {n for n in names if n not in allowed_resource}
            for scope in resource_spans.get("scopeSpans", []):
                for span in scope.get("spans", []):
                    spans += 1
                    for key, value in _attributes(span.get("attributes")).items():
                        if not export_attribute_allowed(key, value):
                            bad_attrs.add(key)
                        if "body" in key.lower():
                            body_like.add(key)
                    for event in span.get("events", []):
                        event_count += 1
                        for key in _attributes(event.get("attributes")):
                            if key not in _EVENT_ALLOWED:
                                bad_event_attrs.add(key)
    return {
        "span_count": spans,
        "event_count": event_count,
        "unparsed_lines": unparsed,
        "non_allowlisted_attribute_names": ",".join(sorted(bad_attrs))[:400],
        "non_allowlisted_attribute_count": len(bad_attrs),
        "event_attribute_names_outside_pair": ",".join(sorted(bad_event_attrs))[:400],
        "event_attribute_outside_pair_count": len(bad_event_attrs),
        "body_attribute_names": ",".join(sorted(body_like))[:400],
        "body_attribute_count": len(body_like),
        "resource_names_outside_allowlist": ",".join(sorted(bad_resource))[:400],
        "resource_outside_allowlist_count": len(bad_resource),
    }


def summarise_logs(data: bytes | None) -> dict[str, Any]:
    """The log-records report for ``logs.jsonl`` bytes (pure; unit-tested offline). ``None``
    means the file is absent. Counts only: no record body or attribute is reported."""
    records = 0
    unparsed = 0
    for line in (data or b"").splitlines():
        if not line.strip():
            continue
        try:
            document = json.loads(line)
        except ValueError:
            unparsed += 1
            continue
        if not isinstance(document, dict):
            unparsed += 1
            continue
        for resource_logs in document.get("resourceLogs", []):
            for scope in resource_logs.get("scopeLogs", []):
                records += len(scope.get("logRecords", []))
    return {
        "log_file_read": True,
        "log_file_present": data is not None,
        "log_file_bytes": len(data or b""),
        "log_record_count": records,
        "log_unparsed_lines": unparsed,
    }


def run_files(root: Path, run_id: str) -> tuple[Path, Path]:
    """This run's ``spans.jsonl`` and ``logs.jsonl`` under the receiver mount: the only two files
    PT-9 reads. ``run_id`` is a checked run id (no separator): the paths stay in its directory."""
    run_dir = root / check_run_id(run_id)
    return run_dir / SPANS_FILE, run_dir / LOGS_FILE


def received_report(
    root: Path,
    run_id: str,
    canaries: CanarySet,
    *,
    wait_seconds: float = WAIT_SECONDS,
    settle_seconds: float = LOGS_SETTLE_SECONDS,
) -> dict[str, Any]:
    """The receiver report for run ``run_id`` under ``root`` (the leg's body; offline-testable).

    Counts and names only. ``receiver_run_dir_present`` says whether this run's directory exists
    and ``receiver_unassigned_dir_present`` whether the sentinel directory does (the receiver ran
    without the run id): neither is read beyond its existence."""
    spans_path, logs_path = run_files(root, run_id)
    data = _wait(spans_path, wait_seconds)
    report = summarise_received(data)
    report["file_bytes"] = len(data)
    report["canary_bytes_in_file"] = canaries.count_bytes(data)
    report["receiver_run_dir_present"] = spans_path.parent.is_dir()
    report["receiver_unassigned_dir_present"] = (root / UNASSIGNED_RUN).is_dir()
    if data.strip():
        time.sleep(settle_seconds)
    try:
        logs = _read_logs(logs_path)
    except OSError as error:
        report.update({"log_file_read": False, "log_file_error": type(error).__name__})
        return report
    report.update(summarise_logs(logs))
    report["canary_bytes_in_log_file"] = canaries.count_bytes(logs or b"")
    return report


def _read_logs(path: Path) -> bytes | None:
    try:
        return path.read_bytes()
    except FileNotFoundError:
        return None


@leg
def receiver_report(ctx: LegContext) -> dict[str, Any]:
    """This run's received telemetry only (``/received/<run id>/``)."""
    return received_report(RECEIVED_ROOT, ctx.run_id, ctx.session.canaries())
