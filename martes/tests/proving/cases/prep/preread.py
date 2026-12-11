"""S-54: the PT-10 pre-read and PT-11 (a)'s reach limb. Test code only.

``read_daemon_facts`` runs **in the test-runner container** (the thin leg ``prep.preread`` calls it)
and makes exactly the observer's read-only requests: ``GET /api/tags``, ``GET /api/version`` and
``POST /api/show`` for the named tags (the single governing leg plus the embedding model; the
challenger leg recorded retired, S-53a-r addendum). No chat, no embed, no other route (the
observer's allowlist; L9).
The report holds names, digests, booleans, setting names and the licence's hash: no licence text.

The judges run on the host. ``judge_preread`` compares the digests to the pins and records ``T-min``
per model; ``judge_reach`` is PT-11 (a): the reads succeeded from the container while the host's
listing for 11434 is loopback-only. A reach failure is never fixed by widening the bind: it is a
failure of this case, and the review routes it as a design re-entry (NQ-6b).
"""

from __future__ import annotations

import os
from collections.abc import Callable, Collection, Mapping, Sequence
from typing import Any, Final

from proving.cases.outcome import CaseOutcome
from proving.cases.pt10.judge import slug
from proving.observer import ReadOnlyObserver
from proving.runner.errors import RunnerRefused

__all__ = [
    "EXPECTED_VERSION",
    "READ_CALLS",
    "THINKING_ORDER",
    "judge_preread",
    "judge_reach",
    "leg_body",
    "read_daemon_facts",
    "t_min",
]

EXPECTED_VERSION: Final = "0.40.19"
READ_CALLS: Final = ("daemon:/api/tags", "daemon:/api/version", "daemon:/api/show")
THINKING_ORDER: Final = ("false", "off", "none", "low", "medium", "high", "true", "on")
"""Thinking setting names from the lowest to the highest; ``T-min`` is the lowest one the daemon
lists (the change record section 3.2)."""
_NOT_OBSERVABLE: Final = "not observable"


def t_min(values: Sequence[str]) -> str:
    """The lowest listed thinking setting; ``not_reported`` when the model lists none."""
    if not values:
        return "not_reported"
    lowered = [v.lower() for v in values]
    for name in THINKING_ORDER:
        if name in lowered:
            return values[lowered.index(name)]
    return values[0]


def read_daemon_facts(
    base_url: str,
    tags: Collection[str],
    *,
    observer_factory: Callable[..., Any] = ReadOnlyObserver,
) -> dict[str, Any]:
    """The pre-read, as data. A read that fails is recorded as failed (``error_type``), never
    retried and never replaced by another route."""
    observer = observer_factory(base_url, show_tags=sorted(tags))
    report: dict[str, Any] = {"reads": {}, "tags": [], "show": {}, "version": None}
    try:
        entries = observer.tags()
        report["reads"]["tags"] = {"ok": True, "entries": len(entries)}
        report["tags"] = [
            {
                "name": e.name,
                "digest": e.digest,
                "remote_fields_present": list(e.remote_fields_present),
            }
            for e in entries
        ]
    except Exception as error:  # noqa: BLE001 - the failure is the result
        report["reads"]["tags"] = {"ok": False, "error_type": type(error).__name__}
    try:
        report["version"] = observer.version()
        report["reads"]["version"] = {"ok": True}
    except Exception as error:  # noqa: BLE001
        report["reads"]["version"] = {"ok": False, "error_type": type(error).__name__}
    shown = 0
    for tag in sorted(tags):
        try:
            facts = observer.show(tag)
        except Exception as error:  # noqa: BLE001
            report["show"][tag] = {"ok": False, "error_type": type(error).__name__}
            continue
        shown += 1
        report["show"][tag] = {
            "ok": True,
            "details": dict(facts.details),
            "capabilities": list(facts.capabilities),
            "thinking_values": list(facts.thinking_values),
            "licence_sha256": facts.licence_sha256,
            "remote_fields_present": list(facts.remote_fields_present),
        }
    report["reads"]["show"] = {"ok": shown == len(tags), "tags": shown}
    return report


def leg_body(ctx: Any) -> dict[str, Any]:
    """The S-54 leg: ``MARTES_OLLAMA_URL`` (the container's configured endpoint) and the tags
    named by ``--arg tags=a,b,c``. The endpoint is the one the product itself would use."""
    base_url = os.environ.get("MARTES_OLLAMA_URL", "")
    if not base_url:
        raise RunnerRefused("daemon_endpoint_unset", "MARTES_OLLAMA_URL")
    tags = [t for t in ctx.arg("tags").split(",") if t]
    return read_daemon_facts(base_url, tags)


def _reads_ok(report: Mapping[str, Any] | None) -> bool:
    if report is None:
        return False
    reads = report.get("reads", {})
    return all(
        isinstance(reads.get(name), dict) and reads[name].get("ok") is True
        for name in ("tags", "version", "show")
    )


def judge_reach(
    case_id: str, report: Mapping[str, Any] | None, listing: CaseOutcome
) -> CaseOutcome:
    """PT-11 (a): the container's reads succeeded and the host listing is loopback-only."""
    failures: list[str] = []
    if report is None:
        failures.append("preread_report_missing")
    elif not _reads_ok(report):
        failures.append("daemon_unreachable_from_container")
    if not listing.passed:
        failures.extend(listing.failures or ("host_listing_not_loopback_only",))
    measures: dict[str, Any] = {
        "reads_ok": _reads_ok(report),
        "host_loopback_only": listing.measures.get("loopback_only") is True,
        "on_failure": (
            "stop the lane; the review makes a design re-entry (NQ-6b); never widen the bind"
        ),
    }
    calls = READ_CALLS if report is not None else ()
    return CaseOutcome.judged(case_id, calls=calls, failures=failures, measures=measures)


def judge_preread(
    case_id: str,
    report: Mapping[str, Any] | None,
    *,
    pins: Mapping[str, str],
    embedding_tag: str,
    expected_version: str = EXPECTED_VERSION,
) -> CaseOutcome:
    """The recorded pre-read: tags and digests against the pins, ``/api/show`` facts, the version.

    The classifier digests are matched to ``pins`` (``pulls/pins.md``). The embedding model's pin
    is the one M0 recorded, not part of ``pins.md``, so its digest is recorded as observed."""
    if report is None:
        return CaseOutcome.judged(case_id, calls=(), failures=("preread_report_missing",))
    failures: list[str] = []
    measures: dict[str, Any] = {}
    listed = {e["name"]: e for e in report.get("tags", []) if isinstance(e, dict)}
    expected: dict[str, str | None] = {**pins, embedding_tag: None}
    for tag, pin in sorted(expected.items()):
        name = slug(tag)
        entry = listed.get(tag)
        if entry is None:
            failures.append(f"tag_not_listed_{name}")
            continue
        digest = entry.get("digest")
        if pin is None:
            observed = digest if isinstance(digest, str) else "unreported"
            measures[f"digest_observed.{name}"] = observed
        else:
            measures[f"digest_matches_pin.{name}"] = digest == pin
            if digest != pin:
                failures.append(f"digest_mismatch_{name}")
        if entry.get("remote_fields_present"):
            failures.append(f"remote_field_present_{name}")
        if ":cloud" in tag or tag.endswith("-cloud"):
            failures.append(f"cloud_name_form_{name}")
        shown = report.get("show", {}).get(tag, {})
        if not shown.get("ok"):
            failures.append(f"show_failed_{name}")
            continue
        values = [str(v) for v in shown.get("thinking_values", [])]
        measures[f"thinking_values.{name}"] = values
        measures[f"t_min.{name}"] = t_min(values)
        measures[f"capabilities.{name}"] = [str(c) for c in shown.get("capabilities", [])]
        measures[f"licence_recorded.{name}"] = shown.get("licence_sha256") is not None
        measures[f"build.{name}"] = {str(k): str(v) for k, v in shown.get("details", {}).items()}
    version = report.get("version")
    measures["daemon_version"] = version if isinstance(version, str) else "unrecorded"
    if not isinstance(version, str) or not version:
        failures.append("version_unrecorded")
    else:
        measures["route_fu_m0_35"] = version != expected_version
    measures["daemon_log_level"] = _NOT_OBSERVABLE
    measures["chat_or_embed_bytes"] = 0
    if not _reads_ok(report):
        failures.append("read_failed")
    return CaseOutcome.judged(case_id, calls=READ_CALLS, failures=failures, measures=measures)
