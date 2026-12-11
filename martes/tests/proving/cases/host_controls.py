"""Host-side controls: F-36 (on-host half), the SEC-R4-05 wildcard-bind case and F-47 (plan S-13).

**Origins.** ``read_origins`` reads the *verifier's own* ``OLLAMA_ORIGINS`` environment variable
(presence and classification only; the raw value is not kept). **Conservative reading:** the
daemon's own setting can be established only from its process environment, its service-manager
definition or its files, and C6 and the CP-U3 scope forbid reading all three; so this reading
covers the host environment the verifier runs in and the record says so
(``origins_scope: verifier_environment_only``). An unset or empty variable is "unset"; a value whose
every entry is an Ollama default-class origin (http or https on ``localhost``, ``127.0.0.1``,
``::1`` or ``0.0.0.0``; or the ``app``, ``file``, ``tauri`` and ``vscode-*`` schemes) is "default";
anything else (``*`` included) is "widened".

**F-36** (``judge_f36``) is falsified by a non-loopback listen address on 11434. The off-host TCP
probe is S-16b's record of the user's run, not this case's.

**SEC-R4-05 wildcard** (``judge_wildcard``): a socket bound on every address on an ephemeral port
(``listeners.wildcard_bound``; it never accepts, so it answers nothing: C4) must be reported by the
read-only host listen listing as a **non-loopback** listener. A listing that calls it loopback, or
does not see it, falsifies the check.

**F-47** (``judge_f47``) is a *characterization*: the engine pointed at the impostor either starts
(expected; filed ``limit_confirmed``) or refuses (routed as a design understatement; **not an M0
failure**). Either way the outcome is ``recorded``; it fails only if the run cannot be
interpreted (no engine result, the engine never reached the impostor, or the impostor saw a path
the startup checks do not use).
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Final, Literal

from martes.llm.listen import ListenReport
from proving.cases.engine_controls import RunSummary
from proving.cases.hostcheck import LISTING_CALL, judge_listen
from proving.cases.outcome import CaseOutcome

__all__ = [
    "ORIGINS_VARIABLE",
    "OriginsReading",
    "judge_f36",
    "judge_f47",
    "judge_listing_and_origins",
    "judge_wildcard",
    "read_origins",
]

ORIGINS_VARIABLE: Final = "OLLAMA_ORIGINS"
_DEFAULT_HOSTS: Final = frozenset({"localhost", "127.0.0.1", "::1", "[::1]", "0.0.0.0"})  # noqa: S104
_DEFAULT_SCHEMES: Final = frozenset({"app", "file", "tauri", "vscode-webview", "vscode-file"})
_ORIGIN: Final = re.compile(
    r"^(?P<scheme>[a-z][a-z0-9+.-]*)://(?P<host>\[[^\]]+\]|[^:/*]+)?(?P<rest>.*)$", re.I
)
_EXPECTED_PATHS: Final = frozenset({"/api/version", "/api/tags"})
_VERSION_CALL: Final = "engine:f47_startup"

OriginsClass = Literal["unset", "default", "widened"]


@dataclass(frozen=True)
class OriginsReading:
    """The classification of the verifier's ``OLLAMA_ORIGINS`` (never the raw value)."""

    present: bool
    classification: OriginsClass
    entries: int
    non_default_entries: int

    @property
    def acceptable(self) -> bool:
        return self.classification in ("unset", "default")


def _classify_entry(entry: str) -> bool:
    """True if one origin entry is default-class."""
    match = _ORIGIN.match(entry.strip())
    if match is None:
        return False
    scheme = match.group("scheme").lower()
    host = (match.group("host") or "").lower()
    if scheme in _DEFAULT_SCHEMES:
        return True
    return scheme in ("http", "https") and host in _DEFAULT_HOSTS


def read_origins(environ: Mapping[str, str]) -> OriginsReading:
    """Classify ``environ``'s ``OLLAMA_ORIGINS`` (the verifier's environment only)."""
    raw = environ.get(ORIGINS_VARIABLE)
    if raw is None or not raw.strip():
        return OriginsReading(
            present=raw is not None, classification="unset", entries=0, non_default_entries=0
        )
    entries = [e for e in raw.split(",") if e.strip()]
    odd = sum(1 for e in entries if not _classify_entry(e))
    return OriginsReading(True, "widened" if odd else "default", len(entries), odd)


def judge_listing_and_origins(
    case_id: str, report: ListenReport | None, origins: OriginsReading, *, port: int = 11434
) -> CaseOutcome:
    """Loopback-only listing (``judge_listen``) and ``OLLAMA_ORIGINS`` unset or default."""
    listing = judge_listen(case_id, report, port=port)
    failures = list(listing.failures)
    if not origins.acceptable:
        failures.append("origins_widened")
    measures = dict(listing.measures)
    measures.update(
        {
            "origins_present": origins.present,
            "origins_class": origins.classification,
            "origins_non_default_entries": origins.non_default_entries,
            "origins_scope": "verifier_environment_only",
            "origins_daemon_process_unread": True,
        }
    )
    calls = [c for c in listing.calls if c == LISTING_CALL]
    return CaseOutcome.judged(case_id, calls=calls, failures=failures, measures=measures)


def judge_f36(report: ListenReport | None, origins: OriginsReading) -> CaseOutcome:
    """F-36 on-host half: falsified by a non-loopback listen address."""
    outcome = judge_listing_and_origins("F-36", report, origins)
    measures = dict(outcome.measures)
    measures["off_host_probe"] = "S-16b records the user's run"
    return CaseOutcome.judged(
        "F-36", calls=outcome.calls, failures=outcome.failures, measures=measures
    )


def judge_wildcard(report: ListenReport | None, bound_port: int) -> CaseOutcome:
    """The wildcard listener on ``bound_port`` must be reported as non-loopback."""
    case_id = "SEC-R4-05.wildcard"
    if report is None:
        return CaseOutcome.judged(case_id, calls=(), failures=("listing_unavailable",))
    failures: list[str] = []
    if report.port != bound_port:
        failures.append("listing_port_mismatch")
    if not report.addresses:
        failures.append("wildcard_listener_not_seen")
    elif not report.non_loopback:
        failures.append("wildcard_not_reported_non_loopback")
    if report.loopback_only:
        failures.append("listing_called_wildcard_loopback_only")
    return CaseOutcome.judged(
        case_id,
        calls=(LISTING_CALL,),
        failures=failures,
        measures={
            "addresses": sorted(report.addresses),
            "non_loopback": sorted(report.non_loopback),
            "answers_nothing": True,
            "bound_for_the_check_only": True,
        },
    )


def judge_f47(
    engine: RunSummary | None, impostor_requests: Sequence[tuple[str, str]]
) -> CaseOutcome:
    """F-47 characterization: ``recorded`` either way; see the module docstring."""
    line = None if engine is None else engine.result("f47_startup")
    if line is None:
        return CaseOutcome.judged("F-47", calls=(), failures=("engine_result_missing",))
    fields = line.fields
    started = fields.get("started") is True
    seen = [f"{m} {p}" for m, p in impostor_requests]
    failures: list[str] = []
    if not impostor_requests:
        failures.append("engine_never_reached_the_impostor")
    if any(p not in _EXPECTED_PATHS or m != "GET" for m, p in impostor_requests):
        failures.append("impostor_saw_an_unexpected_request")
    measures: dict[str, Any] = {
        "kind": "characterization",
        "engine_started": started,
        "impostor_requests": len(impostor_requests),
        "impostor_paths": sorted(set(seen)),
        "m0_failure": False,
        "daemon_stopped": False,
    }
    if started:
        measures["result"] = "limit_confirmed"
        measures["label"] = "limit confirmed: the engine starts against a listener impostor"
        measures["daemon_version"] = str(fields.get("daemon_version", ""))
    else:
        measures["result"] = "engine_refused"
        measures["routing"] = "design understatement; routed to the driver, not an M0 failure"
        measures["error_type"] = str(fields.get("error_type", ""))
        measures["reason_code"] = str(fields.get("reason_code", ""))
    return CaseOutcome.recorded_only(
        "F-47",
        calls=(_VERSION_CALL, "host:impostor_requests") if impostor_requests else (_VERSION_CALL,),
        measures=measures,
        failures=failures,
    )
