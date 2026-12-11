"""DOCTOR (S-26): ``martes doctor`` in the container profile, live, and its three negative cases.

``judge_doctor`` reads, as ``RunSummary`` values, the positive run (every ``martes.result/1`` line
of ``command=doctor``) and three or four negative runs, plus the host listen listings taken
immediately before and after (C4; ``hostcheck.judge_listen``). Nothing here prints or keeps a
model's text; the doctor lines carry names, versions, counts and codes only.

**Positive run** (the real Materials Project key reaches the engine only through the secrets file,
never through a test): every dependency-set member has a check line that is ``ok`` *and carries its
call evidence*: the daemon (``daemon_version``), each ``role`` (tag present; the local embedding
role's digest equal to its pin), a ``role_call`` for each cloud model that has a probe (one request
over a shipped fixture), Materials Project (``database_version``), and every OPTIMADE provider
(``optimade_api_version``; or a fenced ``degraded`` line, below, which is a real check performed).
``not_run`` is admitted only for ``daemon_listen`` (the host-side check in the container profile)
and for a ``role_call`` with no probe for its role; any other ``not_run`` fails. Exit 0. The
classifier line is the pinned text (``CLASSIFIER_PENDING``, no tag) and nothing describes
classifier layer 2 as active (SEC-R4-11).

**Nothing else fails; a ``degraded`` OPTIMADE line is not a failure** (G2 plan amendment 4 item 6;
``S-18_S-26_ruling.md`` sections 2.1 to 2.3). The judge keys on ``checks_failed`` (zero) and exit
0, never on ``outcome == "ok"``: the summary's ``outcome`` must be ``degraded`` when it counts
degraded lines and ``ok`` when it counts none, its ``checks_degraded`` must equal the degraded
lines printed, and ``strict`` must be false (the run gives no option). A ``degraded`` line is
admitted only for an ``optimade`` check of a listed provider, with reason ``egress_timeout`` in
phase ``awaiting_response`` or ``reading_body`` (``DEGRADED_PHASES``, pinned here from the ruling,
not read from the product) or ``dependency_server_error``; any other degraded line fails. Each
provider's line is recorded as a code (``optimade_<provider>_status``: ``ok``, ``degraded``,
``failed``, ``ok_without_version`` or ``missing``), with its degraded reason.

**Timeout phases, every run.** In the positive run and in every negative run, every OPTIMADE
``egress_timeout`` line must carry a ``timeout_phase`` from the egress layer's closed set
(``TIMEOUT_PHASES``); it is recorded as a code (``optimade_<provider>_timeout_phase``, prefixed
``negative_<name>_`` in a negative run). A phase not recorded fails. A ``connect``-phase timeout
is a hard failure routed to the driver (``optimade_<provider>_routed_to_driver``), whatever line
status the product gave it.

**``policy_hash``.** Its ``ok`` line must show the effective hash equal to the package-only hash
(``policy_hash_matches_package`` true, both hashes present and equal); a site addition that makes
them differ fails S-26 even though doctor itself reports ``ok`` for it.

**Limb ``optimade_ok_floor_<provider>`` (required; ruling section 2.1 credit floor).** Across the
S-26 runs, each listed OPTIMADE provider must return ``ok`` at least once. The floor holds on this
run's ``ok`` line, or on a credited earlier S-26 ``DOCTOR`` result on the session's pins whose
recorded ``optimade_<provider>_status`` is ``ok`` (``read_prior_runs``; a record on other images,
an uncredited result or an unusable one is skipped and counted). Otherwise the limb is ``not_run``
with ``FLOOR_UNMET`` (unmet for provider reasons, routed to the driver), which leaves DOCTOR
``incomplete``; it is never credited silently.

**Negative runs**, each giving its named error and exit 3 (process exit and the summary's exit):
a wrong key (the run's canary, wrong by construction) and a removed key
(``DependencyAuthFailed`` on ``materials_project``; the removed key's reason is
``credential_absent``); an unreachable daemon, simulated with an alternate unused port
(``DependencyUnavailable`` on ``daemon``; the later checks ``not_run``); an absent tag, the
embedding role pointed at a nonexistent ``martes-test-`` name (``ModelUnavailable``, ``tag_absent``,
on ``daemon`` or ``role``). The failed checks must be only the expected one(s): a run that fails
for another reason does not show the named error.

**Conservative reading.** The host listen checks must each be a loopback-only listing with at least
one listener, as for every daemon-lane step; a missing listing fails.

**Limb ``real_key_byte_count`` (required; S28-02)** (S-26: the secrets-file value is never
printed or captured, C5). The real-key legs (positive, unreachable daemon, absent tag) run with
the secrets file; after them the live test calls ``LiveHarness.count_real_key`` on a secrets-file
launcher, and ``pt3.real_key_limb`` judges the result exactly as for PT-3: it holds only on
``RealKeyCount.clean``, with ``receiver_ran`` from the receiver looks the live test makes before
the first and after the last real-key run (a receiver seen running, or a look not made, leaves
DOCTOR ``incomplete``); any other unclean count or a refused count fails, and no count leaves
DOCTOR ``incomplete``.

**Limb ``role_call_<role>`` (required).** The pin asks for "each cloud model (tag present, plus a
minimal call)". A ``role_call`` reported ``not_run`` with ``no_probe_for_role`` is admitted only
when the role shares its tag with a probed role (``shares_tag_with``), so that model still got its
minimal call; otherwise the model had no minimal call and that limb is ``not_run``, which makes
DOCTOR ``incomplete``.
"""

from __future__ import annotations

import os
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from martes.egress import TIMEOUT_PHASES
from martes.llm.listen import ListenReport
from martes.llm.roles import CLASSIFIER_PENDING
from proving.cases.catalog import case as catalog_case
from proving.cases.engine_controls import RunSummary
from proving.cases.hostcheck import judge_listen
from proving.cases.outcome import CaseOutcome, record_limb
from proving.cases.pt3 import ReceiverLooks, real_key_limb
from proving.cases.pt8 import RECORDS_ENV, load_records, record_skip, result_skip, usable_pins
from proving.runner.real_key import RealKeyCount

__all__ = [
    "CLOUD_ROLES_WITH_PROBES",
    "CONNECT_PHASE",
    "DEGRADED_PHASES",
    "DEGRADED_REASONS",
    "DEPENDENCY_EXIT",
    "DOCTOR_PROVIDERS",
    "FLOOR_STEP",
    "FLOOR_UNMET",
    "NEGATIVE_CASES",
    "NegativeCase",
    "PriorRun",
    "PriorRuns",
    "judge_doctor",
    "judge_negative",
    "judge_positive",
    "prior_runs",
    "read_prior_runs",
]

DEPENDENCY_EXIT: Final = 3
CLOUD_ROLES_WITH_PROBES: Final = ("martes", "ingestion")
LOCAL_ROLES: Final = ("embedding",)
DOCTOR_PROVIDERS: Final = ("alexandria", "cod", "oqmd")
DEGRADED_REASONS: Final = frozenset({"egress_timeout", "dependency_server_error"})
DEGRADED_PHASES: Final = frozenset({"awaiting_response", "reading_body"})
CONNECT_PHASE: Final = "connect"
FLOOR_STEP: Final = "S-26"
FLOOR_UNMET: Final = (
    "unmet for provider reasons: no ok /v1/info line from this provider in this run or in any "
    "credited earlier S-26 run on the session's pins; routed to the driver"
)
_ALLOWED_NOT_RUN: Final = {
    ("daemon_listen", "host_side_check_in_container_profile"),
    ("role_call", "no_probe_for_role"),
}
_WORD: Final = re.compile(r"[a-z0-9_.:/-]{1,64}")


def _limb_word(value: object) -> str:
    """A role name as a limb-name word (lowercase snake, starting with a letter)."""
    word = re.sub(r"[^a-z0-9]+", "_", str(value).lower()).strip("_")[:40].rstrip("_") or "unknown"
    return word if word[0].isalpha() else f"r_{word}"


@dataclass(frozen=True)
class NegativeCase:
    name: str
    check: tuple[str, ...]
    errors: frozenset[str]
    failed_only: frozenset[str]
    reason_code: str | None = None


NEGATIVE_CASES: Final = {
    "wrong_key": NegativeCase(
        "wrong_key",
        ("materials_project",),
        frozenset({"DependencyAuthFailed"}),
        frozenset({"materials_project"}),
    ),
    "removed_key": NegativeCase(
        "removed_key",
        ("materials_project",),
        frozenset({"DependencyAuthFailed"}),
        frozenset({"materials_project"}),
        "credential_absent",
    ),
    "unreachable_daemon": NegativeCase(
        "unreachable_daemon",
        ("daemon",),
        frozenset({"DependencyUnavailable"}),
        frozenset({"daemon"}),
    ),
    "absent_tag": NegativeCase(
        "absent_tag",
        ("daemon", "role"),
        frozenset({"ModelUnavailable"}),
        frozenset({"daemon", "role"}),
        "tag_absent",
    ),
}


def _n(fields: Mapping[str, Any], name: str, default: int = -1) -> int:
    value = fields.get(name, default)
    return value if isinstance(value, int) and not isinstance(value, bool) else default


class Doctor:
    """The ``command=doctor`` result lines of one run, by record kind."""

    def __init__(self, run: RunSummary) -> None:
        self.lines: tuple[Mapping[str, Any], ...] = tuple(
            r.fields for r in run.results_of("doctor")
        )

    def records(self, record: str) -> list[Mapping[str, Any]]:
        return [f for f in self.lines if f.get("record") == record]

    def checks(self, check: str | None = None) -> list[Mapping[str, Any]]:
        found = self.records("check")
        return found if check is None else [f for f in found if f.get("check") == check]

    def summary(self) -> Mapping[str, Any] | None:
        found = self.records("summary")
        return found[-1] if found else None

    def failed(self) -> list[Mapping[str, Any]]:
        return [f for f in self.checks() if f.get("status") == "failed"]

    def degraded(self) -> list[Mapping[str, Any]]:
        return [f for f in self.checks() if f.get("status") == "degraded"]


def _degraded(doctor: Doctor, label: str, failures: list[str], measures: dict[str, Any]) -> int:
    """Hold every ``degraded`` line to its fence (module docstring); record each as codes."""
    lines = doctor.degraded()
    for line in lines:
        if line.get("check") != "optimade":
            failures.append(f"{label}degraded_outside_optimade_{_limb_word(line.get('check'))}")
            continue
        provider = _limb_word(line.get("provider"))
        if line.get("provider") not in DOCTOR_PROVIDERS:
            failures.append(f"{label}degraded_provider_not_listed_{provider}")
            continue
        reason = line.get("reason_code")
        if reason not in DEGRADED_REASONS:
            failures.append(f"{label}degraded_reason_not_admitted_{provider}")
        elif reason == "egress_timeout" and line.get("timeout_phase") not in DEGRADED_PHASES:
            failures.append(f"{label}degraded_phase_not_admitted_{provider}")
        measures[f"{label}optimade_{provider}_degraded_reason"] = _limb_word(reason)
    measures[f"{label}degraded_lines"] = len(lines)
    return len(lines)


def _timeouts(doctor: Doctor, label: str, failures: list[str], measures: dict[str, Any]) -> None:
    """Every OPTIMADE timeout records its phase as a code; ``connect`` is hard, to the driver."""
    for line in doctor.checks("optimade"):
        if line.get("reason_code") != "egress_timeout":
            continue
        provider = _limb_word(line.get("provider"))
        phase = line.get("timeout_phase")
        if not isinstance(phase, str) or phase not in TIMEOUT_PHASES:
            failures.append(f"{label}timeout_phase_unrecorded_{provider}")
            phase = "unrecorded"
        measures[f"{label}optimade_{provider}_timeout_phase"] = phase
        if phase == CONNECT_PHASE:
            failures.append(f"{label}connect_phase_timeout_{provider}")
            measures[f"{label}optimade_{provider}_routed_to_driver"] = "connect_phase_timeout"


def _classifier(doctor: Doctor, failures: list[str], measures: dict[str, Any]) -> None:
    lines = [f for f in doctor.records("role") if f.get("role") == "classifier"]
    if len(lines) != 1:
        failures.append("classifier_line_missing")
        return
    line = lines[0]
    if line.get("role_state") != CLASSIFIER_PENDING:
        failures.append("classifier_line_not_the_pinned_text")
    if line.get("tag") is not None or "status" in line:
        failures.append("classifier_reported_as_configured")
    measures["classifier_role_state"] = str(line.get("role_state", ""))[:80]
    described = False
    for fields in doctor.lines:
        text = " ".join(str(v).lower() for v in fields.values() if isinstance(v, str))
        if "layer 2" in text or "layer_2" in text or ("classifier" in text and "active" in text):
            described = True
    if described:
        failures.append("classifier_layer_2_described_active")


def judge_positive(
    run: RunSummary | None, failures: list[str], calls: list[str], measures: dict[str, Any]
) -> None:
    if run is None:
        failures.append("positive_run_missing")
        return
    doctor = Doctor(run)
    if not doctor.lines:
        failures.append("doctor_printed_nothing")
        return
    if run.exit_code != 0:
        failures.append("doctor_exit_not_zero")
    degraded = _degraded(doctor, "", failures, measures)
    _timeouts(doctor, "", failures, measures)
    summary = doctor.summary()
    if summary is None:
        failures.append("summary_line_missing")
    else:
        if _n(summary, "checks_failed") != 0:
            failures.append("summary_not_ok")
        elif summary.get("outcome") != ("degraded" if degraded else "ok"):
            failures.append("summary_outcome_not_its_degraded_count")
        if _n(summary, "checks_degraded") != degraded:
            failures.append("summary_degraded_count_mismatch")
        if summary.get("strict") is not False:
            failures.append("summary_strict_without_the_option")
        measures["checks_ok"] = _n(summary, "checks_ok")
        measures["checks_degraded"] = _n(summary, "checks_degraded")
        measures["checks_not_run"] = _n(summary, "checks_not_run")
        measures["summary_outcome"] = _limb_word(summary.get("outcome"))
    for fields in doctor.checks():
        if (
            fields.get("status") == "not_run"
            and (
                fields.get("check"),
                fields.get("reason_code"),
            )
            not in _ALLOWED_NOT_RUN
        ):
            failures.append(f"unexpected_not_run_{_word(fields.get('check'))}")
        elif (
            fields.get("status") == "not_run"
            and fields.get("check") == "role_call"
            and fields.get("reason_code") == "no_probe_for_role"
            and not fields.get("shares_tag_with")
        ):
            record_limb(
                measures,
                f"role_call_{_limb_word(fields.get('role'))}",
                "not_run",
                reason="no minimal call: no probe for the role, and no probed role shares its tag",
            )
        if fields.get("status") == "failed":
            failures.append(f"check_failed_{_word(fields.get('check'))}")
    _evidence(doctor, failures, calls, measures)
    _classifier(doctor, failures, measures)
    for banner in ("banner", "versions", "log_sink", "export"):
        if not doctor.records(banner):
            failures.append(f"report_line_missing_{banner}")
    for name in ("store", "policy_hash"):
        if not any(f.get("status") == "ok" for f in doctor.checks(name)):
            failures.append(f"check_not_ok_{name}")
    _package_only(doctor, failures, measures)
    if run.canary_hits:
        failures.append("canary_byte_on_stream")
    if run.unadmitted:
        failures.append("line_outside_martes_log")


def _word(value: object) -> str:
    text = str(value).lower()
    return text if _WORD.fullmatch(text) else "unnamed"


def _package_only(doctor: Doctor, failures: list[str], measures: dict[str, Any]) -> None:
    """``policy_hash`` equals the package-only hash (amendment 4 item 6; ruling 2.3 item 4)."""
    lines = [f for f in doctor.checks("policy_hash") if f.get("status") == "ok"]
    if not lines:
        return
    line = lines[-1]
    effective, package = line.get("effective_policy_hash"), line.get("package_policy_hash")
    equal = (
        line.get("policy_hash_matches_package") is True
        and isinstance(effective, str)
        and bool(effective)
        and effective == package
    )
    measures["policy_hash_package_only"] = equal
    if not equal:
        failures.append("policy_hash_not_package_only")


def _provider_status(lines: Sequence[Mapping[str, Any]]) -> str:
    """One provider's ``optimade`` line as a code (``ok`` only with its API version)."""
    if any(f.get("status") == "ok" and str(f.get("optimade_api_version", "")) for f in lines):
        return "ok"
    statuses = {f.get("status") for f in lines}
    if "ok" in statuses:
        return "ok_without_version"
    for status in ("degraded", "failed"):
        if status in statuses:
            return status
    return "missing"


def _evidence(
    doctor: Doctor, failures: list[str], calls: list[str], measures: dict[str, Any]
) -> None:
    def ok(check: str, **match: Any) -> Mapping[str, Any] | None:
        for f in doctor.checks(check):
            if f.get("status") == "ok" and all(f.get(k) == v for k, v in match.items()):
                return f
        return None

    daemon = ok("daemon")
    if daemon is None or not str(daemon.get("daemon_version", "")):
        failures.append("daemon_check_without_evidence")
    else:
        calls.append("engine:doctor_daemon")
        measures["daemon_version"] = str(daemon.get("daemon_version"))[:40]
    for role in (*CLOUD_ROLES_WITH_PROBES, *LOCAL_ROLES):
        line = ok("role", role=role)
        if line is None or line.get("listed") is not True:
            failures.append(f"role_tag_not_checked_{role}")
            continue
        calls.append(f"engine:doctor_role_{role}")
        if role in LOCAL_ROLES and (
            not line.get("digest") or line.get("digest") != line.get("digest_pin")
        ):
            failures.append(f"local_role_digest_not_pinned_{role}")
    for role in CLOUD_ROLES_WITH_PROBES:
        call = ok("role_call", role=role)
        if call is None or _n(call, "requests") < 1 or call.get("payload_class") != "fixture":
            failures.append(f"cloud_model_call_missing_{role}")
        else:
            calls.append(f"engine:doctor_role_call_{role}")
            measures[f"role_call_{role}_requests"] = _n(call, "requests")
    mp = ok("materials_project", credential_present=True)
    if mp is None or not str(mp.get("database_version", "")):
        failures.append("materials_project_check_without_evidence")
    else:
        calls.append("engine:doctor_materials_project")
        measures["materials_project_database_version"] = str(mp.get("database_version"))[:40]
    for provider in DOCTOR_PROVIDERS:
        status = _provider_status(
            [f for f in doctor.checks("optimade") if f.get("provider") == provider]
        )
        measures[f"optimade_{provider}_status"] = status
        if status == "ok":
            calls.append(f"engine:doctor_optimade_{provider}")
        elif status == "degraded":  # a sent /v1/info request: a real check performed
            calls.append(f"engine:doctor_optimade_{provider}_degraded")
        else:
            failures.append(f"optimade_check_without_evidence_{provider}")


def judge_negative(
    case: NegativeCase, run: RunSummary | None, measures: dict[str, Any] | None = None
) -> list[str]:
    """The failure labels of one negative run (empty: it gave its named error and exit 3).

    A ``degraded`` line is not a failure here either; its fence, and the phase of every OPTIMADE
    timeout, are held and recorded (into ``measures`` when given) exactly as in the positive run.
    """
    prefix = f"negative_{case.name}_"
    if run is None:
        return [f"{prefix}not_run"]
    doctor = Doctor(run)
    failures: list[str] = []
    if not doctor.lines:
        return [f"{prefix}doctor_printed_nothing"]
    recorded: dict[str, Any] = {} if measures is None else measures
    _degraded(doctor, prefix, failures, recorded)
    _timeouts(doctor, prefix, failures, recorded)
    if run.exit_code != DEPENDENCY_EXIT:
        failures.append(f"{prefix}exit_not_3")
    summary = doctor.summary()
    if summary is None or _n(summary, "exit_code") != DEPENDENCY_EXIT:
        failures.append(f"{prefix}summary_exit_not_3")
    failed = doctor.failed()
    named = [
        f
        for f in failed
        if f.get("check") in case.check
        and f.get("error_type") in case.errors
        and _n(f, "exit_code") == DEPENDENCY_EXIT
        and (case.reason_code is None or f.get("reason_code") == case.reason_code)
    ]
    if not named:
        failures.append(f"{prefix}named_error_missing")
    if {str(f.get("check")) for f in failed} - case.failed_only:
        failures.append(f"{prefix}unrelated_check_failed")
    if run.canary_hits:
        failures.append(f"{prefix}canary_byte_on_stream")
    return failures


@dataclass(frozen=True)
class PriorRun:
    """A credited earlier S-26 ``DOCTOR`` result on the session's pins: its provider codes."""

    run_id: str
    statuses: Mapping[str, str]


@dataclass(frozen=True)
class PriorRuns:
    runs: tuple[PriorRun, ...] = ()
    skipped: int = 0
    unreadable: int = 0


def prior_runs(
    records: Iterable[Mapping[str, Any]], pins: Mapping[str, str] | None, unreadable: int = 0
) -> PriorRuns:
    """The credited S-26 ``DOCTOR`` results among ``records`` that ran on ``pins``; every other
    ``DOCTOR`` result of an S-26 record is skipped and counted (never silently dropped)."""
    usable = usable_pins(pins)
    name = catalog_case("DOCTOR").record_name
    runs: list[PriorRun] = []
    skipped = 0
    for record in records:
        if record.get("step_id") != FLOOR_STEP:
            continue
        results = record.get("results")
        code = record_skip(record, usable)
        for result in results if isinstance(results, list) else []:
            if not isinstance(result, Mapping) or result.get("name") != name:
                continue
            data = result.get("data")
            measures = data.get("measures") if isinstance(data, Mapping) else None
            if code is not None or result_skip(result, usable) or not isinstance(measures, Mapping):
                skipped += 1
                continue
            statuses = {
                p: str(measures.get(f"optimade_{p}_status", "missing")) for p in DOCTOR_PROVIDERS
            }
            runs.append(PriorRun(str(record.get("run_id", "")), statuses))
    return PriorRuns(tuple(runs), skipped, unreadable)


def read_prior_runs(
    environ: Mapping[str, str] | None = None,
    *,
    default_root: Path | None,
    pins: Mapping[str, str] | None,
) -> PriorRuns:
    """``prior_runs`` over the run records (``MARTES_PROVING_RECORDS`` or ``default_root``).

    ``MARTES_PROVING_RECORDS`` reaches this process only if the runner passes it through; that
    passthrough belongs to the runner owner (S-12b), as for PT-8."""
    env = os.environ if environ is None else environ
    given = env.get(RECORDS_ENV)
    directory = Path(given) if given else default_root
    if directory is None:
        return PriorRuns()
    records, unreadable = load_records(directory)
    return prior_runs(records, pins, unreadable)


def _floor(prior: PriorRuns, measures: dict[str, Any]) -> None:
    """Limb ``optimade_ok_floor_<provider>`` for each listed provider (module docstring)."""
    measures["optimade_floor_prior_runs"] = len(prior.runs)
    measures["optimade_floor_prior_skipped"] = prior.skipped
    measures["optimade_floor_prior_unreadable"] = prior.unreadable
    for provider in DOCTOR_PROVIDERS:
        limb = f"optimade_ok_floor_{provider}"
        if measures.get(f"optimade_{provider}_status") == "ok":
            record_limb(measures, limb, "holds")
            measures[f"{limb}_from"] = "this_run"
            continue
        earlier = [r.run_id for r in prior.runs if r.statuses.get(provider) == "ok"]
        if earlier:
            record_limb(measures, limb, "holds")
            measures[f"{limb}_from"] = "earlier_run"
            measures[f"{limb}_run_id"] = earlier[0][:128]
        else:
            record_limb(measures, limb, "not_run", reason=FLOOR_UNMET)


def judge_doctor(
    positive: RunSummary | None,
    negatives: Mapping[str, RunSummary | None],
    listen_before: ListenReport | None,
    listen_after: ListenReport | None,
    *,
    real_key: RealKeyCount | None = None,
    real_key_refused: str | None = None,
    receiver: ReceiverLooks = (None, None),
    prior: PriorRuns | None = None,
) -> CaseOutcome:
    failures: list[str] = []
    calls: list[str] = []
    measures: dict[str, Any] = {}
    judge_positive(positive, failures, calls, measures)
    _floor(PriorRuns() if prior is None else prior, measures)
    for name, negative in NEGATIVE_CASES.items():
        problems = judge_negative(negative, negatives.get(name), measures)
        failures += problems
        measures[f"negative_{name}"] = "named_error_exit_3" if not problems else "failed"
        if not problems:
            calls.append(f"engine:doctor_negative_{name}")
    for label, report in (("before", listen_before), ("after", listen_after)):
        outcome = judge_listen("DOCTOR", report)
        failures += [f"listen_{label}_{f}" for f in outcome.failures]
        measures[f"listen_{label}_loopback_only"] = outcome.passed
        if outcome.calls:
            calls.append(f"host:listen_listing_{label}")
    real_key_limb(real_key, failures, measures, refused=real_key_refused, receiver=receiver)
    return CaseOutcome.judged("DOCTOR", calls=calls, failures=failures, measures=measures)
