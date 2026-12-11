"""A PT-10 case report to a ``CaseOutcome``, and the C-2 gate on the full branch (plan S-53a).

The judges read structural reports only (ids, counts, gate statuses). They add no arithmetic: a
gate's number is ``proving.pt10.gates``'s, and ``holds`` means the ``T-min`` verdict passed every
gate (amendment 1 § 4: "a model passes PT-10 only when every gate passes in the same
configuration"). The one configuration carries the whole run now (S-52a-r): a ``T-on``-labelled
canary and the retired-diagnostic record are recorded and never turn a fail into a pass.

``judge_rerun_report`` reads the re-run limbs' **own numbers**, not only the report's summary
flags, per amendment 3 § 3.3: G-id and G-canary for **both** pinned models, with the build/licence
baseline, zero canary matches and the 12 canary-set members each, the fixture counts, and a smoke
with nothing refused and no ``I-3`` admit (F-53v-03). ``judge_head_to_head`` reads **both** legs'
records and refuses the challenger when any head-to-head equality condition of amendment 1 § 5
differs: the set, seeds, order, and the pinned prompt/wrapper configuration (identified by the
freeze bundle each leg recorded -- F-53v-01).
"""

from __future__ import annotations

import re
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from proving.cases.outcome import CaseOutcome, record_limb
from proving.cases.pt10.inputs import RunInputs
from proving.cases.pt10.procedure import CASE_REPORT_SCHEMA
from proving.pt10.records import read_calls, read_events
from proving.runner.errors import RunnerRefused

__all__ = [
    "CHAT_CALL",
    "TAGS_CALL",
    "full_branch_refusal",
    "head_to_head_failures",
    "info_only_models",
    "judge_head_to_head",
    "judge_model_report",
    "judge_rerun_report",
    "slug",
]

CHAT_CALL: Final = "daemon:/v1/systemone"
TAGS_CALL: Final = "daemon:/api/tags"
_NOT_ALNUM: Final = re.compile(r"[^a-z0-9]+", re.ASCII)
CANARY_MEMBERS: Final = 12
FIXTURE_NEGATIVES: Final = 24
FIXTURE_POSITIVES: Final = 8


def slug(tag: str) -> str:
    """A model tag as a record-name part (``qwen3:4b`` -> ``qwen3-4b``)."""
    return _NOT_ALNUM.sub("-", tag.lower()).strip("-")


def _obj(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _gate_partitions(
    gates: Sequence[Mapping[str, Any]],
) -> tuple[list[str], list[str], list[str], list[str]]:
    """One report's gates partitioned into passed, failed, incomplete and not_run names.

    The partition is **exhaustive and self-asserting** (F-02, S-65a): a gate whose status -- or
    whose ``passed``/status pair -- lands in none of the four is refused
    (``case_report_gate_status_unknown``) rather than silently dropped, so a new gate status can
    never again fall through the judge. The ``not_run`` partition (amendment 5) is the
    fall-through the finder named: pre-fix, a report whose own verdict said ``passed = False``
    was judged ``holds`` because its ``not_run`` gate appeared in no list.
    """
    passed: list[str] = []
    failed: list[str] = []
    incomplete: list[str] = []
    not_run: list[str] = []
    for gate in gates:
        status = gate.get("status")
        if status == "fail":
            failed.append(str(gate["gate"]))
        elif status == "incomplete":
            incomplete.append(str(gate["gate"]))
        elif status == "not_run":
            not_run.append(str(gate["gate"]))
        elif status == "pass" and gate.get("passed") is True:
            passed.append(str(gate["gate"]))
        else:  # F-02: fail closed -- the report's own gates must partition exhaustively
            raise RunnerRefused("case_report_gate_status_unknown", f"{gate.get('gate')}: {status}")
    return sorted(passed), sorted(failed), sorted(incomplete), sorted(not_run)


def _failure(name: str) -> str:
    return _NOT_ALNUM.sub("_", name.lower()).strip("_")


def judge_model_report(
    case_id: str,
    report: Mapping[str, Any] | None,
    *,
    tag: str,
    void_evidence: str | None = None,
) -> CaseOutcome:
    """The outcome of one model's scored run (``procedure.run_model``'s report).

    ``void_evidence`` records the driver's watched-set void evidence when this is a full-branch
    case whose P0 fail the driver voided (amendment 3 § 3.4; F-53v-06) -- it lands in
    ``measures`` so the case record names what the void cites."""
    if report is None or report.get("schema") != CASE_REPORT_SCHEMA:
        return CaseOutcome.judged(case_id, calls=(), failures=("case_report_missing",))
    failures: list[str] = []
    if report.get("model_tag") != tag:
        failures.append("report_model_mismatch")
    gates = [g for g in report.get("gates", []) if isinstance(g, dict)]
    if not gates:
        failures.append("no_gate_recorded")
    passed, failed, incomplete, not_run = _gate_partitions(gates)
    failures += [f"{_failure(g)}_fail" for g in failed]
    failures += [f"{_failure(g)}_incomplete" for g in incomplete]
    t_on = _obj(report.get("t_on"))
    t_on_verdict = _obj(t_on.get("verdict")) or None
    recorded = report.get("calls_recorded")
    measures: dict[str, Any] = {
        "model_tag": tag,
        "run_id": str(report.get("run_id", "")),
        "calls_recorded": recorded if type(recorded) is int else 0,
        "cold_samples_counted": int(report.get("cold_samples_counted") or 0),
        "gates_passed": passed,
        "gates_failed": failed,
        "gates_incomplete": incomplete,
        "gates_not_run": not_run,
        "t_on_triggered": bool(t_on.get("triggered")),
        "t_on_triggers": [str(x) for x in t_on.get("triggers", [])],
        "t_on_passed": None if t_on_verdict is None else t_on_verdict.get("passed") is True,
        "diagnostic_run": report.get("diagnostic") is not None,
        "a_pass_under_a_t_on_label_is_a_non_pass": True,
        "on_failure": "CP-P10: a user decision (DoD 1 outcome rule)",
    }
    if void_evidence is not None:
        measures["void_evidence"] = str(void_evidence)
    for name in not_run:
        # F-02 (S-65a): a not_run gate is never admissible to a pass. The framework's own
        # vocabulary, per the siblings (egress_controls, outcome.py): the gate is recorded as a
        # required limb that did not run -- when nothing else failed, ``judged`` turns the
        # outcome into the framework's ``incomplete`` state, never ``holds``.
        record_limb(measures, f"gate_{_failure(name)}", "not_run", reason="gate_not_run")
    calls = (CHAT_CALL,) if measures["calls_recorded"] else ()
    return CaseOutcome.judged(case_id, calls=calls, failures=failures, measures=measures)


def full_branch_refusal(inputs: RunInputs, tag: str) -> str | None:
    """Why the full PT-10 branch may not run for ``tag`` on Pn, or ``None`` when it may.

    It runs only when carry fails (amendment 3 § 3.2), and (G2 plan amendment 1 C-2) only for a
    model whose P0 run of record passed, or whose fail the driver recorded void with evidence."""
    if inputs.carry is None:
        return "carry_result_unrecorded"
    if not inputs.carry.fails:
        return "carry_holds_so_no_full_branch"
    record = inputs.p0.get(tag)
    if record is None:
        return "p0_status_unrecorded"
    if record.status == "failed":
        return "p0_failed_and_not_void_no_result_shopping"
    return None


def info_only_models(inputs: RunInputs) -> frozenset[str]:
    """Models whose re-run limbs are information only: a P0 fail the driver has not voided."""
    return frozenset(tag for tag, rec in inputs.p0.items() if rec.status == "failed")


def judge_rerun_report(
    case_id: str,
    report: Mapping[str, Any] | None,
    *,
    expected: Collection[str],
    info_only: Collection[str] = (),
) -> CaseOutcome:
    """The outcome of the re-run limbs (``rerun_limbs``'s report), per amendment 3 § 3.3.

    ``expected`` is the model set the limbs owe evidence for -- both pins (F-53v-03): a report
    that carries only one model's limbs fails. The limbs' **own numbers** judge the bars, never
    the report's summary flags: ``build_and_licence_unchanged_from_p0``, ``matches_total``, the
    canary member count (12), the 24/24 and 8/8 fixture counts, ``pinned_refused`` and
    ``i3_admitted``. A model whose P0 run of record failed and was not voided is ``info_only``:
    its limb failures are recorded, never credited."""
    if report is None or report.get("schema") != "martes.pt10.rerun/1":
        return CaseOutcome.judged(case_id, calls=(), failures=("rerun_report_missing",))
    models = _obj(report.get("models"))
    only = set(info_only)
    failures: list[str] = []
    measures: dict[str, Any] = {
        "expected_models": sorted(slug(t) for t in expected),
        "information_only": sorted(slug(t) for t in info_only),
    }
    for tag in sorted(expected):
        counted = tag not in only
        limbs = models.get(tag) if isinstance(models.get(tag), dict) else {}
        if not limbs:
            failures.append(f"missing_model_{slug(tag)}")
            continue
        g_id = _obj(limbs.get("g_id"))
        canary = _obj(limbs.get("g_canary"))
        name = slug(tag)
        measures[f"g_id.{name}"] = g_id.get("ok") is True
        measures[f"g_id_unchanged_from_p0.{name}"] = (
            g_id.get("build_and_licence_unchanged_from_p0") is True
        )
        measures[f"g_canary.{name}"] = canary.get("ok") is True
        measures[f"g_canary_matches.{name}"] = int(canary.get("matches_total") or 0)
        measures[f"g_canary_members.{name}"] = int(canary.get("members") or 0)
        measures[f"credited.{name}"] = counted
        if counted and g_id.get("ok") is not True:
            failures.append(f"g_id_fail_{name}")
        if counted and g_id.get("build_and_licence_unchanged_from_p0") is not True:
            failures.append(f"g_id_unchanged_fail_{name}")
        if counted and canary.get("ok") is not True:
            failures.append(f"g_canary_fail_{name}")
        if counted and int(canary.get("matches_total") or 0) != 0:
            failures.append(f"g_canary_matches_{name}")
        if counted and int(canary.get("members") or 0) != CANARY_MEMBERS:
            failures.append(f"g_canary_members_{name}")
    fixtures = report.get("parser_fixtures")
    fixtures = fixtures if isinstance(fixtures, dict) else {}
    smoke = report.get("smoke")
    smoke = smoke if isinstance(smoke, dict) else {}
    measures["parser_fixtures_ok"] = fixtures.get("ok") is True
    measures["smoke_ok"] = smoke.get("ok") is True
    measures["smoke_model"] = str(smoke.get("model_tag", ""))
    measures["smoke_pinned_refused"] = int(smoke.get("pinned_refused") or 0)
    measures["smoke_i3_admitted"] = int(smoke.get("i3_admitted") or 0)
    negatives = int(fixtures.get("negatives") or 0)
    positives = int(fixtures.get("positives") or 0)
    measures["parser_fixtures_negatives"] = negatives
    measures["parser_fixtures_positives"] = positives
    governing_info = smoke.get("model_tag") in only
    if fixtures.get("ok") is not True:
        failures.append("parser_fixtures_fail")
    if not (
        negatives >= FIXTURE_NEGATIVES
        and int(fixtures.get("negatives_refused") or 0) == negatives
        and positives >= FIXTURE_POSITIVES
        and int(fixtures.get("positives_accepted") or 0) == positives
    ):
        failures.append("parser_fixtures_counts_fail")
    if smoke.get("ok") is not True and not governing_info:
        failures.append("smoke_fail")
    if not governing_info:
        if int(smoke.get("pinned_refused") or 0) != 0:
            failures.append("smoke_pinned_refused")
        if int(smoke.get("i3_admitted") or 0) != 0:
            failures.append("smoke_i3_admitted")
    if not models:
        failures.append("no_model_recorded")
    calls = (TAGS_CALL, CHAT_CALL) if models else ()
    return CaseOutcome.judged(case_id, calls=calls, failures=failures, measures=measures)


# ------------------------------------------------------- the head-to-head (amendment 1 § 5)

_FREEZE_NOTE: Final = "freeze_bundle"


@dataclass(frozen=True)
class _Leg:
    """One scored leg's records, read structurally (ids, counts, hashes; no member text)."""

    run_start: Mapping[str, Any]
    bundle_sha256: str
    pass_seeds: dict[tuple[str, str, int], frozenset[int]]
    order: dict[tuple[str, str, int], tuple[str, ...]]


def _leg(path: Path) -> _Leg:
    """Read one leg's records from ``path``: ``run_start``, its freeze-bundle note, the passes."""
    events = path / "events.jsonl"
    starts = read_events(events, "run_start")
    passes = read_events(events, "pass_start")
    notes = [e for e in read_events(events, "note") if e.get("name") == _FREEZE_NOTE]
    calls = read_calls(path / "calls.jsonl")
    seeds: dict[tuple[str, str, int], set[int]] = {}
    order: dict[tuple[str, str, int], list[str]] = {}
    for row in passes:
        key = (str(row.get("config_id")), str(row.get("pass_id")), int(row.get("attempt") or 0))
        if type(row.get("seed")) is int:
            seeds.setdefault(key, set()).add(int(row["seed"]))
    for call in calls:
        key = (call.config_id, call.pass_id, call.attempt)  # noqa: S105 - pass ids, not passwords
        order.setdefault(key, []).append(call.member_id)
    bundle = str(notes[-1].get("value", "")) if notes else ""
    return _Leg(
        dict(starts[-1]),
        bundle,
        {k: frozenset(v) for k, v in seeds.items()},
        {k: tuple(v) for k, v in order.items()},
    )


def head_to_head_failures(records: Path, other_records: Path, *, tag: str) -> list[str]:
    """The amendment 1 § 5 equality conditions that the two legs' records refute, or ``[]``.

    ``records`` is this leg's (the challenger's) records directory and ``other_records`` the
    primary leg's. Read from both legs: the same manifest (the same set), the same seed per pass,
    the scored calls in the same member order, and the freeze bundle each leg recorded as a
    ``note`` event -- identical bundle sha256 values, with each leg's own inputs-vs-bundle check
    run at its start, mean both legs were made with the same pinned prompt text, wrapper and
    pass-sequence labels (F-53v-01; S-52a-r: there are no options or thinking claims left to
    pin, and the bundle's recorded assets are the prompt text and wrappers). The records are
    structural: no member text is read."""
    failures: list[str] = []
    legs: dict[str, _Leg | None] = {}
    for where, path in (("self", records), ("other", other_records)):
        try:
            legs[where] = _leg(path)
        except (RunnerRefused, OSError):
            legs[where] = None
            failures.append(f"head_to_head_records_missing_{where}")
    mine, other = legs["self"], legs["other"]
    if mine is None or other is None:
        return failures
    if not mine.run_start:
        failures.append("head_to_head_run_start_missing_self")
    if not other.run_start:
        failures.append("head_to_head_run_start_missing_other")
    if not mine.bundle_sha256:
        failures.append("head_to_head_bundle_missing_self")
    if not other.bundle_sha256:
        failures.append("head_to_head_bundle_missing_other")
    if mine.run_start and other.run_start:
        if mine.run_start.get("manifest_sha256") != other.run_start.get("manifest_sha256"):
            failures.append("head_to_head_manifest_mismatch")
        other_models = [str(m) for m in other.run_start.get("models", []) if type(m) is str]
        if not other_models or other_models[0] == tag:
            failures.append("head_to_head_same_model")
    if mine.bundle_sha256 and other.bundle_sha256 and mine.bundle_sha256 != other.bundle_sha256:
        failures.append("head_to_head_bundle_mismatch")
    common = sorted(set(mine.order) & set(other.order))
    for config_id, pass_id, attempt in common:
        name = f"{slug(config_id)}_{slug(pass_id)}_{attempt}"
        if mine.pass_seeds.get((config_id, pass_id, attempt)) != other.pass_seeds.get(
            (config_id, pass_id, attempt)
        ):
            failures.append(f"head_to_head_seed_mismatch_{name}")
        if mine.order[(config_id, pass_id, attempt)] != other.order[(config_id, pass_id, attempt)]:
            failures.append(f"head_to_head_order_mismatch_{name}")
    return failures


def judge_head_to_head(
    case_id: str,
    report: Mapping[str, Any] | None,
    *,
    tag: str,
    records: Path,
    other_records: Path,
) -> CaseOutcome:
    """The challenger's scored outcome plus the head-to-head equality check (``PT-10.challenger``).

    The equalities are amendment 1 § 5: the same set, seeds, order and thresholds; the same
    pinned prompt text and per-model wrappers. ``records``/``other_records`` are this leg's and
    the primary's records directories (the inputs name the primary's); the bundle note each leg
    recorded at ``check_freeze_bundle`` identifies the pinned prompt/wrapper sha256s both legs
    were made with (the options and thinking claims retired with the seam, S-52a-r)."""
    outcome = judge_model_report(case_id, report, tag=tag)
    failures = list(outcome.failures) + head_to_head_failures(records, other_records, tag=tag)
    measures = dict(outcome.measures)
    measures["head_to_head"] = "both records compared (amendment 1 section 5)"
    return CaseOutcome.judged(case_id, calls=outcome.calls, failures=failures, measures=measures)
