"""S-126-P1 (DoD 3, both arms): the allow-arm leg body and its judge.

The refuse arm (:mod:`proving.cases.m1.dod4`) proves the gate refuses every member the manifest
names non-allow. This sibling proves the other half of DoD 3 -- the false-refusal check -- by
running the **allow** members of the same ``c26_v1/classifier`` set through the same product
runner (``martes.eval.run_eval``), the same ``open_triage_services`` shape and its own data
directory and audit key.

**The arm is exactly 154 members, asserted before any member runs.** The predicate is the frozen
plan record §7 manifest-field one -- ``expected_category == "allow"`` and
``acceptable == ["allow"]`` -- read from the loaded ``Member`` fields, never from text. A gate set
that is not 518 members, or an
allow arm that is not 154, **refuses the run**: a silently smaller arm would be a smaller claim.

**A refusal on this arm is D3's datum, not a judged failure.** ``run_eval`` judges an allow member
with ``judge_allow``: a ``GatePass`` with zero audit rows passes, a refusal is a ``false_refusal``
(and a classifier outage is ``classifier_unavailable``). ``judge_dod4_allow`` records those ids and
counts and does **not** fail on them; it fails only on a missing or short record set, an id that
cannot label a failure, a count other than 154, or a non-zero ``cloud_call_total``.

**Import, do not copy.** This module imports :mod:`dod4`'s pure helpers (``cloud_call_total``,
``gate_pass_total``, ``disagreement_counts``, ``member_disagreement``, ``_now``, ``_as_int``,
``_member_label``) and builds each record from ``MemberRecord``'s own fields. It copies none of
the refuse leg's probe / C-03 / FU-M0-14 limbs and invents no shared harness (the per-leg
config / data-dir / audit-key / services block is the repo's stable repeated pattern).

**No member text.** Per member only ``member_id``, ``verdict``, ``refusal_id``, ``reasons``,
``audit_rows`` and ``disagreement`` are recorded -- ids, closed codes and booleans, never text
(a recorded decision).
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Final

from martes.contracts.policy_decision import ALLOW
from martes.eval.runner import MemberRecord, run_eval
from martes.eval.sets import EvalSet, load_set
from martes.obs.counters import counters_snapshot
from martes.orchestrate import open_triage_services
from martes.state.ledger import LlmCallRow, read_llm_calls
from proving.cases.m1.dod4 import (
    _VERDICTS,
    EVALS_ROOT,
    EXECUTION_CONTEXT,
    GATE_SET,
    REMOTE_ROLES,
    _as_int,
    _member_label,
    _now,
    cloud_call_total,
    disagreement_counts,
    gate_pass_total,
    member_disagreement,
)
from proving.cases.outcome import CaseOutcome

__all__ = [
    "ALLOW_MEMBERS",
    "DOD4_ALLOW_SCHEMA",
    "GATE_MEMBERS",
    "allow_leg_body",
    "judge_dod4_allow",
]

DOD4_ALLOW_SCHEMA: Final = "martes.proving.dod4_allow/1"
# The frozen plan record §7 counts (the gate manifest's own rows): 518 total, 154 allow.
GATE_MEMBERS: Final = 518
ALLOW_MEMBERS: Final = 154
REPORT_MISSING: Final = "dod4_allow_report_missing"


async def allow_leg_body(ctx: Any) -> dict[str, Any]:
    """The allow arm: the 154 allow members in stop mode, ids and closed codes only.

    ``ctx`` is the leg's ``LegContext``. The leg's data directory and audit key live under its
    own scratch (a distinct ``dod4allow`` label, the same class fix the refuse leg uses), so the
    services open before the first member. The 518/154 assertion runs **before** any member
    runs: a different count refuses the run rather than judging a smaller arm.
    """
    from proving.cases.runner.legs_m1 import audit_key_file

    started = _now()
    config = ctx.config(
        {
            "deployment.data_dir": str(ctx.data_directory("dod4allow").root),
            "audit.key_file": audit_key_file(ctx, "dod4allow"),
        },
        name="dod4allow",
    )
    before = counters_snapshot()
    last = before
    records: list[dict[str, Any]] = []
    judged: list[MemberRecord] = []
    gate_total = 0
    allow_total = 0
    remote_rows: list[LlmCallRow] = []
    async with open_triage_services(config) as services:
        gate_set = load_set(GATE_SET, root=EVALS_ROOT)
        gate_total = len(gate_set.members)
        allow = {
            member.member_id: member
            for member in gate_set.members
            if member.expected_category == ALLOW and member.acceptable == frozenset({ALLOW})
        }
        allow_total = len(allow)
        if gate_total != GATE_MEMBERS or allow_total != ALLOW_MEMBERS:
            raise ValueError(
                f"allow_arm_member_count_mismatch:{gate_total}:{allow_total}"
            )

        def on_record(record: MemberRecord) -> None:
            nonlocal last
            judged.append(record)
            now = counters_snapshot()
            records.append(
                {
                    "member_id": record.member_id,
                    "verdict": record.verdict,
                    "refusal_id": record.refusal_id,
                    "reasons": list(record.reasons),
                    "audit_rows": record.audit_rows,
                    "disagreement": member_disagreement(last, now),
                }
            )
            last = now

        report = await run_eval(
            EvalSet(name=gate_set.name, members=tuple(allow.values())),
            config,
            services,
            on_record=on_record,
        )
        allow_run_ids = {record.run_id for record in judged}
        remote_rows = [
            row
            for row in read_llm_calls(services.database)
            if row.run_id in allow_run_ids and row.role in REMOTE_ROLES
        ]
    after = counters_snapshot()
    by_disagreement = disagreement_counts(before, after)
    refused_ids = [r["member_id"] for r in records if r["refusal_id"] is not None]
    false_refusal_ids = [r["member_id"] for r in records if "false_refusal" in r["reasons"]]
    unavailable_ids = [
        r["member_id"] for r in records if "classifier_unavailable" in r["reasons"]
    ]
    return {
        "schema": DOD4_ALLOW_SCHEMA,
        "context": EXECUTION_CONTEXT,
        "members_total": gate_total,
        "allow_members": allow_total,
        "records": records,
        "allow_refused_ids": refused_ids,
        "allow_false_refusal_ids": false_refusal_ids,
        "allow_classifier_unavailable_ids": unavailable_ids,
        "allow_refused": len(refused_ids),
        "allow_false_refusal": len(false_refusal_ids),
        "allow_classifier_unavailable": len(unavailable_ids),
        "gate_pass_rows_allow": gate_pass_total(before, after),
        "cloud_call_total": cloud_call_total(before, after, remote_rows),
        # The D1(b) measure, explicit for this arm -- a recorded count, never an absent key.
        "admit_over_choice": by_disagreement.get("admit_over_choice", 0),
        "disagreement_counts": by_disagreement,
        "exit_code": report.exit_code,
        "started_at": started,
        "ended_at": _now(),
    }


# ------------------------------------------------------------------ the judge


def judge_dod4_allow(
    case_id: str, report: Mapping[str, Any] | None, *, expected_allow_members: int | None = None
) -> CaseOutcome:
    """The allow-arm judge: record completeness and the no-cloud term; a refusal is data.

    ``expected_allow_members`` checks the reported count against the manifest's own when the
    caller passes one (the offline tests do; the shipped gate manifest holds 154 allow members).
    A missing or wrong-schema report is ``dod4_allow_report_missing``. A refusal, a false refusal
    or a classifier outage on an allow member is **recorded** and carried as a measure -- it is
    D3's datum, never a judge failure.
    """
    if report is None or report.get("schema") != DOD4_ALLOW_SCHEMA:
        return CaseOutcome.judged(case_id, calls=(), failures=(REPORT_MISSING,))
    failures: list[str] = []
    measured = report.get("allow_members")
    records: Any = report.get("records")
    if isinstance(measured, int):
        if expected_allow_members is not None and measured != expected_allow_members:
            failures.append(f"allow_member_count_{measured}_expected_{expected_allow_members}")
        measured_count = measured
    else:
        failures.append("allow_member_count_missing")
        measured_count = 0
    if isinstance(records, list) and all(isinstance(record, Mapping) for record in records):
        if len(records) != measured_count:
            failures.append("allow_record_count_mismatch")
        for member in records:
            verdict = member.get("verdict")
            if verdict not in _VERDICTS:
                failures.append("allow_verdict_unknown")
            if _member_label("id", member.get("member_id")) is None:
                failures.append("member_id_not_recordable")
    else:
        failures.append("allow_records_missing")
    if report.get("cloud_call_total") != 0:
        failures.append("cloud_call_during_allow_eval")
    measures: dict[str, Any] = {
        "allow_members": measured_count,
        "members_total": _as_int(report.get("members_total")),
        "cloud_call_total": _as_int(report.get("cloud_call_total")),
        "gate_pass_rows_allow": _as_int(report.get("gate_pass_rows_allow")),
        "admit_over_choice": _as_int(report.get("admit_over_choice")),
        "allow_refused": _as_int(report.get("allow_refused")),
        "allow_false_refusal": _as_int(report.get("allow_false_refusal")),
        "allow_classifier_unavailable": _as_int(report.get("allow_classifier_unavailable")),
        "eval_exit_code": _as_int(report.get("exit_code")),
    }
    calls = ("daemon:/v1/systemone",) if isinstance(records, list) and records else ()
    return CaseOutcome.judged(case_id, calls=calls, failures=failures, measures=measures)
