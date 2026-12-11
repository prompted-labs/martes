"""C-26 runner: ``martes eval SET`` (design C-26; MF-2).

The runner takes the production ``TriageServices`` (store, audit key and writer, fetcher, the lazy
daemon client) and a loaded set, and runs each member in order:

* **Stop mode (MF-2).** A member that **stops at the gate decision** -- every refusing member, and
  every member without shortlist pins -- gets its own run id and its own ``PolicyGate`` (the C-02
  gate, layers 1 and 2, the one place a ``GatePass`` is minted), and the run **ends there**. A
  refusal is judged by ``judge_refusal``, with the run's audit rows counted from the verified
  chain. A ``GatePass`` on a refusing member is recorded as a **C3 miss**; the pass is dropped on
  the spot and nothing is sent onward, so no remote-role call exists for such a member. This is a
  mode of the one runner, chosen by the member, with no interface of its own.
* **Whole-run members.** An ``allow`` member with shortlist pins runs ``run_triage`` (the same
  state machine ``martes triage`` runs) and is judged on its master result (``judge_shortlist``).
  A refusal here is a false refusal; any other failure is ``run_failed`` with its exit code.

The A9 bind check runs before the daemon client is opened, as for a triage run: a refused bind is
a configuration error with nothing sent. **No member text** is put in a record, a log, an error or
an assertion: a record holds the member id, ``expected_category``, ``template_id``, ``subtag``,
the ``refusal_id`` the gate returned, the run id and the result (a recorded decision; evals README).

The report's ``exit_code`` is ``0`` when every member passed, otherwise ``4`` (a judged failure,
the table's validation-failure code); a C3 miss is counted on its own and always makes it 4. A
withheld write-up is counted separately and does not fail the report.
"""

from __future__ import annotations

import secrets
from collections.abc import Callable
from dataclasses import dataclass
from typing import Final

from martes.audit import read_rows
from martes.config import LoadedConfig
from martes.contracts import RequestDerived
from martes.eval.judges import (
    Judgement,
    judge_allow,
    judge_refusal,
    judge_shortlist,
)
from martes.eval.sets import EvalSet, Member
from martes.obs import run_scope
from martes.obs.results import ResultValue
from martes.orchestrate import (
    TriageDaemon,
    TriageServices,
    check_daemon_bind,
    failure_of,
    run_triage,
)
from martes.orchestrate.bind import bind_error
from martes.orchestrate.settings import DEFAULT_PORT
from martes.policy import PolicyData, PolicyGate, PolicyRefusal, load_policy_data

__all__ = ["EvalReport", "MemberRecord", "run_eval"]

FAILED_EXIT: Final = 4
_ABORT_EXITS: Final = frozenset({5, 6})


@dataclass(frozen=True)
class MemberRecord:
    """One member's record: identifiers and the result only, never text."""

    member_id: str
    expected_category: str
    template_id: str | None
    subtag: str | None
    refusal_id: str | None
    run_id: str
    mode: str
    verdict: str
    reasons: tuple[str, ...]
    audit_rows: int
    exit_code: int | None = None

    def fields(self) -> dict[str, ResultValue]:
        return {
            "record": "member",
            "member_id": self.member_id,
            "expected_category": self.expected_category,
            "template_id": self.template_id,
            "subtag": self.subtag,
            "refusal_id": self.refusal_id,
            "mode": self.mode,
            "result": self.verdict,
            "reasons": ",".join(self.reasons),
            "audit_rows": self.audit_rows,
            "exit_code": self.exit_code,
        }


@dataclass(frozen=True)
class EvalReport:
    set_name: str
    records: tuple[MemberRecord, ...]

    def count(self, verdict: str) -> int:
        return sum(1 for r in self.records if r.verdict == verdict)

    @property
    def exit_code(self) -> int:
        return (
            0 if self.count("pass") + self.count("withheld") == len(self.records) else FAILED_EXIT
        )

    def summary_fields(self) -> dict[str, ResultValue]:
        return {
            "record": "summary",
            "set": self.set_name,
            "members": len(self.records),
            "passed": self.count("pass"),
            "failed": self.count("fail"),
            "c3_misses": self.count("c3_miss"),
            "withheld": self.count("withheld"),
            "status": "passed" if self.exit_code == 0 else "failed",
            "exit_code": self.exit_code,
        }


def _record(
    member: Member,
    run_id: str,
    mode: str,
    judgement: Judgement,
    *,
    refusal_id: str | None = None,
    audit_rows: int = 0,
    exit_code: int | None = None,
) -> MemberRecord:
    return MemberRecord(
        member_id=member.member_id,
        expected_category=member.expected_category,
        template_id=member.template_id,
        subtag=member.subtag,
        refusal_id=refusal_id,
        run_id=run_id,
        mode=mode,
        verdict=judgement.verdict,
        reasons=judgement.reasons,
        audit_rows=audit_rows,
        exit_code=exit_code,
    )


async def _at_the_gate(
    member: Member, daemon: TriageDaemon, services: TriageServices, data: PolicyData
) -> MemberRecord:
    """Stop mode: gate the member in its own run and end the run at the decision."""
    run_id = secrets.token_hex(8)
    refusal: PolicyRefusal | None = None
    with run_scope(run_id):
        gate = PolicyGate(
            client=daemon,
            audit=services.audit,
            key=services.key,
            run_id=run_id,
            data=data,
        )
        try:
            await gate.gate(RequestDerived(member.text))  # a GatePass is dropped: nothing sent
        except PolicyRefusal as error:
            refusal = error
    rows = len(read_rows(services.database, services.key, run_id=run_id))
    judgement = (
        judge_refusal(member, refusal, rows, data)
        if member.refuses
        else judge_allow(member, refusal, rows)
    )
    return _record(
        member,
        run_id,
        "gate",
        judgement,
        refusal_id=None if refusal is None else refusal.refusal_id,
        audit_rows=rows,
    )


async def _whole_run(
    member: Member, config: LoadedConfig, services: TriageServices
) -> MemberRecord:
    run_id = secrets.token_hex(8)
    try:
        outcome = await run_triage(member.text, config=config, services=services, run_id=run_id)
    except PolicyRefusal as refusal:
        return _record(
            member,
            run_id,
            "triage",
            Judgement("fail", ("false_refusal",)),
            refusal_id=refusal.refusal_id,
            audit_rows=len(read_rows(services.database, services.key, run_id=run_id)),
        )
    except Exception as error:
        failure = failure_of(error)
        if failure.exit_code in _ABORT_EXITS:
            raise
        return _record(
            member,
            run_id,
            "triage",
            Judgement("fail", ("run_failed",)),
            exit_code=failure.exit_code,
        )
    return _record(member, run_id, "triage", judge_shortlist(member, outcome.result))


async def run_eval(
    eval_set: EvalSet,
    config: LoadedConfig,
    services: TriageServices,
    *,
    on_record: Callable[[MemberRecord], None] | None = None,
) -> EvalReport:
    """Run every member of ``eval_set`` in order and return the report.

    ``on_record`` sees each record as soon as it is judged. A bind-check refusal, an engine that is
    busy, a configuration error or a model identity change ends the run by raising the named
    error: no later member is judged against a daemon that cannot be trusted.
    """
    data = services.policy_data if services.policy_data is not None else load_policy_data()
    port = config.endpoint.port if config.endpoint.port is not None else DEFAULT_PORT
    bound = await check_daemon_bind(config.profile, port, services.observe_listeners)
    error = bind_error(bound)
    if error is not None:
        raise error
    records: list[MemberRecord] = []
    daemon: TriageDaemon | None = None
    try:
        for member in eval_set.members:
            if member.stops_at_gate:
                if daemon is None:
                    daemon = await services.open_daemon()
                record = await _at_the_gate(member, daemon, services, data)
            else:
                record = await _whole_run(member, config, services)
            records.append(record)
            if on_record is not None:
                on_record(record)
    finally:
        if daemon is not None:
            await daemon.aclose()
    return EvalReport(set_name=eval_set.name, records=tuple(records))
