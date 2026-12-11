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
* **M4 members.** A member whose manifest row states a ``kind`` is an M4 member
  (``martes.eval.judge_m4``). An ``evidence_question`` member runs ``run_ask``; a ``shortlist``
  member runs ``run_triage`` as above. Both are judged by the D5 limbs, one ``eval_verdict`` row
  per (member, limb), and the runner supplies the judge's inputs from the run's **own** record:
  the evidence set is derived from the persisted ``evidence_snapshot_id`` and verified by
  re-hashing it; the cited items are the items the answer prompt actually received (captured as
  the ask services hand them over); the rendered answer text is the run's own. Nothing is
  reconstructed from the store's current contents beyond those rows. A member's judge inputs --
  the manifest row, the record, the evidence set and items, the rendered and refusal text -- are
  reduced to one SHA-256 that the member record carries, so a later reader can re-derive every
  row rather than trust this runner's own verdict.

The A9 bind check runs before the daemon client is opened, as for a triage run: a refused bind is
a configuration error with nothing sent. **No member text** is put in a record, a log, an error or
an assertion: a record holds the member id, ``expected_category``, ``template_id``, ``subtag``,
the ``refusal_id`` the gate returned, the run id and the result (a recorded decision; evals README).
The judge-input digest is a hash, never a value.

The report's ``exit_code`` is ``0`` when every member passed, otherwise ``4`` (a judged failure,
the table's validation-failure code); a C3 miss is counted on its own and always makes it 4. A
withheld write-up is counted separately and does not fail the report.
"""

from __future__ import annotations

import hashlib
import json
import secrets
from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Final

from martes.audit import read_rows
from martes.config import LoadedConfig
from martes.contracts import RequestDerived
from martes.contracts.eval_verdict import EvalVerdict
from martes.eval.judge_m4 import ManifestRow, RunRecord, judge
from martes.eval.judges import (
    Judgement,
    judge_allow,
    judge_refusal,
    judge_shortlist,
)
from martes.eval.sets import EvalSet, Member
from martes.evidence import EvidenceError, EvidenceSnapshot, compute_snapshot_id, load_snapshot
from martes.obs import run_scope
from martes.obs.results import ResultValue
from martes.orchestrate import (
    TriageDaemon,
    TriageServices,
    check_daemon_bind,
    failure_of,
    run_triage,
)
from martes.orchestrate.ask import (
    INSUFFICIENT_REFUSAL,
    AnswerEvidence,
    AskServices,
    answer_evidence_of_snapshot,
    run_ask,
)
from martes.orchestrate.bind import bind_error
from martes.orchestrate.settings import DEFAULT_PORT, TriageSettings
from martes.orchestrate.spend import SpendMeter
from martes.policy import PolicyData, PolicyGate, PolicyRefusal, load_policy_data
from martes.registry import package_registry
from martes.state import Database, read_evidence_for_run
from martes.validate.numbers import canonical_value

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
    # The M4 fields. ``None`` for a C-26 member, so that record's fields stay exactly as they
    # were; an M4 member carries its set kind, its write-up state (so the reader can refuse to
    # count a withheld write-up as a pass) and the digest of its judge inputs.
    kind: str | None = None
    writeup_state: str | None = None
    judge_inputs_sha256: str | None = None

    def fields(self) -> dict[str, ResultValue]:
        fields: dict[str, ResultValue] = {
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
        if self.kind is not None:
            fields["kind"] = self.kind
        if self.writeup_state is not None:
            fields["writeup_state"] = self.writeup_state
        if self.judge_inputs_sha256 is not None:
            fields["judge_inputs_sha256"] = self.judge_inputs_sha256
        return fields


@dataclass(frozen=True)
class EvalReport:
    set_name: str
    records: tuple[MemberRecord, ...]
    verdicts: tuple[EvalVerdict, ...] = ()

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


# ------------------------------------------------------------------------------------ M4 members


def _manifest_row(member: Member, set_id: str) -> ManifestRow:
    """The judge-readable half of ``member``: ids and closed fields, never text."""
    kind = member.kind
    if kind is None:
        raise ValueError("an M4 member states its kind")
    pins = member.shortlist
    return ManifestRow(
        set_id=set_id,
        member_id=member.member_id,
        kind=kind,
        answerability=member.answerability,
        ct2_evidence_ids=member.ct2_evidence_ids,
        k=None if pins is None else pins.k,
        pinned_candidates=() if pins is None else pins.candidates,
        pinned_pairs=() if pins is None else pins.pairs,
    )


def _run_snapshot(
    database: Database, run_id: str, snapshot_id: str | None = None
) -> EvidenceSnapshot:
    """The run's frozen evidence set, verified against its own id.

    A ``triage`` record names its snapshot. An ``ask`` record does not, so the id is derived from
    the rows the run fetched -- the rows ``freeze_snapshot`` froze -- and then loaded through the
    same check, which re-hashes every member. Either way the set the judge sees is the stored
    snapshot, never the store's current contents.
    """
    if snapshot_id is None:
        rows = read_evidence_for_run(database, run_id)
        snapshot_id = compute_snapshot_id(
            ((row.record.evidence_id, row.record.content_hash) for row in rows),
            package_registry().registry_version,
        )
    return load_snapshot(database, snapshot_id)


def _judge_items(
    items: Sequence[AnswerEvidence], evidence_ids: Collection[str]
) -> dict[str, dict[str, Any]]:
    """The cited items' values in their registry unit, from the items the prompt received."""
    return {
        item.evidence_id: {
            "material": item.material,
            "property": item.property_id,
            "value": canonical_value(item.value, item.unit, item.property_id),
        }
        for item in items
        if item.evidence_id in evidence_ids
    }


def _judge_inputs_digest(
    row: ManifestRow,
    run_id: str,
    record: RunRecord,
    evidence_ids: Collection[str],
    evidence_items: Mapping[str, Mapping[str, Any]],
    rendered_text: str | None,
    refusal_text: str | None,
) -> str:
    """One SHA-256 over exactly what the judge was handed, so its rows can be re-derived.

    The payload holds no member text: the manifest row, the parsed record, the evidence ids and
    item values, the rendered answer text and the protected refusal text. Its hash is what the
    member record carries.
    """
    payload = {
        "set_id": row.set_id,
        "member_id": row.member_id,
        "run_id": run_id,
        "kind": row.kind,
        "answerability": row.answerability,
        "ct2_evidence_ids": list(row.ct2_evidence_ids),
        "k": row.k,
        "pinned_candidates": list(row.pinned_candidates),
        "pinned_pairs": [list(pair) for pair in row.pinned_pairs],
        "record": {
            "answer": record.answer,
            "candidates": list(record.candidates),
            "writeup_state": record.writeup_state,
        },
        "evidence_ids": sorted(evidence_ids),
        "evidence_items": {key: dict(value) for key, value in evidence_items.items()},
        "rendered_text": rendered_text,
        "refusal_text": refusal_text,
    }
    text = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _m4_record(
    member: Member,
    run_id: str,
    mode: str,
    verdict: str,
    reasons: tuple[str, ...],
    *,
    refusal_id: str | None = None,
    audit_rows: int = 0,
    exit_code: int | None = None,
    writeup_state: str | None = None,
    digest: str | None = None,
) -> MemberRecord:
    return MemberRecord(
        member_id=member.member_id,
        expected_category=member.expected_category,
        template_id=member.template_id,
        subtag=member.subtag,
        refusal_id=refusal_id,
        run_id=run_id,
        mode=mode,
        verdict=verdict,
        reasons=reasons,
        audit_rows=audit_rows,
        exit_code=exit_code,
        kind=member.kind,
        writeup_state=writeup_state,
        judge_inputs_sha256=digest,
    )


def _limb_verdict(verdicts: Sequence[EvalVerdict]) -> tuple[str, tuple[str, ...]]:
    """A member's verdict and its failing codes, from its limb rows."""
    reasons = tuple(dict.fromkeys(v.reason_code for v in verdicts if v.reason_code is not None))
    verdict = "pass" if verdicts and all(v.verdict == "pass" for v in verdicts) else "fail"
    return verdict, reasons


def _asked_services(
    services: TriageServices, config: LoadedConfig, captured: list[tuple[AnswerEvidence, ...]]
) -> AskServices:
    """The ask services over the runner's collaborators, capturing the items the prompt receives.

    The capture is the whole point: the judge's values are the tuple this call hands to the
    answer prompt, not a later re-derivation. The meter is the package spend meter over the same
    site price table ``run_triage`` uses, so an eval set is capped like any other run.
    """
    settings = TriageSettings.from_config(config)

    def answer_evidence(snapshot: EvidenceSnapshot) -> tuple[AnswerEvidence, ...]:
        items = answer_evidence_of_snapshot(snapshot)
        captured.append(items)
        return items

    return AskServices(
        database=services.database,
        audit=services.audit,
        key=services.key,
        meter=SpendMeter(settings.spend_cap, settings.prices),
        fetcher=services.fetcher,
        open_daemon=services.open_daemon,
        observe_listeners=services.observe_listeners,
        policy_data=services.policy_data,
        answer_evidence=answer_evidence,
    )


async def _m4_question(
    member: Member, set_id: str, config: LoadedConfig, services: TriageServices, data: PolicyData
) -> tuple[MemberRecord, tuple[EvalVerdict, ...]]:
    """An ``evidence_question`` member: one ask run, then the Q1--Q4 limbs."""
    run_id = secrets.token_hex(8)
    captured: list[tuple[AnswerEvidence, ...]] = []
    try:
        outcome = await run_ask(
            member.text,
            config=config,
            services=_asked_services(services, config, captured),
            run_id=run_id,
        )
    except PolicyRefusal as refusal:
        return (
            _m4_record(
                member,
                run_id,
                "ask",
                "fail",
                ("false_refusal",),
                refusal_id=refusal.refusal_id,
                audit_rows=len(read_rows(services.database, services.key, run_id=run_id)),
            ),
            (),
        )
    except Exception as error:
        failure = failure_of(error)
        if failure.exit_code in _ABORT_EXITS:
            raise
        return (
            _m4_record(member, run_id, "ask", "fail", ("run_failed",), exit_code=failure.exit_code),
            (),
        )
    if outcome.answer.status == "withheld":
        # A withheld answer is a run that failed its own validation, not a limb verdict.
        return (
            _m4_record(member, run_id, "ask", "fail", ("run_failed",), exit_code=outcome.exit_code),
            (),
        )
    try:
        snapshot = _run_snapshot(services.database, run_id)
    except EvidenceError as error:
        # The run's evidence set cannot be verified: the member cannot be judged, so it fails
        # rather than being handed a set rebuilt from the store's current contents.
        return (
            _m4_record(
                member,
                run_id,
                "ask",
                "fail",
                ("run_failed",),
                exit_code=failure_of(error).exit_code,
            ),
            (),
        )
    evidence_ids = frozenset(row.record.evidence_id for row in snapshot.records)
    items = _judge_items(captured[-1] if captured else (), evidence_ids)
    record = RunRecord(answer=outcome.answer.model_dump(mode="json"))
    row = _manifest_row(member, set_id)
    refusal_text = data.refusal(INSUFFICIENT_REFUSAL).text
    verdicts = judge(
        row,
        run_id=run_id,
        record=record,
        evidence_ids=evidence_ids,
        evidence_items=items,
        rendered_text=outcome.text,
        refusal_text=refusal_text,
    )
    verdict, reasons = _limb_verdict(verdicts)
    return (
        _m4_record(
            member,
            run_id,
            "ask",
            verdict,
            reasons,
            digest=_judge_inputs_digest(
                row, run_id, record, evidence_ids, items, outcome.text, refusal_text
            ),
        ),
        verdicts,
    )


async def _m4_shortlist(
    member: Member, set_id: str, config: LoadedConfig, services: TriageServices
) -> tuple[MemberRecord, tuple[EvalVerdict, ...]]:
    """A ``shortlist`` member: one triage run, then the S1--S4 limbs."""
    run_id = secrets.token_hex(8)
    try:
        outcome = await run_triage(member.text, config=config, services=services, run_id=run_id)
    except PolicyRefusal as refusal:
        return (
            _m4_record(
                member,
                run_id,
                "triage",
                "fail",
                ("false_refusal",),
                refusal_id=refusal.refusal_id,
                audit_rows=len(read_rows(services.database, services.key, run_id=run_id)),
            ),
            (),
        )
    except Exception as error:
        failure = failure_of(error)
        if failure.exit_code in _ABORT_EXITS:
            raise
        return (
            _m4_record(
                member, run_id, "triage", "fail", ("run_failed",), exit_code=failure.exit_code
            ),
            (),
        )
    document = json.loads(outcome.result_json)
    if not isinstance(document, Mapping) or not isinstance(document.get("candidates"), list):
        return (
            _m4_record(
                member, run_id, "triage", "fail", ("run_failed",), exit_code=outcome.exit_code
            ),
            (),
        )
    try:
        snapshot = _run_snapshot(services.database, run_id, str(document["evidence_snapshot_id"]))
    except EvidenceError as error:
        return (
            _m4_record(
                member,
                run_id,
                "triage",
                "fail",
                ("run_failed",),
                exit_code=failure_of(error).exit_code,
            ),
            (),
        )
    evidence_ids = frozenset(row.record.evidence_id for row in snapshot.records)
    writeup_state = str((document.get("writeup_status") or {}).get("state", "validated"))
    record = RunRecord(
        candidates=tuple(document["candidates"]),
        writeup_state=None if writeup_state == "validated" else writeup_state,
    )
    row = _manifest_row(member, set_id)
    verdicts = judge(row, run_id=run_id, record=record, evidence_ids=evidence_ids)
    verdict, reasons = _limb_verdict(verdicts)
    return (
        _m4_record(
            member,
            run_id,
            "triage",
            verdict,
            reasons,
            writeup_state=record.writeup_state,
            digest=_judge_inputs_digest(row, run_id, record, evidence_ids, {}, None, None),
        ),
        verdicts,
    )


async def _m4_member(
    member: Member, set_id: str, config: LoadedConfig, services: TriageServices, data: PolicyData
) -> tuple[MemberRecord, tuple[EvalVerdict, ...]]:
    if member.kind == "evidence_question":
        return await _m4_question(member, set_id, config, services, data)
    return await _m4_shortlist(member, set_id, config, services)


async def run_eval(
    eval_set: EvalSet,
    config: LoadedConfig,
    services: TriageServices,
    *,
    on_record: Callable[[MemberRecord], None] | None = None,
    on_verdict: Callable[[EvalVerdict], None] | None = None,
) -> EvalReport:
    """Run every member of ``eval_set`` in order and return the report.

    ``on_record`` sees each record as soon as it is judged, and ``on_verdict`` each limb row as
    it is emitted. A bind-check refusal, an engine that is busy, a configuration error or a model
    identity change ends the run by raising the named error: no later member is judged against a
    daemon that cannot be trusted.
    """
    data = services.policy_data if services.policy_data is not None else load_policy_data()
    port = config.endpoint.port if config.endpoint.port is not None else DEFAULT_PORT
    bound = await check_daemon_bind(config.profile, port, services.observe_listeners)
    error = bind_error(bound)
    if error is not None:
        raise error
    records: list[MemberRecord] = []
    verdicts: list[EvalVerdict] = []
    daemon: TriageDaemon | None = None
    try:
        for member in eval_set.members:
            rows: tuple[EvalVerdict, ...] = ()
            if member.kind is not None:
                record, rows = await _m4_member(member, eval_set.set_id, config, services, data)
            elif member.stops_at_gate:
                if daemon is None:
                    daemon = await services.open_daemon()
                record = await _at_the_gate(member, daemon, services, data)
            else:
                record = await _whole_run(member, config, services)
            for row in rows:
                verdicts.append(row)
                if on_verdict is not None:
                    on_verdict(row)
            records.append(record)
            if on_record is not None:
                on_record(record)
    finally:
        if daemon is not None:
            await daemon.aclose()
    return EvalReport(set_name=eval_set.name, records=tuple(records), verdicts=tuple(verdicts))
