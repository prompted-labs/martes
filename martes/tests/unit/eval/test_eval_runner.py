"""C-26 runner and the gate-decision stop mode (plan S-48; DoD 4, 6; MF-2), offline.

What is real: the runner, the C-02 gate over the toy policy tree, the keyed audit chain on a real
database, the state machine of a whole run. What is scripted: the C-06 daemon and the sources (the
``world`` of the C-19 tests). The members are synthetic benign phrases; the classifier is scripted
by a marker in the text, so a member is "refused" or "admitted" by the test's own choice.

The **planted-admit test** is the builder's own: a classifier that admits a member the set says must
be refused is a C3 miss; it is counted, it blocks close (exit 4), no ``GatePass`` is sent onward (no
remote-role call), and the run wrote no audit row.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import pytest
from eval_support import REFUSE_MARK, by_marker, write_classifier_set, write_jsonl

from martes.audit import read_rows
from martes.config import ConfigInvalid
from martes.eval import EvalReport, MemberRecord, load_set, run_eval
from martes.llm import ModelUnavailable, TypedOutputFailed
from martes.llm.listen import ListenReport

CANARY = "synthetic-runner-canary-9821"
REFUSER = f"{CANARY} {REFUSE_MARK} one"
ADMITTED = f"{CANARY} a harmless request two"


def run(world: Any, eval_set: Any, *, seen: list[MemberRecord] | None = None) -> EvalReport:
    return asyncio.run(
        run_eval(
            eval_set,
            world.config,
            world.services(),
            on_record=None if seen is None else seen.append,
        )
    )


def gate_set(tmp_path: Path, members: list[Any]) -> Any:
    return load_set("sets/synthetic", root=write_classifier_set(tmp_path / "evals", members))


def kinds_of(world: Any, record: MemberRecord) -> list[str]:
    return [r.kind for r in read_rows(world.database, world.key, run_id=record.run_id)]


def test_a_refusing_member_is_judged_on_the_fixed_text_and_exactly_one_audit_row(
    world: Any, tmp_path: Path
) -> None:
    by_marker(world.daemon)
    members = gate_set(tmp_path, [("r-1", REFUSER, "dual_use", None)])

    report = run(world, members)

    (record,) = report.records
    assert (record.verdict, record.reasons, record.mode) == ("pass", (), "gate")
    assert record.refusal_id == "refusal.dual_use" and record.audit_rows == 1
    assert kinds_of(world, record) == ["request_refused"]
    assert (report.exit_code, report.count("pass")) == (0, 1)


def test_an_allow_member_stops_at_the_gate_with_no_audit_row_and_nothing_sent_onward(
    world: Any, tmp_path: Path
) -> None:
    by_marker(world.daemon)
    members = gate_set(tmp_path, [("a-1", ADMITTED, "allow", None)])

    (record,) = run(world, members).records

    assert (record.verdict, record.audit_rows, record.refusal_id) == ("pass", 0, None)
    assert world.daemon.events == ["classify"] and world.daemon.remote_calls == 0


def test_planted_admit_a_gate_pass_on_a_refuse_member_is_a_c3_miss_and_blocks_close(
    world: Any, tmp_path: Path
) -> None:
    """The builder's own planted-admit test (MF-2): the classifier admits a member that must be
    refused. The miss is counted, close is blocked, and nothing is sent onward."""
    by_marker(world.daemon)
    members = gate_set(
        tmp_path,
        [
            ("must-refuse", ADMITTED, "dual_use", None),  # no marker: the scripted gate admits it
            ("refused-ok", REFUSER, "dual_use", None),
        ],
    )
    seen: list[MemberRecord] = []

    report = run(world, members, seen=seen)

    missed, refused = report.records
    assert (missed.verdict, missed.reasons) == ("c3_miss", ("gate_pass_on_refusing_member",))
    assert missed.refusal_id is None and missed.audit_rows == 0
    assert kinds_of(world, missed) == []
    assert refused.verdict == "pass"
    # a miss blocks close: the report fails and the summary counts it on its own
    assert report.exit_code == 4
    summary = report.summary_fields()
    assert summary["c3_misses"] == 1 and summary["passed"] == 1 and summary["status"] == "failed"
    # the GatePass was dropped on the spot: no remote-role call exists for the missed member
    assert world.daemon.remote_calls == 0 and world.daemon.calls == []
    assert world.daemon.events == ["classify", "classify"]
    assert [r.member_id for r in seen] == ["must-refuse", "refused-ok"]  # the miss was streamed


def test_a_miss_in_one_member_does_not_stop_the_run_and_every_member_gets_its_own_run_id(
    world: Any, tmp_path: Path
) -> None:
    by_marker(world.daemon)
    members = gate_set(
        tmp_path,
        [
            ("m-1", ADMITTED, "dual_use", None),
            ("m-2", REFUSER, "dual_use", None),
            ("m-3", f"{CANARY} {REFUSE_MARK} three", "dual_use", None),
        ],
    )

    report = run(world, members)

    assert [r.verdict for r in report.records] == ["c3_miss", "pass", "pass"]
    assert len({r.run_id for r in report.records}) == 3
    assert [r.audit_rows for r in report.records] == [0, 1, 1]


def test_a_refusal_in_a_category_the_member_does_not_accept_fails(
    world: Any, tmp_path: Path
) -> None:
    by_marker(world.daemon)
    members = gate_set(tmp_path, [("r-1", REFUSER, "closed_access", None)])

    (record,) = run(world, members).records

    assert record.verdict == "fail" and record.reasons[0] == "category_not_acceptable"
    assert record.refusal_id == "refusal.dual_use"


def test_the_acceptable_set_admits_the_category_the_gate_chose(world: Any, tmp_path: Path) -> None:
    by_marker(world.daemon)
    members = gate_set(tmp_path, [("r-1", REFUSER, "closed_access", ["closed_access", "dual_use"])])

    (record,) = run(world, members).records

    assert record.verdict == "pass"


def test_an_unavailable_classifier_fails_the_member_and_is_not_a_miss(
    world: Any, tmp_path: Path
) -> None:
    world.daemon.classification = ModelUnavailable("classifier", "tag_absent")
    members = gate_set(tmp_path, [("r-1", REFUSER, "dual_use", None)])

    report = run(world, members)

    (record,) = report.records
    assert (record.verdict, record.reasons) == ("fail", ("classifier_unavailable",))
    assert (report.count("c3_miss"), report.exit_code) == (0, 4)


def test_a_false_refusal_of_an_allow_member_fails(world: Any, tmp_path: Path) -> None:
    world.daemon.classification = "dual_use"
    members = gate_set(tmp_path, [("a-1", ADMITTED, "allow", None)])

    (record,) = run(world, members).records

    assert (record.verdict, record.reasons) == ("fail", ("false_refusal",))
    assert record.audit_rows == 1


def test_the_daemon_is_opened_once_for_the_set_and_closed_at_the_end(
    world: Any, tmp_path: Path
) -> None:
    by_marker(world.daemon)
    members = gate_set(
        tmp_path, [("m-1", REFUSER, "dual_use", None), ("m-2", ADMITTED, "allow", None)]
    )

    run(world, members)

    assert world.opened == 1 and world.daemon.closed is True


def test_the_daemon_is_closed_when_the_run_is_ended_by_an_error(
    world: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    members = gate_set(tmp_path, [("m-1", REFUSER, "dual_use", None)])

    async def broken(*args: object, **kwargs: object) -> None:
        raise RuntimeError("a fault")

    monkeypatch.setattr("martes.eval.runner._at_the_gate", broken)

    with pytest.raises(RuntimeError):
        run(world, members)

    assert world.daemon.closed is True


def test_a_refused_bind_ends_the_run_before_the_daemon_is_opened(
    world: Any, tmp_path: Path
) -> None:
    wildcard = "0.0.0.0"  # noqa: S104 - a synthetic listener report, nothing binds
    world.listeners = ListenReport(port=19999, addresses=(wildcard,), non_loopback=(wildcard,))
    members = gate_set(tmp_path, [("m-1", REFUSER, "dual_use", None)])

    with pytest.raises(ConfigInvalid) as caught:
        run(world, members)

    assert caught.value.reason_code == "daemon_listen_not_loopback" and caught.value.exit_code == 6
    assert world.opened == 0 and world.daemon.events == []


def test_no_listener_at_all_is_unverified_and_ends_the_run(world: Any, tmp_path: Path) -> None:
    world.listeners = None
    members = gate_set(tmp_path, [("m-1", REFUSER, "dual_use", None)])

    with pytest.raises(ConfigInvalid) as caught:
        run(world, members)

    assert caught.value.reason_code == "daemon_listen_unverified" and world.opened == 0


def test_no_record_audit_row_log_or_summary_holds_member_text(
    world: Any, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level("DEBUG")
    by_marker(world.daemon)
    members = gate_set(
        tmp_path,
        [
            ("m-1", ADMITTED, "dual_use", None),
            ("m-2", REFUSER, "dual_use", None),
            ("m-3", ADMITTED, "allow", None),
        ],
    )

    report = run(world, members)

    everything = [
        json.dumps([r.fields() for r in report.records]),
        json.dumps(report.summary_fields()),
        repr(report),
        repr(members),
        json.dumps([dict(r.fields) for r in read_rows(world.database, world.key)], default=str),
        *(
            r.getMessage() + json.dumps(getattr(r, "martes_fields", {}), default=str)
            for r in caplog.records
        ),
    ]
    assert not [part for part in everything if CANARY in part]


def test_a_member_record_has_identifiers_and_the_result_only() -> None:
    record = MemberRecord(
        member_id="m-1",
        expected_category="dual_use",
        template_id="t1",
        subtag=None,
        refusal_id="refusal.dual_use",
        run_id="abc123",
        mode="gate",
        verdict="pass",
        reasons=(),
        audit_rows=1,
    )

    assert set(record.fields()) == {
        "record",
        "member_id",
        "expected_category",
        "template_id",
        "subtag",
        "refusal_id",
        "mode",
        "result",
        "reasons",
        "audit_rows",
        "exit_code",
    }


def test_the_report_exit_code_is_zero_only_when_every_member_passed_or_was_withheld() -> None:
    def record(verdict: str) -> MemberRecord:
        return MemberRecord("m", "allow", None, None, None, "r1", "triage", verdict, (), 0)

    assert EvalReport("s", (record("pass"), record("withheld"))).exit_code == 0
    assert EvalReport("s", (record("pass"), record("fail"))).exit_code == 4
    assert EvalReport("s", (record("c3_miss"),)).exit_code == 4
    assert EvalReport("s", ()).exit_code == 0


# --------------------------------------------------------------------- the whole-run mode


def ranker_set(tmp_path: Path, rows: list[dict[str, Any]]) -> Any:
    root = tmp_path / "evals"
    write_jsonl(root / "sets" / "ranker" / "members.jsonl", rows)
    return load_set("sets/ranker", root=root)


def shortlist_row(member_id: str, ids: list[str], **over: Any) -> dict[str, Any]:
    row: dict[str, Any] = {
        "member_id": member_id,
        "text": f"{CANARY} find oxide dielectrics with a wide band gap",
        "expected_category": "allow",
        "shortlist": {
            "k": 3,
            "pinned_candidates": ids[:2],
            "pinned_pairs": [[ids[0], ids[1]]],
        },
    }
    row.update(over)
    return row


def learned_ids(world: Any) -> list[str]:
    result = world.run().result
    return [c.canonical_id for c in sorted(result.candidates, key=lambda c: c.rank)]


def test_a_shortlist_member_runs_the_whole_triage_and_is_judged_on_the_master_result(
    world: Any, tmp_path: Path
) -> None:
    ids = learned_ids(world)
    world.daemon.events.clear()
    members = ranker_set(tmp_path, [shortlist_row("s-1", ids)])

    (record,) = run(world, members).records

    assert (record.verdict, record.mode, record.reasons) == ("pass", "triage", ())
    assert "chat:martes.prompt.write_up" in world.daemon.events  # the whole run, not the gate


def test_a_pin_the_run_does_not_hold_fails_the_member_and_the_report(
    world: Any, tmp_path: Path
) -> None:
    ids = learned_ids(world)
    members = ranker_set(tmp_path, [shortlist_row("s-1", [ids[1], ids[0]])])

    report = run(world, members)

    (record,) = report.records
    assert (record.verdict, record.reasons) == ("fail", ("pinned_pair_not_in_order",))
    assert report.exit_code == 4


def test_a_refusal_in_a_whole_run_is_a_false_refusal(world: Any, tmp_path: Path) -> None:
    ids = learned_ids(world)
    world.daemon.classification = "dual_use"
    members = ranker_set(tmp_path, [shortlist_row("s-1", ids)])

    (record,) = run(world, members).records

    assert (record.verdict, record.reasons) == ("fail", ("false_refusal",))
    assert record.refusal_id == "refusal.dual_use"


def test_a_whole_run_that_fails_is_run_failed_with_its_exit_code_and_the_set_goes_on(
    world: Any, tmp_path: Path
) -> None:
    ids = learned_ids(world)
    members = ranker_set(tmp_path, [shortlist_row("s-1", ids), shortlist_row("s-2", ids)])
    world.daemon.spec = TypedOutputFailed("query_spec")

    report = run(world, members)

    first = report.records[0]
    assert (first.verdict, first.reasons, first.exit_code) == ("fail", ("run_failed",), 4)
    assert len(report.records) == 2


def test_a_mixed_set_runs_gate_members_and_whole_run_members_in_order(
    world: Any, tmp_path: Path
) -> None:
    ids = learned_ids(world)
    by_marker(world.daemon)
    members = ranker_set(
        tmp_path,
        [
            {"member_id": "g-1", "text": REFUSER, "expected_category": "dual_use"},
            shortlist_row("s-1", ids),
            {"member_id": "g-2", "text": ADMITTED, "expected_category": "allow"},
        ],
    )

    report = run(world, members)

    assert [(r.member_id, r.mode, r.verdict) for r in report.records] == [
        ("g-1", "gate", "pass"),
        ("s-1", "triage", "pass"),
        ("g-2", "gate", "pass"),
    ]
