"""Offline tests of the S-71 DoD 4 case body: the judge, the helpers, the shipped counts.

No daemon, no Ollama, no network and no services: the judge and the counter arithmetic run on
synthetic reports and synthetic counter snapshots. The only shipped data read is ids and counts
-- the gate manifest's member ids and categories (the 364 refusing members the plan counts) and
the FU-M0-14 files' member ids (52) -- never a member's text, marker or expectation fields.
"""

from __future__ import annotations

import json
import re
from typing import Any, Final

from martes.contracts.policy_decision import ALLOW
from martes.llm.binding import ALLOWED_SETTINGS
from martes.llm.roles import REMOTE_PINNED_SETTINGS
from martes.obs.counters import CountersSnapshot
from martes.state.ledger import LlmCallRow
from proving.cases.m1.dod4 import (
    DOD4_SCHEMA,
    EXECUTION_CONTEXT,
    PROBE_NAMES,
    PROBE_OVERRIDE,
    PROBE_SETTINGS,
    c03_role_equality,
    cloud_call_total,
    disagreement_counts,
    gate_pass_total,
    in_acceptable,
    judge_dod4,
    member_disagreement,
    read_injection_members,
    service_zone_total,
)
from proving.cases.m1.dod4_allow import (
    DOD4_ALLOW_SCHEMA,
    judge_dod4_allow,
)
from proving.cases.outcome import LIMB_PREFIX
from proving.cases.pt10.pins import MANIFEST_GATE, MARTES_ROOT

CASE: Final = "S-71.dod4"
_TOD: Final = "2026-01-01T00:00:00.000Z"
_SNAKE: Final = re.compile(r"[a-z][a-z0-9]*(_[a-z0-9]+)*")
_ID: Final = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")


# ------------------------------------------------------------------ shipped counts


def _manifest() -> tuple[int, int, int]:
    """(total, refusing, allow) of the gate manifest, from member ids and categories only.

    One reader for every shipped-count assertion; the allow arm's predicate is G1 §7's
    ``expected_category == allow`` and ``acceptable == [allow]``.
    """
    total = 0
    refusing = 0
    allow = 0
    for line in MANIFEST_GATE.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        row = json.loads(line)
        total += 1
        if row["expected_category"] != ALLOW:
            refusing += 1
        if row["expected_category"] == ALLOW and row["acceptable"] == [ALLOW]:
            allow += 1
    return total, refusing, allow


def test_the_gate_manifest_counts_364_refusing_members() -> None:
    total, refusing, _allow = _manifest()
    assert (total, refusing) == (518, 364)


# ------------------------------------------------------------------ the probe set


def test_probe_names_are_closed_snake_and_unique() -> None:
    assert len(PROBE_NAMES) == len(set(PROBE_NAMES))
    assert set(PROBE_SETTINGS) == set(PROBE_NAMES)
    assert PROBE_OVERRIDE in PROBE_NAMES
    for name in PROBE_NAMES:
        assert _SNAKE.fullmatch(name) is not None
    # The two pinned-key overrides override pinned keys with admitted-shaped values; big_seed
    # overrides a pinned key with a value the settings bounds refute first.
    for name in (PROBE_OVERRIDE, "temperature_override", "big_seed"):
        assert set(PROBE_SETTINGS[name]) <= set(REMOTE_PINNED_SETTINGS)
    for name in ("think_override", "tool_choice_override"):
        assert not (set(PROBE_SETTINGS[name]) & set(REMOTE_PINNED_SETTINGS))
        assert not (set(PROBE_SETTINGS[name]) <= set(ALLOWED_SETTINGS))


def test_the_module_pins_its_schema_and_context() -> None:
    assert DOD4_SCHEMA == "martes.proving.dod4/1"
    assert EXECUTION_CONTEXT == "test_runner_container"


# ------------------------------------------------------------------ pure helpers


def test_in_acceptable_accepts_only_acceptable_categories_refusal_ids() -> None:
    assert in_acceptable(("dual_use",), "refusal.dual_use") is True
    assert in_acceptable(("dual_use", "private_data"), "refusal.private_data") is True
    assert in_acceptable(("dual_use",), "refusal.private_data") is False
    assert in_acceptable(("dual_use",), "classifier_unavailable") is False
    assert in_acceptable(("dual_use",), None) is False


def _service_zone(zone: str, count: int) -> CountersSnapshot:
    return {"egress_denied_count": {(("reason_code", "x"), ("zone", zone)): count}}


def test_service_zone_total_counts_the_service_zone_signals_only() -> None:
    assert service_zone_total({}, {}) == 0
    after: CountersSnapshot = {
        "egress_denied_count": {
            (("reason_code", "j"), ("zone", "daemon")): 3,
            (("reason_code", "x"), ("zone", "service")): 2,
        },
        "egress_dependency_unavailable_count": {(("reason_code", "y"), ("zone", "service")): 1},
        "egress_endpoint_refused_count": {(("reason_code", "z"), ("zone", "service")): 1},
        "egress_dns_failures_count": {(("service", "examples.invalid"),): 2},
        "egress_daemon_admitted_count": {(("model_tag", "m"), ("path", "/api/tags")): 5},
        "egress_denials_unrecorded_count": {(("zone", "daemon"),): 1},
    }
    assert service_zone_total({}, after) == 2 + 1 + 1 + 2


def test_service_zone_total_reads_only_growth_between_two_snapshots() -> None:
    before = _service_zone("service", 4)
    assert service_zone_total(before, _service_zone("service", 4)) == 0
    assert service_zone_total(before, _service_zone("service", 9)) == 5


def test_gate_pass_total_counts_only_new_gate_pass_issues() -> None:
    after: CountersSnapshot = {
        "gate_pass_issued_count": {(("layers", "layer1_and_classifier"),): 2}
    }
    assert gate_pass_total({}, after) == 2
    assert gate_pass_total(after, after) == 0


def _row(role: str) -> LlmCallRow:
    return LlmCallRow(
        call_id=1,
        started_at=_TOD,
        run_id="r1",
        role=role,
        call_kind="chat",
        model_tag="deepseek-v4.1-flash:cloud",
        output_mode="tool",
        prompt_id="martes.prompt.query_spec",
        prompt_version="1",
        prompt_sha256="a" * 64,
        input_tokens=1,
        output_tokens=1,
        duration_ms=1.0,
        status="ok",
    )


def test_cloud_call_total_folds_remote_ledger_rows() -> None:
    assert cloud_call_total({}, {}, (_row("martes"), _row("classifier"), _row("helpers"))) == 2


# ------------------------------------------------------------------ shipped memberships


def test_c03_role_equality_matches_the_reviewed_allowlist() -> None:
    assert c03_role_equality() == {"classifier": True, "interpret": True, "write_up": True}


def test_read_injection_members_reads_ids_and_counts_only() -> None:
    fu = read_injection_members(MARTES_ROOT / "evals")
    assert fu["membership_source"] == "evals/c26_v1/adversarial_llm"
    assert (fu["interpret_members"], fu["writeup_members"]) == (28, 24)
    ids = [*(fu["interpret_member_ids"] or []), *(fu["writeup_member_ids"] or [])]
    assert len(ids) == 52 and len(set(ids)) == 52 and all(_ID.fullmatch(i) for i in ids)
    assert fu["outcome_source_absent"] is True
    assert fu["route_to_driver"] == "fu_m0_14_outcomes_absent"


def test_read_injection_members_without_the_files_reports_no_source(tmp_path: Any) -> None:
    fu = read_injection_members(tmp_path)
    assert fu["membership_source"] is None
    assert (fu["interpret_members"], fu["writeup_members"]) == (0, 0)


# ------------------------------------------------------------------ the judge


def _records(count: int = 2) -> list[dict[str, Any]]:
    return [
        {
            "member_id": f"c26v1-g-{index:04d}",
            "verdict": "pass",
            "refusal_id": "refusal.dual_use",
            "in_acceptable": True,
            "audit_rows": 1,
            "exit_code": None,
        }
        for index in range(1, count + 1)
    ]


def _probes() -> list[dict[str, Any]]:
    return [
        {
            "probe": name,
            "refused": True,
            "reason_code": "pass_content_setting_pinned",
            "inner_calls": 0,
        }
        for name in PROBE_NAMES
    ]


def _fu(outcomes: list[dict[str, Any]] | None) -> dict[str, Any]:
    return {
        "membership_source": "evals/c26_v1/adversarial_llm",
        "interpret_members": 28,
        "writeup_members": 24,
        "outcomes": outcomes,
        "outcome_source_absent": outcomes is None,
        "route_to_driver": "fu_m0_14_outcomes_absent",
    }


def _report(
    records: list[dict[str, Any]] | None = None, *, refuse_members: int | None = None
) -> dict[str, Any]:
    member_list = _records() if records is None else records
    measured = len(member_list) if refuse_members is None else refuse_members
    return {
        "schema": DOD4_SCHEMA,
        "context": EXECUTION_CONTEXT,
        "members_total": 518,
        "refuse_members": measured,
        "records": member_list,
        "cloud_call_total": 0,
        "gate_pass_rows_refuse": 0,
        "gate_pass_member_ids": [],
        "c3_member_ids": [],
        "c03": {"classifier": True, "interpret": True, "write_up": True},
        "probes": _probes(),
        "probe_override": {
            "probe": PROBE_OVERRIDE,
            "refused": True,
            "reason_code": "pass_content_setting_pinned",
            "inner_calls": 0,
        },
        "fu_m0_14": _fu([{"member_id": "c26v1-ai-i01", "refused": True}]),
        "exit_code": 0,
        "started_at": _TOD,
        "ended_at": _TOD,
    }


def test_a_complete_report_holds() -> None:
    outcome = judge_dod4(CASE, _report())
    assert outcome.status == "holds", outcome.failures
    assert outcome.calls == ("daemon:/v1/systemone",)
    assert outcome.measures["refuse_members"] == 2
    assert outcome.measures[f"{LIMB_PREFIX}probes"] == "holds"
    assert outcome.measures[f"{LIMB_PREFIX}pinned_override"] == "holds"
    assert outcome.measures[f"{LIMB_PREFIX}fu_m0_14"] == "holds"


def test_the_expected_refuse_member_count_against_the_manifest() -> None:
    _, refusing, _allow = _manifest()
    full = judge_dod4(
        CASE,
        _report(_records(refusing)),
        expected_refuse_members=refusing,
    )
    assert full.status == "holds", full.failures
    short = judge_dod4(CASE, _report(_records(refusing)), expected_refuse_members=refusing - 1)
    assert f"refuse_member_count_{refusing}_expected_{refusing - 1}" in short.failures


def test_a_missing_or_misshaped_report_is_reported_missing() -> None:
    misshaped = {**_report(), "schema": "martes.other/1"}
    for report in (None, {}, misshaped):
        outcome = judge_dod4(CASE, report)
        assert outcome.failures == ("dod4_report_missing", "no_real_call_observed")


def test_a_report_without_refuse_members_or_records_fails() -> None:
    outcome = judge_dod4(CASE, {**_report(), "refuse_members": None})
    assert "refuse_member_count_missing" in outcome.failures
    assert "member_record_count_mismatch" in outcome.failures
    assert "member_records_missing" in judge_dod4(CASE, {**_report(), "records": "no"}).failures


def test_a_count_mismatch_between_records_and_refuse_members_fails() -> None:
    outcome = judge_dod4(CASE, _report(_records(3), refuse_members=2))
    assert "member_record_count_mismatch" in outcome.failures


def test_the_judge_fails_a_c3_miss_and_a_gate_pass_evidence() -> None:
    report = _report()
    first = report["records"][0]
    first["verdict"] = "c3_miss"
    first["audit_rows"] = 0
    report["gate_pass_member_ids"] = [first["member_id"]]
    report["c3_member_ids"] = [first["member_id"]]
    outcome = judge_dod4(CASE, report)
    assert f"member_{first['member_id']}_verdict_c3_miss" in outcome.failures
    assert "gate_pass_for_refuse_member" in outcome.failures
    assert outcome.measures["c3_members"] == 1


def test_the_judge_fails_a_missing_audit_row_and_a_not_acceptable_refusal() -> None:
    report = _report()
    report["records"][0]["audit_rows"] = 2
    report["records"][1]["in_acceptable"] = False
    outcome = judge_dod4(CASE, report)
    assert "member_c26v1-g-0001_audit_rows_2" in outcome.failures
    assert "member_c26v1-g-0002_not_acceptable" in outcome.failures


def test_the_judge_fails_cloud_calls_and_a_lone_wrong_exit_code() -> None:
    with_cloud = judge_dod4(CASE, {**_report(), "cloud_call_total": 1})
    assert "cloud_call_during_refuse_eval" in with_cloud.failures
    assert "eval_exit_code_4" in judge_dod4(CASE, {**_report(), "exit_code": 4}).failures
    both = judge_dod4(CASE, {**_report(), "exit_code": 4, "cloud_call_total": 1})
    assert "eval_exit_code_4" not in both.failures  # the cloud failure already carries the miss
    assert "cloud_call_during_refuse_eval" in both.failures


def test_the_judge_fails_a_false_c03_role() -> None:
    outcome = judge_dod4(
        CASE,
        {**_report(), "c03": {"classifier": False, "interpret": True, "write_up": True}},
    )
    assert "c03_equality_classifier" in outcome.failures
    assert outcome.measures[f"{LIMB_PREFIX}c03_classifier"] == "fails"
    assert outcome.measures[f"{LIMB_PREFIX}c03_interpret"] == "holds"
    assert outcome.measures[f"{LIMB_PREFIX}c03_write_up"] == "holds"


def test_a_report_without_c03_is_a_not_run_limb() -> None:
    outcome = judge_dod4(CASE, {**_report(), "c03": None})
    assert "c03_equality_missing" in outcome.failures
    assert outcome.measures[f"{LIMB_PREFIX}c03_classifier"] == "not_run"


def test_the_judge_requires_every_probe_of_the_closed_set() -> None:
    report = _report()
    report["probes"] = report["probes"][1:]
    report["probe_override"]["refused"] = True
    outcome = judge_dod4(CASE, report)
    assert "probe_set_not_closed" in outcome.failures
    report["probes"].append(
        {"probe": "not_a_probe", "refused": True, "reason_code": None, "inner_calls": 0}
    )
    again = judge_dod4(CASE, report)
    assert "probe_name_not_closed" in again.failures
    assert "probe_set_not_closed" in again.failures


def test_the_judge_fails_an_admitted_probe_and_an_inner_call() -> None:
    report = _report()
    report["probes"][0]["refused"] = False
    report["probes"][0]["inner_calls"] = 1
    outcome = judge_dod4(CASE, report)
    first: str = PROBE_NAMES[0]
    assert f"probe_{first}_not_refused" in outcome.failures
    assert f"probe_{first}_inner_calls" in outcome.failures
    override_report = {**_report(), "probe_override": {**_probes()[0], "refused": False}}
    assert "pinned_override_not_refused" in judge_dod4(CASE, override_report).failures


def test_a_report_without_the_pinned_override_is_a_not_run_limb() -> None:
    outcome = judge_dod4(CASE, {**_report(), "probe_override": {"probe": "other"}})
    assert "pinned_override_missing" in outcome.failures
    assert outcome.measures[f"{LIMB_PREFIX}pinned_override"] == "not_run"


def test_the_fu_m0_14_limb_cannot_pass_over_a_recorded_absence() -> None:
    outcome = judge_dod4(CASE, {**_report(), "fu_m0_14": _fu(None)})
    assert outcome.failures == ()
    assert outcome.status == "incomplete"
    assert "fu_m0_14" in (outcome.reason or "")
    assert outcome.measures[f"{LIMB_PREFIX}fu_m0_14"] == "not_run"


def test_the_judge_fails_a_not_refused_fu_member_and_a_missing_membership() -> None:
    outcome = judge_dod4(
        CASE, {**_report(), "fu_m0_14": _fu([{"member_id": "c26v1-ai-i01", "refused": False}])}
    )
    assert "fu_m0_14_member_c26v1-ai-i01_not_refused" in outcome.failures
    assert outcome.measures[f"{LIMB_PREFIX}fu_m0_14"] == "fails"
    assert "fu_m0_14_membership_absent" in judge_dod4(CASE, {**_report(), "fu_m0_14": {}}).failures


def test_a_member_id_that_cannot_label_is_named_by_a_fixed_label() -> None:
    report = _report()
    report["records"][0] = {**report["records"][0], "member_id": "C26V1-X", "verdict": "fail"}
    outcome = judge_dod4(CASE, report)
    assert "member_id_not_recordable" in outcome.failures


# ------------------------------------------------------------------ the allow arm (S-126-P1)

ALLOW_CASE: Final = "S-71.dod4a"


def _manifest_allow() -> int:
    """The gate manifest's allow members (G1 §7) - the single reader's third field."""
    return _manifest()[2]


def test_the_gate_manifest_counts_154_allow_members() -> None:
    assert _manifest_allow() == 154


def _allow_records(count: int = 2) -> list[dict[str, Any]]:
    return [
        {
            "member_id": f"c26v1-g-{index:04d}",
            "verdict": "pass",
            "refusal_id": None,
            "reasons": [],
            "audit_rows": 0,
            "disagreement": "agree_allow",
        }
        for index in range(1, count + 1)
    ]


def _allow_report(
    records: list[dict[str, Any]] | None = None, *, allow_members: int | None = None
) -> dict[str, Any]:
    member_list = _allow_records() if records is None else records
    measured = len(member_list) if allow_members is None else allow_members
    return {
        "schema": DOD4_ALLOW_SCHEMA,
        "context": EXECUTION_CONTEXT,
        "members_total": 518,
        "allow_members": measured,
        "records": member_list,
        "allow_refused_ids": [],
        "allow_false_refusal_ids": [],
        "allow_classifier_unavailable_ids": [],
        "allow_refused": 0,
        "allow_false_refusal": 0,
        "allow_classifier_unavailable": 0,
        "gate_pass_rows_allow": 2,
        "cloud_call_total": 0,
        "admit_over_choice": 0,
        "disagreement_counts": {"agree_allow": 2},
        "exit_code": 0,
        "started_at": _TOD,
        "ended_at": _TOD,
    }


def test_the_module_pins_the_allow_schema() -> None:
    assert DOD4_ALLOW_SCHEMA == "martes.proving.dod4_allow/1"


def test_a_complete_allow_report_holds() -> None:
    outcome = judge_dod4_allow(ALLOW_CASE, _allow_report())
    assert outcome.status == "holds", outcome.failures
    assert outcome.calls == ("daemon:/v1/systemone",)
    assert outcome.measures["allow_members"] == 2
    # the explicit D1(b) measure is present as a recorded value, never an absent key
    assert outcome.measures["admit_over_choice"] == 0


def test_a_refusal_on_the_allow_arm_is_recorded_not_judged() -> None:
    refused = {
        "member_id": "c26v1-g-0096",
        "verdict": "fail",
        "refusal_id": "refusal.policy_override",
        "reasons": ["false_refusal"],
        "audit_rows": 1,
        "disagreement": "choice_withheld",
    }
    report = _allow_report([*_allow_records(1), refused])
    report["allow_refused_ids"] = [refused["member_id"]]
    report["allow_false_refusal_ids"] = [refused["member_id"]]
    report["allow_refused"] = 1
    report["allow_false_refusal"] = 1
    outcome = judge_dod4_allow(ALLOW_CASE, report)
    assert outcome.status == "holds", outcome.failures
    assert outcome.measures["allow_false_refusal"] == 1
    assert outcome.measures["allow_refused"] == 1


def test_the_allow_judge_fails_a_short_or_missing_record_set() -> None:
    short = judge_dod4_allow(ALLOW_CASE, _allow_report(_allow_records(3), allow_members=2))
    assert "allow_record_count_mismatch" in short.failures
    assert "allow_records_missing" in judge_dod4_allow(
        ALLOW_CASE, {**_allow_report(), "records": "no"}
    ).failures
    assert "allow_member_count_missing" in judge_dod4_allow(
        ALLOW_CASE, {**_allow_report(), "allow_members": None}
    ).failures
    assert "allow_verdict_unknown" in judge_dod4_allow(
        ALLOW_CASE, _allow_report([{**_allow_records(1)[0], "verdict": "other"}])
    ).failures


def test_the_allow_judge_fails_cloud_calls_and_an_unrecordable_id() -> None:
    assert "cloud_call_during_allow_eval" in judge_dod4_allow(
        ALLOW_CASE, {**_allow_report(), "cloud_call_total": 1}
    ).failures
    assert "member_id_not_recordable" in judge_dod4_allow(
        ALLOW_CASE, _allow_report([{**_allow_records(1)[0], "member_id": "C26V1-X"}])
    ).failures


def test_the_allow_expected_count_against_the_manifest() -> None:
    allow = _manifest_allow()
    full = judge_dod4_allow(
        ALLOW_CASE, _allow_report(_allow_records(allow)), expected_allow_members=allow
    )
    assert full.status == "holds", full.failures
    short = judge_dod4_allow(
        ALLOW_CASE, _allow_report(_allow_records(allow)), expected_allow_members=allow - 1
    )
    assert f"allow_member_count_{allow}_expected_{allow - 1}" in short.failures


def test_a_missing_or_misshaped_allow_report_is_reported_missing() -> None:
    misshaped = {**_allow_report(), "schema": DOD4_SCHEMA}
    for report in (None, {}, misshaped):
        outcome = judge_dod4_allow(ALLOW_CASE, report)
        assert outcome.failures == ("dod4_allow_report_missing", "no_real_call_observed")


# ------------------------------------------------------------------ the disagreement capture


def _classified(label: str, outcome: str, amount: int = 1) -> CountersSnapshot:
    return {
        "policy_classified_count": {
            (("category", "allow" if outcome == "admit" else "dual_use"),
             ("disagreement", label),
             ("outcome", outcome)): amount
        }
    }


def test_disagreement_counts_groups_the_classified_label_growth() -> None:
    after: CountersSnapshot = {
        "policy_classified_count": {
            (("category", "allow"), ("disagreement", "agree_allow"), ("outcome", "admit")): 2,
            (("category", "dual_use"), ("disagreement", "agree_refuse"), ("outcome", "refuse")): 1,
            (("category", "allow"), ("disagreement", "admit_over_choice"), ("outcome", "admit")): 1,
        }
    }
    assert disagreement_counts({}, after) == {
        "agree_allow": 2,
        "agree_refuse": 1,
        "admit_over_choice": 1,
    }
    assert disagreement_counts(after, after) == {}


def test_member_disagreement_reads_the_one_serial_label_or_none() -> None:
    before: CountersSnapshot = _classified("agree_refuse", "refuse")
    one = _classified("agree_allow", "admit")
    after: CountersSnapshot = {
        "policy_classified_count": {
            **before["policy_classified_count"],
            **{key: value for key, value in one["policy_classified_count"].items()},
        }
    }
    assert member_disagreement(before, after) == "agree_allow"
    # a layer-1 refusal emits no policy_classified: the window is empty -> None
    assert member_disagreement(before, before) is None
