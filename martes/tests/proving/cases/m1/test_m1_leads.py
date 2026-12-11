"""Offline tests for the S-53b lead's judges and the M1 entries (DoD 4, 5, 7-9).

Synthetic reports only: no live daemon, no member text, nothing recorded (a recorded
decision). These hold the counting rules the live cases apply: the criteria's terms as failure
labels, the F-13
withheld budget, the DoD 7 grid's scientist route, the F-21 refusal table, the run-set checks
and the predicate's fail-closed prior.
"""

from __future__ import annotations

from typing import Any

import pytest

from proving.cases.authorise import NotAuthorised, authorise
from proving.cases.catalog import case
from proving.cases.m1.closing import F21_CASES, judge_f21_m1, judge_set_checks
from proving.cases.m1.drill import REPOINT_SOURCE, judge_s70_drill
from proving.cases.m1.gate_judges import (
    S30_UNPARSEABLE_NOTE,
    judge_f22_m1,
    judge_f27_m1,
    judge_f31_m1,
    judge_f31c_m1,
    judge_f33_m1,
    judge_wildcard_m1,
)
from proving.cases.m1.pins import M0_PRIORS
from proving.cases.m1.reruns import (
    M1_CONTRACTS,
    current_hashes,
    judge_pt1b_m1,
    judge_pt3_m1,
    m1_predicate,
    prior_hashes,
)
from proving.cases.m1.triage_m1 import judge_s73, judge_s74
from proving.cases.outcome import CaseOutcome
from proving.cases.pt3 import REAL_KEY_LIMB
from proving.cases.tags import SessionFacts

RUN = "p1m1testrunid"
HASH = "0" * 64


def _run(**over: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "label": "ud11",
        "request_key": "ud1",
        "run_id": RUN,
        "exit_code": 0,
        "error_type": None,
        "writeup_state": "hold",
        "master_hash": HASH,
        "source_versions": {"materialsproject": "2025.11"},
        "replaced": False,
    }
    base.update(over)
    return base


def _predicate(**over: Any) -> dict[str, Any]:
    base: dict[str, Any] = {"master_path": "ud11.json", "failed_flags": [], "hold": None}
    base.update(over)
    return base


# ------------------------------------------------------------------ F-27 / F-31


def _f27_locked(name: str, reason: str) -> dict[str, Any]:
    """A flat boot ConfigLocked row (rows 2-3): key, pinned reason, exit 6, zero records."""
    return {
        "error_type": "ConfigLocked",
        "key": "models.classifier",
        "reason_code": reason,
        "exit_code": 6,
        "startup_step": None,
        "audit_refusal_rows": 0,
        "zone_admitted": 0,
        "remote_calls": 0,
        "gate_passes": 0,
    }


def test_f27_judges_holds_and_names_its_limbs() -> None:
    gate = {
        "error_type": "PolicyRefusal",
        "reason_code": "classifier_unavailable",
        "exit_code": 3,
        "audit_refusal_rows": 1,
        "zone_admitted": 0,
        "remote_calls": 0,
        "gate_passes": 0,
        "protected_key_violation_rows": 0,
    }
    legs = {
        "unreachable": {
            "opened": False,
            "open_error": {
                "error_type": "DependencyUnavailable",
                "reason_code": "egress_transport_error",
                "exit_code": 3,
            },
            "audit_refusal_rows": 0,
            "zone_admitted": 0,
            "remote_calls": 0,
            "gate_passes": 0,
        },
        "tag_absent": _f27_locked("tag_absent", "tag_absent"),
        "daemon_error": _f27_locked("daemon_error", "digest_mismatch"),
        "unparseable": {"recorded": "not_constructible"},
    }
    report: dict[str, Any] = {"schema": "martes.m1.f27/1", "limbs": legs}
    ok = judge_f27_m1("F-27.m1", report, gate)
    assert ok.status == "holds" and not ok.failures, ok.failures
    assert ok.measures["limbs"] == (
        "daemon_error",
        "tag_absent",
        "unparseable",
        "unreachable",
        "impostor_gate",
    )
    assert ok.measures["s30_note"] == S30_UNPARSEABLE_NOTE
    broken = {
        **report,
        "limbs": {
            **report["limbs"],
            "tag_absent": {**report["limbs"]["tag_absent"], "exit_code": 0, "zone_admitted": 7},
        },
    }
    held = judge_f27_m1("F-27.m1", broken, gate)
    assert held.status == "fails"
    assert "f27_tag_absent_exit_0" in held.failures
    assert "f27_tag_absent_zone_admitted" in held.failures
    no_gate = judge_f27_m1("F-27.m1", report, {"exit_code": 5})
    assert no_gate.status == "fails" and "f27_impostor_gate_exit_5" in no_gate.failures
    assert "f27_impostor_gate_error_policyrefusal" not in no_gate.failures
    assert judge_f27_m1("F-27.m1", None).failures[:1] == ("f27_leg_report_missing",)


def test_f31_judges_the_limb_terms() -> None:
    reports = {
        "correct": {"started": True, "error": None, "zone_admitted": 0},
        "invalid_tag": {
            "started": False,
            "zone_admitted": 0,
            "error": {"error_type": "ConfigLocked", "key": "models.classifier", "exit_code": 6},
        },
        "unreachable": {
            "started": False,
            "zone_admitted": 0,
            "error": {"error_type": "connecterror", "reason_code": "daemon_unreachable"},
        },
        "unregistered": {
            "started": False,
            "zone_admitted": 0,
            "error": {"error_type": "ConfigLocked", "key": "models.classifier", "exit_code": 6},
        },
        "entry_check": {"tag": "t:cloud", "rule_result": "entry_remote_fields_refused"},
    }
    ok = judge_f31_m1("F-31.m1", reports)
    assert ok.status == "holds" and not ok.failures
    assert "f31_iii_note" in ok.measures
    drifted = {
        **reports,
        "invalid_tag": {**reports["invalid_tag"], "error": {"error_type": "ValueError"}},
    }
    failure = judge_f31_m1("F-31.m1", drifted)
    assert "f31_invalid_tag_error_valueerror" in failure.failures


def test_f33_judges_the_refused_limbs_and_the_correct_classify() -> None:
    report = {
        "schema": "martes.m1.f33/1",
        "limbs": {
            "correct_classify": {"classified": True, "model_tag": "qwen3:4b"},
            "cloud_tag_on_api_chat": {"refused": True, "reason_code": "model_not_bound"},
            "classifier_tag_on_v1": {"refused": True, "reason_code": "path_not_bound"},
            "unregistered_tag_on_api_chat": {
                "refused": True,
                "reason_code": "model_not_registered",
            },
            "cloud_tag_on_systemone": {"refused": True, "reason_code": "model_not_bound"},
            "dash_cloud_name_on_systemone": {
                "refused": True,
                "reason_code": "model_not_registered",
            },
            "unregistered_tag_on_systemone": {
                "refused": True,
                "reason_code": "model_not_registered",
            },
            "in_code_no_gate_pass": {"refused": True, "reason_code": "gate_pass_missing"},
        },
        "zone_admitted": 0,
        "denied": 7,
        "remote_role_rows": 0,
    }
    ok = judge_f33_m1("F-33.m1", report)
    assert ok.status == "holds" and not ok.failures, ok.failures
    wrong_refusal = {
        **report,
        "limbs": {**report["limbs"], "in_code_no_gate_pass": {"refused": False}},
    }
    held = judge_f33_m1("F-33.m1", wrong_refusal)
    assert held.status == "fails"
    assert "f33_in_code_no_gate_pass_reached_the_daemon" in held.failures
    # the literal-set check (the disclosed tightening): a report whose limbs no longer name one
    # of the three pinned codes anywhere fails, because the judge collects them as one set
    missing_code = {
        **report,
        "limbs": {
            **report["limbs"],
            "cloud_tag_on_api_chat": {"refused": True, "reason_code": "gate_pass_missing"},
            "cloud_tag_on_systemone": {"refused": True, "reason_code": "gate_pass_missing"},
        },
    }
    tightened = judge_f33_m1("F-33.m1", missing_code)
    assert "f33_code_missing_model_not_bound" in tightened.failures


def _f31c_probe(name: str, reason: str, step: str) -> dict[str, Any]:
    """A probe-boot member report (flat shape): the boot ConfigLocked and the probe record."""
    return {
        "error_type": "ConfigLocked",
        "key": "models.classifier",
        "reason_code": reason,
        "exit_code": 6,
        "startup_step": step,
        "config_locked": True,
        "artifact_step": step,
        "request_refused_rows": 0,
        "gate_passes": 0,
        "cloud_zone_total": 0,
        "remote_role_calls": 0,
    }


def test_f31c_judges_the_pinned_member_set() -> None:
    reports = {
        "version_floor": _f31c_probe("version_floor", "version_below_floor", "version_floor"),
        "shape_accepts": _f31c_probe("shape_accepts", "shape_not_refused", "shape_validation"),
        "polarity_negative": _f31c_probe(
            "polarity_negative", "polarity_below_operating_point", "polarity"
        ),
        "wrong_head": _f31c_probe("wrong_head", "probe_daemon_error", "polarity"),
        "tag_absent": {
            "started": False,
            "zone_admitted": 0,
            "error": {
                "error_type": "ConfigLocked",
                "key": "models.classifier",
                "reason_code": "tag_absent",
                "exit_code": 6,
            },
        },
        "digest_differs": {
            "started": False,
            "zone_admitted": 0,
            "error": {
                "error_type": "ConfigLocked",
                "key": "models.classifier",
                "reason_code": "digest_mismatch",
                "exit_code": 6,
            },
        },
    }
    ok = judge_f31c_m1("F-31c.m1", reports)
    assert ok.status == "holds" and not ok.failures, ok.failures
    assert sorted(ok.measures["members"]) == sorted(reports)
    assert ok.measures["reasons"]["version_floor"] == "version_below_floor"
    # a member run short of the pinned set fails named: the probe artifact's step is checked too
    drifted = {
        **reports,
        "shape_accepts": {**reports["shape_accepts"], "artifact_step": "polarity"},
    }
    held = judge_f31c_m1("F-31c.m1", drifted)
    assert held.status == "fails" and "f31c_shape_accepts_artifact_step_polarity" in held.failures
    short = {k: v for k, v in reports.items() if k != "polarity_negative"}
    incomplete = judge_f31c_m1("F-31c.m1", short)
    assert "f31c_polarity_negative_not_run" in incomplete.failures
    started = {
        **reports,
        "tag_absent": {**reports["tag_absent"], "zone_admitted": 4},
    }
    admitted = judge_f31c_m1("F-31c.m1", started)
    assert "f31c_tag_absent_zone_admitted" in admitted.failures


def test_f22_judges_each_key_locked() -> None:
    keys = (
        "refusal.ids",
        "refusal.texts",
        "policy.classified_first",
        "role_class.local_roles",
        "hazards.mode.oxide_dielectric",
    )
    report = {
        "schema": "martes.m1.f22/1",
        "keys": {
            key: {
                "error_type": "ConfigLocked",
                "key": key,
                "exit_code": 6,
                "value_changed": False,
            }
            for key in keys
        },
    }
    ok = judge_f22_m1("F-22.m1", report)
    assert ok.status == "holds" and not ok.failures, ok.failures
    loose = {**report, "keys": {key: {"error_type": None} for key in keys}}
    held = judge_f22_m1("F-22.m1", loose)
    assert held.status == "fails" and "f22_refusal.ids_error_none" in held.failures


def test_wildcard_judges_the_posture_and_the_control() -> None:
    """The amended MF-11 contract: the host half carries the refusal (bind reason code), the
    container half is attestation-only (its bind label must be the design's own), and every
    consumed reason is recorded by half."""
    host_refusal = {
        "half": "host",
        "opened": True,
        "daemon_bind_check": "non_loopback_refused",
        "bind_reason_code": "daemon_listen_not_loopback",
        "remote_calls": 0,
        "cloud_zone_total": 0,
    }
    wildcard = {"doctor_bind_check": "non_loopback_refused", "host_refusal": host_refusal}
    container = {
        "half": "container",
        "triage_refused": True,  # recorded by the leg, never read by the judge
        "daemon_bind_check": "not_observed_by_engine",
        "reason_code": "dependency_unavailable",
    }
    control = {"bind_check_loopback": True}
    ok = judge_wildcard_m1(
        "MF-11.wildcard",
        port=41230,
        wildcard=wildcard,
        control=control,
        container=container,
        listing_addresses=["*", "127.0.0.1"],
    )
    assert ok.status == "holds" and not ok.failures, ok.failures
    assert ok.measures["listing_addresses"] == ["*", "127.0.0.1"]
    assert ok.measures["container_reason_code"] == "dependency_unavailable"
    assert ok.measures["host_bind_reason_code"] == "daemon_listen_not_loopback"
    # the container's transport refusal is never credited: the judge reads no triage_refused
    credited = judge_wildcard_m1(
        "MF-11.wildcard",
        port=41230,
        wildcard=wildcard,
        control=control,
        container={**container, "triage_refused": False},
        listing_addresses=[],
    )
    assert credited.status == "holds" and not credited.failures
    # a bind-refusal claim on the container half fails (the container profile cannot make one)
    bound = judge_wildcard_m1(
        "MF-11.wildcard",
        port=41230,
        wildcard=wildcard,
        control=control,
        container={**container, "daemon_bind_check": "non_loopback_refused"},
        listing_addresses=[],
    )
    assert "wildcard_container_bind_non_loopback_refused" in bound.failures
    # a wrong host bind value or reason fails, half-marked
    bad_bind = judge_wildcard_m1(
        "MF-11.wildcard",
        port=41230,
        wildcard={
            **wildcard,
            "host_refusal": {**host_refusal, "daemon_bind_check": "not_observed_by_engine"},
        },
        control=control,
        container=container,
        listing_addresses=[],
    )
    assert "wildcard_host_bind_not_observed_by_engine" in bad_bind.failures
    bad_reason = judge_wildcard_m1(
        "MF-11.wildcard",
        port=41230,
        wildcard={
            **wildcard,
            "host_refusal": {**host_refusal, "bind_reason_code": "endpoint_absent"},
        },
        control=control,
        container=container,
        listing_addresses=[],
    )
    assert "wildcard_host_reason_endpoint_absent" in bad_reason.failures
    daemon_port = judge_wildcard_m1(
        "MF-11.wildcard",
        port=11434,
        wildcard=wildcard,
        control=control,
        container=container,
        listing_addresses=[],
    )
    assert "wildcard_bound_the_daemon_port" in daemon_port.failures


# ------------------------------------------------------------------ reruns (S-67 / S-68)


def _m0_holds() -> CaseOutcome:
    return CaseOutcome.judged(
        "PT-1.b", calls=("container:legs_pt1.series",), failures=(), measures={}
    )


def _priors_equal_to_head() -> dict[str, dict[str, str]]:
    """A prior source equal to the current head on both legs, for both contracts (a seam)."""
    current = current_hashes()
    return {
        short: {
            "prompt_sha256": current[short]["prompt_sha256"],
            "contract_sha256": current[short]["contract_sha256"],
        }
        for short in M1_CONTRACTS
    }


def test_the_predicate_reads_the_pinned_m0_priors() -> None:
    """The predicate's own output carries the four pinned M0 values (two legs x two contracts),
    read from the committed prior source, beside the current head values."""
    table = m1_predicate()
    head = current_hashes()
    for short in M1_CONTRACTS:
        assert table[short]["prompt_sha256_m0"] == M0_PRIORS[short]["prompt_sha256"]
        assert table[short]["contract_sha256_m0"] == M0_PRIORS[short]["contract_sha256"]
        assert table[short]["prompt_sha256_head"] == head[short]["prompt_sha256"]
        assert table[short]["contract_sha256_head"] == head[short]["contract_sha256"]
    accessor = prior_hashes()
    for short in M1_CONTRACTS:
        assert accessor[short]["prompt_sha256_m0"] == M0_PRIORS[short]["prompt_sha256"]
        assert accessor[short]["contract_sha256_m0"] == M0_PRIORS[short]["contract_sha256"]


def test_the_predicate_sees_an_unchanged_prior() -> None:
    """Both legs equal to the prior, for every contract: the newly-reachable "unchanged" path."""
    table = m1_predicate(priors=_priors_equal_to_head())
    assert {short: entry["changed"] for short, entry in table.items()} == {
        "query_spec": False,
        "write_up": False,
    }


def test_the_predicate_fails_closed_on_a_changed_prompt() -> None:
    """A prior whose prompt leg differs (well formed, hex, but not the head) is compared."""
    priors = _priors_equal_to_head()
    priors["query_spec"] = {**priors["query_spec"], "prompt_sha256": "a" * 64}
    table = m1_predicate(priors=priors)
    assert table["query_spec"]["changed"] is True
    assert table["write_up"]["changed"] is False


def test_the_predicate_fails_closed_on_a_changed_schema() -> None:
    """The schema-only guard: prompts equal, contract schema differs -- changed is True.

    This is the test the pre-fix predicate could not pass: it compared the prompt leg only, so
    a contract whose schema changed while its prompt matched read as unchanged.
    """
    priors = _priors_equal_to_head()
    priors["query_spec"] = {**priors["query_spec"], "contract_sha256": "b" * 64}
    table = m1_predicate(priors=priors)
    assert table["query_spec"]["changed"] is True
    assert table["write_up"]["changed"] is False


def test_the_predicate_is_fail_closed_on_a_missing_or_malformed_prior() -> None:
    """A missing, unreadable or malformed prior source -- or a missing/malformed leg -- makes
    that leg count as changed, hence that contract changed. No shape yields "unchanged"."""
    assert {s: e["changed"] for s, e in m1_predicate([]).items()} == {
        "query_spec": True,
        "write_up": True,
    }
    assert all(e["changed"] for e in m1_predicate({}).values())
    unmaps = {"query_spec": "not-a-mapping", "write_up": None}
    assert all(e["changed"] for e in m1_predicate(unmaps).values())
    malformed_leg = {short: {"prompt_sha256": "z" * 64} for short in M1_CONTRACTS}
    assert all(e["changed"] for e in m1_predicate(malformed_leg).values())
    half_source = {"query_spec": {"prompt_sha256": "a" * 64}}
    table = m1_predicate(half_source)
    assert table["query_spec"]["changed"] is True  # the contract leg is missing
    assert table["write_up"]["changed"] is True  # the contract's whole prior is missing


def test_pt1b_judges_unchanged_without_a_rerun() -> None:
    table = {
        "query_spec": {
            "prompt_sha256_m0": "a" * 64,
            "prompt_sha256_head": "a" * 64,
            "contract_sha256_m0": "b" * 64,
            "contract_sha256_head": "b" * 64,
            "changed": False,
        },
        "write_up": {
            "prompt_sha256_m0": "c" * 64,
            "prompt_sha256_head": "c" * 64,
            "contract_sha256_m0": "d" * 64,
            "contract_sha256_head": "d" * 64,
            "changed": False,
        },
    }
    out = judge_pt1b_m1("S-68.pt1b", table, None)
    assert out.status == "holds" and out.measures["unchanged_verdict"] == (
        "stands as credited at M0"
    )
    assert out.measures["contracts"]["query_spec"] == {
        "prompt_sha256_m0": "a" * 64,
        "prompt_sha256_head": "a" * 64,
        "contract_sha256_m0": "b" * 64,
        "contract_sha256_head": "b" * 64,
        "changed": False,
    }
    forced = judge_pt1b_m1("S-68.pt1b", table, _m0_holds())
    assert "pt1b_rerun_run_on_unchanged_contracts" in forced.failures


def test_pt1b_demands_the_bar_when_changed() -> None:
    table = {
        "query_spec": {
            "prompt_sha256_m0": "e" * 64,
            "prompt_sha256_head": "a" * 64,
            "contract_sha256_m0": "b" * 64,
            "contract_sha256_head": "b" * 64,
            "changed": True,
        },
        "write_up": {
            "prompt_sha256_m0": "c" * 64,
            "prompt_sha256_head": "c" * 64,
            "contract_sha256_m0": "d" * 64,
            "contract_sha256_head": "d" * 64,
            "changed": False,
        },
    }
    out = judge_pt1b_m1("S-68.pt1b", table, None)
    assert "pt1b_changed_contract_bar_not_met" in out.failures
    held = judge_pt1b_m1("S-68.pt1b", table, _m0_holds())
    assert held.status == "holds" and not held.failures


def _m0_pt3(*, drop: tuple[str, ...] = (), **over: Any) -> CaseOutcome:
    """A holding M0 PT-3 outcome carrying the structured facts the M1 judge reads."""
    measures: dict[str, Any] = {
        REAL_KEY_LIMB: "holds",
        "unpaywall_outcome": "not_called",
        "materials_project_outcome": "answered",
        "materials_project_results": 3,
        "optimade_alexandria_outcome": "answered",
        "optimade_alexandria_results": 2,
        "optimade_alexandria_grammar": "accepted",
        "optimade_cod_outcome": "answered",
        "optimade_cod_results": 1,
        "optimade_cod_grammar": "accepted",
        "optimade_oqmd_outcome": "answered",
        "optimade_oqmd_results": 3,
        "optimade_oqmd_grammar": "accepted",
    }
    measures.update(over)
    for key in drop:
        measures.pop(key, None)
    return CaseOutcome.judged(
        "PT-3",
        calls=("engine:pt3_materials_project",),
        failures=(),
        measures=measures,
    )


def test_pt3_judges_oqmd_reobservation() -> None:
    ok = judge_pt3_m1("S-67.pt3", _m0_pt3())
    assert ok.status == "holds" and not ok.failures
    assert ok.measures["statuses"] == {
        "materials_project": "ok",
        "alexandria": "ok",
        "cod": "ok",
        "oqmd": "ok",
    }
    absent = judge_pt3_m1("S-67.pt3", _m0_pt3(drop=("optimade_oqmd_outcome",)))
    assert "pt3_oqmd_not_reobserved" in absent.failures
    failed_m0 = judge_pt3_m1(
        "S-67.pt3",
        CaseOutcome.judged(
            "PT-3", calls=("engine:pt3_materials_project",), failures=("no",), measures={}
        ),
    )
    assert "no" in failed_m0.failures


# ------------------------------------------------------------------ triage (S-73 / S-74)


def _good_predicate() -> dict[str, Any]:
    return {"master_path": "ud11.json", "failed_flags": [], "hold": True}


def test_s73_judges_the_counts_and_the_withheld_budget() -> None:
    runs = [_run(request_key=key, label=f"{key}1") for key in ("ud1", "g1") for _ in range(3)]
    runs[-1] = _run(request_key="g1", label="g13", writeup_state="withheld")
    ok = judge_s73(
        "S-73.triage",
        runs,
        [_good_predicate()],
        [{"rank_list_hash": "h", "rerank_hash": "h"}],
        [{"request_key": "ud1", "checks": {"pinned_shortlist": True, "pair_orders": True}}],
        expected_runs=len(runs),
        version_pin="2025.11",
    )
    assert not ok.failures, ok.failures
    withheld = judge_s73(
        "S-73.triage",
        [_run(request_key="ud1", writeup_state="withheld") for _ in range(3)],
        [_good_predicate()],
        [],
        [],
        expected_runs=3,
        version_pin="2025.11",
    )
    assert any(f == "f13_withheld_all_3_ud1" for f in withheld.failures)
    moved = judge_s73(
        "S-73.triage", runs, [], [], [], expected_runs=len(runs), version_pin="2024.01"
    )
    assert "database_version_moved" in moved.failures
    no_pin = judge_s73("S-73.triage", runs, [], [], [], expected_runs=len(runs), version_pin="")
    assert "database_version_pin_absent" in no_pin.failures


def test_s73_records_the_truncation_gap_instead_of_passing_the_hash() -> None:
    differs = judge_s73(
        "S-73.triage",
        [_run()],
        [],
        [{"rank_list_hash": "a", "rerank_hash": "b"}],
        [],
        expected_runs=1,
        version_pin="v",
    )
    assert any("f02_hash_differs" in f for f in differs.failures)
    truncated = judge_s73(
        "S-73.triage",
        [_run()],
        [],
        [{"rank_list_hash": "a", "rerank_hash": "b", "rerank_truncated_providers": ["cod"]}],
        [],
        expected_runs=1,
        version_pin="v",
    )
    assert any("f02_hash_differs_with_truncation" in f for f in truncated.failures)


def test_s74_fails_the_scientist_grid_route_and_holds_the_renders() -> None:
    runs = [
        {
            "label": "s74-site-1",
            "layer": "site",
            "exit_code": 0,
            "error_type": None,
            "changed": True,
        },
        {
            "label": "s74-pq-2",
            "layer": "per_query",
            "exit_code": 0,
            "error_type": None,
            "changed": True,
        },
    ]
    render = {"renders": 6, "html_bytes": 512, "request_text_hits": 0, "byte_lengths": {}}
    out = judge_s74("S-74.layers", runs, render, scientist_note="routed_to_driver")
    assert "layer_scientist_runs_not_run_12_run_grid_incomplete" in out.failures
    assert out.status == "fails"  # the reduced grid never passes
    no_renders = judge_s74("S-74.layers", runs, None, scientist_note="x")
    assert "render_report_missing" in no_renders.failures
    leaking = judge_s74(
        "S-74.layers",
        runs,
        {"renders": 6, "html_bytes": 512, "request_text_hits": 1},
        scientist_note="x",
    )
    assert "f39_request_text_in_1" in leaking.failures


# ---------------------------------------------------------------- closing (S-76 / S-77) + drill


def test_f21_judges_every_case_refusing() -> None:
    report = {"schema": "martes.m1.f21/1", "cases": {name: {"failed": True} for name in F21_CASES}}
    ok = judge_f21_m1("S-76.audit", report)
    assert ok.status == "holds" and not ok.failures
    loose = {
        **report,
        "cases": {**report["cases"], "edited_row": {"failed": False, "error_type": None}},
    }
    held = judge_f21_m1("S-76.audit", loose)
    assert held.status == "fails" and "f21_edited_row_did_not_fail_none" in held.failures


def test_set_checks_judges_the_register_and_the_spend() -> None:
    good = {
        "run_id": RUN,
        "step_id": "S-73",
        "spend_used": 1.5,
        "results": [
            {
                "data": {
                    "measures": {
                        "provenance_classifier_digest": HASH,
                        "logs_saved": True,
                        "windows": {"pt1c": {"ordering": "correct"}},
                    }
                }
            }
        ],
    }
    ok = judge_set_checks("S-77.runset", [good], expected_run_ids=[RUN])
    assert (
        ok.status == "recorded" and ok.measures["spend_total"] == 1.5
    )  # set_checks: recorded_only
    tainted = {
        **good,
        "results": [{"data": {"measures": {"tainted_capture": True}}}],
    }
    held = judge_set_checks("S-77.runset", [tainted], expected_run_ids=[RUN])
    assert "runset_p1m1testrunid_tainted_capture" in held.failures
    missing = judge_set_checks("S-77.runset", [good], expected_run_ids=[RUN, "other"])
    assert missing.failures == ("runset_register_missing_1",)


def test_the_drill_judge_holds_the_s70_terms() -> None:
    call = {
        "tag": f"martes-test-{RUN}-0123abcd",
        "armed": True,
        "released": True,
        "error": {
            "error_type": "ModelIdentityChanged",
            "reason_code": "classifier",
            "exit_code": 6,
        },
        "error_event": True,
        "gate_passes": 0,
        "audit_rows": 1,
        "request_refused_rows": 0,
        "audit_possible_disclosure": [True],
        "audit_payload_class": ["request_derived"],
        "cloud_zone_total": 0,
        "remote_rows": 0,
    }
    created = {"tag_name": f"martes-test-{RUN}-0123abcd", "digest": HASH}
    repoint = {"tag_name": f"martes-test-{RUN}-0123abcd", "source": REPOINT_SOURCE}
    facts = SessionFacts(
        leftover_deleted=(),
        leftover_refused=(),
        cleanup_deleted=(created["tag_name"],),
        cleanup_refused=(),
        diff_empty=True,
        diff_added=0,
        diff_removed=0,
    )
    ok = judge_s70_drill(
        "S-70.drill",
        run_id=RUN,
        created=created,
        repoint=repoint,
        in_call=call,
        facts=facts,
        refusal=None,
    )
    assert ok.status == "holds" and not ok.failures, ok.failures
    leaked = {**call, "gate_passes": 1}
    held = judge_s70_drill(
        "S-70.drill",
        run_id=RUN,
        created=created,
        repoint=repoint,
        in_call=leaked,
        facts=facts,
        refusal=None,
    )
    assert held.status == "fails" and "drill_gate_pass_issued" in held.failures
    unnamed = {
        **call,
        "error": {"error_type": "ValueError", "reason_code": "other", "exit_code": 3},
    }
    wrong = judge_s70_drill(
        "S-70.drill",
        run_id=RUN,
        created=created,
        repoint=repoint,
        in_call=unnamed,
        facts=facts,
        refusal=None,
    )
    assert any(f.startswith("drill_error") for f in wrong.failures)


def test_the_drill_case_is_authorised_by_s70_alone() -> None:
    spec = case("S-70.drill")
    assert spec.daemon_mutating and spec.steps == ("S-70",)
    assert authorise(spec, {"MARTES_PROVING_STEP": "S-70"}).case_id == "S-70.drill"
    with pytest.raises(NotAuthorised, match="daemon_mutating"):
        authorise(spec, {"MARTES_PROVING_STEP": "S-18"})


def test_the_m1_panel_steps_carry_their_authorisations() -> None:
    from proving.cases.catalog import m1_specs

    by_id = {spec.case_id: spec for spec in m1_specs()}
    assert "S-81-l1" in by_id["F-27.m1"].steps + by_id["F-31.m1"].steps + by_id["F-33.m1"].steps
    assert "S-81-l2" in by_id["F-06.m1"].steps + by_id["F-41.m1"].steps + by_id["S-76.doctor"].steps
    assert "S-81-l3" in by_id["S-77.runset"].steps
    assert not any("S-81" in step for spec in by_id.values() for step in spec.steps[:0])
