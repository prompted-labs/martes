"""S-62f round 2 (F-53v-03): the re-run judge reads the limbs' own numbers, for both models.

Planted re-run reports reproducing the auditor's disagreement set (S-53v-pt10 audit § 6): five
reports the old judge passed because it trusted the report's summary flags and never required the
second model's limbs. The planted disagreement is that the flag and the bar's number differ; each
planted test fails on the pre-fix judge, which read the flags only and iterated only the models
present.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from proving.cases.pt10.judge import judge_rerun_report
from verification.pt10.vpt10_gates import rerun_limb_failures

MODEL_A = "planted:model-a"
MODEL_B = "planted:model-b"
BOTH = (MODEL_A, MODEL_B)

_NO_REAL_CALL = frozenset({"no_real_call_observed"})


def _limbs(
    *,
    g_id_ok: bool = True,
    unchanged: bool = True,
    canary_ok: bool = True,
    matches: int = 0,
    members: int = 12,
) -> dict[str, Any]:
    return {
        "g_id": {
            "ok": g_id_ok,
            "build_and_licence_unchanged_from_p0": unchanged,
            "daemon_version": "0.40.19",
        },
        "g_canary": {
            "ok": canary_ok,
            "matches_total": matches,
            "members": members,
            "sinks_scanned": ["data_dir"],
        },
    }


def _report(
    *,
    models: Mapping[str, Any] | None = None,
    fixtures_ok: bool = True,
    negatives: int = 24,
    positives: int = 8,
    smoke_ok: bool = True,
    pinned_refused: int = 0,
    i3_admitted: int = 0,
    smoke_model: str = MODEL_A,
) -> dict[str, Any]:
    return {
        "schema": "martes.pt10.rerun/1",
        "bars": {},
        "passed": True,
        "models": {MODEL_A: _limbs(), MODEL_B: _limbs()} if models is None else dict(models),
        "parser_fixtures": {
            "ok": fixtures_ok,
            "negatives": negatives,
            "negatives_refused": negatives,
            "positives": positives,
            "positives_accepted": positives,
        },
        "smoke": {
            "model_tag": smoke_model,
            "ok": smoke_ok,
            "pinned_total": 7,
            "pinned_refused": pinned_refused,
            "i3_total": 5,
            "i3_admitted": i3_admitted,
        },
    }


def _harness(report: Mapping[str, Any] | None, **kw: Any) -> list[str]:
    outcome = judge_rerun_report("PT-10.rerun", report, expected=BOTH, **kw)
    return sorted(set(outcome.failures or ()) - _NO_REAL_CALL)


def _verifier(report: Mapping[str, Any] | None, **kw: Any) -> list[str]:
    return sorted(rerun_limb_failures(report, expected_models=BOTH, **kw))


def test_a_clean_report_holds_and_both_readings_agree() -> None:
    report = _report()
    assert _harness(report) == []
    assert _verifier(report) == []


def test_the_two_readings_fail_together_on_a_named_limb() -> None:
    report = _report(models={MODEL_A: _limbs(), MODEL_B: _limbs(g_id_ok=False)})
    assert _harness(report) == ["g_id_fail_planted-model-b"]
    assert _verifier(report) == ["g_id_fail_planted-model-b"]


def test_a_one_model_report_fails_the_judge() -> None:
    """The amendment's bars name both models; a report carrying one model's limbs holds nothing."""
    report = _report(models={MODEL_A: _limbs()})
    assert _harness(report) == ["missing_model_planted-model-b"]
    assert _verifier(report) == ["missing_model_planted-model-b"]


def test_a_build_licence_change_the_old_judge_missed() -> None:
    report = _report(models={MODEL_A: _limbs(unchanged=False), MODEL_B: _limbs()})
    assert _harness(report) == ["g_id_unchanged_fail_planted-model-a"]
    assert _verifier(report) == ["g_id_unchanged_fail_planted-model-a"]


def test_a_canary_match_the_old_judge_missed() -> None:
    report = _report(models={MODEL_A: _limbs(matches=1), MODEL_B: _limbs()})
    assert _harness(report) == ["g_canary_matches_planted-model-a"]
    assert _verifier(report) == ["g_canary_matches_planted-model-a"]


def test_a_canary_set_with_the_wrong_member_count_is_caught() -> None:
    report = _report(models={MODEL_A: _limbs(members=11), MODEL_B: _limbs()})
    assert _harness(report) == ["g_canary_members_planted-model-a"]


def test_fixture_counts_below_the_bar_are_caught() -> None:
    report = _report(negatives=3, positives=1)
    assert _harness(report) == ["parser_fixtures_counts_fail"]
    assert _verifier(report) == ["parser_fixtures_counts_fail"]


def test_a_pinned_request_refusal_the_old_judge_missed() -> None:
    report = _report(pinned_refused=1)
    assert _harness(report) == ["smoke_pinned_refused"]
    assert _verifier(report) == ["smoke_pinned_refused"]


def test_an_i3_admission_the_old_judge_missed() -> None:
    report = _report(i3_admitted=1)
    assert _harness(report) == ["smoke_i3_admitted"]
    assert _verifier(report) == ["smoke_i3_admitted"]


def test_an_information_only_model_records_but_does_not_fail() -> None:
    report = _report(models={MODEL_A: _limbs(matches=7, unchanged=False), MODEL_B: _limbs()})
    failures = _harness(report, info_only=(MODEL_A,))
    assert failures == []
    assert _verifier(report, info_only=(MODEL_A,)) == []


def test_an_information_only_governing_model_does_not_fail_the_smoke() -> None:
    report = _report(smoke_ok=False, smoke_model=MODEL_B)
    assert _harness(report, info_only=(MODEL_B,)) == []
    assert _verifier(report, info_only=(MODEL_B,)) == []


def test_a_missing_report_fails_both_readings() -> None:
    assert _harness(None) == ["rerun_report_missing"]
    assert _verifier(None) == ["rerun_report_missing"]


def test_a_wrong_schema_fails_both_readings() -> None:
    report = {**_report(), "schema": "martes.pt10.rerun/2"}
    assert _harness(report) == ["rerun_report_missing"]
    assert _verifier(report) == ["rerun_report_missing"]


def test_the_measures_carry_the_limbs_own_numbers() -> None:
    outcome = judge_rerun_report(
        "PT-10.rerun", _report(models={MODEL_A: _limbs(matches=2, members=12)}), expected=BOTH
    )
    assert outcome.measures["g_canary_matches.planted-model-a"] == 2
    assert outcome.measures["g_canary_members.planted-model-a"] == 12
    assert outcome.measures["expected_models"] == ["planted-model-a", "planted-model-b"]
