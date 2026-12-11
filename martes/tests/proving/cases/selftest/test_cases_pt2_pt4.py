"""Offline self-tests for PT-2, PT-4 and PT-1 (c) on glm (plan S-13), and the PT-4 scorer.

The scorer is run against the *shipped* normalisation spec and ground truth (the S-09 fixtures), so
the rule under test is the pinned one. Legs are scripted; no daemon.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from typing import Any, cast

import pytest

from martes.fixtures.loader import package_fixture_manifest
from martes.llm.roles import CHAT_PATH
from proving.cases.counts import format_utc
from proving.cases.pt2_pt4 import (
    M0_INGESTION_PROMPTS,
    MIN_PAGES,
    NOT_RUN_NO_GLM,
    ingestion_prompts,
    judge_pt4,
    run_pt1_c_glm,
    run_pt2,
    run_pt4,
)
from proving.cases.pt4score import (
    PT4_NORMALISATION_VERSION,
    PT4_REPORTED_VERSION,
    meets_threshold,
    normalise,
    page_score,
    selftest,
    spec_from_text,
    tokens,
)

NOW = datetime(2026, 11, 27, 10, 15, 0, tzinfo=UTC)
TAG = "glm-5.3-flash:cloud"


@pytest.fixture(scope="module")
def spec() -> dict[str, Any]:
    return spec_from_text(package_fixture_manifest().load("vision.normalisation.pt4").text())


@pytest.fixture(scope="module")
def spec_v1() -> dict[str, Any]:
    text = package_fixture_manifest().load("vision.normalisation.pt4.v1_0_0").text()
    return spec_from_text(text, PT4_REPORTED_VERSION)


@pytest.fixture(scope="module")
def truth() -> dict[str, Any]:
    return json.loads(package_fixture_manifest().load("vision.ground_truth.pt4").text())  # type: ignore[no-any-return]


# ------------------------------------------------------------------ the scorer


def test_the_pinned_spec_passes_its_own_test_vectors(spec: dict[str, Any]) -> None:
    assert spec["id"] == "pt4.normalisation" and spec["version"] == "1.1.0"
    assert PT4_NORMALISATION_VERSION == "1.1.0"
    assert selftest(spec) == []
    assert len(spec["test_vectors"]) == 22


def test_the_superseded_spec_still_passes_its_own_vectors(spec_v1: dict[str, Any]) -> None:
    assert spec_v1["version"] == "1.0.0" and len(spec_v1["test_vectors"]) == 8
    assert selftest(spec_v1) == []


def test_the_1_0_0_rule_fails_the_new_vectors_and_the_1_1_0_rule_passes_the_old(
    spec: dict[str, Any], spec_v1: dict[str, Any]
) -> None:
    """The 14 new vectors discriminate: 8 of them fail under 1.0.0 (S-09 fixL7 record §1); the
    8 vectors of 1.0.0 are among the 22 and pass under 1.1.0."""
    new = spec["test_vectors"][8:]
    assert sum(1 for v in new if tokens(v["input"], spec_v1) != v["tokens"]) == 8
    assert [v["input"] for v in spec_v1["test_vectors"]] == [
        v["input"] for v in spec["test_vectors"][:8]
    ]


def test_a_spec_with_another_id_or_version_is_refused(spec: dict[str, Any]) -> None:
    with pytest.raises(ValueError, match="pinned"):
        spec_from_text(json.dumps({"id": "pt4.normalisation", "version": "2.0.0", "steps": []}))
    with pytest.raises(ValueError, match="pinned"):
        spec_from_text(json.dumps({"id": "other", "version": "1.1.0"}))
    with pytest.raises(ValueError, match="pinned"):
        spec_from_text(json.dumps(spec), "2.0.0")
    with pytest.raises(ValueError, match="pinned"):  # the gate never takes the 1.0.0 spec
        spec_from_text(package_fixture_manifest().load("vision.normalisation.pt4.v1_0_0").text())


@pytest.mark.parametrize("missing", ["step7", "subscript_drop"])
def test_a_1_1_0_spec_without_its_new_steps_is_refused(spec: dict[str, Any], missing: str) -> None:
    changed = json.loads(json.dumps(spec))
    if missing == "step7":
        changed["steps"] = [s for s in changed["steps"] if s["n"] != 7]
    else:
        next(s for s in changed["steps"] if s["n"] == 1).pop("subscript_run_dropped_after")
    with pytest.raises(ValueError, match="version's steps"):
        spec_from_text(json.dumps(changed))
    old = json.loads(package_fixture_manifest().load("vision.normalisation.pt4.v1_0_0").text())
    old["steps"].append(next(s for s in spec["steps"] if s["n"] == 7))
    with pytest.raises(ValueError, match="version's steps"):
        spec_from_text(json.dumps(old), PT4_REPORTED_VERSION)


@pytest.mark.parametrize(
    ("text", "new", "old"),
    [
        # c3: a subscript run after a letter or ')' is deleted; after a digit it is detached
        ("N\u2082) 7", ["7"], ["2", "7"]),
        ("(N\u2082)", [], ["2"]),
        ("H\u2082O", [], []),
        ("x 5\u2082", ["5", "2"], ["5", "2"]),
        # c2: a digit run after '-' or '/' with a letter earlier in its chunk is dropped
        ("X2CrNi18-9", [], ["9"]),
        ("ab/12 cd", [], ["12"]),
        ("ref/12", [], ["12"]),
        ("10.1007/s11661-025-08102-x", ["10.1007"], ["10.1007", "025", "08102"]),
        ("1/12", ["1", "12"], ["1", "12"]),
        ("T -3100 J/mol", ["-3100"], ["-3100"]),
        ("a-5", [], ["5"]),  # '-' after a letter is no sign: "5" is a segment
        ("ab -5", ["-5"], ["-5"]),
        ("x/-5", ["-5"], ["-5"]),  # a signed match is never dropped by step 7
        # c1: a decimal whose right-hand check fails yields nothing, never its prefix
        ("1.63\ue000", [], ["1"]),
        ("2.5x", [], ["2"]),
    ],
)
def test_synthetic_inputs_follow_each_1_1_0_change(
    spec: dict[str, Any], spec_v1: dict[str, Any], text: str, new: list[str], old: list[str]
) -> None:
    """Synthetic strings only (no saved model output is scored)."""
    assert tokens(text, spec) == new
    assert tokens(text, spec_v1) == old


def test_a_changed_rule_fails_the_vectors(spec: dict[str, Any]) -> None:
    changed = json.loads(json.dumps(spec))
    for step in changed["steps"]:
        if step["n"] == 3:
            step["to_hyphen"] = []
    assert selftest(changed) != []


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("ΔG = −3190 J/mol", ["-3190"]),
        ("2,411,585 locations on a 1345 x 1793 map", ["2411585", "1345", "1793"]),
        ("particle sizes of 20–63 µm and 0.06±0.001 wt.%", ["20", "63", "0.06", "0.001"]),
        ("H₂O and N2 at 30 bar, <0.03 and +5", ["30", "0.03", "+5"]),
        ("", []),
    ],
)
def test_tokens_follow_the_rule(spec: dict[str, Any], text: str, expected: list[str]) -> None:
    assert tokens(text, spec) == expected
    assert "  " not in normalise(text, spec)


def test_the_truth_tokens_of_every_shipped_page_are_the_pinned_tokenisation(
    spec: dict[str, Any], spec_v1: dict[str, Any], truth: dict[str, Any]
) -> None:
    pages = truth["pages"]
    assert truth["counts"]["tokens"] == 268 and truth["normalisation"]["version"] == "1.1.0"
    old = json.loads(package_fixture_manifest().load("vision.ground_truth.pt4.v1_0_0").text())
    assert old["counts"]["tokens"] == 278
    assert [p["page_id"] for p in old["pages"]] == [p["page_id"] for p in pages]
    for page in old["pages"]:
        score = page_score(page["tokens"], page["tokens"], spec_v1)
        assert score["matched"] == score["ground_truth_tokens"] == page["token_count"]
    assert len(pages) >= MIN_PAGES and truth["counts"]["pages"] == len(pages)
    assert sum(len(p["tokens"]) for p in pages) == truth["counts"]["tokens"] >= 200
    assert len({p["source_stem"] for p in pages}) >= 3
    # a perfect transcription of the truth tokens scores recall 1.0 on every page
    for page in pages:
        score = page_score(page["tokens"], page["tokens"], spec)
        assert score["matched"] == score["ground_truth_tokens"] == page["token_count"]


def test_page_scoring_is_a_multiset_comparison(spec: dict[str, Any]) -> None:
    score = page_score(["10", "10", "3", "0.5"], ["10", "3", "3", "7"], spec)
    assert (score["matched"], score["ground_truth_tokens"], score["model_tokens"]) == (2, 4, 4)
    assert sorted(score["missed"]) == ["0.5", "10"] and score["missed_count"] == 2
    none = page_score(["1", "2"], [], spec)
    assert none["matched"] == 0 and none["model_tokens"] == 0 and none["missed_count"] == 2


def test_the_threshold_is_integer_exact() -> None:
    assert meets_threshold(98, 100) and meets_threshold(278, 278)
    assert not meets_threshold(97, 100) and not meets_threshold(272, 278)  # 97.84 %
    assert meets_threshold(273, 278)  # 98.20 %
    assert not meets_threshold(0, 0)  # no truth token never passes


# ------------------------------------------------------------------ PT-4 judge


def page(
    index: int,
    *,
    matched: int = 25,
    truth: int = 25,
    model: int = 25,
    stem: str | None = None,
    ok: bool = True,
    paired: bool = True,
) -> dict[str, Any]:
    return {
        "page_id": f"p{index:02d}",
        "source_stem": stem or f"paper{index % 3}",
        "matched": matched,
        "ground_truth_tokens": truth,
        "model_tokens": model,
        "missed": [],
        "missed_count": truth - matched,
        "call_ok": ok,
        "paired_image_matches_page": paired,
        "v1_0_0": {"matched": matched, "ground_truth_tokens": truth + 1, "model_tokens": model},
    }


def pt4_report(**over: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "mode": "tool",
        "spec_id": "pt4.normalisation",
        "spec_version": "1.1.0",
        "spec_selftest_problems": [],
        "reported_spec_version": "1.0.0",
        "reported_spec_selftest_problems": [],
        "model_tag": TAG,
        "pages_available": 12,
        "pages": [page(i) for i in range(12)],
        "stopped": None,
        "window": {"zone": [{"model_tag": TAG, "count": 12}]},
    }
    return {**base, **over}


def test_pt4_holds_at_full_recall_and_reports_precision() -> None:
    out = judge_pt4(pt4_report())
    assert out.status == "holds" and out.calls == (f"daemon:{CHAT_PATH}",)
    assert out.measures["recall"] == 1.0 and out.measures["precision"] == 1.0
    assert out.measures["pages"] == 12 and out.measures["papers"] == 3


def test_pt4_gate_is_recall_only_and_exact_at_the_boundary() -> None:
    # 12 pages x 25 truth tokens = 300; 294 matched = 98.0 % passes, 293 fails
    pages = [page(i, matched=25) for i in range(12)]
    pages[0] = page(0, matched=19)
    pages[1] = page(1, matched=24)
    ok = judge_pt4(pt4_report(pages=pages))  # 19 + 24 + 250 = 293: fails
    assert ok.status == "fails" and "recall_below_0_98" in ok.failures
    pages[0] = page(0, matched=20)  # 294
    assert judge_pt4(pt4_report(pages=pages)).status == "holds"
    low_precision = [page(i, model=80) for i in range(12)]
    out = judge_pt4(pt4_report(pages=low_precision))
    assert out.status == "holds" and out.measures["precision"] < 0.5  # reported, not gated


@pytest.mark.parametrize(
    ("over", "failure"),
    [
        ({"pages": [page(i) for i in range(9)], "pages_available": 9}, "fewer_than_10_pages"),
        ({"pages": [page(i, stem="one") for i in range(12)]}, "fewer_than_3_papers"),
        (
            {"pages": [page(i, truth=10, matched=10, model=10) for i in range(12)]},
            "fewer_than_200_numeric_tokens",
        ),
        ({"pages": [page(i) for i in range(11)]}, "not_every_page_transcribed"),
        ({"stopped": "DependencyRateLimited"}, "run_stopped_dependencyratelimited"),
        ({"spec_version": "1.0.1"}, "normalisation_not_the_pinned_rule"),
        ({"spec_selftest_problems": ["test_vector_mismatch"]}, "normalisation_selftest_failed"),
        (
            {"pages": [page(i, paired=False) for i in range(12)]},
            "page_image_not_paired_with_its_page",
        ),
        (
            {"pages": [page(i, matched=0, model=0, ok=False) for i in range(12)]},
            "recall_below_0_98",
        ),
    ],
)
def test_pt4_falsifiers(over: dict[str, Any], failure: str) -> None:
    out = judge_pt4(pt4_report(**over))
    assert out.status == "fails" and failure in out.failures


def test_pt4_without_a_zone_call_or_report_never_holds() -> None:
    out = judge_pt4(pt4_report(window={"zone": []}))
    assert out.status == "fails" and "no_real_call_observed" in out.failures
    assert judge_pt4(None).failures[0] == "leg_report_missing"
    assert judge_pt4({"refused": "x"}).status == "fails"


# ------------------------------------------------------------------ host runs


class Script:
    def __init__(self, answers: Mapping[str, Any]) -> None:
        self.answers = dict(answers)
        self.calls: list[tuple[str, str, dict[str, str]]] = []

    def __call__(self, leg: str, label: str, args: Mapping[str, str]) -> Any:
        self.calls.append((leg, label, dict(args)))
        answer = self.answers[leg]
        return answer(args) if callable(answer) else answer


def facts(listed: bool = True) -> dict[str, Any]:
    return {"roles": [{"role": "ingestion", "locality": "remote", "tag": TAG, "listed": listed}]}


def series(prompt: str, mode: str, valid: int = 20) -> dict[str, Any]:
    calls = [
        {"index": i, "valid": i <= valid, "retries": 0 if i <= valid else 2} for i in range(1, 21)
    ]
    return {
        "role": "ingestion",
        "prompt_id": prompt,
        "mode": mode,
        "requested": 20,
        "stopped": None,
        "calls": calls,
        "window": {"zone": [{"model_tag": TAG, "count": 20}]},
    }


def test_the_m0_ingestion_prompts_are_six_contracts_three_with_vision() -> None:
    """PT-2's subject is M0's six, by identity -- not whoever carries the role now."""
    assert M0_INGESTION_PROMPTS == (
        "martes.prompt.claim_set",
        "martes.prompt.crop_check",
        "martes.prompt.extraction",
        "martes.prompt.extraction_profile",
        "martes.prompt.narration",
        "martes.prompt.transcription",
    )
    assert len(M0_INGESTION_PROMPTS) == 6
    names = {p.removeprefix("martes.prompt.") for p in M0_INGESTION_PROMPTS}
    assert names == {
        "transcription",
        "crop_check",
        "narration",
        "extraction_profile",
        "extraction",
        "claim_set",
    }
    # The only admissible subset relation: a non-vacuity guard on the constant, read against the
    # live registry -- the six ids still resolve to live prompts (M3 added two, so the live set
    # is larger; the case still measures exactly these six).
    assert set(M0_INGESTION_PROMPTS) <= set(ingestion_prompts())


def test_run_pt2_holds_when_every_contract_meets_the_bar() -> None:
    script = Script(
        {"legs_pt1.facts": facts(), "legs_pt1.series": lambda a: series(a["prompt_id"], a["mode"])}
    )
    out = run_pt2(script)
    assert out.status == "holds" and out.measures["contracts_run"] == 6
    assert set(out.measures["vision_contracts"]) == {
        "martes.prompt.transcription",
        "martes.prompt.crop_check",
        "martes.prompt.narration",
    }
    assert all(c[2]["role"] == "ingestion" for c in script.calls if c[0] == "legs_pt1.series")
    series_calls = [c for c in script.calls if c[0] == "legs_pt1.series"]
    assert len(series_calls) == 6
    # exact equality at the measurement: the six ids are the case's input, not the live role set
    assert {c[2]["prompt_id"] for c in series_calls} == set(M0_INGESTION_PROMPTS)


def test_run_pt2_records_prompted_mode_for_the_contract_that_needs_it() -> None:
    def answer(args: Mapping[str, str]) -> dict[str, Any]:
        bad = args["prompt_id"].endswith("narration") and args["mode"] == "tool"
        return series(args["prompt_id"], args["mode"], valid=10 if bad else 20)

    out = run_pt2(Script({"legs_pt1.facts": facts(), "legs_pt1.series": answer}))
    assert out.status == "holds"
    modes = {
        c["prompt"].removeprefix("martes.prompt."): c["mode_recorded"]
        for c in out.measures["contracts"]
    }
    assert modes["narration"] == "prompted" and modes["transcription"] == "tool"


def test_run_pt2_and_pt4_are_not_run_without_the_glm_tag() -> None:
    script = Script({"legs_pt1.facts": facts(listed=False)})
    for outcome in (run_pt2(script), run_pt4(script), run_pt1_c_glm(script, None)):
        assert outcome.status == "not_run" and outcome.reason == NOT_RUN_NO_GLM
    assert {c[0] for c in script.calls} == {"legs_pt1.facts"}


def test_run_pt4_passes_the_mode_and_judges_the_report() -> None:
    script = Script({"legs_pt1.facts": facts(), "legs_pt2_pt4.transcribe_pages": pt4_report()})
    out = run_pt4(script, mode="prompted")
    assert out.status == "holds" and script.calls[-1][2] == {"mode": "prompted"}


def window(**over: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "path": CHAT_PATH,
        "started_at": format_utc(NOW),
        "ended_at": format_utc(NOW + timedelta(seconds=4)),
        "zone": [{"model_tag": TAG, "count": 18}],
        "ledger": [{"model_tag": TAG, "count": 18}],
        "ledger_rows": 18,
        "ledger_ok": 18,
        "ledger_failed": 0,
        "dod3_rows_checked": 18,
        "dod3_missing": [],
        "role": "ingestion",
        "model_tag": TAG,
        "prompts": 6,
        "calls": 18,
        "valid": 18,
        "stopped": None,
    }
    return {**base, **over}


def test_pt1_c_glm_runs_its_own_window_and_judges_equality() -> None:
    script = Script({"legs_pt1.facts": facts(), "legs_pt1.window_series": window()})
    out = run_pt1_c_glm(script, None)
    assert out.status == "holds" and out.measures["weakening"] == ["access_line_term_unobservable"]
    assert script.calls[-1][2] == {
        "role": "ingestion",
        "per_prompt": "3",
        "prompts": ",".join(M0_INGESTION_PROMPTS),
    }
    broken = Script(
        {
            "legs_pt1.facts": facts(),
            "legs_pt1.window_series": window(
                ledger=[{"model_tag": TAG, "count": 17}], ledger_rows=17, dod3_rows_checked=17
            ),
        }
    )
    failed = run_pt1_c_glm(broken, None)
    assert failed.status == "fails" and "count_equality_mismatch" in failed.failures
    missing = run_pt1_c_glm(
        Script(
            {
                "legs_pt1.facts": facts(),
                "legs_pt1.window_series": window(dod3_missing=[{"field": "tokens", "rows": 1}]),
            }
        ),
        None,
    )
    assert "ledger_row_missing_dod3_field" in missing.failures


def test_the_window_leg_calls_exactly_the_ids_it_is_given(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """PT-1 (c).glm's pinned set reaches the leg by identity; without it, the role is enumerated.

    The leg would otherwise call every prompt the role currently binds -- including M3's two
    ``claimify`` prompts, which have no fixture and would raise. The window must call exactly the
    ids the case passes.
    """
    from types import SimpleNamespace

    from proving.cases.runner import legs_pt1

    class NoCanaries:
        def count_bytes(self, data: bytes) -> int:
            return 0

    seen: list[list[str] | None] = []

    async def body(_ctx: Any, *_args: Any, **kwargs: Any) -> dict[str, Any]:
        pinned = kwargs.get("prompts")
        seen.append(None if pinned is None else list(pinned))
        return {"window": {}}

    monkeypatch.setattr(legs_pt1, "_window_series", body)

    def run(args: dict[str, str]) -> None:
        ctx = SimpleNamespace(
            arg=lambda name, default=None: args.get(name, default),
            session=SimpleNamespace(canaries=NoCanaries),
            run_id="pt1cglm",
        )
        asyncio.run(legs_pt1.window_series(cast(Any, ctx)))

    run({"role": "ingestion", "per_prompt": "3", "prompts": ",".join(M0_INGESTION_PROMPTS)})
    run({"role": "martes", "per_prompt": "5"})
    assert seen == [list(M0_INGESTION_PROMPTS), None]


def test_pt4_gates_on_1_1_0_and_reports_1_0_0_without_gating_it() -> None:
    """Amendment 3: the 1.1.0 score is the verdict; the 1.0.0 score is disclosed on every run.
    Here 1.0.0 recall is 300/312 = 0.9615 (below the bar) and PT-4 still holds on 1.1.0."""
    out = judge_pt4(pt4_report())
    assert out.status == "holds", out.failures
    reported = out.measures["reported_1_0_0"]
    assert reported["matched"] == 300 and reported["ground_truth_tokens"] == 312
    assert reported["recall"] == 0.9615 and reported["gated"] is False
    assert reported["normalisation"] == "pt4.normalisation 1.0.0"
    assert out.measures["normalisation"] == "pt4.normalisation 1.1.0"
    # the reverse: 1.0.0 would pass, 1.1.0 fails -> fails
    low = [
        {
            **page(i, matched=24),
            "v1_0_0": {"matched": 25, "ground_truth_tokens": 25, "model_tokens": 25},
        }
        for i in range(12)
    ]
    assert "recall_below_0_98" in judge_pt4(pt4_report(pages=low)).failures


@pytest.mark.parametrize(
    "over",
    [
        {"reported_spec_version": None},
        {"reported_spec_version": "1.1.0"},
        {"pages": [{**page(i), "v1_0_0": None} for i in range(12)]},
    ],
)
def test_pt4_without_the_1_0_0_score_fails(over: dict[str, Any]) -> None:
    out = judge_pt4(pt4_report(**over))
    assert out.status == "fails" and "reported_1_0_0_score_missing" in out.failures


def test_pt4_with_a_failing_reported_selftest_or_the_1_0_0_gate_spec_fails() -> None:
    out = judge_pt4(pt4_report(reported_spec_selftest_problems=["test_vector_mismatch"]))
    assert "reported_normalisation_selftest_failed" in out.failures
    old = judge_pt4(pt4_report(spec_version="1.0.0"))
    assert "normalisation_not_the_pinned_rule" in old.failures


def test_the_leg_reports_1_0_0_against_the_superseded_truth_and_rule(
    spec_v1: dict[str, Any],
) -> None:
    """The per-page ``v1_0_0`` counts use the 1.0.0 truth (278 tokens) under the 1.0.0 rule."""
    from proving.cases.runner.legs_pt2_pt4 import _reported

    old = json.loads(package_fixture_manifest().load("vision.ground_truth.pt4.v1_0_0").text())
    truth = {p["page_id"]: list(p["tokens"]) for p in old["pages"]}
    rows = [_reported(truth, pid, [], spec_v1) for pid in truth]
    assert sum(r["ground_truth_tokens"] for r in rows if r) == 278
    perfect = [_reported(truth, pid, tokens_, spec_v1) for pid, tokens_ in truth.items()]
    assert all(r and r["matched"] == r["ground_truth_tokens"] for r in perfect)
    assert _reported(truth, "no-such-page", ["1"], spec_v1) is None
