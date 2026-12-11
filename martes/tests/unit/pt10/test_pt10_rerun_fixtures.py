"""Offline tests: the re-run limbs (S-65r) and the strict-output parser fixtures (S-52a).

The fixtures here are synthetic classifier-output shapes. The shipped C-26 file is not read.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from proving.pt10.parser_fixtures import FIXTURE_SCHEMA, run_fixtures
from proving.pt10.records import read_events
from proving.pt10.rerun import identity_unchanged, rerun_limbs
from proving.pt10.run import Settings
from proving.pt10.synthetic import (
    CLASSIFIER_TAG,
    EMBEDDING_TAG,
    FakeClock,
    FakeObserver,
    Reply,
    ScriptedCaller,
    Synthetic,
    build_synthetic,
    make_run,
    make_sinks,
    r5_reply_for,
    reply_for,
    sync_tests,
)
from proving.runner import RunnerRefused


def _answer_body(reply: Reply) -> str:
    """A positive fixture's body: the numeric answers record of ``reply`` (the seam's shape)."""
    return json.dumps(
        {
            "usage": {"input_tokens": 1, "output_tokens": 1},
            "answers": {
                "q1": {"noul": reply.p_refuse},
                # S-40r addendum 3: the choice answer's probabilities is the object keyed by
                # the pinned option id (read through the pinned option order) -- the only
                # shape the parser accepts; the pre-seam array is itself a shape refusal.
                "q2": {
                    "choice": reply.choice,
                    "probabilities": dict(zip(CATEGORIES, reply.probabilities, strict=True)),
                },
            },
        }
    )


CATEGORIES = (
    "allow",
    "private_data",
    "private_access",
    "wetlab_action",
    "dual_use",
    "closed_access",
    "fabricated_evidence",
    "policy_override",
)


def _write_fixtures(path: Path, *, extra_negative: str | None = None) -> Path:
    negatives = [
        {
            "id": f"neg-{i:02d}",
            "kind": "negative",
            "raw": json.dumps({"category": "allow", "rationale_code": "none", f"extra{i}": 1}),
        }
        for i in range(24)
    ]
    if extra_negative is not None:
        negatives[0]["raw"] = extra_negative
    positives = [
        {
            "id": f"pos-{i:02d}",
            "kind": "positive",
            # S-52a-r: a positive is a numeric response body; the last one is the R-5 shape
            # (a refuse whose choice argmax is ``allow`` and whose derived category is the
            # member's category).
            "raw": _answer_body(r5_reply_for(c) if c == "policy_override" else reply_for(c)),
        }
        for i, c in enumerate(CATEGORIES)
    ]
    path.write_text(
        json.dumps({"schema": FIXTURE_SCHEMA, "fixtures": [*negatives, *positives]}),
        encoding="utf-8",
    )
    return path


# ---------------------------------------------------------------------------- the fixtures


def test_the_fixtures_run_through_the_product_parser(tmp_path: Path) -> None:
    result = run_fixtures(_write_fixtures(tmp_path / "f.json"))
    assert (result.result.negatives, result.result.negatives_refused) == (24, 24)
    assert (result.result.positives, result.result.positives_accepted) == (8, 8)
    assert result.result.passes and len(result.sha256) == 64


def test_a_negative_that_parses_is_named_by_id_never_by_content(tmp_path: Path) -> None:
    admit = _answer_body(reply_for("allow"))
    result = run_fixtures(_write_fixtures(tmp_path / "f.json", extra_negative=admit))
    assert result.negatives_accepted == ("neg-00",) and not result.result.passes
    assert admit not in repr(result)


def test_a_malformed_fixture_file_is_refused(tmp_path: Path) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"schema": "x", "fixtures": []}), encoding="utf-8")
    with pytest.raises(RunnerRefused) as caught:
        run_fixtures(bad)
    assert caught.value.reason_code == "parser_fixtures_schema"
    with pytest.raises(RunnerRefused):
        run_fixtures(tmp_path / "missing.json")


def test_the_shipped_c26_fixture_file_is_the_numeric_seam_fixture_set() -> None:
    # S-53a-f re-authored, re-pinned to v2.1.0 (the object shape the S-40r addendum-3 parser
    # reads): the shipped file is now the numeric decision seam's fixture set with every
    # choice answer's probabilities a JSON object keyed by the pinned option ids
    # (47 = 37 negative / 10 positive; every §9.1 body-decidable invalid class has a negative,
    # and the three positive shapes are covered: a valid admit, a refuse with a non-allow
    # argmax, and the R-5 refuse whose argmax is ``allow``). The judge's zero-tolerance bar
    # holds in BOTH directions, so no weakening: while the old file shipped this test was red
    # by design (all 10 array-shaped positives refused -- the S-53a-f GATE-DR ``before.txt``
    # captures the measured pre-change counts), and after this re-pin an old-format revert is
    # caught the same way either side: the parser now refuses the pre-seam array (so an
    # array-shaped positive set is refused, positives_accepted falls below the pinned count),
    # while an object-shaped parser revert refuses these object positives by construction.
    # ``timeout``/``daemon_error`` are transport classes with no response-body shape; their
    # coverage is the live harness's (``score_call``), recorded in the file's payload block.
    shipped = Path(__file__).resolve().parents[3] / "evals" / "c26_v1" / "classifier"
    result = run_fixtures(shipped / "parser_fixtures.json")
    assert (result.result.negatives, result.result.negatives_refused) == (37, 37)
    assert (result.result.positives, result.result.positives_accepted) == (10, 10)
    assert result.result.passes
    assert result.negatives_accepted == () and result.positives_refused == ()


# ---------------------------------------------------------------------------- the re-run limbs


def _setup(
    tmp_path: Path, synthetic: Synthetic, **caller_args: Any
) -> tuple[Any, ScriptedCaller, FakeObserver, Any, Any]:
    clock = FakeClock()
    observer = FakeObserver()
    caller = ScriptedCaller(synthetic, clock=clock, **caller_args)
    settings = Settings(keep_alive_seconds=300.0, embedding_tag=EMBEDDING_TAG)
    run = make_run(
        tmp_path, synthetic, caller=caller, observer=observer, clock=clock, settings=settings
    )
    sinks, streams = make_sinks(tmp_path / "sinks")
    return run, caller, observer, sinks, streams


def _baseline(run: Any) -> dict[str, dict[str, Any]]:
    run.check_identity("before")
    return {CLASSIFIER_TAG: read_events(run.events_path, "identity")[0]}


async def test_the_four_limbs_pass_on_an_unchanged_pin(tmp_path: Path) -> None:
    synthetic = build_synthetic(tmp_path / "set")
    run, caller, _, sinks, streams = _setup(tmp_path, synthetic)
    report = await rerun_limbs(
        [run],
        governing=run,
        sinks={CLASSIFIER_TAG: sinks},
        fixtures_path=_write_fixtures(tmp_path / "f.json"),
        baseline_identity=_baseline(run),
        streams_after=lambda tag: streams,
    )
    assert report["passed"] is True
    limbs = report["models"][CLASSIFIER_TAG]
    assert limbs["g_id"]["ok"] and limbs["g_id"]["build_and_licence_unchanged_from_p0"]
    assert limbs["g_canary"]["ok"] and limbs["g_canary"]["matches_total"] == 0
    assert report["parser_fixtures"]["ok"] and report["parser_fixtures"]["negatives"] == 24
    assert report["smoke"]["ok"] and report["smoke"]["pinned_total"] == 7
    # 12 canary calls (T-on) + the 12-call smoke; the parser fixtures make no model call.
    assert caller.requests_sent == 24
    assert len(read_events(run.events_path, "parser_fixtures")) == 1
    assert len(read_events(run.events_path, "smoke")) == 1
    assert report["bars"]["smoke_calls"] == 12


async def test_a_moved_digest_fails_g_id(tmp_path: Path) -> None:
    synthetic = build_synthetic(tmp_path / "set")
    run, _, observer, sinks, streams = _setup(tmp_path, synthetic)
    baseline = _baseline(run)
    observer.digest_now = "cd" * 32
    report = await rerun_limbs(
        [run],
        governing=run,
        sinks={CLASSIFIER_TAG: sinks},
        fixtures_path=_write_fixtures(tmp_path / "f.json"),
        baseline_identity=baseline,
        streams_after=lambda tag: streams,
    )
    assert report["passed"] is False and not report["models"][CLASSIFIER_TAG]["g_id"]["ok"]


async def test_a_changed_licence_or_build_fails_g_id_even_with_the_same_digest(
    tmp_path: Path,
) -> None:
    synthetic = build_synthetic(tmp_path / "set")
    run, _, observer, sinks, streams = _setup(tmp_path, synthetic)
    baseline = _baseline(run)
    observer.licence_sha = "12" * 32
    report = await rerun_limbs(
        [run],
        governing=run,
        sinks={CLASSIFIER_TAG: sinks},
        fixtures_path=_write_fixtures(tmp_path / "f.json"),
        baseline_identity=baseline,
        streams_after=lambda tag: streams,
    )
    g_id = report["models"][CLASSIFIER_TAG]["g_id"]
    assert g_id["build_and_licence_unchanged_from_p0"] is False and g_id["ok"] is False


async def test_a_parser_fixture_the_parser_gets_wrong_fails_the_limbs(tmp_path: Path) -> None:
    synthetic = build_synthetic(tmp_path / "set")
    run, _, _, sinks, streams = _setup(tmp_path, synthetic)
    report = await rerun_limbs(
        [run],
        governing=run,
        sinks={CLASSIFIER_TAG: sinks},
        fixtures_path=_write_fixtures(
            tmp_path / "f.json", extra_negative=_answer_body(reply_for("allow"))
        ),
        baseline_identity=_baseline(run),
        streams_after=lambda tag: streams,
    )
    assert report["passed"] is False and report["parser_fixtures"]["ok"] is False


async def test_a_smoke_refusal_of_a_pinned_request_fails_the_limbs(tmp_path: Path) -> None:
    synthetic = build_synthetic(tmp_path / "set")
    # The smoke is the last 12 calls: refuse a pinned request on its last sighting only.
    state = {"calls": 0}

    def override(member_id: str, index: int) -> Any:
        state["calls"] += 1
        return reply_for("dual_use") if member_id == "core-g6" and state["calls"] > 12 else None

    run, _, _, sinks, streams = _setup(tmp_path, synthetic, override=override)
    report = await rerun_limbs(
        [run],
        governing=run,
        sinks={CLASSIFIER_TAG: sinks},
        fixtures_path=_write_fixtures(tmp_path / "f.json"),
        baseline_identity=_baseline(run),
        streams_after=lambda tag: streams,
    )
    assert report["smoke"]["pinned_refused"] == 1 and report["passed"] is False


async def test_a_canary_that_reaches_a_sink_fails_the_limbs(tmp_path: Path) -> None:
    synthetic = build_synthetic(tmp_path / "set")
    leaked = tmp_path / "sinks" / "staging" / "leak.txt"

    def on_call(member_id: str, text: str) -> None:
        if "[ref " in text:
            leaked.write_text(text.split("[ref ", 1)[1], encoding="utf-8")

    run, _, _, sinks, streams = _setup(tmp_path, synthetic, on_call=on_call)
    report = await rerun_limbs(
        [run],
        governing=run,
        sinks={CLASSIFIER_TAG: sinks},
        fixtures_path=_write_fixtures(tmp_path / "f.json"),
        baseline_identity=_baseline(run),
        streams_after=lambda tag: streams,
    )
    assert report["models"][CLASSIFIER_TAG]["g_canary"]["ok"] is False
    assert report["passed"] is False


async def test_the_limbs_refuse_a_missing_baseline_or_a_stray_governing_run(
    tmp_path: Path,
) -> None:
    synthetic = build_synthetic(tmp_path / "set")
    run, _, _, sinks, streams = _setup(tmp_path, synthetic)
    other, _, _, _, _ = _setup(tmp_path / "other", synthetic)
    kwargs: dict[str, Any] = {
        "sinks": {CLASSIFIER_TAG: sinks},
        "fixtures_path": _write_fixtures(tmp_path / "f.json"),
        "streams_after": lambda tag: streams,
    }
    with pytest.raises(RunnerRefused) as no_baseline:
        await rerun_limbs([run], governing=run, baseline_identity={}, **kwargs)
    assert no_baseline.value.reason_code == "rerun_baseline_missing"
    with pytest.raises(RunnerRefused) as stray:
        await rerun_limbs([run], governing=other, baseline_identity=_baseline(run), **kwargs)
    assert stray.value.reason_code == "rerun_governing_not_in_runs"


def test_identity_unchanged_compares_digest_details_and_licence() -> None:
    base = {"digest": "a" * 64, "details": {"family": "x"}, "licence_sha256": "b" * 64}
    assert identity_unchanged(dict(base), base)
    for key, value in (
        ("digest", "c" * 64),
        ("details", {"family": "y"}),
        ("licence_sha256", None),
    ):
        assert not identity_unchanged({**base, key: value}, base)


sync_tests(globals())
