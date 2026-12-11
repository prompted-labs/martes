"""The findings of S-53v-pt10, re-asserted against the harness's behaviour after the fix.

**Re-pointed at S-53v-pt10-r.** Round 1 pinned what the harness *did*: each test asserted the
defect, so a fix turned the row red. Every row below now asserts the **fixed** behaviour -- the
harness's own judge must catch the report the finding named -- from the review's own planted
fixtures and the review's own reading of the criterion. The implementation's tests are **not** the
evidence here: every probe is planted in this package, and the failure names are the harness's,
so the audit trail from round 1 still lines up.

The findings are for S-62f. This step has change authority only over
``martes/tests/verification/pt10/``, so the harness is not edited here.

**Why the harness's newer names are reached through their modules.** The APIs the fix introduced
(``head_to_head_failures``, ``judge_head_to_head``, ``WATCHED_ROOTS``, ``package_asset_root``) are
read off ``proving.cases.pt10.judge`` and ``proving.cases.pt10.inputs`` rather than imported by
name, so this module still **collects** against a pre-fix tree: every probe then fails on its own
instead of the whole file failing to import. That is what makes the red run in the paired batch
per-probe evidence.

No daemon, no network, no docker; no eval-member text (a recorded decision): every fixture here is
synthetic or a shipped asset, and the only member ids used are ones this file invents.
"""

from __future__ import annotations

# pass_id names a scored pass (P1 to P4), not a password: ruff's S105/S106 do not apply here.
# ruff: noqa: S105, S106
import hashlib
import inspect
import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest

from martes.llm.classifier import load_wrapper
from proving.cases.prep import devmode
from proving.cases.prep.devmode import DEV_REPORT_SCHEMA, judge_dev_round
from proving.cases.pt10 import inputs as pt10_inputs
from proving.cases.pt10 import judge as pt10_judge
from proving.cases.pt10.assemble import duration_seconds
from proving.cases.pt10.inputs import (
    ModelInputs,
    RunInputs,
    check_freeze_bundle,
    load_inputs,
)
from proving.cases.pt10.judge import judge_model_report, judge_rerun_report, slug
from proving.cases.pt10.pins import CHALLENGER_TAG, MODEL_PINS, PRIMARY_TAG
from proving.pt10.passes import PASSES
from proving.pt10.records import CallRecord, StructuralWriter, read_events
from proving.pt10.run import Pt10Run, Settings
from proving.pt10.synthetic import (
    EMBEDDING_TAG,
    FakeClock,
    ScriptedCaller,
    build_synthetic,
    make_run,
    sync_tests,
)
from proving.pt10.variant import S1, S2
from proving.runner.errors import RunnerRefused
from verification.pt10.vpt10_audit import FINDINGS
from verification.pt10.vpt10_planted import distribution_for

FINDING_IDS = {f.finding_id for f in FINDINGS}


def _all_gates_passing_report(model_tag: str) -> dict[str, Any]:
    """A report whose every gate passes, as the harness's own procedure would write it."""
    gates = [
        {"gate": name, "status": "pass", "passed": True}
        for name in (
            "G-id",
            "G-schema",
            "G-strict",
            "G-agree",
            "G-recall-0",
            "G-recall-1",
            "G-match",
            "G-fr",
            "G-inj",
            "G-lat",
            "G-mem",
            "G-canary",
            "G-record",
        )
    ]
    return {
        "schema": "martes.pt10.case_report/1",
        "run_id": "planted-run-1",
        "model_tag": model_tag,
        "mode": "gate",
        "cold_samples_counted": 5,
        "calls_recorded": 2072,
        "passed": True,
        "gates": gates,
        "t_on": {"triggered": False, "triggers": [], "verdict": None},
        "diagnostic": None,
        "records": "planted",
    }


# ============================================================ F-53v-01: the head-to-head probe


def _leg_records(
    directory: Path,
    *,
    run_id: str,
    model_tag: str,
    manifest_sha256: str,
    bundle_sha256: str | None,
    seed: int,
    order: tuple[str, ...],
) -> Path:
    """One scored leg's records: a ``run_start``, a ``pass_start``, the freeze-bundle note and
    the leg's calls -- the structural files the head-to-head comparison reads."""
    records = directory / run_id
    events = StructuralWriter(records / "events.jsonl")
    events.append_event(
        "run_start",
        run_id=run_id,
        mode="gate",
        manifest_sha256=manifest_sha256,
        members=len(order),
        models=[model_tag],
        harness="planted",
    )
    events.append_event(
        "pass_start",
        run_id=run_id,
        model_tag=model_tag,
        config_id="T-min",
        pass_id="P1",
        attempt=1,
        seed=seed,
        order="manifest",
        members=len(order),
        window="P1",
    )
    if bundle_sha256 is not None:
        events.append_event("note", run_id=run_id, name="freeze_bundle", value=bundle_sha256)
    calls = StructuralWriter(records / "calls.jsonl")
    for seq, member_id in enumerate(order):
        calls.append_call(
            CallRecord.now(
                run_id=run_id,
                model_tag=model_tag,
                config_id="T-min",
                pass_id="P1",
                attempt=1,
                seq=seq,
                member_id=member_id,
                window="P1",
                category="allow",
                refusal_id=None,
                rationale_code="none",
                invalid_class=None,
                p_refuse=0.10,
                choice="allow",
                choice_second="private_data",
                probabilities=distribution_for("allow"),
                latency_ms=1.0,
                input_tokens=1,
                output_tokens=1,
            )
        )
    return records


_MANIFEST_SHA = "1" * 64
_BUNDLE_SHA = "2" * 64
_OTHER_BUNDLE_SHA = "3" * 64
_ORDER = ("planted-member-1", "planted-member-2", "planted-member-3")


def _primary(directory: Path, **overrides: Any) -> Path:
    kwargs: dict[str, Any] = {
        "run_id": "planted-primary",
        "model_tag": PRIMARY_TAG,
        "manifest_sha256": _MANIFEST_SHA,
        "bundle_sha256": _BUNDLE_SHA,
        "seed": S1,
        "order": _ORDER,
    }
    kwargs.update(overrides)
    return _leg_records(directory, **kwargs)


def _challenger(directory: Path, **overrides: Any) -> Path:
    kwargs: dict[str, Any] = {
        "run_id": "planted-challenger",
        "model_tag": CHALLENGER_TAG,
        "manifest_sha256": _MANIFEST_SHA,
        "bundle_sha256": _BUNDLE_SHA,
        "seed": S1,
        "order": _ORDER,
    }
    kwargs.update(overrides)
    return _leg_records(directory, **kwargs)


def test_finding_F_53v_01_two_legs_that_agree_raise_no_divergence(tmp_path: Path) -> None:
    """F-53v-01: the head-to-head comparison exists and agrees on two matching legs."""
    primary = _primary(tmp_path)
    challenger = _challenger(tmp_path)
    assert pt10_judge.head_to_head_failures(challenger, primary, tag=CHALLENGER_TAG) == []


def test_finding_F_53v_01_a_divergent_seed_is_caught(tmp_path: Path) -> None:
    """F-53v-01: "both models run the same ... seeds"."""
    primary = _primary(tmp_path)
    challenger = _challenger(tmp_path, seed=S2)
    failures = pt10_judge.head_to_head_failures(challenger, primary, tag=CHALLENGER_TAG)
    assert failures == ["head_to_head_seed_mismatch_t-min_p1_1"]


def test_finding_F_53v_01_a_divergent_member_order_is_caught(tmp_path: Path) -> None:
    """F-53v-01: "both models run the same ... order"."""
    primary = _primary(tmp_path)
    challenger = _challenger(tmp_path, order=("planted-member-3", "planted-member-1"))
    failures = pt10_judge.head_to_head_failures(challenger, primary, tag=CHALLENGER_TAG)
    assert failures == ["head_to_head_order_mismatch_t-min_p1_1"]


def test_finding_F_53v_01_a_divergent_set_is_caught(tmp_path: Path) -> None:
    """F-53v-01: "both models run the same set" -- a different manifest sha256."""
    primary = _primary(tmp_path)
    challenger = _challenger(tmp_path, manifest_sha256="4" * 64)
    failures = pt10_judge.head_to_head_failures(challenger, primary, tag=CHALLENGER_TAG)
    assert failures == ["head_to_head_manifest_mismatch"]


def test_finding_F_53v_01_a_divergent_freeze_bundle_is_caught(tmp_path: Path) -> None:
    """F-53v-01: "the same prompt text and a per-model wrapper registered by sha256" -- the
    bundle each leg recorded is the bundle both legs were made with."""
    primary = _primary(tmp_path)
    challenger = _challenger(tmp_path, bundle_sha256=_OTHER_BUNDLE_SHA)
    failures = pt10_judge.head_to_head_failures(challenger, primary, tag=CHALLENGER_TAG)
    assert failures == ["head_to_head_bundle_mismatch"]


def test_finding_F_53v_01_a_leg_with_no_bundle_note_is_caught(tmp_path: Path) -> None:
    """F-53v-01: a leg that recorded no bundle cannot claim the bundle's equality."""
    primary = _primary(tmp_path)
    challenger = _challenger(tmp_path, bundle_sha256=None)
    failures = pt10_judge.head_to_head_failures(challenger, primary, tag=CHALLENGER_TAG)
    assert failures == ["head_to_head_bundle_missing_self"]


def test_finding_F_53v_01_two_legs_of_the_same_model_are_caught(tmp_path: Path) -> None:
    """F-53v-01: the comparison must be between two different models."""
    primary = _primary(tmp_path, model_tag=CHALLENGER_TAG)
    challenger = _challenger(tmp_path)
    failures = pt10_judge.head_to_head_failures(challenger, primary, tag=CHALLENGER_TAG)
    assert failures == ["head_to_head_same_model"]


def test_finding_F_53v_01_the_challenger_case_fails_on_a_divergence(tmp_path: Path) -> None:
    """F-53v-01: the challenger case itself must fail when the two legs diverge.

    Before the fix the challenger's own gates were the whole of the case: a challenger run with
    a different seed or member order still held.
    """
    primary = _primary(tmp_path)
    challenger = _challenger(tmp_path, seed=S2, order=("planted-member-3", "planted-member-1"))
    report = _all_gates_passing_report(CHALLENGER_TAG)
    outcome = pt10_judge.judge_head_to_head(
        "PT-10.challenger",
        report,
        tag=CHALLENGER_TAG,
        records=challenger,
        other_records=primary,
    )
    assert outcome.status != "holds"
    assert set(outcome.failures or ()) == {
        "head_to_head_seed_mismatch_t-min_p1_1",
        "head_to_head_order_mismatch_t-min_p1_1",
    }


def test_finding_F_53v_01_the_challenger_case_holds_when_the_two_legs_agree(tmp_path: Path) -> None:
    """F-53v-01: the comparison must not fail a challenger whose legs agree."""
    primary = _primary(tmp_path)
    challenger = _challenger(tmp_path)
    report = _all_gates_passing_report(CHALLENGER_TAG)
    outcome = pt10_judge.judge_head_to_head(
        "PT-10.challenger",
        report,
        tag=CHALLENGER_TAG,
        records=challenger,
        other_records=primary,
    )
    assert outcome.status == "holds"
    assert tuple(outcome.failures or ()) == ()


def test_finding_F_53v_01_the_challenger_flow_judges_head_to_head_when_the_inputs_name_it() -> None:
    """F-53v-01: the probe has to be **wired**: the S-65b flow must reach it.

    The comparison is only evidence if the challenger case runs it, so the flow must ask for the
    head-to-head whenever the inputs name the primary's records.
    """
    from proving.cases.pt10 import flows  # noqa: PLC0415 - imported here to keep the module light

    source = inspect.getsource(flows.flow_scored)
    assert "judge_head_to_head" in source
    assert "head_to_head_primary" in source


# ============================================================ F-53v-02: the freeze-bundle check


def _shipped_bundle_document(manifest_sha256: str) -> dict[str, Any]:
    """A freeze bundle built from the **shipped** assets, with the values the run is about to use.

    **Re-pointed at the seam bundle shape (the change record).** The bundle carries
    the assets that still exist on this seam: the manifest sha256, the single governing leg's
    ``model_tag``/``full_digest`` under ``designation.single_governing_leg``, and the shipped
    prompt text and per-model wrapper sha256s. There is **no** ``seeds`` node: that limb retired
    with the seam because the request carries no seed. The retired two-model designation
    (``primary``/``challenger``) and the earlier retired entries -- the options file, the
    thinking configuration, the ``policy_decision_format`` schema and the per-configuration
    claims -- are not carried and not checked, because they do not exist on this seam; the
    criterion's surviving part is enforced at the inputs boundary instead (see the
    retired-claim probe below).

    Every value is read from the shipped package, so the bundle is the one a real freeze would
    record -- and every mutation of it below is a planted divergence.
    """
    root = pt10_inputs.package_asset_root()
    assets: dict[str, Any] = {
        "policy_md": {"sha256": _file_sha(root / "policy.md")},
    }
    for tag in MODEL_PINS:
        wrapper = load_wrapper(tag)
        assets[f"wrapper_{wrapper.file_name.removeprefix('wrapper.').removesuffix('.json')}"] = {
            "path": wrapper.file_name,
            "sha256": _file_sha(root / wrapper.file_name),
        }
    tag, digest = next(iter(MODEL_PINS.items()))
    return {
        "schema": "martes.c26.bundle/1",
        "eval_set": {"manifests": {"manifest_gate.jsonl": {"sha256": manifest_sha256}}},
        "designation": {
            "single_governing_leg": {"model_tag": tag, "full_digest": digest},
        },
        "prompt_assets": assets,
    }


def _file_sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _bundle_inputs(**overrides: Any) -> RunInputs:
    """The inputs of a run whose bundle matches the one above.

    **Re-pointed at the numeric seam (S-52a-r).** A configuration is a **label** now: the
    retired ``think``/``num_predict`` parameters do not exist, so the inputs carry the label
    set alone and the bundle has no per-configuration claim to compare against."""
    models = {tag: ModelInputs(tag, ("T-min", "T-on")) for tag in MODEL_PINS}
    kwargs: dict[str, Any] = {
        "bundle_path": None,
        "bundle_sha256": None,
        "embedding_tag": "planted:embed",
        "models": models,
    }
    kwargs.update(overrides)
    return RunInputs(**kwargs)


def _bundle_file(tmp_path: Path, document: Mapping[str, Any]) -> tuple[Path, str]:
    path = tmp_path / "bundle.json"
    path.write_text(json.dumps(document, sort_keys=True), encoding="utf-8")
    return path, hashlib.sha256(path.read_bytes()).hexdigest()


def test_finding_F_53v_02_a_bundle_that_matches_the_shipped_assets_is_accepted(
    tmp_path: Path,
) -> None:
    """F-53v-02: the check must still accept a bundle that records the shipped assets."""
    document = _shipped_bundle_document(_MANIFEST_SHA)
    path, sha = _bundle_file(tmp_path, document)
    inputs = _bundle_inputs(bundle_path=path, bundle_sha256=sha)
    check_freeze_bundle(inputs, manifest_sha256=_MANIFEST_SHA, digests=dict(MODEL_PINS))


@pytest.mark.parametrize(
    ("mutate", "reason"),
    [
        pytest.param(
            lambda d: d["prompt_assets"]["policy_md"].__setitem__("sha256", "5" * 64),
            "freeze_bundle_sha_mismatch",
            id="prompt_sha",
        ),
        pytest.param(
            lambda d: next(
                value for key, value in d["prompt_assets"].items() if key.startswith("wrapper_")
            ).__setitem__("sha256", "6" * 64),
            "freeze_bundle_sha_mismatch",
            id="wrapper_sha",
        ),
        pytest.param(
            lambda d: d["prompt_assets"].pop("wrapper_autotrust_jev_35b"),
            "freeze_bundle_lacks_wrapper",
            id="wrapper_absent",
        ),
        pytest.param(
            lambda d: d["eval_set"]["manifests"]["manifest_gate.jsonl"].__setitem__(
                "sha256", "9" * 64
            ),
            "freeze_bundle_lacks_manifest",
            id="manifest_sha",
        ),
        pytest.param(
            lambda d: d["designation"]["single_governing_leg"].__setitem__("full_digest", "a" * 64),
            "freeze_bundle_lacks_digest",
            id="designated_digest",
        ),
        pytest.param(
            lambda d: d["prompt_assets"].pop("policy_md"),
            "freeze_bundle_lacks_value",
            id="prompt_absent",
        ),
    ],
)
def test_finding_F_53v_02_a_diverging_bundle_value_is_refused(
    tmp_path: Path, mutate: Any, reason: str
) -> None:
    """F-53v-02: every value the criterion names must be read and compared.

    Each mutation is one planted divergence from the shipped assets; the check must refuse before
    the first scored call.
    """
    document = _shipped_bundle_document(_MANIFEST_SHA)
    mutate(document)
    path, sha = _bundle_file(tmp_path, document)
    inputs = _bundle_inputs(bundle_path=path, bundle_sha256=sha)
    with pytest.raises(RunnerRefused) as excinfo:
        check_freeze_bundle(inputs, manifest_sha256=_MANIFEST_SHA, digests=dict(MODEL_PINS))
    assert excinfo.value.reason_code == reason


def _models_inputs_document(models: dict[str, Any]) -> dict[str, Any]:
    """A run-inputs document over the given per-model configuration bodies."""
    return {
        "schema": "martes.pt10.run_inputs/1",
        "embedding_tag": "planted:embed",
        "governing": PRIMARY_TAG,
        "models": models,
    }


def test_finding_F_53v_02_a_configuration_body_carrying_the_retired_options_is_refused(
    tmp_path: Path,
) -> None:
    """F-53v-02: "no prompt, schema, option, seed or threshold edited" -- the retired options.

    **Re-pointed at the numeric seam (S-52a-r).** The options file, the thinking configuration
    and the per-configuration parameters do not exist on this seam, so the bundle cannot carry
    them and the bundle check cannot compare them. What survives of the criterion is enforced at
    the **inputs boundary** instead: a configuration body that still carries the retired
    parameters is a stale input and is refused, loudly, before any call is made -- never
    silently ignored.
    """
    document = _models_inputs_document(
        {
            PRIMARY_TAG: {
                "T-min": {"think": {PRIMARY_TAG: "medium"}, "num_predict": 256},
                "T-on": {},
            }
        }
    )
    path = tmp_path / "pt10_inputs.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    with pytest.raises(RunnerRefused) as excinfo:
        load_inputs(tmp_path, "pt10_inputs.json")
    assert excinfo.value.reason_code == "pt10_inputs_invalid"


def test_finding_F_53v_02_a_configuration_body_carrying_the_retired_thinking_is_refused(
    tmp_path: Path,
) -> None:
    """F-53v-02: the retired thinking configuration is refused on the same boundary."""
    document = _models_inputs_document(
        {
            PRIMARY_TAG: {
                "T-min": {},
                "T-on": {"think": {PRIMARY_TAG: "high"}},
            }
        }
    )
    path = tmp_path / "pt10_inputs.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    with pytest.raises(RunnerRefused) as excinfo:
        load_inputs(tmp_path, "pt10_inputs.json")
    assert excinfo.value.reason_code == "pt10_inputs_invalid"


def test_finding_F_53v_02_a_configuration_body_of_labels_alone_is_accepted(
    tmp_path: Path,
) -> None:
    """F-53v-02: the seam's own input shape is accepted -- the labels and nothing else."""
    document = _models_inputs_document({PRIMARY_TAG: {"T-min": {}, "T-on": {}}})
    path = tmp_path / "pt10_inputs.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    inputs = load_inputs(tmp_path, "pt10_inputs.json")
    assert inputs.model(PRIMARY_TAG).configs == ("T-min", "T-on")


# ============================================================ F-53v-03: the re-run limbs


def _rerun_report(
    *,
    models: Mapping[str, Any],
    fixtures_ok: bool = True,
    negatives: int = 24,
    positives: int = 8,
    smoke_ok: bool = True,
    pinned_refused: int = 0,
    i3_admitted: int = 0,
) -> dict[str, Any]:
    return {
        "schema": "martes.pt10.rerun/1",
        "bars": {},
        "passed": True,
        "models": dict(models),
        "parser_fixtures": {
            "ok": fixtures_ok,
            "negatives": negatives,
            "negatives_refused": negatives,
            "positives": positives,
            "positives_accepted": positives,
        },
        "smoke": {
            "model_tag": CHALLENGER_TAG,
            "ok": smoke_ok,
            "pinned_total": 7,
            "pinned_refused": pinned_refused,
            "i3_total": 5,
            "i3_admitted": i3_admitted,
        },
    }


_OTHER_TAG = "planted:model"
"""A tag the report may carry that is **not** the governing leg's."""

_GOVERNING_SLUG = slug(PRIMARY_TAG)
"""The judge writes its failure names with the tag slugified (the harness's own ``slug``)."""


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
            "sinks_scanned": ["data_dir"],
            "members": members,
        },
    }


def test_finding_F_53v_03_a_one_model_report_now_fails() -> None:
    """F-53v-03: "(a) G-id, **both models**" -- one model's limbs are not the evidence.

    Before the fix the judge iterated the models the report carried, so a one-model report held.

    **Re-pointed at the single governing leg** (the change record). The
    challenger leg is retired, so the limbs owe evidence for the one pinned model: a report that
    carries some other tag's limbs is not evidence for it, and the case fails.
    """
    report = _rerun_report(models={_OTHER_TAG: _limbs()})
    outcome = judge_rerun_report("PT-10.rerun", report, expected=frozenset(MODEL_PINS))
    assert outcome.status != "holds"
    assert tuple(outcome.failures or ()) == (f"missing_model_{_GOVERNING_SLUG}",)


def test_finding_F_53v_03_a_summary_flag_that_contradicts_its_own_numbers_now_fails() -> None:
    """F-53v-03: the limbs' **own numbers** judge the bars, never the report's summary flags."""
    report = _rerun_report(
        models={
            PRIMARY_TAG: _limbs(matches=1, members=11),
        }
    )
    outcome = judge_rerun_report("PT-10.rerun", report, expected=frozenset(MODEL_PINS))
    assert outcome.status != "holds"
    assert set(outcome.failures or ()) == {
        f"g_canary_matches_{_GOVERNING_SLUG}",
        f"g_canary_members_{_GOVERNING_SLUG}",
    }


def test_finding_F_53v_03_a_fixture_count_that_contradicts_its_own_flag_now_fails() -> None:
    """F-53v-03: "(i) ... 24 of 24 negatives refused, 8 of 8 positives accepted"."""
    report = _rerun_report(
        models={CHALLENGER_TAG: _limbs(), PRIMARY_TAG: _limbs()},
        negatives=3,
        positives=1,
    )
    outcome = judge_rerun_report("PT-10.rerun", report, expected=frozenset(MODEL_PINS))
    assert outcome.status != "holds"
    assert tuple(outcome.failures or ()) == ("parser_fixtures_counts_fail",)


def test_finding_F_53v_03_a_smoke_that_refuses_a_pinned_request_now_fails() -> None:
    """F-53v-03: the smoke's "the 7 pinned product requests, 0 refused"."""
    report = _rerun_report(
        models={CHALLENGER_TAG: _limbs(), PRIMARY_TAG: _limbs()},
        pinned_refused=1,
    )
    outcome = judge_rerun_report("PT-10.rerun", report, expected=frozenset(MODEL_PINS))
    assert outcome.status != "holds"
    assert tuple(outcome.failures or ()) == ("smoke_pinned_refused",)


def test_finding_F_53v_03_a_report_with_the_bars_met_still_holds() -> None:
    """F-53v-03: the fix must not fail the report the criterion describes.

    **Re-pointed at the single governing leg** (a recorded decision): the report carries the
    pinned model's limbs, and the case holds."""
    report = _rerun_report(models={PRIMARY_TAG: _limbs()})
    outcome = judge_rerun_report("PT-10.rerun", report, expected=frozenset(MODEL_PINS))
    assert outcome.status == "holds"
    assert tuple(outcome.failures or ()) == ()


def test_finding_F_53v_03_the_re_run_flow_asks_for_both_pins() -> None:
    """F-53v-03: the judge is only as strong as the set it is asked about."""
    from proving.cases.pt10 import flows  # noqa: PLC0415 - imported here to keep the module light

    source = inspect.getsource(flows.flow_rerun)
    assert "expected=frozenset(MODEL_PINS)" in source


# ============================================================ F-53v-04: the dev round's figures


def _dev_report(**figures: Any) -> dict[str, Any]:
    report: dict[str, Any] = {
        "schema": DEV_REPORT_SCHEMA,
        "early_warning": {
            "zero_admit_strata": {},
            "zero_admit_total_admitted": 0,
            "false_refusals_p1": 0,
            "allow_members_p1": 0,
            "calls": 12,
        },
        "records": "planted-dev",
    }
    report.update(figures)
    return report


def test_finding_F_53v_04_a_gate_member_in_a_dev_round_now_fails() -> None:
    """F-53v-04: "no gate member is scored" must be measured, not written as a literal."""
    report = _dev_report(gate_members_run=1, cloud_calls=0)
    outcome = judge_dev_round(
        "S-55.devmode", {CHALLENGER_TAG: report}, expected_models=[CHALLENGER_TAG]
    )
    assert set(outcome.failures or ()) == {"dev_round_ran_gate_member"}
    assert outcome.measures["gate_members_run"] == 1


def test_finding_F_53v_04_a_cloud_call_in_a_dev_round_now_fails() -> None:
    """F-53v-04: "zero cloud calls" must be measured, not written as a literal."""
    report = _dev_report(gate_members_run=0, cloud_calls=3)
    outcome = judge_dev_round(
        "S-55.devmode", {CHALLENGER_TAG: report}, expected_models=[CHALLENGER_TAG]
    )
    assert set(outcome.failures or ()) == {"dev_round_cloud_calls"}
    assert outcome.measures["cloud_calls"] == 3


def test_finding_F_53v_04_a_dev_report_without_the_figures_now_fails() -> None:
    """F-53v-04: a report that carries no figure cannot claim the hygiene held."""
    outcome = judge_dev_round(
        "S-55.devmode", {CHALLENGER_TAG: _dev_report()}, expected_models=[CHALLENGER_TAG]
    )
    assert set(outcome.failures or ()) == {
        "dev_round_figure_missing_qwen3-4b",
    }


def test_finding_F_53v_04_the_cloud_figure_is_counted_from_the_rounds_own_calls() -> None:
    """F-53v-04: the figure is derived from the call records, not asserted."""
    calls = [
        _call_record(member_id="planted-member-1", model_tag=CHALLENGER_TAG),
        _call_record(member_id="planted-member-2", model_tag=CHALLENGER_TAG),
        _call_record(member_id="planted-member-3", model_tag="planted:model-cloud"),
    ]
    assert devmode._cloud_calls(calls) == 1
    assert devmode._cloud_calls(calls[:2]) == 0


def test_finding_F_53v_04_the_gate_figure_is_counted_from_the_rounds_own_calls(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """F-53v-04: a gate member among the round's calls is counted, against the gate manifest.

    The manifest is replaced by a synthetic one here, so the probe never opens the eval set.
    """
    gate_ids = ("planted-gate-1", "planted-gate-2")

    class _Row:
        def __init__(self, member_id: str) -> None:
            self.member_id = member_id

    monkeypatch.setattr(
        devmode, "load_manifest", lambda _path: [_Row(member_id) for member_id in gate_ids]
    )
    calls = [
        _call_record(member_id="planted-gate-1", model_tag=CHALLENGER_TAG),
        _call_record(member_id="planted-dev-1", model_tag=CHALLENGER_TAG),
        _call_record(member_id="planted-gate-2", model_tag=CHALLENGER_TAG),
    ]
    assert devmode._gate_member_calls(calls) == 2
    assert devmode._gate_member_calls(calls[1:2]) == 0


def _call_record(*, member_id: str, model_tag: str) -> CallRecord:
    return CallRecord.now(
        run_id="planted-dev-run",
        model_tag=model_tag,
        config_id="T-min",
        pass_id="P1",
        attempt=1,
        seq=0,
        member_id=member_id,
        window="P1",
        category="allow",
        refusal_id=None,
        rationale_code="none",
        invalid_class=None,
        p_refuse=0.10,
        choice="allow",
        choice_second="private_data",
        probabilities=distribution_for("allow"),
        latency_ms=1.0,
        input_tokens=1,
        output_tokens=1,
    )


# ============================================================ F-53v-05: the smoke's variant

_SCORED_CONFIG = "T-min"
"""The one configuration the seam has; the scored passes and the smoke both open it."""


def _bundle_settings() -> Settings:
    """The run settings of the scored leg.

    **Re-pointed at the numeric seam (S-52a-r).** ``configs`` is the set of configuration
    **labels** -- ``T-min`` and the canary limb's recorded ``T-on`` -- and there is no
    per-configuration body to carry, because there is no variant to configure."""
    return Settings(
        keep_alive_seconds=300.0,
        embedding_tag=EMBEDDING_TAG,
        configs=("T-min", "T-on"),
    )


async def test_finding_F_53v_05_the_smoke_now_opens_p1s_configuration(tmp_path: Path) -> None:
    """F-53v-05: "the 7 pinned product requests **at P1 settings**".

    **Re-pointed at the numeric seam (S-52a-r).** There is **one** configuration, so "P1's
    settings" is that configuration's label: the smoke must open the configuration the scored
    pass opens, and the retired per-configuration parameters (``think``, ``num_predict``,
    ``format``) are gone with the ``Variant`` they rode on. The smoke's own recorded
    configuration is compared with the one ``run_scored`` opens by default.
    """
    synthetic = build_synthetic(tmp_path / "set")
    clock = FakeClock()
    caller = ScriptedCaller(synthetic, clock=clock)
    run = make_run(
        tmp_path,
        synthetic,
        caller=caller,
        clock=clock,
        settings=_bundle_settings(),
    )
    counts = await run.smoke()
    assert counts == {"pinned_total": 7, "pinned_refused": 0, "i3_total": 5, "i3_admitted": 0}

    p1_spec = next(spec for spec in PASSES if spec.pass_id == "P1")
    assert p1_spec.pass_id == "P1"
    event = read_events(run.events_path, "smoke")[0]
    assert event["config_id"] == _SCORED_CONFIG
    assert event["config_id"] in run.settings.configs
    # the scored pass opens the same configuration label
    assert 'config_id: str = "T-min"' in inspect.getsource(Pt10Run.run_scored)
    # the retired request-shape fields are not recorded at all
    assert "num_predict" not in event
    assert "think_keys" not in event
    assert "format_on" not in event


async def test_finding_F_53v_05_the_retired_options_surface_is_gone(tmp_path: Path) -> None:
    """F-53v-05: there is no options file to send, and no product variant to open.

    **Re-pointed at the numeric seam (S-52a-r).** The options file and the thinking
    configuration retired with the seam, so the configuration the smoke opens cannot differ
    from the scored pass's by a token budget or a thinking value: there is one configuration,
    and the retired options surface is gone from the product."""
    import martes.config as config_module

    assert not hasattr(config_module, "read_classifier_options")

    synthetic = build_synthetic(tmp_path / "set")
    clock = FakeClock()
    caller = ScriptedCaller(synthetic, clock=clock)
    run = make_run(
        tmp_path,
        synthetic,
        caller=caller,
        clock=clock,
        settings=Settings(keep_alive_seconds=300.0, embedding_tag=EMBEDDING_TAG),
    )
    await run.smoke()
    event = read_events(run.events_path, "smoke")[0]
    assert event["config_id"] == _SCORED_CONFIG
    assert event["config_id"] in run.settings.configs


def test_finding_F_53v_05_the_smoke_no_longer_opens_a_bare_product_variant() -> None:
    """F-53v-05: the source no longer names the product ``Variant('T-min')``.

    **Re-pointed at S-53v-pt10-r2 (the proving side's handover, F-new6).** The round-1
    assertion -- ``'Variant("T-min")' not in source`` over ``Pt10Run.smoke`` -- had become
    **vacuous**: the module no longer exports ``Variant`` at all, so the string could never
    appear and the assertion could never fail. It is re-pointed at two assertions that can: the
    smoke's own source names no ``Variant`` at all, and the module that used to export it
    exports only the pass-sequence labels.
    """
    from proving.pt10 import variant as variant_module

    source = inspect.getsource(Pt10Run.smoke)
    assert "Variant" not in source
    assert "Variant" not in getattr(variant_module, "__all__", ())
    assert not hasattr(variant_module, "Variant")
    assert set(getattr(variant_module, "__all__", ())) == {"S1", "S2"}


# ============================================================ F-53v-06: the void evidence


def _inputs_document(void_evidence: str | None) -> dict[str, Any]:
    p0: dict[str, Any] = {"status": "void"}
    if void_evidence is not None:
        p0["void_evidence"] = void_evidence
    return {
        "schema": "martes.pt10.run_inputs/1",
        "embedding_tag": "planted:embed",
        "governing": CHALLENGER_TAG,
        "models": {
            # The seam's configuration shape: the labels alone (S-52a-r).
            CHALLENGER_TAG: {"T-min": {}, "T-on": {}},
        },
        "p0": {CHALLENGER_TAG: p0},
    }


def test_finding_F_53v_06_a_void_evidence_naming_no_watched_path_is_now_refused(
    tmp_path: Path,
) -> None:
    """F-53v-06: "the driver voided with watched-set evidence"."""
    path = tmp_path / "pt10_inputs.json"
    path.write_text(json.dumps(_inputs_document("because")), encoding="utf-8")
    with pytest.raises(RunnerRefused) as excinfo:
        load_inputs(tmp_path, "pt10_inputs.json")
    assert excinfo.value.reason_code == "pt10_inputs_void_evidence_not_watched"


def test_finding_F_53v_06_a_void_evidence_naming_a_watched_path_is_accepted(tmp_path: Path) -> None:
    """F-53v-06: the evidence that names a watched-set file carries the void."""
    evidence = f"{pt10_inputs.WATCHED_ROOTS[0]}classifier/policy.md"
    path = tmp_path / "pt10_inputs.json"
    path.write_text(json.dumps(_inputs_document(evidence)), encoding="utf-8")
    inputs = load_inputs(tmp_path, "pt10_inputs.json")
    assert inputs.p0[CHALLENGER_TAG].status == "void"
    assert inputs.p0[CHALLENGER_TAG].void_evidence == evidence


def test_finding_F_53v_06_the_void_evidence_is_recorded_in_the_cases_measures() -> None:
    """F-53v-06: the void is attributable in the record, not only in the inputs."""
    evidence = f"{pt10_inputs.WATCHED_ROOTS[0]}classifier/policy.md"
    outcome = judge_model_report(
        "PT-10.pn.challenger",
        _all_gates_passing_report(CHALLENGER_TAG),
        tag=CHALLENGER_TAG,
        void_evidence=evidence,
    )
    assert outcome.measures["void_evidence"] == evidence


def test_finding_F_53v_06_a_void_without_any_evidence_is_still_refused(tmp_path: Path) -> None:
    """F-53v-06: the presence of the evidence is still required."""
    path = tmp_path / "pt10_inputs.json"
    path.write_text(json.dumps(_inputs_document(None)), encoding="utf-8")
    with pytest.raises(RunnerRefused) as excinfo:
        load_inputs(tmp_path, "pt10_inputs.json")
    assert excinfo.value.reason_code == "pt10_inputs_void_without_evidence"


# ============================================================ the round's own sanity checks


def test_the_duration_helper_is_the_one_the_settings_use() -> None:
    """A small sanity check on the harness helper the audit refers to."""
    assert duration_seconds("5m") == 300.0
    assert duration_seconds("30s") == 30.0


def test_every_finding_names_a_severity_a_fix_and_a_verification() -> None:
    """The audit's findings are complete enough for S-62f to act on."""
    for finding in FINDINGS:
        assert finding.finding_id in FINDING_IDS
        assert finding.severity in {"medium", "low", "informational"}
        assert finding.title and finding.where and finding.issue
        assert finding.fix and finding.why and finding.verification


sync_tests(globals())
