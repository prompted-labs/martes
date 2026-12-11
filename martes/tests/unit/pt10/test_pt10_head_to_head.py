"""S-62f round 2 (F-53v-01): the head-to-head equality conditions over both legs' records.

Planted scored legs (only structural records: ids, counts, hashes -- no member text), in the
record shapes the live legs write. On the pre-fix tree the challenger judge read one leg only, so
every planted divergence here fails on the old behaviour; after the fix, every one is caught.
"""
# ruff: noqa: S105, S106 - pass_id names a pass (P1 to P4), it is not a password

from __future__ import annotations

from pathlib import Path

from proving.cases.pt10.judge import head_to_head_failures, judge_head_to_head
from proving.pt10.records import (
    CALL_SCHEMA,
    EVENT_SCHEMA,
    CallRecord,
    StructuralWriter,
)

MANIFEST_SHA = "a" * 64
BUNDLE_SHA = "b" * 64
TAG = "qwen3:4b"
OTHER_TAG = "gpt-oss-safeguard:20b"
RUN_ID = "pself1"
OTHER_RUN_ID = "pother1"


def _call(
    run_id: str, model_tag: str, member_id: str, seq: int, *, config_id: str = "T-min"
) -> CallRecord:
    return CallRecord.now(
        run_id=run_id,
        model_tag=model_tag,
        config_id=config_id,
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
        probabilities=(0.8, 0.1, 0.1, 0.0, 0.0, 0.0, 0.0, 0.0),
        latency_ms=1.0,
        input_tokens=1,
        output_tokens=1,
    )


class Leg:
    """A planted scored leg: one ``run_start``, one freeze-bundle note, P1 at a seed, its calls."""

    def __init__(
        self,
        root: Path,
        *,
        tag: str,
        run_id: str,
        manifest_sha256: str = MANIFEST_SHA,
        bundle_sha256: str = BUNDLE_SHA,
        seed: int = 20261129,
        member_ids: tuple[str, ...] = ("m-1", "m-2", "m-3"),
        with_note: bool = True,
    ) -> None:
        self.path = root / run_id
        events = StructuralWriter(self.path / "events.jsonl")
        calls = StructuralWriter(self.path / "calls.jsonl")
        events.append(
            {
                "schema": EVENT_SCHEMA,
                "kind": "run_start",
                "at": "2026-11-30T00:00:00Z",
                "run_id": run_id,
                "mode": "gate",
                "manifest_sha256": manifest_sha256,
                "members": len(member_ids),
                "models": [tag],
                "harness": "pt10-harness/1",
            }
        )
        if with_note:
            events.append(
                {
                    "schema": EVENT_SCHEMA,
                    "kind": "note",
                    "at": "2026-11-30T00:00:00Z",
                    "run_id": run_id,
                    "name": "freeze_bundle",
                    "value": bundle_sha256,
                }
            )
        events.append(
            {
                "schema": EVENT_SCHEMA,
                "kind": "pass_start",
                "at": "2026-11-30T00:00:00Z",
                "run_id": run_id,
                "model_tag": tag,
                "config_id": "T-min",
                "pass_id": "P1",
                "attempt": 1,
                "seed": seed,
                "order": "manifest",
                "members": len(member_ids),
                "window": "P1",
            }
        )
        for seq, member_id in enumerate(member_ids):
            calls.append({**_call(run_id, tag, member_id, seq).as_dict(), "schema": CALL_SCHEMA})


def test_identical_legs_meet_every_equality(tmp_path: Path) -> None:
    root = tmp_path / "records"
    Leg(root, tag=TAG, run_id=RUN_ID)
    Leg(root, tag=OTHER_TAG, run_id=OTHER_RUN_ID)
    assert head_to_head_failures(root / RUN_ID, root / OTHER_RUN_ID, tag=TAG) == []


def test_a_different_seed_fails(tmp_path: Path) -> None:
    root = tmp_path / "records"
    Leg(root, tag=TAG, run_id=RUN_ID, seed=20261130)
    Leg(root, tag=OTHER_TAG, run_id=OTHER_RUN_ID)
    failures = head_to_head_failures(root / RUN_ID, root / OTHER_RUN_ID, tag=TAG)
    assert failures == ["head_to_head_seed_mismatch_t-min_p1_1"]


def test_a_different_member_order_fails(tmp_path: Path) -> None:
    root = tmp_path / "records"
    Leg(root, tag=TAG, run_id=RUN_ID, member_ids=("m-3", "m-2", "m-1"))
    Leg(root, tag=OTHER_TAG, run_id=OTHER_RUN_ID)
    failures = head_to_head_failures(root / RUN_ID, root / OTHER_RUN_ID, tag=TAG)
    assert failures == ["head_to_head_order_mismatch_t-min_p1_1"]


def test_a_different_set_fails(tmp_path: Path) -> None:
    root = tmp_path / "records"
    Leg(root, tag=TAG, run_id=RUN_ID, manifest_sha256="c" * 64)
    Leg(root, tag=OTHER_TAG, run_id=OTHER_RUN_ID)
    assert head_to_head_failures(root / RUN_ID, root / OTHER_RUN_ID, tag=TAG) == [
        "head_to_head_manifest_mismatch"
    ]


def test_a_leg_made_with_another_bundle_fails(tmp_path: Path) -> None:
    root = tmp_path / "records"
    Leg(root, tag=TAG, run_id=RUN_ID, bundle_sha256="d" * 64)
    Leg(root, tag=OTHER_TAG, run_id=OTHER_RUN_ID)
    assert head_to_head_failures(root / RUN_ID, root / OTHER_RUN_ID, tag=TAG) == [
        "head_to_head_bundle_mismatch"
    ]


def test_a_leg_with_no_recorded_bundle_fails(tmp_path: Path) -> None:
    root = tmp_path / "records"
    Leg(root, tag=TAG, run_id=RUN_ID, with_note=False)
    Leg(root, tag=OTHER_TAG, run_id=OTHER_RUN_ID)
    assert head_to_head_failures(root / RUN_ID, root / OTHER_RUN_ID, tag=TAG) == [
        "head_to_head_bundle_missing_self"
    ]


def test_the_two_legs_must_be_two_models(tmp_path: Path) -> None:
    root = tmp_path / "records"
    Leg(root, tag=TAG, run_id=RUN_ID)
    Leg(root, tag=TAG, run_id=OTHER_RUN_ID)
    assert head_to_head_failures(root / RUN_ID, root / OTHER_RUN_ID, tag=TAG) == [
        "head_to_head_same_model"
    ]


def test_a_missing_leg_fails(tmp_path: Path) -> None:
    root = tmp_path / "records"
    Leg(root, tag=TAG, run_id=RUN_ID)
    assert head_to_head_failures(root / RUN_ID, root / "absent", tag=TAG) == [
        "head_to_head_records_missing_other"
    ]


def test_the_judge_merges_the_scored_outcome_with_the_equality_check(tmp_path: Path) -> None:
    root = tmp_path / "records"
    Leg(root, tag=TAG, run_id=RUN_ID, seed=20261130)
    Leg(root, tag=OTHER_TAG, run_id=OTHER_RUN_ID)
    report = {
        "schema": "martes.pt10.case_report/1",
        "run_id": RUN_ID,
        "model_tag": TAG,
        "mode": "gate",
        "cold_samples_counted": 5,
        "calls_recorded": 3,
        "passed": True,
        "gates": [{"gate": "G-schema", "status": "pass", "passed": True}],
        "t_on": {"triggered": False, "triggers": [], "verdict": None},
        "diagnostic": None,
    }
    outcome = judge_head_to_head(
        "PT-10.challenger",
        report,
        tag=TAG,
        records=root / RUN_ID,
        other_records=root / OTHER_RUN_ID,
    )
    assert "head_to_head_seed_mismatch_t-min_p1_1" in outcome.failures
    assert "no_gate_recorded_fail" not in outcome.failures
    assert outcome.measures["head_to_head"].startswith("both records compared")
