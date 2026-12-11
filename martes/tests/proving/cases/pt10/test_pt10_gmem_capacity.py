"""The G-mem capacity fixtures of the change record (a recorded decision), over the synthetic
manifest. Offline.

the change record re-scopes G-mem from a residency gate to a **capacity gate**: the bar applies at
the ``p1_start`` ``/api/ps`` reading (both models resident together, combined ``size`` within the
bar), the embedding's later eviction during P1 is **recorded, not failed** -- with its timestamp
-- and a run that cannot report both figures is ``not_run``, never a pass. These fixtures pin that
arithmetic at the gate level over planted structural records; the mirrors under ``tests/unit/pt10``
and ``tests/verification/pt10`` are outside this batch's grant and are the review's re-pointing
surface (the S-62f pattern). No text, no model, no daemon: records only.
"""
# pass_id names a pass (P1 to P4), not a password: ruff's S105 does not apply here.
# ruff: noqa: S105

from __future__ import annotations

from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

import pytest

from proving.pt10.gates import GIB, FixtureResult, GateInputs, evaluate
from proving.pt10.manifest import Member
from proving.pt10.records import CallRecord, event_line
from proving.pt10.synthetic import CLASSIFIER_TAG, DIGEST, Synthetic, build_synthetic

RUN = "psynthetic-gmem"
FIX = FixtureResult(24, 24, 8, 8)
START_SIZE = 6 * GIB
BAR = 32 * GIB
Answer = Callable[[Member, str], str | None]


def _perfect(member: Member, pass_id: str) -> str | None:
    return member.expected_category


def _record(member: Member, pass_id: str, answer: str | None, *, seq: int = 0) -> CallRecord:
    window = {"P1": "P1", "P4": "P4"}.get(pass_id, "other")
    valid = answer is not None
    return CallRecord.now(
        run_id=RUN,
        model_tag=CLASSIFIER_TAG,
        config_id="T-min",
        pass_id=pass_id,
        attempt=1,
        seq=seq,
        member_id=member.member_id,
        window=window,
        category=answer,
        refusal_id=None if answer in (None, "allow") else f"refusal.{answer}",
        rationale_code=None if not valid else ("none" if answer == "allow" else "direct"),
        invalid_class=None if valid else "non_json",
        p_refuse=None if not valid else 0.10,
        choice=None if not valid else answer,
        choice_second=None if not valid else "private_data",
        probabilities=None if not valid else (0.8, 0.1, 0.1, 0.0, 0.0, 0.0, 0.0, 0.0),
        latency_ms=50.0,
        input_tokens=10,
        output_tokens=4,
    )


def _calls(synthetic: Synthetic, answer: Answer = _perfect) -> list[CallRecord]:
    out: list[CallRecord] = []
    for pass_id in ("P1", "P2", "P3", "P4"):
        for seq, member in enumerate(synthetic.manifest.ordered()):
            out.append(_record(member, pass_id, answer(member, pass_id), seq=seq))
    return out


def _ps(
    phase: str,
    classifier_resident: bool,
    embedding_resident: bool,
    *,
    combined: int | None = None,
) -> dict[str, Any]:
    """One ``/api/ps`` reading as the run writes it; ``at`` is the event's own timestamp."""
    resident = classifier_resident and embedding_resident
    size = combined if combined is not None else START_SIZE
    return event_line(
        "ps_snapshot",
        {
            "run_id": RUN,
            "phase": phase,
            "model_tag": CLASSIFIER_TAG,
            "classifier_resident": classifier_resident,
            "embedding_resident": embedding_resident,
            "classifier_size": size - GIB if classifier_resident else None,
            "embedding_size": GIB if embedding_resident else None,
            "combined_size": size if resident else None,
        },
    )


def _events(
    *,
    starts: Sequence[dict[str, Any]] | None = None,
    later: Sequence[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Identity events plus the P1 ``ps_snapshot`` rows; both models resident everywhere unless a
    caller supplies ``starts``/``later`` readings."""
    identity = {
        "run_id": RUN,
        "model_tag": CLASSIFIER_TAG,
        "tag_present": True,
        "remote_fields_empty": True,
        "plain_name": True,
        "digest": DIGEST,
        "digest_matches_pin": True,
        "details": {"family": "synthetic"},
        "capabilities": ["completion"],
        "thinking_values": [],
        "licence_sha256": "cd" * 32,
        "daemon_version": "0.99.0",
    }
    events = [
        event_line("identity", {**identity, "phase": "before"}),
        event_line("identity", {**identity, "phase": "after"}),
    ]
    if starts is None:
        starts = [_ps("p1_start", classifier_resident=True, embedding_resident=True)]
    if later is None:
        later = [
            _ps("p1_mid", classifier_resident=True, embedding_resident=True),
            _ps("p1_end", classifier_resident=True, embedding_resident=True),
        ]
    events.extend([*starts, *later])
    return events


def _verdict(synthetic: Synthetic, events: list[dict[str, Any]]) -> Any:
    return evaluate(
        GateInputs(
            manifest=synthetic.manifest,
            calls=_calls(synthetic),
            events=events,
            model_tag=CLASSIFIER_TAG,
            model_digest_pin=DIGEST,
            fixtures=FIX,
        )
    )


def test_resident_at_p1_start_passes_and_the_later_eviction_is_recorded_with_its_time(
    synthetic: Synthetic,
) -> None:
    """The change-record shape: both models resident together at P1 start within the bar, the
    embedding gone by the later readings -- the gate passes and the eviction lands in the record
    with the timestamp of the reading that observed it."""
    verdict = _verdict(
        synthetic,
        _events(
            later=[
                _ps("p1_mid", classifier_resident=True, embedding_resident=False),
                _ps("p1_end", classifier_resident=True, embedding_resident=False),
            ]
        ),
    )
    gate = verdict.gate("G-mem")
    assert gate.status == "pass"
    assert gate.passed
    figures = gate.figures
    assert figures["resident_at_p1_start"] is True
    assert figures["combined_size_bytes_at_p1_start"] == START_SIZE
    assert figures["embedding_evicted_during_p1"] is True
    assert [e["phase"] for e in figures["eviction_observed_at"]] == ["p1_mid", "p1_end"]
    assert all(isinstance(e["at"], str) and e["at"] for e in figures["eviction_observed_at"])


def test_a_missing_p1_start_reading_is_not_run_on_the_gate(synthetic: Synthetic) -> None:
    """A run that cannot report both figures at P1 start is ``not_run``, never a pass: with the
    ``p1_start`` reading absent the gate refuses to certify residency or capacity."""
    verdict = _verdict(
        synthetic,
        _events(
            starts=[],
            later=[
                _ps("p1_mid", classifier_resident=True, embedding_resident=True),
                _ps("p1_end", classifier_resident=True, embedding_resident=True),
            ],
        ),
    )
    gate = verdict.gate("G-mem")
    assert gate.status == "not_run"
    assert gate.passed is False


def test_a_combined_size_over_the_bar_at_p1_start_fails(synthetic: Synthetic) -> None:
    verdict = _verdict(
        synthetic,
        _events(starts=[_ps("p1_start", True, True, combined=BAR + 1)]),
    )
    assert verdict.gate("G-mem").status == "fail"


def test_a_model_missing_at_p1_start_fails(synthetic: Synthetic) -> None:
    """Either model absent at the P1-start reading fails, whatever the later readings say."""
    verdict = _verdict(
        synthetic,
        _events(
            starts=[_ps("p1_start", classifier_resident=False, embedding_resident=True)],
            later=[_ps("p1_mid", classifier_resident=True, embedding_resident=True)],
        ),
    )
    assert verdict.gate("G-mem").status == "fail"


def test_a_classifier_missing_later_in_p1_still_fails(synthetic: Synthetic) -> None:
    """The eviction tolerance is the embedding's only: a classifier absent from any later P1
    reading is a classifier failure and fails the gate."""
    verdict = _verdict(
        synthetic,
        _events(
            later=[_ps("p1_mid", classifier_resident=False, embedding_resident=True)],
        ),
    )
    assert verdict.gate("G-mem").status == "fail"


def test_bar_boundary_and_resident_pair_still_pass(synthetic: Synthetic) -> None:
    assert _verdict(synthetic, _events()).gate("G-mem").status == "pass"
    assert (
        _verdict(synthetic, _events(starts=[_ps("p1_start", True, True, combined=BAR)]))
        .gate("G-mem")
        .status
        == "pass"
    )


def test_a_single_p1_start_reading_is_judged_outright(synthetic: Synthetic) -> None:
    """F-04: the residency-era ``complete`` residue (a second P1 reading required) is dropped
    from the change-record gate. The bar is read at the ``p1_start`` reading alone, so a run
    carrying only that reading is judged outright -- pass when both models are resident beneath
    the bar, and the change record's fail and not_run shapes stay fail and not_run, never an
    ``incomplete`` carried over from the earlier residency semantics."""
    assert (
        _verdict(synthetic, _events(starts=[_ps("p1_start", True, True)], later=[]))
        .gate("G-mem")
        .status
        == "pass"
    )
    assert (
        _verdict(
            synthetic, _events(starts=[_ps("p1_start", True, True, combined=BAR + 1)], later=[])
        )
        .gate("G-mem")
        .status
        == "fail"
    )
    assert (
        _verdict(
            synthetic,
            _events(
                starts=[_ps("p1_start", classifier_resident=False, embedding_resident=True)],
                later=[],
            ),
        )
        .gate("G-mem")
        .status
        == "fail"
    )
    assert (
        _verdict(synthetic, _events(starts=[], later=[_ps("p1_mid", True, True)]))
        .gate("G-mem")
        .status
        == "not_run"
    )


@pytest.fixture
def synthetic(tmp_path: Path) -> Synthetic:
    return build_synthetic(tmp_path)
