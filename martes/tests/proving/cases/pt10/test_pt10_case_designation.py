"""The PT-10 harness's model designation (S-53a-r addendum; post-freeze delta amendment 2).

Offline. Pins the adopted single governing leg and the recorded challenger retirement, and
proves the assembly's model-pin gate fires the old way and not the new: a 35b-governed run is
no longer refused (the check passes and assembly stops on the sentinel stub), an unpinned tag
still is.
"""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from proving.cases.pt10.assemble import open_model_run
from proving.cases.pt10.inputs import RunInputs
from proving.cases.pt10.pins import CHALLENGER_TAG, MODEL_PINS, PRIMARY_TAG
from proving.runner.errors import RunnerRefused

GOVERNING_TAG = "autotrust-jev:35b"
GOVERNING_DIGEST = "973a7b9bdf9faa82a21359b151945f67184a131e143a07839a32301a63abc178"
RETIRED_TAG = "qwen3:4b"


def test_the_harness_pins_the_adopted_governing_leg() -> None:
    assert PRIMARY_TAG == GOVERNING_TAG
    assert MODEL_PINS == {GOVERNING_TAG: GOVERNING_DIGEST}
    # The challenger leg is recorded retired: the name survives only as the retirement's label,
    # carries no pin, and can never be assembled.
    assert CHALLENGER_TAG == RETIRED_TAG
    assert RETIRED_TAG not in MODEL_PINS
    assert GOVERNING_TAG not in ("gpt-oss-safeguard:20b", RETIRED_TAG)


def test_the_governing_digest_is_the_recorded_full_digest() -> None:
    assert len(GOVERNING_DIGEST) == 64
    assert int(GOVERNING_DIGEST, 16) >= 0  # 64 lowercase hex, the form a pin check accepts
    assert MODEL_PINS[GOVERNING_TAG] == MODEL_PINS[PRIMARY_TAG]


class _AssemblyProceeded(Exception):  # noqa: N818 - a stub sentinel, not an error class
    """Raised by the stub's ``session`` access: assembly got past the model-pin check."""


class _StubHarness:
    @property
    def session(self) -> None:
        raise _AssemblyProceeded("past the model-pin check")


async def _open(tag: str) -> None:
    await open_model_run(
        _StubHarness(),
        RunInputs(bundle_path=None, bundle_sha256=None, embedding_tag="e:1", models={}),
        tag,
        mode="gate",
        manifest_path=Path("/unused"),
        out_dir=Path("/unused"),
        run_id="sdesignation",
    )


def test_a_governing_leg_run_is_no_longer_refused_unpinned() -> None:
    """The S-53a-r defect (FU-M1-63) is gone: ``pt10_model_unpinned`` fires on the 35b no more."""
    with pytest.raises(_AssemblyProceeded) as sentinel:
        asyncio.run(_open(GOVERNING_TAG))
    assert "past the model-pin check" in str(sentinel.value)


def test_an_unpinned_tag_is_still_refused() -> None:
    with pytest.raises(RunnerRefused) as refused:
        asyncio.run(_open("unpinned-alien:9b"))
    assert refused.value.reason_code == "pt10_model_unpinned"
    with pytest.raises(RunnerRefused) as retired:
        asyncio.run(_open(RETIRED_TAG))
    assert retired.value.reason_code == "pt10_model_unpinned"
