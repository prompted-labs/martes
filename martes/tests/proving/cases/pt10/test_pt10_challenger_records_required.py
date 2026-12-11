"""S-62h: the challenger case's head-to-head records are a required input, not an option.

The planted case: a challenger inputs file without ``head_to_head.primary_records`` is refused
with a named reason before the harness -- and therefore before any classifier call -- opens.
Pre-fix, the optional key left the challenger judged on its own gates alone (F-53v-01's hole).
No daemon, no network: the flow's ``start_checks`` is replaced, and a harness open is armed to
fail the test if it were ever reached.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from proving.cases.authorise import Authorisation
from proving.cases.catalog import case
from proving.cases.harness import LiveHarness
from proving.cases.pt10.flows import challenger_records_required, flow_scored
from proving.cases.pt10.inputs import INPUTS_SCHEMA, RunInputs, load_inputs
from proving.cases.pt10.pins import CHALLENGER_TAG, PRIMARY_TAG
from proving.runner.errors import RunnerRefused

NAME = "pt10_inputs.json"


def _inputs(tmp_path: Path, **changes: Any) -> RunInputs:
    document: dict[str, Any] = {
        "schema": INPUTS_SCHEMA,
        "freeze_bundle": {"path": "/x/bundle.json", "sha256": "c" * 64},
        "embedding_tag": "embedder:1",
        "models": {
            PRIMARY_TAG: {"T-min": {}},
            CHALLENGER_TAG: {"T-min": {}},
        },
        **changes,
    }
    (tmp_path / NAME).parent.mkdir(parents=True, exist_ok=True)
    (tmp_path / NAME).write_text(json.dumps(document), encoding="utf-8")
    return load_inputs(tmp_path, NAME)


def test_a_challenger_input_without_the_primary_s_records_is_refused(tmp_path: Path) -> None:
    inputs = _inputs(tmp_path)
    assert inputs.head_to_head_primary is None
    with pytest.raises(RunnerRefused) as caught:
        challenger_records_required(inputs, CHALLENGER_TAG)
    assert caught.value.reason_code == "challenger_head_to_head_records_required"


def test_a_challenger_input_with_the_primary_s_records_passes_the_check(tmp_path: Path) -> None:
    recorded = _inputs(tmp_path / "b", head_to_head={"primary_records": "/x/S-65a/pt10/primary"})
    assert recorded.head_to_head_primary is not None
    challenger_records_required(recorded, CHALLENGER_TAG)


def test_a_primary_case_still_needs_no_primary_records(tmp_path: Path) -> None:
    challenger_records_required(_inputs(tmp_path / "a"), PRIMARY_TAG)
    challenger_records_required(_inputs(tmp_path / "b"), "planted:other-model")


def test_the_challenger_flow_refuses_before_any_classifier_call(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from proving.cases.pt10 import flows

    inputs = _inputs(tmp_path)  # no head_to_head key
    opened: list[str] = []

    def _refused(spec: Any) -> tuple[Any, None]:
        return inputs, None

    def _no_harness(*args: Any, **kwargs: Any) -> None:
        opened.append("opened")
        raise AssertionError("the harness must not open without the primary's records")

    monkeypatch.setattr(flows, "start_checks", _refused)
    monkeypatch.setattr(LiveHarness, "open", staticmethod(_no_harness))
    spec = case("PT-10.challenger")
    with pytest.raises(RunnerRefused) as caught:
        flow_scored(spec, Authorisation(spec.case_id, "S-65b"), CHALLENGER_TAG)
    assert caught.value.reason_code == "challenger_head_to_head_records_required"
    assert opened == []
