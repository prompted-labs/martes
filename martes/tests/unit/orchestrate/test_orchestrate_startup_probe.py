"""The C-19 triage run's startup-probe hook (S-83, folding S-47's placement).

The probe runs inside the run scope, after the run row and after the daemon client is opened,
before the gate (round-3 design section 5.2). Covered: a probe failure kills the boot as
``ConfigLocked("models.classifier")`` — exit 6 — with the run row finished ``failed``, the gate
never run and the closed-key artifact written under the data directory; a passing boot leaves
the run going and records its artifact; a probe refusal writes no ``protected_key_violation``
row (round-3 design section 5.8). The daemon is the conftest ``FakeDaemon``; its default script
answers the four shape refusals and a passing polarity, and the tests script the probe's
``read_tags`` face to place the failure at a chosen step.
"""

from __future__ import annotations

from typing import Any

import pytest

from martes.audit.chain import read_rows
from martes.config import ConfigLocked
from martes.llm.errors import ModelUnavailable, ValidationFailed
from martes.obs.startup_probe import read_last
from martes.state import read_run


def test_a_probe_failure_kills_the_boot_with_the_run_row_failed(world: Any) -> None:
    world.daemon.probe_tags = ()  # the tag entry is absent: the probe refuses at its second step

    with pytest.raises(ConfigLocked) as caught:
        world.run()

    error = caught.value
    assert (error.exit_code, error.key, error.reason_code) == (
        6,
        "models.classifier",
        "probe_tag_absent",
    )
    # The suppression key, read off the error's own attribute dict (S-48r keys on it)
    assert error.__dict__["startup_step"] == "tag_digest"
    row = read_run(world.database, "orch1")
    assert row is not None
    assert (row.status, row.exit_code) == ("failed", 6)
    # The gate never ran: the boot stopped at the probe, and no production call was made.
    assert "classify" not in world.daemon.events
    assert world.daemon.remote_calls == 0
    # The artifact is nonetheless written, before the error left, and names the failed step.
    artifact = read_last(world.config.data_dir)
    assert artifact is not None
    assert artifact["steps"][1]["reason_code"] == "probe_tag_absent"


def test_a_passing_boot_writes_the_artifact_and_finishes_the_run(world: Any) -> None:
    outcome = world.run()

    assert (outcome.exit_code, outcome.status) == (0, "complete")
    artifact = read_last(world.config.data_dir)
    assert artifact is not None
    assert [entry["result"] for entry in artifact["steps"]] == ["pass", "pass", "pass", "pass"]
    assert artifact["run_id"] == "orch1"
    row = read_run(world.database, "orch1")
    assert row is not None
    assert (row.status, row.exit_code) == ("complete", 0)


def test_a_probe_refusal_writes_no_protected_key_violation_row(world: Any) -> None:
    world.daemon.probe_tags = ()

    with pytest.raises(ConfigLocked):
        world.run()

    kinds = [row.kind for row in read_rows(world.database, world.key)]
    assert "protected_key_violation" not in kinds


def test_the_probe_runs_after_the_run_row_and_before_the_gate(world: Any) -> None:
    world.run()

    events = world.daemon.events
    assert events[0] == "read_tags"  # the boot's first classifier-path exchange
    assert events.index("classify_fixed:policy_decision") < events.index("classify")


def test_a_classifier_that_fails_only_at_polarity_is_exit_6(world: Any) -> None:
    # Four refused shapes, then the polarity call that cannot even be answered.
    world.daemon.probe_posts = (
        *(ValidationFailed("shape_validation", "classifier_response_invalid"),) * 4,
        ModelUnavailable("classifier", "model_not_found"),
    )

    with pytest.raises(ConfigLocked) as caught:
        world.run()

    assert caught.value.reason_code == "probe_daemon_error"
    assert caught.value.__dict__["startup_step"] == "polarity"
    row = read_run(world.database, "orch1")
    assert row is not None
    assert (row.status, row.exit_code) == ("failed", 6)
