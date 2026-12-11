"""The S-70 mismatch drill's live test (a recorded decision; A7; the change record; S-53b).

``daemon_mutating`` and authorised by ``S-70`` and ``S-70`` alone: the M0 pattern of the
temporary-tag cases, at ``staging/S-70/admin-state``. The guarded admin client makes the one
copy and the one re-point through the S-52b drill pair; the classifier call the re-point lands
in runs in the test-runner container (``legs_m1.drill_triage``, arming on the product's own
after-check); the session's guarded cleanup deletes the test name; the judge is
``proving.cases.m1.drill.judge_s70_drill``. Zero cloud calls: the drill's request never passes
the gate.
"""

from __future__ import annotations

# D2: enter the capture <-> proving.runner import cycle from the runner side (see proving.cases)
import proving.runner  # noqa: F401

# isort: split

import contextlib
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from capture.capture import STAGING_ROOT
from proving.cases.authorise import Authorisation
from proving.cases.catalog import case
from proving.cases.harness import LiveHarness, container_path
from proving.cases.livesupport import bind_legs, conclude_and_settle
from proving.cases.m1.drill import run_drill
from proving.cases.tags import AdminSession, open_admin_session
from proving.runner.canary_env import persisted_admin_key


def _state_root() -> Path:
    return STAGING_ROOT / "S-70" / "admin-state"


@contextlib.contextmanager
def _admin_session(h: LiveHarness, spec: Any, request: Any) -> Iterator[AdminSession]:
    """``open_admin_session`` for this case, or a settled failure naming why it could not open
    (``admin_session_unavailable:<type>``: the guard refusing, the daemon unreachable)."""
    with contextlib.ExitStack() as stack:
        try:
            session = stack.enter_context(
                open_admin_session(
                    request,
                    run_id=h.run_id,
                    key=persisted_admin_key(_state_root()),
                    state_root=_state_root(),
                )
            )
        except Exception as exc:  # noqa: BLE001 - reported by type only
            from proving.cases.outcome import CaseOutcome, settle

            failure = f"admin_session_unavailable:{type(exc).__name__.lower()[:40]}"
            outcome = CaseOutcome.judged(spec.case_id, calls=(), failures=(failure,))
            settle(h.conclude(spec, outcome, image=None))
            raise
        yield session


@pytest.mark.live
@pytest.mark.daemon_mutating
def test_s70_mismatch_drill(live_case: Authorisation, request: pytest.FixtureRequest) -> None:
    """**S-70 — Mismatch drill.** 1. Copy the pinned classifier **`autotrust-jev:35b`** to `martes-test-<run_id>-<hex>`, writing a chained `test_tag_created` row with its digest. 2. Pin that name as the classifier in a test site layer. 3. During one triage classifier call on a shipped benign request, copy **`gpt-oss-safeguard:20b`** onto the name. 4. Expect `ModelIdentityChanged("classifier")`, exit 6, the `error` event, an audit row with `possible_disclosure: true` and `payload_class: request_derived`, **and no `GatePass` issued**. 5. Delete the test name under SEC-R4-02. 6. Check that every other model's tag diff is empty and that the test name is absent. On a failure after step 1, the leftover name is reported and the operator is told before the next live unit. The audit row is the input to S-75's model-identity crossing. Zero cloud calls: the cloud counter reads 0; the other-model tag diff is empty; no leftover name."""  # noqa: E501
    spec = case("S-70.drill")
    with LiveHarness.open(spec, live_case) as h, _admin_session(h, spec, request) as session:
        layer = h.layer("s70-base", {})
        with h.launcher(site=layer) as launcher:
            h.record_images(launcher)
            outcome = run_drill(
                session,
                bind_legs(h, launcher, layer),
                sync_dir=session.manifest_dir.parent / "sync" / h.run_id,
                sync_path=container_path,
            )
            conclude_and_settle(h, spec, outcome, image="test_runner")
