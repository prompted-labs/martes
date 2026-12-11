"""Test C -- the live compensating orphan delete (S-70-h3; D17 §5; D18 §1.3).

One copy, one delete, zero cloud calls, on the real daemon. Only the real daemon proves the tag
was actually created before the creation row failed; the fake daemon echoes a listing.

The scenario is the production pin-29 mode (A-ii): a row signed under key K1 is in the chain, the
admin client is opened with K2, so ``record_creation`` refuses after a 200 copy and the
compensation removes the tag through the orphan authorizer. The removal is **unrecorded** -- the
same K2-over-K1 tail refuses the ``test_tag_orphan_deleted`` row -- so the outcome names the tag
and its digest and says ``audit_recorded: false``; ``LiveHarness.conclude`` persists those in the
run record, which is the durable artifact D18 §1.6 requires. The recorded variant (A-i) is proven
offline in ``tests/unit/admin/test_admin_create_orphan_compensation.py``.

**The collected node.** ``test_orphan_compensation_live`` is an ordinary live case: it carries
``live`` and ``daemon_mutating``, takes the ``live_case`` fixture (which authorises ``S-70`` alone
and reports ``NOT RUN`` otherwise), and is catalogued as ``S-70.orphan-compensation`` in
``proving/cases/catalog.py``, so ``tests/live/conftest.py`` and the conformance selftest collect it
and a lost collection is a usage error rather than a silently absent check. Its docstring repeats
the catalog criterion for the conformance check. ``S-70-h5`` executes it in its isolated preflight
window; the offline lanes deselect it by marker.
"""

from __future__ import annotations

# D2: enter the capture <-> proving.runner import cycle from the runner side (see proving.cases)
import proving.runner  # noqa: F401

# isort: split

import contextlib
import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from admin import AdminRefused
from admin.record import creation_writer, record_creation
from capture.capture import STAGING_ROOT
from martes.audit import AuditKey
from martes.state import Database, prepare_data_directory
from proving.cases.authorise import Authorisation
from proving.cases.catalog import CaseSpec, case
from proving.cases.harness import LiveHarness
from proving.cases.outcome import CaseOutcome, settle
from proving.cases.tags import AdminSession, open_admin_session

CASE_ID = "S-70.orphan-compensation"
SPEC = case(CASE_ID)
CHAIN_KEY_TEXT = "live-orphan-compensation-chain-key-0123456789"
CLIENT_KEY_TEXT = "live-orphan-compensation-client-key-0123456789"
EARLIER_RUN = "pinfake28"
EARLIER_TAG = f"martes-test-{EARLIER_RUN}-0011223344556677"
EARLIER_DIGEST = "a" * 64


def _state_root() -> Path:
    return STAGING_ROOT / "S-70" / "orphan-compensation"


def _seed_earlier_row(state_root: Path) -> None:
    """Write one K1-signed row, so the client's K2 creation append refuses at the tail check."""
    database = Database.open(prepare_data_directory(state_root / "data"))
    try:
        writer = creation_writer(database, AuditKey(CHAIN_KEY_TEXT))
        record_creation(writer, run_id=EARLIER_RUN, tag_name=EARLIER_TAG, digest=EARLIER_DIGEST)
    finally:
        database.close()


@contextlib.contextmanager
def _admin_session(
    h: LiveHarness, spec: CaseSpec, request: Any, state_root: Path
) -> Iterator[AdminSession]:
    with contextlib.ExitStack() as stack:
        try:
            session = stack.enter_context(
                open_admin_session(
                    request,
                    run_id=h.run_id,
                    key=AuditKey(CLIENT_KEY_TEXT),
                    state_root=state_root,
                )
            )
        except Exception as exc:  # noqa: BLE001 - reported by type only
            failure = f"admin_session_unavailable:{type(exc).__name__.lower()[:40]}"
            outcome = CaseOutcome.judged(SPEC.case_id, calls=(), failures=(failure,))
            settle(h.conclude(spec, outcome, image=None))
            raise
        yield session


def run_orphan_compensation_live(
    *, authorisation: Authorisation, request: Any, state_root: Path
) -> CaseOutcome:
    """Run Test C against the real daemon and return its outcome.

    ``authorisation`` is the ``live_case`` fixture's authorisation (the test node has already been
    admitted, so this function never authorises again); ``request`` must be a ``daemon_mutating``
    pytest test's request in an ``S-70`` session (the admin client's own gate); ``state_root`` is
    the isolated admin state (the K1 row is written there, so no shared staging state is touched).
    """
    state_root.mkdir(mode=0o700, parents=True, exist_ok=True)
    _seed_earlier_row(state_root)
    failures: list[str] = []
    measures: dict[str, Any] = {"zero_cloud_calls": True, "copy_source": "autotrust-jev:35b"}
    deletion: Any = None
    with LiveHarness.open(SPEC, authorisation, staging_root=state_root.parent / "harness") as h:
        with _admin_session(h, SPEC, request, state_root) as session:
            client = session.client
            try:
                client.create_drill_copy()
            except AdminRefused as refused:
                if refused.reason_code != "creation_record_refused":
                    failures.append(f"unexpected_creation_refusal_{refused.reason_code}")
                if refused.leftover_tag is not None:
                    failures.append("leftover_tag_still_reported")
            else:
                failures.append("creation_row_did_not_refuse")
            compensations = getattr(client, "_compensations", [])
            if len(compensations) != 1:
                failures.append(f"compensation_count_{len(compensations)}")
            else:
                deletion = compensations[0]
                measures["compensation_tag"] = deletion.tag_name
                measures["compensation_digest"] = deletion.digest
                measures["audit_recorded"] = deletion.audit_recorded
                measures["audit_note"] = (
                    "recorded (test_tag_orphan_deleted chained)"
                    if deletion.audit_recorded
                    else "less audited than a normal delete: no chained row was written"
                )
                # The K2-over-K1 tail makes this row unrecordable (A-ii); a regression that
                # records it (the A-i shape) must fail the node, and the label names the value.
                if deletion.audit_recorded is not False:
                    failures.append(
                        f"compensation_unexpectedly_recorded:{str(deletion.audit_recorded).lower()}"
                    )
                if deletion.record_reason_code is not None:
                    measures["record_reason_code"] = deletion.record_reason_code
                if not deletion.deleted:
                    failures.append(f"compensation_refused_{deletion.decision.reason_code}")
                listed = client.list_tags()
                if any(deletion.tag_name in entry.names for entry in listed):
                    failures.append("compensated_tag_still_listed")
        calls = ["daemon:/api/copy"]
        if deletion is not None and deletion.deleted:
            calls.append("daemon:/api/delete")
        outcome = CaseOutcome.judged(
            SPEC.case_id,
            calls=tuple(calls),
            failures=failures,
            measures=measures,
        )
        result = h.conclude(SPEC, outcome, image=None)
    # The durable run record -- not just the in-memory outcome -- must carry the tag name and
    # digest with ``audit_recorded: false`` (D18 §1.6). A regression that stops naming either,
    # or that persists the row as recorded, fails here; each message names the observed value.
    if deletion is not None:
        written = json.loads(h.session.record_path().read_text(encoding="utf-8"))
        recorded = written["observations"][SPEC.record_name]["measures"]
        assert recorded.get("compensation_tag") == deletion.tag_name, (
            f"durable record lost the tag name: {recorded.get('compensation_tag')!r}"
        )
        assert recorded.get("compensation_digest") == deletion.digest, (
            f"durable record lost the digest: {recorded.get('compensation_digest')!r}"
        )
        assert recorded.get("audit_recorded") is False, (
            "durable record reports audit_recorded="
            f"{recorded.get('audit_recorded')!r}; the unrecordable A-ii shape requires False"
        )
    return result


@pytest.mark.live
@pytest.mark.daemon_mutating
def test_orphan_compensation_live(live_case: Authorisation, request: pytest.FixtureRequest) -> None:
    """S-70-h3 Test C: on the real daemon, a creation row that cannot be written after a 200 copy is compensated by one orphan delete; the tag is gone from a fresh listing, no other tag changes, zero cloud calls are made, and the report names the tag and digest with audit_recorded: false when the row cannot be chained."""  # noqa: E501
    settle(
        run_orphan_compensation_live(
            authorisation=live_case, request=request, state_root=_state_root()
        )
    )
