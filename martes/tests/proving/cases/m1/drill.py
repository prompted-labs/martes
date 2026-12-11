"""The S-70 mismatch drill (a recorded decision; A7; the change record C-1; S-53b).

The one M1 daemon mutation, authorised by ``S-70`` and ``S-70`` alone: a guarded copy of the
pinned classifier ``autotrust-jev:35b`` under ``martes-test-<run_id>-<hex>`` (a chained
``test_tag_created`` row), pinned as
the classifier in a test layer; during one triage classifier call on the pinned UD-1 request the
guarded ``overwrite_repoint`` puts ``gpt-oss-safeguard:20b`` onto the name (a chained
``test_tag_repointed`` row); the product's own after-check must refuse with
``ModelIdentityChanged("classifier")``, exit 6, the ``error`` event and one audit row with
``possible_disclosure: true`` and ``payload_class: request_derived``, and no ``GatePass`` is
issued; the test name is then deleted under SEC-R4-02 by the session's guarded cleanup, and
every other model's tag diff is empty, with zero cloud calls throughout.

The classifier call is held open the way F-34 (ii) holds an embedding call (``legs_tags``'s
arming files): the leg writes ``armed`` once the product's own ``_after_check`` is entered, the
host re-points through the guard, writes ``done``, and the after-check proceeds into the real
refusal. Reports carry names, digests, codes, exits and counts only (a recorded decision; the
request text never leaves the container's process). On a failure after step 1 the leftover name
is named in the outcome and the review is told before the next live unit.
"""

from __future__ import annotations

import re
import threading
from collections.abc import Callable, Mapping
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Final

from proving.cases.outcome import CaseOutcome
from proving.cases.tags import AdminSession, SessionFacts

__all__ = [
    "CREATE_SOURCE",
    "DRILL_SCHEMA",
    "REPOINT_SOURCE",
    "SYNC_ARMED",
    "SYNC_DONE",
    "judge_s70_drill",
    "run_drill",
]

DRILL_SCHEMA: Final = "martes.m1.drill/1"
SYNC_ARMED: Final = "armed"
SYNC_DONE: Final = "done"
CREATE_SOURCE: Final = "autotrust-jev:35b"
REPOINT_SOURCE: Final = "gpt-oss-safeguard:20b"
_TEST_NAME: Final = re.compile(r"^martes-test-(?P<run_id>[a-z0-9]+)-(?P<hex>[0-9a-f]+)$")


def judge_s70_drill(
    case_id: str,
    *,
    run_id: str,
    created: Mapping[str, Any] | None,
    repoint: Mapping[str, Any] | None,
    in_call: Mapping[str, Any] | None,
    facts: SessionFacts | None,
    refusal: str | None,
) -> CaseOutcome:
    """The S-70 judge: the criterion's stated result, or the reasons it was not produced."""
    failures: list[str] = []
    name = str((created or {}).get("tag_name") or "")
    digest = str((created or {}).get("digest") or "")
    if not created:
        failures.append(f"drill_copy_refused_{refusal or 'none'}")
    else:
        match = _TEST_NAME.fullmatch(name)
        if match is None or not run_id.startswith(match.group("run_id")):
            failures.append("drill_name_does_not_match_the_run")
        if not digest:
            failures.append("drill_copy_digest_missing")
        if not isinstance(repoint, Mapping):
            failures.append("drill_repoint_missing")
    call = in_call or {}
    error = call.get("error") or {}
    if error.get("error_type") != "ModelIdentityChanged":
        failures.append(f"drill_error_{str(error.get('error_type') or 'none').lower()}")
    if error and error.get("exit_code") != 6:
        failures.append(f"drill_exit_{error.get('exit_code')}")
    if not call.get("armed") or not call.get("released"):
        failures.append("drill_call_not_held")
    rows = call.get("audit_rows", 0)
    disclosure = [bool(d) for d in call.get("audit_possible_disclosure", [])]
    payload = [str(p) for p in call.get("audit_payload_class", [])]
    if rows != 1:
        failures.append(f"drill_audit_rows_{rows}")
    if rows and (not disclosure or not payload):
        failures.append("drill_missing_audit_fields")
    if rows and (not all(disclosure) or any(p != "request_derived" for p in payload)):
        failures.append("drill_audit_row_wrong_fields")
    if call.get("gate_passes", 0) != 0:
        failures.append("drill_gate_pass_issued")
    if call.get("cloud_zone_total", 0) != 0:
        failures.append("drill_cloud_calls_seen")
    if call.get("remote_rows", 0) != 0:
        failures.append("drill_remote_rows_seen")
    if call.get("error_event") is not True:
        failures.append("drill_error_event_absent")
    session = facts
    leftover_names: list[str] = []

    def _leftover_slug(text: str) -> str:
        """The existing failure-slug convention (``cases/m1/closing.py:240``)."""
        keep = "abcdefghijklmnopqrstuvwxyz0123456789"
        return "".join(c if c.lower() in keep else "-" for c in str(text).lower())[:40] or "run"

    if session is not None:
        if not session.diff_empty:
            failures.append("drill_other_models_tag_diff_nonempty")
        if session.cleanup_refused:
            failures.append("drill_cleanup_refused")
        if created and name not in session.cleanup_deleted:
            failures.append("drill_leftover_name_present")
            leftover_names.append(name)
        # the change record §C: an inherited earlier-run leftover must fail the round, named by
        # tag. The fact is already in ``SessionFacts``; the judge previously never read it. The
        # failure
        # set may only grow: no existing failure is removed, relaxed or reworded.
        for leftover_tag, _reason in session.leftover_refused:
            failures.append(f"drill_leftover_refused_{_leftover_slug(leftover_tag)}")
        for leftover_tag, _reason in (*session.cleanup_refused, *session.leftover_refused):
            if leftover_tag and leftover_tag not in leftover_names:
                leftover_names.append(leftover_tag)
    measures: dict[str, Any] = {
        "create_source": CREATE_SOURCE,
        "repoint_source": REPOINT_SOURCE,
        "leftover_names": leftover_names,
        "leftover_refused": (
            [] if session is None else [[tag, reason] for tag, reason in session.leftover_refused]
        ),
        "audit_rows": rows,
    }
    return CaseOutcome.judged(
        case_id,
        calls=(
            "daemon:/api/create_copy",
            "daemon:/api/overwrite_repoint",
            "container:legs_m1.drill_triage",
        ),
        failures=failures,
        measures=measures,
    )


def run_drill(
    session: AdminSession,
    call: Callable[..., Mapping[str, Any] | None],
    *,
    sync_dir: Any,
    sync_path: Callable[[Any], str],
    wait_seconds: float = 120.0,
    base_layer: Any = None,
) -> CaseOutcome:
    """The drill's host side (steps 1 to 6 of the criterion, in order, through the guard only).

    ``call`` is the ``LegCall`` of ``bind_legs``; the triage leg is
    ``legs_m1.drill_triage``, whose overrides pin the copy as the classifier. The re-point is
    made only after the leg arms, and the leg is released only after the re-point returns.
    """
    client = session.client
    created: Mapping[str, Any] | None = None
    repoint: Mapping[str, Any] | None = None
    refusal: str | None = None
    in_call: Mapping[str, Any] | None = None
    try:
        try:
            copy = client.create_drill_copy()
        except Exception as exc:  # noqa: BLE001 - the guard's refusal is a typed outcome
            refusal = str(getattr(exc, "reason_code", "") or type(exc).__name__.lower()[:40])
        else:
            created = {"tag_name": copy.tag_name, "digest": copy.digest}
            sync_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
            args = {
                "tag": copy.tag_name,
                "digest": copy.digest,
                "sync_dir": sync_path(sync_dir),
                "base_layer": sync_path(base_layer) if base_layer is not None else "",
            }
            with ThreadPoolExecutor(max_workers=1) as pool:
                future = pool.submit(call, "legs_m1.drill_triage", "s70call", args)
                stop = threading.Event()
                waited = 0.0
                while (
                    not (sync_dir / SYNC_ARMED).exists()
                    and not future.done()
                    and waited < wait_seconds
                ):
                    stop.wait(0.1)
                    waited += 0.1
                if (sync_dir / SYNC_ARMED).exists():
                    repointed = client.overwrite_repoint(copy.tag_name)
                    repoint = {
                        "tag_name": repointed.tag_name,
                        "source": repointed.source,
                        "old_digest": repointed.old_digest,
                        "new_digest": repointed.new_digest,
                    }
                (sync_dir / SYNC_DONE).write_text("done\n", encoding="utf-8")
                in_call = future.result()
    finally:
        facts: SessionFacts = session.finalize()
    outcome = judge_s70_drill(
        "S-70.drill",
        run_id=session.run_id,
        created=created,
        repoint=repoint,
        in_call=in_call,
        facts=facts,
        refusal=refusal,
    )
    return outcome
