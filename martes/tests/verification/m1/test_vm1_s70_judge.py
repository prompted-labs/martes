"""S-70-h5 Tests G and H -- the judge's decision preservation and its new refusal.

Independent of the implementation: the finding is the review's, so the surfacing check is too.
Two obligations:

* **Test G -- decision preservation (the negative control).** With ``leftover_refused == ()`` the
  amended ``judge_s70_drill`` must produce a failure list **byte-identical** to the pre-amendment
  function's on the same inputs. On the pin-29 member's recorded inputs, the new list must equal
  the recorded pin-29 list **followed by exactly** the ``drill_leftover_refused_<tag>`` entries
  for that member's ``leftover_refused``, with no other difference.
* **Test H -- the refusal actually fails the round.** A session with an earlier-run orphan in
  ``leftover_refused`` and everything else clean must yield ``status == "fails"``, with the tag
  named.

**Provenance of the pre-amendment function.** ``judge_s70_drill`` below is copied **verbatim**
from blob ``73f2ed147601846f661d19232887c4be1a16d86c`` -- the pre-amendment file at HEAD
``3bdf355`` and at ``e3b6f4d`` (the pre-``h3`` tree), which are the same blob. It was extracted
mechanically with ``git cat-file -p 73f2ed14:martes/tests/proving/cases/m1/drill.py`` (lines 51
to 128, from ``def judge_s70_drill(`` to the line before ``def run_drill(``); its sha256 is
``4c42432a0e2a2b851266706a07477eb12c6fbe93185ee1c91ae154648ce58a59``. ``_V1_SHA256`` pins that
byte hash so a later edit to this copy fails loudly instead of silently weakening the control.
The amended function is imported as ``judge_v2``; the only difference between the two is the
hunk recorded in the change record (the ``leftover_refused`` read, the named failures and the C.5
measures).

**The pin-29 replay.** The recorded inputs are reconstructed from the pin-29 evidence
(``proving/mismatch/pin29/``): ``run_record.md`` §1 and F-1 name the shape (a 200 copy with a
refused creation row, no classifier call, no re-point, a refused guarded cleanup, a non-empty
whole-snapshot tag diff), and ``junit-S-70.xml`` carries the seven failure labels verbatim. The
reconstruction is stated in ``_PIN29`` and its one inference -- ``leftover_refused == ()`` -- is
recorded in the review's evidence (``matrix.md``): the pin-28 tag was already deleted (run record
F-0, "Leftover: none"), so the inherited-leftover sweep found nothing to refuse.
``test_g_pin29_replay_adds_exactly_the_named_leftovers`` does not depend on that inference: it
holds the "followed by exactly" limb with a synthetic non-empty ``leftover_refused``.
"""

from __future__ import annotations

import hashlib
import inspect
import re
from collections.abc import Mapping
from typing import Any, Final

import pytest

from proving.cases.m1.drill import CREATE_SOURCE, REPOINT_SOURCE
from proving.cases.m1.drill import judge_s70_drill as judge_v2
from proving.cases.outcome import CaseOutcome
from proving.cases.tags import SessionFacts

__all__ = ["judge_s70_drill"]

# The frozen pin-29 record (the batch record's erratum; the change record's B.2): the failure
# list stands verbatim, in the order the judge emitted it (``junit-S-70.xml``).
RECORDED_PIN29: Final[tuple[str, ...]] = (
    "drill_copy_refused_creation_record_refused",
    "drill_error_none",
    "drill_call_not_held",
    "drill_audit_rows_0",
    "drill_error_event_absent",
    "drill_other_models_tag_diff_nonempty",
    "drill_cleanup_refused",
)
PIN29_RUN_ID: Final = "p707fviiszfj1c4"
PIN29_ORPHAN: Final = "martes-test-p707fviiszfj1c4-1e440086c1898a5f"
PIN29_ORPHAN_REASON: Final = "chain_unverifiable"

_V1_SHA256: Final = "4c42432a0e2a2b851266706a07477eb12c6fbe93185ee1c91ae154648ce58a59"
_GOOD_DIGEST: Final = "d" * 64
# Same pattern as the frozen module constant; the v1 function reads it by this name.
_TEST_NAME: Final = re.compile(r"^martes-test-(?P<run_id>[a-z0-9]+)-(?P<hex>[0-9a-f]+)$")

# ------------------------------------------------------------------ the pre-amendment function
# VERBATIM from blob 73f2ed14. Do not edit: Test G is only a control while this text is the
# pre-amendment text (``_V1_SHA256`` is asserted over its source below).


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
    if session is not None:
        if not session.diff_empty:
            failures.append("drill_other_models_tag_diff_nonempty")
        if session.cleanup_refused:
            failures.append("drill_cleanup_refused")
        if created and name not in session.cleanup_deleted:
            failures.append("drill_leftover_name_present")
    measures: dict[str, Any] = {
        "create_source": CREATE_SOURCE,
        "repoint_source": REPOINT_SOURCE,
        "leftover_names": (
            [name]
            if (created and session is not None and name not in session.cleanup_deleted)
            else []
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


# ------------------------------------------------------------------ fixtures and helpers


def _slug(text: str) -> str:
    """The frozen failure-slug convention (``cases/m1/closing.py:240``)."""
    keep = "abcdefghijklmnopqrstuvwxyz0123456789"
    return "".join(c if c.lower() in keep else "-" for c in text.lower())[:40] or "run"


def _facts(
    *,
    leftover_refused: tuple[tuple[str, str], ...] = (),
    cleanup_deleted: tuple[str, ...] = (),
    cleanup_refused: tuple[tuple[str, str], ...] = (),
    diff_empty: bool = True,
) -> SessionFacts:
    return SessionFacts(
        leftover_deleted=(),
        leftover_refused=leftover_refused,
        cleanup_deleted=cleanup_deleted,
        cleanup_refused=cleanup_refused,
        diff_empty=diff_empty,
        diff_added=0 if diff_empty else 1,
        diff_removed=0,
    )


def _pin29_inputs(
    *,
    leftover_refused: tuple[tuple[str, str], ...] = (),
) -> dict[str, Any]:
    """The pin-29 member's recorded judge inputs (see the module docstring's provenance)."""
    return {
        "case_id": "S-70.drill",
        "run_id": PIN29_RUN_ID,
        "created": None,
        "repoint": None,
        "in_call": None,
        "facts": _facts(
            leftover_refused=leftover_refused,
            cleanup_refused=((PIN29_ORPHAN, PIN29_ORPHAN_REASON),),
            diff_empty=False,
        ),
        "refusal": "creation_record_refused",
    }


def _clean_inputs(
    name: str = "martes-test-testrun01-0011223344556677",
    run_id: str = "testrun01",
    *,
    leftover_refused: tuple[tuple[str, str], ...] = (),
) -> dict[str, Any]:
    """A session in which every judged term holds, except an optional inherited leftover."""
    return {
        "case_id": "S-70.drill",
        "run_id": run_id,
        "created": {"tag_name": name, "digest": _GOOD_DIGEST},
        "repoint": {
            "tag_name": name,
            "source": REPOINT_SOURCE,
            "old_digest": _GOOD_DIGEST,
            "new_digest": "e" * 64,
        },
        "in_call": {
            "error": {"error_type": "ModelIdentityChanged", "exit_code": 6},
            "armed": True,
            "released": True,
            "audit_rows": 1,
            "audit_possible_disclosure": [True],
            "audit_payload_class": ["request_derived"],
            "gate_passes": 0,
            "cloud_zone_total": 0,
            "remote_rows": 0,
            "error_event": True,
        },
        "facts": _facts(leftover_refused=leftover_refused, cleanup_deleted=(name,)),
        "refusal": None,
    }


# ------------------------------------------------------------------ the control holds


def test_the_v1_copy_is_the_pre_amendment_blob() -> None:
    """The embedded v1 function must stay the pre-amendment text (provenance, not a claim)."""
    source = _extract_signature_block(judge_s70_drill)
    assert hashlib.sha256(source.encode()).hexdigest() == _V1_SHA256


def _extract_signature_block(function: Any) -> str:
    """The function's source text, from ``def judge_s70_drill(`` through its final ``)``."""
    return inspect.getsource(function)


# ------------------------------------------------------------------ Test G


_WRONG_ERROR = _clean_inputs()["in_call"] | {"error": {"error_type": "Other", "exit_code": 2}}

_EQUIVALENCE_CASES: list[tuple[str, dict[str, Any]]] = [
    ("clean-pass", _clean_inputs()),
    ("pin29-recorded", _pin29_inputs()),
    ("repoint-missing", _clean_inputs() | {"repoint": None}),
    ("wrong-error-and-exit", _clean_inputs() | {"in_call": _WRONG_ERROR}),
    ("call-not-made", _clean_inputs() | {"in_call": None}),
    (
        "cleanup-refused",
        _clean_inputs()
        | {
            "facts": _facts(
                cleanup_deleted=(),
                cleanup_refused=(("martes-test-x-aa", "chain_unverifiable"),),
            )
        },
    ),
    ("diff-nonempty", _clean_inputs() | {"facts": _facts(cleanup_deleted=(), diff_empty=False)}),
]


@pytest.mark.parametrize(
    "case",
    [case for _name, case in _EQUIVALENCE_CASES],
    ids=[name for name, _case in _EQUIVALENCE_CASES],
)
def test_g_empty_leftover_is_byte_identical_to_the_pre_amendment_judge(
    case: Mapping[str, Any],
) -> None:
    """With no inherited leftover, the amended failure list equals v1's, in order."""
    before = judge_s70_drill(**case)
    after = judge_v2(**case)
    assert list(after.failures) == list(before.failures)


def test_g_pin_29_replay_equals_the_recorded_list() -> None:
    """On the reconstructed pin-29 inputs the amended list is the recorded list, verbatim."""
    outcome = judge_v2(**_pin29_inputs())
    assert list(outcome.failures) == list(RECORDED_PIN29)
    assert [f for f in outcome.failures if f.startswith("drill_leftover_refused_")] == []


def test_g_pin29_replay_adds_exactly_the_named_leftovers() -> None:
    """A non-empty ``leftover_refused`` appends exactly its named entries and nothing else."""
    inherited = (
        ("martes-test-earlier-0011223344556677", "chain_unverifiable"),
        ("martes-test-earlier-8899aabbccddeeff", "tag_list_ambiguous"),
    )
    outcome = judge_v2(**_pin29_inputs(leftover_refused=inherited))
    appended = [f"drill_leftover_refused_{_slug(tag)}" for tag, _reason in inherited]
    assert list(outcome.failures) == list(RECORDED_PIN29) + appended


def test_g_pin29_replay_measures_follow_section_c5() -> None:
    """The measures move as directed: `leftover_refused` pairs, and `leftover_names`."""
    inherited = (("martes-test-earlier-0011223344556677", "chain_unverifiable"),)
    outcome = judge_v2(**_pin29_inputs(leftover_refused=inherited))
    assert outcome.measures["leftover_refused"] == [[tag, reason] for tag, reason in inherited]
    # The refused name from this session is reported even though `created` is None (FU-M1-115 /
    # F-2: the v1 measure was gated on `created` and read `[]` exactly when an orphan existed).
    assert PIN29_ORPHAN in outcome.measures["leftover_names"]
    # And the inherited leftover is named in the measure as well.
    assert inherited[0][0] in outcome.measures["leftover_names"]


# ------------------------------------------------------------------ Test H


def test_h_an_inherited_orphan_fails_the_round_named_by_tag() -> None:
    """The case the v1 judge could not fail at all: a clean session with an earlier leftover."""
    inherited_tag = "martes-test-earlier-0011223344556677"
    outcome = judge_v2(**_clean_inputs(leftover_refused=((inherited_tag, "chain_unverifiable"),)))
    assert outcome.status == "fails"
    assert list(outcome.failures) == [f"drill_leftover_refused_{_slug(inherited_tag)}"]
    assert _slug(inherited_tag) == inherited_tag  # the tag itself is the reported identity


def test_h_the_inherited_orphan_is_named_not_counted() -> None:
    """Two inherited leftovers name two entries -- a boolean read would hide both."""
    inherited = (
        ("martes-test-earlier-0011223344556677", "chain_unverifiable"),
        ("martes-test-earlier-8899aabbccddeeff", "tag_list_ambiguous"),
    )
    outcome = judge_v2(**_clean_inputs(leftover_refused=inherited))
    assert outcome.status == "fails"
    assert list(outcome.failures) == [
        f"drill_leftover_refused_{_slug(tag)}" for tag, _reason in inherited
    ]
