"""Conformance: no case can pass while a limb its pinned criterion requires did not run.

The rule lives in ``proving.cases.outcome``: a limb is recorded with ``record_limb``; a required
limb that is ``not_run`` turns ``judged`` and ``recorded_only`` into ``incomplete`` (not passed),
and a ``holds`` or ``recorded`` outcome carrying one is refused at construction. Every judge in
``proving.cases`` returns a ``CaseOutcome``, so the rule binds every case. This module walks all
catalogued cases through it, and holds each *optional* limb to a phrase in its own case's pin:
only a limb the pin itself marks optional may be ``not_run`` under a pass.

Offline: no judge is run against a service; only the outcome rule and the judge sources are read.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

import pytest

from proving.cases.catalog import CATALOG
from proving.cases.counts import ACCESS_TERM_OPTIONAL
from proving.cases.outcome import (
    INCOMPLETE_PREFIX,
    CaseOutcome,
    OutcomeInvalid,
    record_limb,
    required_limbs_not_run,
    settle,
)

CASES = Path(__file__).resolve().parents[1]
CALL = ("daemon:/api/tags",)

# Every optional limb: (module, limb) -> {case_id: phrase that the case's pin contains}.
OPTIONAL_LIMBS: dict[tuple[str, str], dict[str, str]] = {
    ("pt0.py", "daemon_log_canary_count"): {
        "PT-0": "The daemon-log canary count is a recorded observation, not a gate.",
    },
    ("pt11.py", "cp_u3_iii_probes"): {
        "PT-11.e": 'A limb CP-U3 did not approve reads "not run (user declined)". '
        "This is not a failure.",
    },
    ("counts.py", "access_line_term"): {
        "PT-1.c": 'the access-line term is recorded as "unobservable", logged as a weakening',
        "PT-1.c.glm": "The same equality applies",
        "PT-1.c.embedding": "where observable",
    },
}
AD_HOC_NOT_RUN = re.compile(r"unmeasured|not exercised|not[_ ]applicable", re.IGNORECASE)


def _required(measures: dict[str, object] | None = None) -> dict[str, object]:
    out: dict[str, object] = dict(measures or {})
    record_limb(out, "probe_limb", "not_run", reason="probe reason")
    return out


@pytest.mark.parametrize("case_id", sorted(CATALOG))
def test_no_case_passes_with_a_required_limb_not_run(case_id: str) -> None:
    measures = _required()
    for status in ("holds", "recorded"):
        with pytest.raises(OutcomeInvalid, match="required limb not run"):
            CaseOutcome(case_id, status, calls=CALL, measures=measures)
    for outcome in (
        CaseOutcome.judged(case_id, calls=CALL, failures=(), measures=measures),
        CaseOutcome.recorded_only(case_id, calls=CALL, measures=measures),
    ):
        assert outcome.status == "incomplete" and not outcome.passed
        assert outcome.reason == "required limb not run: probe_limb (probe reason)"
        with pytest.raises(pytest.fail.Exception, match=f"^{INCOMPLETE_PREFIX}{case_id}: "):
            settle(outcome)
    # a failure still dominates: the case fails, it is not merely incomplete
    failed = CaseOutcome.judged(case_id, calls=CALL, failures=("x_failed",), measures=measures)
    assert failed.status == "fails"
    # a limb that ran, or one the pin marks optional, does not block a pass
    ran: dict[str, object] = {}
    record_limb(ran, "probe_limb", "recorded")
    assert CaseOutcome.judged(case_id, calls=CALL, failures=(), measures=ran).passed
    optional: dict[str, object] = {}
    record_limb(optional, "probe_limb", "not_run", reason="declined", optional=True)
    assert CaseOutcome.judged(case_id, calls=CALL, failures=(), measures=optional).passed


def test_incomplete_needs_a_reason_and_a_required_limb_not_run() -> None:
    with pytest.raises(OutcomeInvalid):
        CaseOutcome("PT-3", "incomplete", calls=CALL, reason="x")
    with pytest.raises(OutcomeInvalid):
        CaseOutcome("PT-3", "incomplete", calls=CALL, measures=_required())
    with pytest.raises(OutcomeInvalid):
        CaseOutcome("PT-3", "incomplete", failures=("f",), measures=_required(), reason="required")
    with pytest.raises(OutcomeInvalid, match="limb state"):
        CaseOutcome("PT-3", "holds", calls=CALL, measures={"limb.x": "maybe"})
    assert required_limbs_not_run(_required({"limb.other": "holds"})) == [
        ("probe_limb", "probe reason")
    ]


def test_record_limb_refuses_a_bad_name_state_or_a_reasonless_not_run() -> None:
    for name, state, reason in (
        ("Bad-Name", "holds", None),
        ("ok_name", "passed", None),
        ("ok_name", "not_run", None),
    ):
        with pytest.raises(OutcomeInvalid):
            record_limb({}, name, state, reason=reason)


def _judge_modules() -> list[Path]:
    return sorted(p for p in CASES.glob("*.py") if p.name not in {"catalog.py", "outcome.py"})


def _optional_sites() -> set[tuple[str, str]]:
    sites: set[tuple[str, str]] = set()
    for path in _judge_modules() + sorted((CASES / "runner").glob("*.py")):
        tree = ast.parse(path.read_text())
        for node in ast.walk(tree):
            if not (isinstance(node, ast.Call) and getattr(node.func, "id", None) == "record_limb"):
                continue
            optional = next((k.value for k in node.keywords if k.arg == "optional"), None)
            if optional is None or (isinstance(optional, ast.Constant) and optional.value is False):
                continue
            name = node.args[1] if len(node.args) > 1 else None
            label = name.value if isinstance(name, ast.Constant) else ast.unparse(name or node)
            sites.add((path.name, str(label)))
    return sites


def test_every_optional_limb_is_marked_optional_by_its_own_pin() -> None:
    assert _optional_sites() == set(OPTIONAL_LIMBS)
    for cases in OPTIONAL_LIMBS.values():
        for case_id, phrase in cases.items():
            assert phrase in CATALOG[case_id].criterion, (case_id, phrase)
    assert set(OPTIONAL_LIMBS[("counts.py", "access_line_term")]) == ACCESS_TERM_OPTIONAL


def test_no_judge_marks_a_limb_unrun_outside_the_limb_rule() -> None:
    offenders = {
        p.name: sorted(set(AD_HOC_NOT_RUN.findall(p.read_text())))
        for p in _judge_modules()
        if AD_HOC_NOT_RUN.search(p.read_text())
    }
    assert offenders == {}
