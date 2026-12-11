"""The audit is complete and it is checked against the catalog (step S-53v-pt10).

The criterion-to-probe audit must cover **every** case S-53a owns, and it must name the probe the
catalog names for that case. Both are asserted here, against ``proving.cases.prep.entries`` and
``proving.cases.pt10.entries`` -- S-53a's own modules -- so a case added later cannot slip past
the audit, and a line that points at the wrong probe is caught.
"""

from __future__ import annotations

from proving.cases.prep.entries import PREP_SPECS
from proving.cases.pt10.entries import PT10_SPECS
from verification.pt10.vpt10_audit import AUDIT_LINES, FINDINGS, S53A_CASE_IDS

S53A_SPECS = (*PREP_SPECS, *PT10_SPECS)
CAN_FAIL_VALUES = {"yes", "partly", "no"}


def test_s53a_owns_exactly_the_nine_cases_the_audit_covers() -> None:
    """The case set is read from S-53a's own entry modules, not from a list kept here."""
    assert {spec.case_id for spec in S53A_SPECS} == set(S53A_CASE_IDS)
    assert len(S53A_SPECS) == 9


def test_every_s53a_case_has_exactly_one_audit_line() -> None:
    """One audit line per case: no case without one, and no case with two."""
    lines = [line.case_id for line in AUDIT_LINES]
    assert sorted(lines) == sorted(S53A_CASE_IDS)
    assert len(lines) == len(set(lines))


def test_every_audit_line_names_the_probe_the_catalog_names() -> None:
    """The probe in the audit is the test node the catalog entry pins."""
    by_id = {spec.case_id: spec for spec in S53A_SPECS}
    for line in AUDIT_LINES:
        assert line.probe == by_id[line.case_id].test, line.case_id


def test_every_audit_line_answers_the_two_questions_it_must_answer() -> None:
    """Which criterion, and can the probe fail: every line answers both."""
    for line in AUDIT_LINES:
        assert line.criterion.strip(), line.case_id
        assert line.source.strip(), line.case_id
        assert line.can_fail in CAN_FAIL_VALUES, (line.case_id, line.can_fail)
        assert line.why.strip(), line.case_id
        assert line.gap.strip(), line.case_id


def test_every_audit_line_names_a_finding_that_exists() -> None:
    """A line's finding id is one of the declared findings, or 'none'."""
    known = {finding.finding_id for finding in FINDINGS}
    for line in AUDIT_LINES:
        assert line.finding in known or line.finding == "none", (line.case_id, line.finding)


def test_a_case_that_cannot_fail_names_a_finding() -> None:
    """A criterion with no failing probe is a gap, so it must be reported as one."""
    for line in AUDIT_LINES:
        if line.can_fail == "no":
            assert line.finding != "none", line.case_id
        if line.finding != "none" and line.can_fail == "yes":
            # a case that can fail may still have a gap worth reporting
            assert line.gap.strip(), line.case_id


def test_the_findings_are_complete_and_actionable() -> None:
    """Every finding names where it is, what is wrong, the smallest fix and the check to re-run."""
    assert len(FINDINGS) >= 1
    for finding in FINDINGS:
        assert finding.finding_id.startswith("F-53v-")
        assert finding.severity in {"medium", "low", "informational"}
        for field in (finding.title, finding.where, finding.issue, finding.fix, finding.why):
            assert field.strip(), finding.finding_id
        assert finding.verification.strip(), finding.finding_id


def test_the_findings_cover_the_mismatches_the_step_found() -> None:
    """The arithmetic agreement is recorded as a finding too, so the audit is complete."""
    ids = {finding.finding_id for finding in FINDINGS}
    assert {"F-53v-01", "F-53v-02", "F-53v-03", "F-53v-07"} <= ids
