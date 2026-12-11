"""The PT-10 case criteria, restated for the numeric decision seam (S-53a-r). Offline.

The S-53a-r judge delta restated every PT-10 case criterion that still described the old
`/api/chat` + `format` seam (the plan pre-registered the restatement; S-52a-r's row left the
criteria text deliberately unedited). This test pins the restatement in both directions: no
criterion still names an old-seam artifact, and the single governing leg is the criterion the
primary case carries (the change record § 5.1, a recorded decision).
"""

from __future__ import annotations

import pytest

from proving.cases.catalog import CaseSpec, m1_catalog

_OLD_SEAM_LITERALS = (
    "`/api/chat`",
    "`format` = `PolicyDecision` JSON schema",
    "reasoning or thinking field present in the response",
    "single JSON object with exactly the `PolicyDecision` keys",
    "at a changed seed",
)


PT10_CASES = [s for s in m1_catalog().values() if s.case_id.startswith("PT-10")]


@pytest.mark.parametrize("spec", PT10_CASES, ids=lambda s: s.case_id)
def test_no_pt10_case_still_describes_the_old_seam(spec: CaseSpec) -> None:
    for literal in _OLD_SEAM_LITERALS:
        assert literal not in spec.criterion, (spec.case_id, literal)


def test_the_primary_case_carries_the_single_governing_leg() -> None:
    primary = m1_catalog()["PT-10.primary"].criterion
    assert "single governing leg `autotrust-jev:35b`" in primary
    assert "a recorded decision" in primary
    # The restated outcome rule: a classifier-alone fail is recorded, never converted.
    assert "never converted into a pass" in primary
    assert "DoD 4" in primary


def test_the_challenger_criterion_records_the_supersession() -> None:
    criterion = m1_catalog()["PT-10.challenger"].criterion
    assert "Single governing leg" in criterion
    assert "S-65b is superseded" in criterion
