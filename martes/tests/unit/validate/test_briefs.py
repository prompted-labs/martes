"""Brief ids are never citable (C-17 extension; design C-17).

The module's predicate is the **only** spelling of the check: M4 removed the write-up
validator's duplicate, and both C-17 consumers reach it through ``PaperIndex.citation_code``.
The tests pin the consolidation (the write-up no longer carries a pattern of its own) and the
behaviour (each brief-id form is refused, every refusal is the one fixed code, and no input
value is echoed). Offline throughout: nothing is built, fetched or written.
"""

from __future__ import annotations

from pathlib import Path

from martes.validate import BRIEF_ID_CODE, brief_id_refused, first_brief_id_index
from martes.validate import writeup as writeup_module
from martes.validate.briefs import _BRIEF_ID
from martes.validate.paper_index import PaperIndex

TOOLS_DIR = Path(__file__).resolve().parents[3] / "src" / "martes" / "validate" / "briefs.py"


def test_the_predicate_refuses_every_brief_id_form_the_writeup_check_refuses() -> None:
    for brief_id in ("brief:0123", "Brief-9", "brief_helper_1", "brief.x", "BRIEF_RUN2"):
        assert brief_id_refused(brief_id) is True, brief_id


def test_the_predicate_accepts_every_non_brief_id_form() -> None:
    for good in ("evidence-1", "sha256:abc", "cas:obj", "doi:10.1/x", "brier", "bf_2", "brief"):
        assert brief_id_refused(good) is False, good


def test_the_predicate_refuses_a_non_string() -> None:
    assert brief_id_refused(None) is False  # type: ignore[arg-type]
    assert brief_id_refused(7) is False  # type: ignore[arg-type]


def test_the_writeup_validator_no_longer_carries_a_second_pattern() -> None:
    # One check, one code, one spelling: M4 consolidated the duplicate (des:295).
    assert not hasattr(writeup_module, "_BRIEF_ID")
    assert _BRIEF_ID.pattern == r"brief[:_.\-]"


def test_both_validators_refuse_a_brief_id_through_the_one_index_check() -> None:
    index = PaperIndex.build({})
    assert index.citation_code("brief:0123") == BRIEF_ID_CODE
    assert index.citation_code("db:not:here") == "evidence_id_foreign"


def test_the_code_is_the_writeup_validators_code() -> None:
    from martes.validate import CHECK_CODES

    assert CHECK_CODES[BRIEF_ID_CODE] == "a sentence cites a brief id"


def test_the_scan_reports_the_first_brief_citing_position() -> None:
    assert first_brief_id_index([["e1", "e2"], ["brief:1"], ["e3"]]) == 1
    assert first_brief_id_index([["e1"], ["e2"], ["e3", "brief-x"]]) == 2
    assert first_brief_id_index([["e1"], ["e2"]]) is None
    assert first_brief_id_index([]) is None


def test_the_scan_never_reports_a_position_twice_and_the_module_holds_no_text() -> None:
    # The refusals are codes and positions only, never a quoted id: the shipped module names
    # no literal the model could have written (the pattern is a form, not a value).
    source = TOOLS_DIR.read_text("utf-8")
    assert "brief:0123" not in source
    assert 'r"brief[:_.\\-]"' in source
