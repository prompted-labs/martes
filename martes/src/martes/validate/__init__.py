"""C-17 ``validate``: write-up validation against the run's evidence set (design C-17; plan S-46).

* ``validate_writeup`` / ``validate_raw`` / ``parse_writeup`` -- every sentence cites an evidence
  id in the run's set, no brief id, candidates are named by rank slot only, and every number
  matches a cited value after the fixed normalisation (``martes.validate.writeup``). Any failure
  withholds the whole write-up: ``WriteUpVerdict.status`` is ``withheld(validation)``;
* ``ValidationContext`` / ``evidence_index`` -- the run's evidence set and rank slots the checks
  read (``martes.validate.context``);
* ``match_number`` / ``numbers_in`` / ``normalise_text`` -- the fixed number normalisation
  (``martes.validate.numbers``);
* ``WriteUpInvalid`` -- the one named error, with a fixed code and a fixed message
  (``martes.validate.errors``);
* ``brief_id_refused`` / ``first_brief_id_index`` / ``BRIEF_ID_CODE`` -- briefs are never
  citable (C-17 extension, ``martes.validate.briefs``; S-94): the predicate the write-up
  check already carries and the Answer check (M3) will read.

Shared by both modes. Errors hide input values (MF-4): a failure is a code and a sentence index.
"""

from martes.validate.briefs import BRIEF_ID_CODE, brief_id_refused, first_brief_id_index
from martes.validate.context import SlotInfo, ValidationContext, evidence_index
from martes.validate.errors import (
    CHECK_CODES,
    CONTEXT_CODES,
    PARSE_CODE,
    REASON_CODES,
    WriteUpInvalid,
)
from martes.validate.numbers import match_number, matches_any, normalise_text, numbers_in
from martes.validate.writeup import (
    WITHHELD_REASON,
    SentenceFailure,
    WriteUpVerdict,
    parse_writeup,
    validate_raw,
    validate_writeup,
)

__all__ = [
    "BRIEF_ID_CODE",
    "CHECK_CODES",
    "CONTEXT_CODES",
    "PARSE_CODE",
    "REASON_CODES",
    "WITHHELD_REASON",
    "SentenceFailure",
    "SlotInfo",
    "ValidationContext",
    "WriteUpInvalid",
    "WriteUpVerdict",
    "brief_id_refused",
    "evidence_index",
    "first_brief_id_index",
    "match_number",
    "matches_any",
    "normalise_text",
    "numbers_in",
    "parse_writeup",
    "validate_raw",
    "validate_writeup",
]
