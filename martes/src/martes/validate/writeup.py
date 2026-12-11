"""C-17 write-up validation (design C-17; plan S-46; DoD 5; K-13, K-14; MF-4).

``validate_writeup`` checks every sentence of a ``WriteUp`` against the run's evidence set and
rank slots. A write-up passes only when every sentence passes every check; one failure withholds
the whole write-up (``writeup_status: withheld(validation)``), because a partly trusted write-up
would be a different, unreviewed document. The checks, per sentence:

* **cited**: at least one evidence id, and every id is in the run's evidence set (the frozen
  snapshot). A brief id is refused by name, whatever the set holds: briefs are never evidence;
* **slot**: the sentence names the candidate it is about by rank slot, the slot is in the
  ranking, and the evidence it cites is that candidate's own (the dossier's ids);
* **no names**: no known candidate formula or candidate id, and no formula-shaped token (two or
  more element symbols, or a digit), appears in the text: candidates are referred to by slot
  only. A single element symbol (``Co``) is not a formula;
* **numbers**: every number in the text matches a value of a record the sentence cites, after
  the fixed normalisation in ``martes.validate.numbers``. A slot reference (``candidate 2``,
  ``#2``, ``3rd``) is not a number; it must name a slot that exists. A space-group number
  matches a cited record's space group.

Order and membership are not checked here and cannot be changed here: the validator never
reorders, adds or drops a sentence. The ranker's order is the render's only order (K-14).

Errors hide input values (MF-4): a failure is a fixed code and a sentence *index*, never a
sentence, an id or a number.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass
from decimal import Decimal
from typing import Final

from martes.contracts._base import ContractInvalid
from martes.contracts.result import WriteupStatus
from martes.contracts.write_up import WriteUp, WriteUpSentence
from martes.obs import span
from martes.registry._elements import ELEMENT_SYMBOLS
from martes.validate.context import ValidationContext
from martes.validate.errors import PARSE_CODE, WriteUpInvalid
from martes.validate.numbers import matches_any, normalise_text, numbers_in

__all__ = [
    "WITHHELD_REASON",
    "SentenceFailure",
    "WriteUpVerdict",
    "parse_writeup",
    "validate_raw",
    "validate_writeup",
]

WITHHELD_REASON: Final = "validation"

_BRIEF_ID: Final = re.compile(r"brief[:_.\-]", re.IGNORECASE)
_CANDIDATE_ID_MARK: Final = "cand:"
# Words that point at a slot. ``#2``, ``candidate 2``, ``slot 2``, ``rank 2``, ``2nd``.
_SLOT_REFERENCE: Final = re.compile(
    r"(?:\b(?:candidate|slot|rank)\s*#?\s*|#)(?P<a>\d{1,6})\b|\b(?P<b>\d{1,6})(?:st|nd|rd|th)\b",
    re.IGNORECASE,
)
# A formula-shaped token: capital-led, letters, digits, parentheses, a dot only before a digit.
_TOKEN: Final = re.compile(r"(?<![A-Za-z0-9])[A-Z](?:[A-Za-z0-9()]|\.(?=\d))*")
_FORMULA: Final = re.compile(r"(?:[A-Z][a-z]?(?:\d+(?:\.\d+)?)?|[()](?:\d+(?:\.\d+)?)?)+")
_SYMBOL: Final = re.compile(r"[A-Z][a-z]?")


@dataclass(frozen=True, slots=True)
class SentenceFailure:
    """One failed check. ``index`` is the sentence's position (0-based); ``None`` is the whole."""

    index: int | None
    code: str


@dataclass(frozen=True, slots=True)
class WriteUpVerdict:
    """The outcome of C-17. ``sentences`` is non-empty only when every check passed."""

    sentences: tuple[WriteUpSentence, ...]
    failures: tuple[SentenceFailure, ...]
    reason: str = WITHHELD_REASON

    @property
    def validated(self) -> bool:
        return bool(self.sentences) and not self.failures

    @property
    def status(self) -> WriteupStatus:
        if self.validated:
            return WriteupStatus(state="validated")
        return WriteupStatus(state="withheld", reason=self.reason)

    @property
    def codes(self) -> tuple[str, ...]:
        """The distinct failure codes, sorted (no values, no indexes)."""
        return tuple(sorted({f.code for f in self.failures}))

    @classmethod
    def withheld(cls, *failures: SentenceFailure) -> WriteUpVerdict:
        """A withheld verdict that carries no sentences."""
        return cls(sentences=(), failures=failures)


def parse_writeup(raw: str | bytes) -> WriteUp:
    """The write-up in ``raw``, or ``WriteUpInvalid`` with a fixed code (no input echoed)."""
    detail = "invalid"
    try:
        return WriteUp.from_untrusted_json(raw)
    except ContractInvalid as exc:
        detail = exc.reason_code
    raise WriteUpInvalid(PARSE_CODE, detail) from None


def validate_raw(raw: str | bytes, context: ValidationContext) -> WriteUpVerdict:
    """Parse and validate model output. A write-up that does not parse is withheld, not raised."""
    try:
        writeup = parse_writeup(raw)
    except WriteUpInvalid:
        return WriteUpVerdict.withheld(SentenceFailure(None, PARSE_CODE))
    return validate_writeup(writeup, context)


def validate_writeup(
    writeup: WriteUp, context: ValidationContext, *, require_slots: bool = True
) -> WriteUpVerdict:
    """Check every sentence; see the module docstring. ``require_slots`` is on for ``triage``."""
    with span("validate_writeup", stage="validate"):
        failures: list[SentenceFailure] = []
        for index, sentence in enumerate(writeup.sentences):
            for code in _check_sentence(sentence, context, require_slots):
                failures.append(SentenceFailure(index, code))
        if failures:
            return WriteUpVerdict.withheld(*failures)
        return WriteUpVerdict(sentences=tuple(writeup.sentences), failures=())


def _check_sentence(
    sentence: WriteUpSentence, context: ValidationContext, require_slots: bool
) -> list[str]:
    codes: list[str] = []
    text = normalise_text(sentence.text)
    ids = list(sentence.evidence_ids)

    if not text.strip():
        codes.append("sentence_blank")
    codes.extend(_citation_codes(ids, context))
    codes.extend(_slot_codes(sentence, text, ids, context, require_slots))
    if _names_a_candidate(text, context):
        codes.append("candidate_named")
    if _has_unmatched_number(text, ids, context):
        codes.append("number_unmatched")
    return list(dict.fromkeys(codes))


def _citation_codes(ids: list[str], context: ValidationContext) -> list[str]:
    if not ids:
        return ["sentence_uncited"]
    codes: list[str] = []
    if any(_BRIEF_ID.match(i) for i in ids):
        codes.append("evidence_id_brief")
    if any(not _BRIEF_ID.match(i) and i not in context.evidence for i in ids):
        codes.append("evidence_id_foreign")
    return codes


def _slot_codes(
    sentence: WriteUpSentence,
    text: str,
    ids: list[str],
    context: ValidationContext,
    require_slots: bool,
) -> list[str]:
    codes: list[str] = []
    slot = sentence.candidate_slot
    if slot is None:
        if require_slots:
            codes.append("slot_missing")
    elif slot not in context.slots:
        codes.append("slot_unknown")
    else:
        own = context.slots[slot].evidence_ids
        if any(i in context.evidence and i not in own for i in ids):
            codes.append("slot_evidence_mismatch")
    if any(n not in context.slots for n in _slot_references(text)):
        codes.append("slot_unknown")
    return codes


def _slot_references(text: str) -> list[int]:
    return [int(m["a"] or m["b"]) for m in _SLOT_REFERENCE.finditer(text)]


def _names_a_candidate(text: str, context: ValidationContext) -> bool:
    lowered = text.lower()
    if _CANDIDATE_ID_MARK in lowered:
        return True
    if any(info.canonical_id.lower() in lowered for info in context.slots.values()):
        return True
    known = {info.formula for info in context.slots.values()}
    for token in _TOKEN.findall(text):
        for form in {token, token.rstrip(")")}:
            if form in known or _formula_shaped(form):
                return True
    return False


def _formula_shaped(token: str) -> bool:
    """Two or more element symbols, or any digit, and nothing else but symbols and counts."""
    if _FORMULA.fullmatch(token) is None:
        return False
    symbols = _SYMBOL.findall(token)
    if not symbols or any(s not in ELEMENT_SYMBOLS for s in symbols):
        return False
    return len(symbols) >= 2 or any(c.isdigit() for c in token)


def _has_unmatched_number(text: str, ids: Iterable[str], context: ValidationContext) -> bool:
    cited = [context.evidence[i] for i in ids if i in context.evidence]
    values = [r.value for r in cited if r.value is not None]
    space_groups = {r.space_group for r in cited if r.space_group is not None}
    remainder = _SLOT_REFERENCE.sub(" ", text)
    for stated in numbers_in(remainder):
        if matches_any(stated, values):
            continue
        if stated == stated.to_integral_value() and _as_int(stated) in space_groups:
            continue
        return True
    return False


def _as_int(value: Decimal) -> int:
    return int(value)
