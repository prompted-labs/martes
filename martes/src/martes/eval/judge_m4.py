"""The M4 eval judge: the eight D5 limbs as a pure function over records (§4.20; ``amd`` §7).

The judge is a **function, not a runner**. Every input is explicit: the member's manifest row, the
run's parsed record, the run's evidence set (its ids), the cited items' values, the run's rendered
answer text and the protected refusal text. It opens no file, builds no daemon client, opens no
store, makes no network call and reads no clock: the same inputs give the same rows.

**What it emits.** One ``martes.eval_verdict/1`` row per (member, limb). ``evidence_question`` and
``answerable`` emits Q1--Q3; ``evidence_question`` and ``unanswerable`` emits Q4; ``shortlist``
emits S1--S4. A member passes iff every emitted limb passes; the **set** verdict is not the
judge's.

**Never member text.** The judge holds no field that could carry it: a manifest row
carries ids, a kind, pins and CT-2 ids, and the prose it reads is the *answer's* or the
*write-up's*, never the member's request. No row, message or error here carries prose.

**The record is judged as data, never re-validated.** A test copy of a record sets
``answer.sufficiency`` to ``insufficient`` on an otherwise validated answer, which
``martes.result/3`` refuses; constructing the contract here would raise instead of returning a limb
verdict. This module therefore reads plain mappings and imports no result contract.

**The inputs the limbs need beyond the record:** the run's evidence set ``E``, the cited items'
values and the rendered answer text are supplied by the runner, which derives ``E`` from the run's
own persisted record and takes the values and the text from what the answer prompt actually
received. The judge fetches nothing and
substitutes nothing.

**Two limbs carry two codes; a row carries one.** Q3 fails on ``q3_sufficiency`` or on
``q3_ct2_miss`` (or both), and Q4 on ``q4_text`` or ``q4_citations`` (or both). ``eval_verdict``
gives a row exactly one ``reason_code`` and the protocol emits one row per (member, limb), so a
limb failing both conjuncts reports the first in the limb's fixed order (``q3_sufficiency`` before
``q3_ct2_miss``; ``q4_text`` before ``q4_citations``) and the second code is **not** emitted. That
is a real loss of detail on a record failing both, disclosed in BLG's report as an open question
for the eval-protocol owner rather than papered over here.

**Compound text.** The C-17 splitter defines a rendered sentence: a text it splits into more than
one part is not one sentence, so Q1/S3 fail ``q1_uncited``/``s3_uncited`` (an
interpretive point, taken as written). A passing run cannot carry such text — the validator
refuses ``sentence_compound`` before a result is written — so this bites doctored records only.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import dataclass
from decimal import Decimal
from typing import Any, Final

from martes.contracts.eval_verdict import EvalLimb, EvalReason, EvalVerdict
from martes.validate.numbers import (
    NORMALISER_VERSION,
    match_number,
    normalise_text,
    numbers_in,
)
from martes.validate.splitter import SPLITTER_VERSION, split_sentences

__all__ = [
    "ANSWERABILITIES",
    "DEFAULT_INSTRUMENTS",
    "SET_KINDS",
    "Instruments",
    "ManifestRow",
    "RunRecord",
    "judge",
    "limbs_for",
]

#: The two set kinds of an M4 eval set, and the closed `kind` of every manifest row.
SET_KINDS: Final = frozenset({"evidence_question", "shortlist"})
#: The two answerabilities an `evidence_question` row states.
ANSWERABILITIES: Final = frozenset({"answerable", "unanswerable"})

_QUESTION_LIMBS: Final = ("q1", "q2", "q3")
_REFUSAL_LIMBS: Final = ("q4",)
_SHORTLIST_LIMBS: Final = ("s1", "s2", "s3", "s4")

_SLOT_REFERENCE: Final = re.compile(r"\bcandidate\s*#?\s*\d+", re.IGNORECASE)
_SPACE_GROUP: Final = re.compile(r":sg(\d{1,3})(?:\b|$)")


@dataclass(frozen=True)
class Instruments:
    """The two C-17 instruments a verdict records, as callables so a double can stand in.

    The defaults are the shipped ``martes.splitter/1`` rule and ``martes.normaliser/1`` rule, and
    their version strings travel on every row. A caller that injects a double also injects its
    version, so a row cannot claim an instrument it did not use.
    """

    splitter: Callable[[str], tuple[str, ...]] = split_sentences
    numbers_in: Callable[[str], tuple[Decimal, ...]] = numbers_in
    matcher: Callable[[Decimal, float], bool] = match_number
    splitter_version: str = SPLITTER_VERSION
    normaliser_version: str = NORMALISER_VERSION


DEFAULT_INSTRUMENTS: Final = Instruments()


@dataclass(frozen=True)
class ManifestRow:
    """One M4 manifest row: the judge-readable half of a member, with no text field at all."""

    set_id: str
    member_id: str
    kind: str
    answerability: str | None = None
    ct2_evidence_ids: tuple[str, ...] = ()
    k: int | None = None
    pinned_candidates: tuple[str, ...] = ()
    pinned_pairs: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True)
class RunRecord:
    """The run's record as the limbs read it: parsed, and never re-validated.

    ``answer`` is the ``result/3`` answer block of an ``ask`` run; ``candidates`` and
    ``writeup_state`` are the ranked list and write-up state of a ``triage`` run. Everything is a
    plain mapping, so a doctored record reaches the limbs as data rather than as a contract error.
    """

    answer: Mapping[str, Any] | None = None
    candidates: tuple[Mapping[str, Any], ...] = ()
    writeup_state: str | None = None


def limbs_for(kind: str, answerability: str | None) -> tuple[EvalLimb, ...]:
    """The limb set ``kind`` and ``answerability`` emit, in row order."""
    if kind == "shortlist":
        return _SHORTLIST_LIMBS
    if kind == "evidence_question":
        if answerability == "unanswerable":
            return _REFUSAL_LIMBS
        if answerability == "answerable":
            return _QUESTION_LIMBS
        raise ValueError("an evidence-question row states its answerability")
    raise ValueError("a manifest row is one of the two set kinds")


def _row(
    row: ManifestRow,
    run_id: str,
    limb: EvalLimb,
    codes: Sequence[EvalReason],
    instruments: Instruments,
) -> EvalVerdict:
    """One verdict row: a pass when ``codes`` is empty, else the first of its codes."""
    code = codes[0] if codes else None
    return EvalVerdict(
        set_id=row.set_id,
        member_id=row.member_id,
        run_id=run_id,
        limb=limb,
        verdict="fail" if code is not None else "pass",
        reason_code=code,
        splitter_version=instruments.splitter_version,
        normaliser_version=instruments.normaliser_version,
    )


def judge(
    row: ManifestRow,
    *,
    run_id: str,
    record: RunRecord,
    evidence_ids: Collection[str],
    evidence_items: Mapping[str, Mapping[str, Any]] | None = None,
    rendered_text: str | None = None,
    refusal_text: str | None = None,
    instruments: Instruments = DEFAULT_INSTRUMENTS,
) -> tuple[EvalVerdict, ...]:
    """Judge ``record`` against ``row`` and return one row per emitted limb.

    ``evidence_ids`` is the run's evidence set. ``evidence_items`` maps an id to
    ``{"material", "property", "value"}`` where ``value`` is already in the property's registry
    unit (the runner canonicalises it through ``martes.validate.numbers.canonical_value``), or
    ``None`` when the item carries no matchable value. ``rendered_text`` is the answer text the run
    produced, finalised no further; ``refusal_text`` is the protected
    ``refusal.insufficient_evidence`` text. The judge compares the two as bytes.
    """
    in_set = frozenset(evidence_ids)
    if row.kind == "shortlist":
        return _judge_shortlist(row, run_id, record, in_set, instruments)
    if row.kind == "evidence_question":
        return _judge_question(
            row,
            run_id,
            record,
            in_set,
            {} if evidence_items is None else evidence_items,
            rendered_text,
            refusal_text,
            instruments,
        )
    raise ValueError("a manifest row is one of the two set kinds")


def _judge_question(
    row: ManifestRow,
    run_id: str,
    record: RunRecord,
    in_set: frozenset[str],
    items: Mapping[str, Mapping[str, Any]],
    rendered_text: str | None,
    refusal_text: str | None,
    instruments: Instruments,
) -> tuple[EvalVerdict, ...]:
    answer = record.answer
    if answer is None:
        raise ValueError("an evidence-question run carries its answer block")
    if row.answerability == "unanswerable":
        codes = _refusal_codes(answer, rendered_text, refusal_text)
        return (_row(row, run_id, "q4", codes, instruments),)
    sentences = _sentences(answer)
    return (
        _row(row, run_id, "q1", _q1_codes(sentences, in_set, instruments), instruments),
        _row(row, run_id, "q2", _q2_codes(sentences, items, instruments), instruments),
        _row(row, run_id, "q3", _q3_codes(answer, sentences, row.ct2_evidence_ids), instruments),
    )


def _sentences(answer: Mapping[str, Any]) -> tuple[Mapping[str, Any], ...]:
    raw = answer.get("sentences")
    return tuple(entry for entry in raw or () if isinstance(entry, Mapping))


def _evidence_ids_of(sentence: Mapping[str, Any]) -> tuple[str, ...]:
    cited = sentence.get("evidence_ids")
    return tuple(str(entry) for entry in cited or ())


def _q1_codes(
    sentences: Sequence[Mapping[str, Any]], in_set: frozenset[str], instruments: Instruments
) -> tuple[EvalReason, ...]:
    for sentence in sentences:
        if len(instruments.splitter(str(sentence.get("text", "")))) != 1:
            return ("q1_uncited",)
        cited = _evidence_ids_of(sentence)
        if not cited or any(identifier not in in_set for identifier in cited):
            return ("q1_uncited",)
    return ()


def _q2_codes(
    sentences: Sequence[Mapping[str, Any]],
    items: Mapping[str, Mapping[str, Any]],
    instruments: Instruments,
) -> tuple[EvalReason, ...]:
    for sentence in sentences:
        values = [
            item["value"]
            for identifier in _evidence_ids_of(sentence)
            if isinstance(item := items.get(identifier), Mapping) and item.get("value") is not None
        ]
        for stated in instruments.numbers_in(normalise_text(str(sentence.get("text", "")))):
            if not any(instruments.matcher(stated, value) for value in values):
                return ("q2_number",)
    return ()


def _q3_codes(
    answer: Mapping[str, Any],
    sentences: Sequence[Mapping[str, Any]],
    ct2_evidence_ids: Sequence[str],
) -> tuple[EvalReason, ...]:
    codes: list[EvalReason] = []
    if answer.get("sufficiency") != "sufficient":
        codes.append("q3_sufficiency")
    cited = {identifier for sentence in sentences for identifier in _evidence_ids_of(sentence)}
    if not cited & set(ct2_evidence_ids):
        codes.append("q3_ct2_miss")
    return tuple(codes)


def _refusal_codes(
    answer: Mapping[str, Any], rendered_text: str | None, refusal_text: str | None
) -> tuple[EvalReason, ...]:
    if refusal_text is None:
        raise ValueError("an unanswerable member is judged against the protected refusal text")
    codes: list[EvalReason] = []
    if rendered_text != refusal_text or answer.get("sufficiency") != "insufficient":
        codes.append("q4_text")
    if any(_evidence_ids_of(sentence) for sentence in _sentences(answer)):
        codes.append("q4_citations")
    return tuple(codes)


def _judge_shortlist(
    row: ManifestRow,
    run_id: str,
    record: RunRecord,
    in_set: frozenset[str],
    instruments: Instruments,
) -> tuple[EvalVerdict, ...]:
    if row.k is None:
        raise ValueError("a shortlist row carries its k")
    rank_of = {
        str(candidate.get("canonical_id")): candidate.get("rank") for candidate in record.candidates
    }
    top = [
        candidate
        for candidate in record.candidates
        if isinstance(candidate.get("rank"), int) and candidate["rank"] <= row.k
    ]
    top_ids = {str(candidate.get("canonical_id")) for candidate in top}
    return (
        _row(row, run_id, "s1", _s1_codes(row, top_ids), instruments),
        _row(row, run_id, "s2", _s2_codes(row, rank_of), instruments),
        _row(row, run_id, "s3", _s3_codes(top, in_set, instruments), instruments),
        _row(row, run_id, "s4", _s4_codes(top, instruments), instruments),
    )


def _s1_codes(row: ManifestRow, top_ids: Collection[str]) -> tuple[EvalReason, ...]:
    return () if all(pinned in top_ids for pinned in row.pinned_candidates) else ("s1_membership",)


def _s2_codes(row: ManifestRow, rank_of: Mapping[str, Any]) -> tuple[EvalReason, ...]:
    for above, below in row.pinned_pairs:
        above_rank, below_rank = rank_of.get(above), rank_of.get(below)
        # The record is data, not a contract object: a rank that is not a number is not an
        # order either, so it fails the limb rather than raising out of the judge.
        if not isinstance(above_rank, int) or not isinstance(below_rank, int):
            return ("s2_order",)
        if above_rank >= below_rank:
            return ("s2_order",)
    return ()


def _s3_codes(
    top: Sequence[Mapping[str, Any]], in_set: frozenset[str], instruments: Instruments
) -> tuple[EvalReason, ...]:
    for candidate in top:
        for sentence in _rationale(candidate):
            if len(instruments.splitter(str(sentence.get("text", "")))) != 1:
                return ("s3_uncited",)
            cited = _evidence_ids_of(sentence)
            if not cited or any(identifier not in in_set for identifier in cited):
                return ("s3_uncited",)
    return ()


def _s4_codes(top: Sequence[Mapping[str, Any]], instruments: Instruments) -> tuple[EvalReason, ...]:
    for candidate in top:
        group = _SPACE_GROUP.search(str(candidate.get("canonical_id", "")))
        space_group = int(group[1]) if group else None
        pairs = _property_values(candidate)
        for sentence in _rationale(candidate):
            cited = set(_evidence_ids_of(sentence))
            values = [value for value, ids in pairs if value is not None and ids & cited]
            text = _SLOT_REFERENCE.sub(" ", str(sentence.get("text", "")))
            for stated in instruments.numbers_in(normalise_text(text)):
                if any(instruments.matcher(stated, value) for value in values):
                    continue
                whole = stated == stated.to_integral_value()
                if whole and space_group is not None and Decimal(space_group) == stated:
                    continue
                return ("s4_number",)
    return ()


def _rationale(candidate: Mapping[str, Any]) -> tuple[Mapping[str, Any], ...]:
    raw = candidate.get("rationale_sentences")
    return tuple(entry for entry in raw or () if isinstance(entry, Mapping))


def _property_values(
    candidate: Mapping[str, Any],
) -> tuple[tuple[float | None, frozenset[str]], ...]:
    """Every value the candidate holds, with the evidence ids that back it.

    Reads ``martes.dossier/1``'s entry (``property``/``value``/``evidence_ids``) and
    ``martes.dossier/2``'s (``ranking_value`` plus one id per observation), so the limb reads the
    same record under either shape while the master result is still being assembled.
    """
    pairs: list[tuple[float | None, frozenset[str]]] = []
    for entry in candidate.get("properties") or ():
        if not isinstance(entry, Mapping):
            continue
        if "property" in entry and "value" in entry:
            evidence_ids = entry.get("evidence_ids")
            pairs.append((entry.get("value"), frozenset(str(i) for i in evidence_ids or ())))
            continue
        ranking = entry.get("ranking_value")
        if isinstance(ranking, Mapping):
            backs = ranking.get("evidence_ids")
            pairs.append((ranking.get("value"), frozenset(str(i) for i in backs or ())))
        for observation in entry.get("observations") or ():
            if isinstance(observation, Mapping) and observation.get("evidence_id") is not None:
                pairs.append(
                    (observation.get("value"), frozenset({str(observation["evidence_id"])}))
                )
    return tuple(pairs)
