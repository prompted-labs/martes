"""C-17 write-up validation (K-13, K-14). Offline: the evidence set, the
dossiers and the ranking are built in memory and nothing is fetched.

The planted negatives (an uncited sentence, a foreign id, a brief id, a number mismatch and a
candidate named by formula) each fail, and each failure is a code with no input value in it."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable
from typing import Any, Final, NamedTuple

import pytest

from martes.contracts.dossier import Dossier, DossierProperty, HazardEvaluation
from martes.contracts.evidence import EvidenceRecord
from martes.contracts.query_spec import QuerySpec
from martes.contracts.rank_result import RankResult
from martes.contracts.write_up import WriteUp, WriteUpSentence
from martes.evidence import EvidenceSnapshot, compute_snapshot_id
from martes.rank import rank
from martes.registry import package_registry
from martes.state import StoredEvidence
from martes.validate import (
    CHECK_CODES,
    REASON_CODES,
    ValidationContext,
    WriteUpInvalid,
    WriteUpVerdict,
    evidence_index,
    parse_writeup,
    validate_raw,
    validate_writeup,
)

REGISTRY = package_registry()
PROVIDER = "materials_project"
MARKER = "ZZSECRETMARKER"


class World(NamedTuple):
    snapshot: EvidenceSnapshot
    dossiers: tuple[Dossier, ...]
    ranking: RankResult
    context: ValidationContext
    gap: dict[int, str]  # slot -> the band-gap evidence id of that slot's candidate


def _row(
    source: str, formula: str, prop: str | None, value: float | None, sg: int
) -> StoredEvidence:
    digest = hashlib.sha256(f"{source}|{prop}|{value}".encode()).hexdigest()
    registered = REGISTRY.get_property(prop) if prop else None
    return StoredEvidence(
        record=EvidenceRecord(
            evidence_id=f"db:{PROVIDER}:{digest[:16]}",
            kind="property" if prop else "composition",
            provider=PROVIDER,
            source_record_id=source,
            formula=formula,
            space_group=sg,
            property=prop,
            value=value,
            unit=registered.unit if registered else None,
            database_version="2026.09.28",
            source_url=f"https://example.org/{source}",
            retrieved_at="2026-11-29T10:00:00Z",
            content_hash=digest,
        ),
        fetch_run_id="run1",
        anchor="x",
        body_sha256="c" * 64,
    )


def clear_hazard(candidate_id: str) -> HazardEvaluation:
    fields: dict[str, Any] = {
        "candidate_id": candidate_id,
        "list_sha256": "a" * 64,
        "mode": "caveat",
        "status": "clear",
        "flags": [],
        "outcome": "none",
    }
    # S-44's record names where the mode came from; the field is added when that step lands.
    if "mode_source" in HazardEvaluation.model_fields:
        fields["mode_source"] = "built_in_default"
    return HazardEvaluation.model_validate(fields)


def _candidate(
    source: str, formula: str, elements: list[str], gap: float, sg: int
) -> tuple[Dossier, list[StoredEvidence]]:
    composition = _row(source, formula, None, None, sg)
    band = _row(source, formula, "band_gap", gap, sg)
    candidate_id = f"cand:{formula}:sg{sg}"
    dossier = Dossier(
        candidate_id=candidate_id,
        formula=formula,
        elements=elements,
        properties=[
            DossierProperty(
                property="band_gap",
                value=gap,
                unit="eV",
                status="observed",
                confidence="medium",
                evidence_ids=[band.record.evidence_id],
            )
        ],
        caveats=[],
        hazard=clear_hazard(candidate_id),
        missing_fields=[],
        evidence_ids=sorted([composition.record.evidence_id, band.record.evidence_id]),
    )
    return dossier, [composition, band]


def make_world() -> World:
    parts = [
        _candidate("mp-1", "LiFePO4", ["Li", "Fe", "P", "O"], 3.6, 62),
        _candidate("mp-2", "NaFePO4", ["Na", "Fe", "P", "O"], 2.9, 62),
        _candidate("mp-3", "TiO2", ["Ti", "O"], 3.1, 136),
    ]
    dossiers = tuple(d for d, _ in parts)
    rows = [r for _, rs in parts for r in rs]
    version = REGISTRY.registry_version
    snapshot = EvidenceSnapshot(
        compute_snapshot_id([(r.record.evidence_id, r.record.content_hash) for r in rows], version),
        version,
        tuple(rows),
    )
    spec = QuerySpec.model_validate(
        {
            "material_class": "oxide_dielectric",
            "hard_filters": [],
            "preferences": [
                {
                    "property": "band_gap",
                    "direction": "maximize",
                    "weight": 1.0,
                    "missing_rule": "penalize",
                }
            ],
            "fuzzy_defaults": [],
            "mode": "triage",
        }
    )
    ranking = rank(spec, snapshot, dossiers)
    context = ValidationContext.build(snapshot, ranking, dossiers)
    by_id = {d.candidate_id: d for d in dossiers}
    gap = {c.rank: by_id[c.canonical_id].properties[0].evidence_ids[0] for c in ranking.ranked}
    return World(snapshot, dossiers, ranking, context, gap)


WORLD = make_world()
# By band gap: slot 1 LiFePO4 (3.6), slot 2 TiO2 (3.1), slot 3 NaFePO4 (2.9).
assert [c.canonical_id for c in WORLD.ranking.ranked] == [
    "cand:LiFePO4:sg62",
    "cand:TiO2:sg136",
    "cand:NaFePO4:sg62",
]


def sentence(text: str, slot: int | None = 1, ids: list[str] | None = None) -> WriteUpSentence:
    cited = ids if ids is not None else ([WORLD.gap[slot]] if slot else [])
    return WriteUpSentence(text=text, evidence_ids=cited, candidate_slot=slot)


def check(*sentences: WriteUpSentence, require_slots: bool = True) -> WriteUpVerdict:
    return validate_writeup(
        WriteUp(sentences=list(sentences)), WORLD.context, require_slots=require_slots
    )


GOOD = "Candidate 1 has a band gap of 3.6 eV, the widest of the shortlist."
# No number, so a citation failure is the only failure (a number needs a cited value to match).
PLAIN = "Candidate 1 has the widest band gap of the shortlist."


# --- the passing write-up ---------------------------------------------------------------------


def test_a_write_up_that_passes_every_check_is_validated_and_keeps_its_order() -> None:
    sentences = (
        sentence(GOOD, 1),
        sentence("Candidate 2 sits between them at 3.1 eV.", 2),
        sentence("Candidate 3 has a band gap of 2.9 eV.", 3),
    )
    verdict = check(*sentences)
    assert verdict.validated and not verdict.failures
    assert verdict.sentences == sentences  # the validator never reorders, adds or drops (K-14)
    assert verdict.status.state == "validated" and verdict.status.reason is None


def test_a_sentence_may_name_slots_and_a_space_group_it_cites() -> None:
    both = sentence(
        "Candidate 1 lies in space group 62 and has a band gap of 3.6 eV.",
        1,
        [WORLD.gap[1]],
    )
    assert check(both).validated


def test_a_sentence_may_not_make_a_comparative_rank_claim() -> None:
    # des:298's closed list: the write-up does not reorder the ranker's order in prose.
    assert _failed(sentence("Candidate 1 beats the 2nd and 3rd on band gap.", 1)) == ("rank_claim",)
    assert _failed(
        sentence(GOOD.replace("the widest of the shortlist", "better than candidate 2"), 1)
    ) == ("rank_claim",)
    # The neighbouring sentence names the same slots and cites the same evidence, and passes.
    assert check(
        sentence("Candidate 1 has a band gap of 3.6 eV, the widest of the shortlist.", 1)
    ).validated


def test_a_true_ordinal_restatement_passes_and_a_false_one_is_a_claim() -> None:
    # Restating the ranker's order is not reordering it; claiming another order is.
    assert check(sentence("Candidate 1 is ranked first on band gap.", 1)).validated
    assert _failed(sentence("Candidate 2 is ranked first on band gap.", 2)) == ("rank_claim",)
    # A sentence for slot 2 that says "first" with no named slot makes the same false claim.
    assert _failed(sentence("This candidate is ranked first on band gap.", 2)) == ("rank_claim",)


def test_a_write_up_that_reorders_the_ranking_slots_is_refused() -> None:
    # slot_order (des:298): the sentences' candidate slots must be non-decreasing.
    assert _failed(
        sentence("Candidate 2 has a band gap of 3.1 eV.", 2),
        sentence("Candidate 1 has a band gap of 3.6 eV.", 1),
    ) == ("slot_order",)
    # The pair in the ranking's own order passes.
    assert check(
        sentence("Candidate 1 has a band gap of 3.6 eV.", 1),
        sentence("Candidate 2 has a band gap of 3.1 eV.", 2),
    ).validated


def test_a_compound_sentence_is_refused() -> None:
    # des:296: the rendered sentence, not the model's segmentation, is what "one sentence" means.
    assert _failed(sentence("Candidate 1 has a band gap of 3.6 eV. It is the widest.", 1)) == (
        "sentence_compound",
    )
    # The same content as one rendered sentence passes.
    assert check(sentence(GOOD, 1)).validated


def test_a_single_element_symbol_is_not_a_formula() -> None:
    assert check(sentence("Candidate 1 is a Fe phosphate with a gap of 3.6 eV.", 1)).validated


# --- the planted negatives: each fails, none quotes the input ---------------------------------


def _failed(*sentences: WriteUpSentence, require_slots: bool = True) -> tuple[str, ...]:
    verdict = check(*sentences, require_slots=require_slots)
    assert not verdict.validated
    assert verdict.status.state == "withheld" and verdict.status.reason == "validation"
    assert verdict.sentences == ()  # a withheld write-up carries no sentences
    return verdict.codes


def test_planted_uncited_sentence_fails() -> None:
    # The contract refuses an empty id list; a record built around it is still caught here.
    uncited = WriteUpSentence.model_construct(text=PLAIN, evidence_ids=[], candidate_slot=1)
    assert _failed(uncited) == ("sentence_uncited",)
    with pytest.raises(WriteUpInvalid) as caught:
        parse_writeup(json.dumps({"sentences": [{"text": GOOD, "evidence_ids": []}]}))
    assert caught.value.reason_code == "writeup_parse"


def test_planted_foreign_evidence_id_fails() -> None:
    foreign = sentence(PLAIN, 1, ["db:materials_project:ffffffffffffffff"])
    assert _failed(foreign) == ("evidence_id_foreign",)
    mixed = sentence(GOOD, 1, [WORLD.gap[1], "db:materials_project:ffffffffffffffff"])
    assert _failed(mixed) == ("evidence_id_foreign",)  # one foreign id is enough


@pytest.mark.parametrize("brief_id", ["brief:0123", "Brief-9", "brief_helper_1", "brief.x"])
def test_planted_brief_id_fails_even_when_the_evidence_set_holds_it(brief_id: str) -> None:
    assert _failed(sentence(PLAIN, 1, [brief_id])) == ("evidence_id_brief",)
    # A brief id planted *into* the run's set is still refused by name (briefs are never evidence).
    planted = EvidenceRecord.model_validate(
        {
            **WORLD.snapshot.records[0].record.model_dump(),
            "evidence_id": brief_id,
        }
    )
    context = ValidationContext.build(
        {**evidence_index(WORLD.snapshot), brief_id: planted}, WORLD.ranking, WORLD.dossiers
    )
    verdict = validate_writeup(WriteUp(sentences=[sentence(PLAIN, 1, [brief_id])]), context)
    assert not verdict.validated and "evidence_id_brief" in verdict.codes


@pytest.mark.parametrize(
    "text",
    [
        "Candidate 1 has a band gap of 3.5 eV.",  # off by a stated digit
        "Candidate 1 has a band gap of 3.64 eV.",  # more precision than the value has
        "Candidate 1 has a band gap of 29 eV.",
        "Candidate 1 has a band gap of -3.6 eV.",  # the sign is part of the number
        "Candidate 1 has a band gap of 3.6 eV, up 12 percent on last year.",  # one bad number
    ],
)
def test_planted_number_mismatch_fails(text: str) -> None:
    assert _failed(sentence(text, 1)) == ("number_unmatched",)


@pytest.mark.parametrize(
    "unit",
    ["g/cm^3", "g/cm³", "g cm^-3", "g cm⁻³", "g/cm**3", "e/Å^3", "e Å-3", "per cm^{-3}"],
)
def test_a_unit_exponent_is_not_a_stated_number(unit: str) -> None:
    # S-46f: 3.6 is the cited value; the 3 in the unit is part of the unit, not a number.
    assert check(sentence(f"Candidate 1 has a value of 3.6 {unit}.", 1)).validated


@pytest.mark.parametrize("unit", ["g/cm^3", "g/cm³", "g cm-3"])
def test_a_unit_exponent_does_not_excuse_a_wrong_stated_value(unit: str) -> None:
    # 3.5 does not round to the cited 3.6: the exponent is ignored, the value is not.
    assert _failed(sentence(f"Candidate 1 has a value of 3.5 {unit}.", 1)) == ("number_unmatched",)


def test_a_bare_three_with_no_matching_value_still_fails() -> None:
    assert _failed(sentence("Candidate 1 has a value of 3.6 and a count of 3.", 1)) == (
        "number_unmatched",
    )
    assert _failed(sentence("Candidate 1 has a value of 3.6 g/cm^3 and 3 more.", 1)) == (
        "number_unmatched",
    )


def test_a_number_must_match_a_value_the_same_sentence_cites() -> None:
    # 2.9 is slot 3's value; slot 1's sentence cites only slot 1's record.
    assert _failed(sentence("Candidate 1 has a band gap of 2.9 eV.", 1)) == ("number_unmatched",)


@pytest.mark.parametrize(
    "text",
    [
        "LiFePO4 has a band gap of 3.6 eV.",  # the candidate's own formula
        "The olivine LiFePO₄ has a gap of 3.6 eV.",  # subscript digit: NFKC folds it
        "Compared with Li2CO3 it has a gap of 3.6 eV.",  # a formula that is no candidate
        "Candidate 1 cites cand:TiO2:sg136 at 3.6 eV.",  # a candidate id
        "Candidate 1 cites cand:other at 3.6 eV.",  # the id mark alone
    ],
)
def test_planted_candidate_named_by_formula_fails(text: str) -> None:
    assert _failed(sentence(text, 1)) == ("candidate_named",)


def test_a_candidate_is_named_by_rank_slot_only() -> None:
    assert _failed(sentence(GOOD, None, [WORLD.gap[1]])) == ("slot_missing",)
    assert _failed(sentence(GOOD, 4, [WORLD.gap[1]])) == ("slot_unknown",)
    assert _failed(sentence("Candidate 9 trails at 3.6 eV.", 1)) == ("slot_unknown",)
    # Slot 2's sentence cites slot 1's evidence: about one candidate, backed by another's.
    assert _failed(sentence(GOOD, 2, [WORLD.gap[1]])) == ("slot_evidence_mismatch",)
    # ``ask`` has no slots; ``triage`` does.
    assert check(sentence(GOOD, None, [WORLD.gap[1]]), require_slots=False).validated


def test_a_blank_sentence_fails() -> None:
    assert _failed(sentence("   ", 1)) == ("sentence_blank",)


# --- F-V1w: one forced negative per code, yielding exactly that code ------

F_V1W_TRIAGE: Final[dict[str, Callable[[], tuple[Any, ...]]]] = {
    "sentence_blank": lambda: (sentence("   ", 1),),
    "sentence_uncited": lambda: (
        WriteUpSentence.model_construct(text=PLAIN, evidence_ids=[], candidate_slot=1),
    ),
    "evidence_id_brief": lambda: (sentence(PLAIN, 1, ["brief:0123"]),),
    "evidence_id_foreign": lambda: (sentence(PLAIN, 1, ["db:materials_project:ffffffffffffffff"]),),
    "number_unmatched": lambda: (sentence("Candidate 1 has a band gap of 3.5 eV.", 1),),
    "slot_missing": lambda: (sentence(GOOD, None, [WORLD.gap[1]]),),
    "slot_unknown": lambda: (sentence(GOOD, 4, [WORLD.gap[1]]),),
    "slot_evidence_mismatch": lambda: (sentence(GOOD, 2, [WORLD.gap[1]]),),
    "candidate_named": lambda: (sentence("LiFePO4 has a band gap of 3.6 eV.", 1),),
    "sentence_compound": lambda: (sentence("Candidate 1 has 3.6 eV. It is the widest.", 1),),
    "slot_order": lambda: (
        sentence("Candidate 2 has a band gap of 3.1 eV.", 2),
        sentence("Candidate 1 has a band gap of 3.6 eV.", 1),
    ),
    "rank_claim": lambda: (sentence("Candidate 1 beats the 2nd and 3rd on band gap.", 1),),
}


def test_f_v1w_every_triage_code_yields_exactly_that_code() -> None:
    assert set(F_V1W_TRIAGE) == set(CHECK_CODES)  # no code declared and never emitted here
    for expected, build in F_V1W_TRIAGE.items():
        assert _failed(*build()) == (expected,), expected


def test_one_failing_sentence_withholds_the_whole_write_up() -> None:
    verdict = check(sentence(GOOD, 1), sentence("LiFePO4 again, 3.6 eV.", 1), sentence(GOOD, 1))
    assert not verdict.validated and verdict.sentences == ()
    assert [(f.index, f.code) for f in verdict.failures] == [(1, "candidate_named")]


def test_every_check_code_is_exercised_by_a_planted_negative_above() -> None:
    assert set(CHECK_CODES) == {
        "sentence_blank",
        "sentence_uncited",
        "evidence_id_brief",
        "evidence_id_foreign",
        "slot_missing",
        "slot_unknown",
        "slot_evidence_mismatch",
        "candidate_named",
        "number_unmatched",
        "sentence_compound",
        "slot_order",
        "rank_claim",
    }


# --- MF-4: errors hide input values -----------------------------------------------------------


def test_a_failed_sentence_leaves_no_input_in_the_verdict() -> None:
    text = f"{MARKER} LiFePO4 has a band gap of 8.8 eV."
    verdict = check(WriteUpSentence(text=text, evidence_ids=[f"db:{MARKER}:id"], candidate_slot=1))
    assert not verdict.validated
    assert MARKER not in repr(verdict) and MARKER not in repr(verdict.status)
    assert all(f.code in REASON_CODES for f in verdict.failures)


@pytest.mark.parametrize(
    "raw",
    [
        f'{{"sentences": [{{"text": "{MARKER}", "evidence_ids": []}}]}}',  # uncited
        f'{{"sentences": [{{"text": "{MARKER}", "evidence_ids": ["x"], "extra_{MARKER}": 1}}]}}',
        f"not json at all {MARKER}",
        f'{{"{MARKER}": 1}}',
        f'{{"sentences": "{MARKER}"}}',
        json.dumps({"sentences": [{"text": MARKER * 200, "evidence_ids": ["x"]}]}),
        b"\xff\xfe" + MARKER.encode(),
    ],
)
def test_a_write_up_that_does_not_parse_hides_every_input_value(raw: str | bytes) -> None:
    with pytest.raises(WriteUpInvalid) as caught:
        parse_writeup(raw)
    error = caught.value
    shown = " ".join([str(error), repr(error), error.reason_code, error.detail or ""])
    assert MARKER not in shown
    assert error.reason_code == "writeup_parse"
    assert error.__cause__ is None and error.__context__ is None  # no pydantic error chained
    verdict = validate_raw(raw, WORLD.context)
    assert not verdict.validated and verdict.codes == ("writeup_parse",)
    assert MARKER not in repr(verdict)


def test_validate_raw_passes_a_good_write_up_through() -> None:
    raw = json.dumps(
        {"sentences": [{"text": GOOD, "evidence_ids": [WORLD.gap[1]], "candidate_slot": 1}]}
    )
    verdict = validate_raw(raw, WORLD.context)
    assert verdict.validated and verdict.sentences[0].text == GOOD


def test_the_error_messages_are_fixed_per_code() -> None:
    for code, message in REASON_CODES.items():
        assert str(WriteUpInvalid(code)) == message
    with pytest.raises(ValueError, match="unknown write-up reason code"):
        WriteUpInvalid("not_a_code")


# --- the context ------------------------------------------------------------------------------


def test_a_ranked_candidate_with_no_dossier_is_the_callers_error() -> None:
    with pytest.raises(WriteUpInvalid) as caught:
        ValidationContext.build(WORLD.snapshot, WORLD.ranking, WORLD.dossiers[:2])
    assert caught.value.reason_code == "context_dossier_missing"


def test_the_evidence_set_is_the_snapshot_a_mapping_or_the_records() -> None:
    records = [s.record for s in WORLD.snapshot.records]
    assert evidence_index(WORLD.snapshot) == evidence_index(records)
    assert evidence_index(evidence_index(WORLD.snapshot)) == evidence_index(records)
    with pytest.raises(WriteUpInvalid) as caught:
        evidence_index({"db:x:1": records[0]})  # a key that is not the record's own id
    assert caught.value.reason_code == "context_evidence_invalid"
    with pytest.raises(WriteUpInvalid):
        evidence_index([object()])  # type: ignore[list-item]


def test_the_slots_come_from_the_ranking_in_rank_order() -> None:
    assert [(n, i.formula) for n, i in WORLD.context.slots.items()] == [
        (1, "LiFePO4"),
        (2, "TiO2"),
        (3, "NaFePO4"),
    ]
    assert re.fullmatch(r"cand:[A-Za-z0-9]+:sg\d+", WORLD.context.slots[1].canonical_id)
