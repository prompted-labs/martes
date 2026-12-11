"""The ``ask`` answer validator's rules (``des`` §4.11; ``amd`` §4; F-V1w, F-D3b). Offline.

F-V1w for the ``ask`` half: **one forced negative per code, yielding exactly that code** -- not
merely "some error" -- each with a neighbouring input that yields a different outcome. The
codes are ``des:304``'s seven plus the shared C-17 ``sentence_blank`` check. Every declared
member of ``ANSWER_CODES`` is exercised below, so no code is declared and never emitted.
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable
from typing import Final

import pytest

from martes.contracts.answer import Answer, AnswerSentence, Sufficiency
from martes.contracts.evidence import EvidenceRecord
from martes.contracts.paper_evidence import PaperEvidence
from martes.contracts.query_spec import AskTarget, FormulaSelector
from martes.validate.answer import ANSWER_REASON, AnswerVerdict, validate_answer
from martes.validate.errors import ANSWER_CODES
from martes.validate.paper_index import PaperIndex

PROVIDER = "materials_project"


def database_row(
    formula: str, prop: str | None, value: float | None, unit: str | None
) -> EvidenceRecord:
    digest = hashlib.sha256(f"{formula}|{prop}|{value}".encode()).hexdigest()
    return EvidenceRecord(
        evidence_id=f"db:{PROVIDER}:{digest[:16]}",
        kind="property" if prop else "composition",
        provider=PROVIDER,
        source_record_id=f"mp-{digest[:8]}",
        formula=formula,
        space_group=None if prop is None else 62,
        property=prop,
        value=value,
        unit=unit,
        database_version="2026.09.28",
        source_url=f"https://example.org/{digest[:8]}",
        retrieved_at="2026-12-06T10:00:00Z",
        content_hash=digest,
    )


def paper_claim(evidence_id: str, reduced: str, prop: str) -> PaperEvidence:
    tail = evidence_id.split("_", 1)[1]
    return PaperEvidence(
        evidence_id=evidence_id,
        kind="claim",
        publication_id="pub_" + tail,
        doi="10.1000/example",
        page=1,
        span_id="spn_" + tail,
        sentence_hash="d" * 64,
        material_entity_id="mat_" + tail,
        reduced_key=reduced,
        match_class="exact_unique",
        property_id=prop,
        retrieved_via="graph",
        ingested_this_run=False,
        content_hash="f" * 64,
    )


BA_GAP = database_row("BaTiO3", "band_gap", 3.2, "eV")
BA_DIEL = database_row("BaTiO3", "dielectric_constant", 120.0, "1")
SR_CLAIM = paper_claim("clm_" + "1" * 32, "O3|Sr1|Ti1", "dielectric_constant")
INDEX = PaperIndex.build({record.evidence_id: record for record in (BA_GAP, BA_DIEL, SR_CLAIM)})

BA_TARGET = AskTarget(selector=FormulaSelector(formula="BaTiO3"), property_id="band_gap")
SR_TARGET = AskTarget(selector=FormulaSelector(formula="SrTiO3"), property_id="band_gap")
GOOD = "BaTiO3 has a band gap of 3.2 eV."
NEUTRAL = "It was reported earlier."


def answer(*sentences: AnswerSentence, sufficiency: Sufficiency = "sufficient") -> Answer:
    return Answer(sentences=list(sentences), sufficiency=sufficiency)


def sentence(text: str, identifiers: list[str] | None = None) -> AnswerSentence:
    return AnswerSentence(text=text, evidence_ids=identifiers or [BA_GAP.evidence_id])


def check(
    *sentences: AnswerSentence,
    sufficiency: Sufficiency = "sufficient",
    targets: tuple[AskTarget, ...] = (),
) -> AnswerVerdict:
    return validate_answer(
        answer(*sentences, sufficiency=sufficiency), index=INDEX, targets=targets
    )


def codes(
    *sentences: AnswerSentence,
    sufficiency: Sufficiency = "sufficient",
    targets: tuple[AskTarget, ...] = (),
) -> tuple[str, ...]:
    verdict = check(*sentences, sufficiency=sufficiency, targets=targets)
    assert not verdict.validated and verdict.sentences == ()
    assert verdict.reason == ANSWER_REASON == "validation"
    return verdict.codes


# --- the passing answer and the version fields ------------------------------------------------


def test_a_cited_answer_that_names_only_bound_items_is_validated() -> None:
    verdict = check(sentence(GOOD), targets=(BA_TARGET,))
    assert verdict.validated and verdict.failures == ()
    assert verdict.sentences[0].text == GOOD
    assert (verdict.splitter_version, verdict.binding_matcher_version) == (
        "martes.splitter/1",
        "martes.binding_matcher/1",
    )


def test_a_withheld_answer_still_carries_both_versions() -> None:
    verdict = check(sentence("The band gap of BaTiO3 is 3.5 eV."))
    assert verdict.codes == ("number_unmatched",)
    assert (verdict.splitter_version, verdict.binding_matcher_version) == (
        "martes.splitter/1",
        "martes.binding_matcher/1",
    )


# --- F-V1w, ask half: one forced negative per code, each yielding exactly that code -----------


def test_sentence_blank_is_reachable() -> None:
    assert codes(sentence("   ")) == ("sentence_blank",)
    assert check(sentence(GOOD), targets=(BA_TARGET,)).validated  # the neighbouring input


def test_sentence_uncited_is_reachable() -> None:
    uncited = AnswerSentence.model_construct(text=NEUTRAL, evidence_ids=[])
    assert codes(uncited) == ("sentence_uncited",)
    assert check(sentence(NEUTRAL)).validated


def test_evidence_id_foreign_is_reachable() -> None:
    assert codes(sentence(NEUTRAL, ["db:materials_project:ffffffffffffffff"])) == (
        "evidence_id_foreign",
    )
    assert check(sentence(NEUTRAL)).validated


def test_evidence_id_brief_is_reachable() -> None:
    assert codes(sentence(NEUTRAL, ["brief:0123"])) == ("evidence_id_brief",)
    assert check(sentence(NEUTRAL)).validated


def test_number_unmatched_is_reachable() -> None:
    assert codes(sentence("The band gap of BaTiO3 is 3.5 eV.")) == ("number_unmatched",)
    assert check(sentence(GOOD), targets=(BA_TARGET,)).validated


def test_sentence_compound_is_reachable() -> None:
    assert codes(sentence("BaTiO3 has a band gap of 3.2 eV. It was measured.")) == (
        "sentence_compound",
    )
    assert check(sentence(GOOD), targets=(BA_TARGET,)).validated


def test_sufficiency_mismatch_is_reachable() -> None:
    # ``sufficient`` while no cited id is for any typed target (amd §4: "cites ids for no target").
    assert codes(sentence(NEUTRAL), targets=(SR_TARGET,)) == ("sufficiency_mismatch",)
    assert check(sentence(NEUTRAL), targets=(BA_TARGET,)).validated


def test_sufficiency_insufficient_is_never_refused_by_that_check() -> None:
    verdict = check(sentence(NEUTRAL), sufficiency="insufficient", targets=(SR_TARGET,))
    assert verdict.validated


def test_answer_binding_mismatch_is_reachable() -> None:
    # F-D3b half one: BaTiO3 named, the citation binds SrTiO3.
    assert codes(sentence("BaTiO3 has a high dielectric constant.", [SR_CLAIM.evidence_id])) == (
        "answer_binding_mismatch",
    )
    # F-D3b half two: the same sentence with an item that binds BaTiO3 passes (the residual).
    assert check(
        sentence("BaTiO3 has a high dielectric constant.", [BA_DIEL.evidence_id])
    ).validated


# F-V1w, ask half: one forced negative per code, each yielding exactly that code.
F_V1W_ASK: Final[dict[str, Callable[[], tuple[str, ...]]]] = {
    "sentence_blank": lambda: codes(sentence("   ")),
    "sentence_uncited": lambda: codes(
        AnswerSentence.model_construct(text=NEUTRAL, evidence_ids=[])
    ),
    "evidence_id_brief": lambda: codes(sentence(NEUTRAL, ["brief:0123"])),
    "evidence_id_foreign": lambda: codes(
        sentence(NEUTRAL, ["db:materials_project:ffffffffffffffff"])
    ),
    "number_unmatched": lambda: codes(sentence("The band gap of BaTiO3 is 3.5 eV.")),
    "sentence_compound": lambda: codes(
        sentence("BaTiO3 has a band gap of 3.2 eV. It was measured.")
    ),
    "sufficiency_mismatch": lambda: codes(sentence(NEUTRAL), targets=(SR_TARGET,)),
    "answer_binding_mismatch": lambda: codes(
        sentence("BaTiO3 has a high dielectric constant.", [SR_CLAIM.evidence_id])
    ),
}


def test_f_v1w_every_answer_code_yields_exactly_that_code() -> None:
    assert set(F_V1W_ASK) == set(ANSWER_CODES)  # no code declared and never emitted here
    for expected, build in F_V1W_ASK.items():
        assert build() == (expected,), expected


def test_every_declared_answer_code_is_emitted_by_a_planted_negative_above() -> None:
    assert set(ANSWER_CODES) == {
        "sentence_blank",
        "sentence_uncited",
        "evidence_id_brief",
        "evidence_id_foreign",
        "number_unmatched",
        "sentence_compound",
        "sufficiency_mismatch",
        "answer_binding_mismatch",
    }


def test_one_failing_sentence_withholds_the_whole_answer() -> None:
    verdict = check(
        sentence(GOOD), sentence("BaTiO3 again, 3.5 eV."), sentence(GOOD), targets=(BA_TARGET,)
    )
    assert not verdict.validated and verdict.sentences == ()
    assert [(failure.index, failure.code) for failure in verdict.failures] == [
        (1, "number_unmatched")
    ]


@pytest.mark.parametrize("marker", ["ZZMARKER"])
def test_a_failed_answer_leaves_no_input_in_the_verdict(marker: str) -> None:
    verdict = check(sentence(f"{marker} BaTiO3 has a band gap of 99 eV."))
    assert not verdict.validated
    assert marker not in repr(verdict) and marker not in repr(verdict.codes)
    assert all(failure.code in ANSWER_CODES for failure in verdict.failures)
