"""The opt-in ontology-refusal dump (V14b): off by default, text-free, path-bounded when on.

The stage runs over the real fixture body, sidecar, CAS, database and audit chain; only the model
reply is scripted. With ``MARTES_ONTOLOGY_DEBUG_PATH`` set, a refused vocabulary writes one
aggregated JSON line naming every failing check's closed ``detail`` code, its collection and reply
index, and a ``detail -> sorted indices`` histogram. With the variable unset, nothing is written
and the pipeline is byte-identical.

Three of the closed ``detail`` codes defend checks the ``martes.vocabulary_reply/1`` contract
already makes unreachable through a validated reply (an unresolved domain class, assertion term or
object term). They are exercised by ``model_copy`` — the same seam the reply validation guards —
so every code in the closed set is pinned.

V14d adds two diagnoses on the same text-free sink: a literal that differs from its cited sentence
only by whitespace is ``assertion_literal_whitespace_only`` (not ``assertion_literal_unmatched``),
and every ``term_not_covered`` term contributes its closed ``kind`` to a ``kinds`` map keyed by
reply index. Both are pinned here; neither changes what production persists.

V14e tightens literal grounding from a raw substring test to a contiguous token run of the cited
sentence, so a wrong value whose digits sit inside a longer stated token (``50 mAh/g`` against
``150 mAh/g``) is refused, and the whitespace-only diagnosis requires a whole token run.

Mutation evidence in ``evidence/v14b/instrument_report.md``: remove the collector -> the histogram
test sees one code; route ``detail`` into ``reason_code`` -> the persisted-code test reddens; drop
the ``path is None`` guard -> the off test crashes on ``None.open``; drop the ``try/except OSError``
-> the unwritable test errors; drop the histogram sorting -> the determinism test reddens.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import pytest
from support import (
    AUDIT_KEY_TEXT,
    CAPACITY,
    PUBLICATION_ID,
    RUN_ID,
    VALUE_ID,
    VOLTAGE,
    World,
    make_world,
)

import martes.ontology.stage as ontology_stage
from martes.audit import AuditKey, read_rows
from martes.contracts._types import canonical_term_text
from martes.contracts.extraction import Extraction
from martes.contracts.stage import Stage as StageRow
from martes.contracts.vocabulary_assertions import (
    ONTOLOGY_ASSERTIONS_INPUT_FORMAT,
    VocabularyAssertionsReply,
)
from martes.contracts.vocabulary_reply import ReplyTermObject, VocabularyReply
from martes.contracts.vocabulary_terms import VocabularyTermsReply
from martes.egress import pass_scope
from martes.llm import ChatResult, gate
from martes.obs import run_scope
from martes.ontology.debug import ONTOLOGY_DEBUG_ENV, ontology_debug_path
from martes.ontology.stage import (
    ONTOLOGY_INPUT_FORMAT,
    ONTOLOGY_REFUSAL_DETAILS,
    ONTOLOGY_STAGE_REASON_CODES,
    InMemoryOntologySink,
    OntologyRefused,
    OntologyStage,
    build_vocabulary,
)
from martes.ontology.stage import (
    ONTOLOGY_LITERAL_SUBCODES as SUBCODE_CODES,
)
from martes.parse.worker import sentence_hash, span_id

TERM_CLASS = "t1"
TERM_PREDICATE = "t2"
TERM_UNIT = "t3"
TERM_CONDITION = "t4"
BOX = [0.0, 0.0, 10.0, 10.0]
SENTENCES = {CAPACITY: 1, VOLTAGE: 2}

# One row per closed detail code: the case name IS the code, plus where it is expected to fail.
CASES: tuple[tuple[str, str, int | None], ...] = (
    ("term_identity_duplicate", "terms", None),
    ("term_grounding_unmatched", "terms", 0),
    ("term_surface_form_unmatched", "terms", 0),
    ("term_anchor_unresolved", "terms", 3),
    ("term_unit_not_in_spine", "terms", 2),
    ("term_domain_class_unresolved", "terms", 1),
    ("assertion_term_unresolved", "assertions", 4),
    ("assertion_evidence_unmatched", "assertions", 4),
    ("assertion_subject_unresolved", "assertions", 4),
    ("assertion_literal_unmatched", "assertions", 4),
    ("assertion_literal_whitespace_only", "assertions", 4),
    ("assertion_term_object_unresolved", "assertions", 4),
    ("assertion_object_unresolved", "assertions", 4),
    ("term_not_covered", "coverage", 4),
    ("vocabulary_contract_invalid", "contract", None),
)
DETAIL_CODES = frozenset(case for case, _collection, _index in CASES)

# CASES keys each fixture by one of the fifteen original detail codes, and DETAIL_CODES stays that
# fifteen (V14v). A refused literal now records a closed relation sub-code, so the one fixture whose
# pair classifies away from its key names the code it records here; every other case's record
# detail is its own key. Renaming the CASES entry instead would break the
# ``DETAIL_CODES | SUBCODE_CODES`` union.
_LITERAL_FIXTURE_DETAIL = {"assertion_literal_unmatched": "assertion_literal_no_overlap"}


def _expected_detail(case: str) -> str:
    return _LITERAL_FIXTURE_DETAIL.get(case, case)


class ScriptedChat:
    """The ingestion call site's collaborator: splits one reply into the two half replies (V14n).

    The stage makes a terms call and an assertions call; this double serves the terms half on the
    terms prompt id and the assertions half on the assertions prompt id, from the one scripted
    document. A repair call to either id is answered with the same half, so a persistently failing
    reply reaches the end of the bounded loop and refuses.
    """

    def __init__(self, reply: VocabularyReply) -> None:
        self._reply = reply

    async def chat(self, role: str, prompt_id: str, granted: Any) -> ChatResult:
        if prompt_id.startswith("martes.prompt.ontology_terms"):
            output: Any = VocabularyTermsReply.model_validate(
                {
                    "input": ONTOLOGY_INPUT_FORMAT,
                    "publication_id": PUBLICATION_ID,
                    "terms": self._reply.terms,
                }
            )
        else:
            output = VocabularyAssertionsReply.model_validate(
                {
                    "input": ONTOLOGY_ASSERTIONS_INPUT_FORMAT,
                    "publication_id": PUBLICATION_ID,
                    "assertions": self._reply.assertions,
                }
            )
        return ChatResult(
            output=output,
            role=role,
            model_tag="glm-5.3-flash:cloud",
            prompt_id=prompt_id,
            prompt_version="0.1.0",
            prompt_sha256="e" * 64,
            output_mode="tool",
            requests=1,
            input_tokens=100,
            output_tokens=20,
            call_ids=(7,),
            persist_text="never",
        )


def _grounding(text: str) -> dict[str, Any]:
    digest = sentence_hash(text)
    return {
        "sentence_hash": digest,
        "span_id": span_id(PUBLICATION_ID, SENTENCES[text], BOX, digest),
        "page": SENTENCES[text],
        "origin": "text",
    }


def _term(**over: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "id": TERM_CLASS,
        "kind": "class",
        "applies_to": "value",
        "canonical_label": "Olivine cathode",
        "canonical_surface_forms": ["olivine cathode"],
        "definition": None,
        "grounding": _grounding(CAPACITY),
        "domain_class": None,
        "spine_anchor": None,
    }
    base.update(over)
    return base


def _assertion(**over: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "triple": "type",
        "subject": {"kind": "value", "id": VALUE_ID},
        "term": TERM_CLASS,
        "object": None,
        "evidence": _grounding(CAPACITY),
    }
    base.update(over)
    return base


def _terms() -> list[dict[str, Any]]:
    return [
        _term(),
        _term(
            id=TERM_PREDICATE,
            kind="predicate",
            canonical_label="Specific capacity",
            canonical_surface_forms=["specific capacity"],
            domain_class=TERM_CLASS,
        ),
        _term(
            id=TERM_UNIT,
            kind="unit",
            canonical_label="Milliampere hour per gram",
            canonical_surface_forms=["mAh/g"],
        ),
        _term(
            id=TERM_CONDITION,
            kind="condition",
            canonical_label="0.2 C charge",
            canonical_surface_forms=["0.2 C"],
            spine_anchor={"value_id": VALUE_ID, "condition_index": 0},
        ),
    ]


def _assertions() -> list[dict[str, Any]]:
    return [
        _assertion(),
        _assertion(
            triple="predicate",
            term=TERM_PREDICATE,
            object={"type": "literal", "text": "150 mAh/g", "datatype": "xsd:string"},
        ),
        _assertion(
            triple="predicate",
            term=TERM_UNIT,
            object={"type": "literal", "text": "mAh/g", "datatype": "xsd:string"},
        ),
        _assertion(
            triple="predicate",
            term=TERM_CONDITION,
            object={"type": "literal", "text": "0.2 C", "datatype": "xsd:string"},
        ),
    ]


def _reply(
    *, terms: list[dict[str, Any]] | None = None, assertions: list[dict[str, Any]] | None = None
) -> VocabularyReply:
    return VocabularyReply.model_validate(
        {
            "terms": _terms() if terms is None else terms,
            "assertions": _assertions() if assertions is None else assertions,
        }
    )


def _valid_reply() -> VocabularyReply:
    return _reply()


def _reply_for(case: str) -> VocabularyReply:
    """One reply crafted to fail exactly the named check, at the index ``CASES`` records."""
    # These three checks are unreachable through a validated reply; model_copy is the seam the
    # reply contract's own guard occupies, so the defensive check is what refuses.
    if case == "term_domain_class_unresolved":
        base = _valid_reply()
        base_terms = list(base.terms)
        base_terms[1] = base_terms[1].model_copy(update={"domain_class": "t9"})
        return base.model_copy(update={"terms": base_terms})
    if case in ("assertion_term_unresolved", "assertion_term_object_unresolved"):
        base = _valid_reply()
        if case == "assertion_term_unresolved":
            broken = base.assertions[1].model_copy(update={"term": "t9"})
        else:
            broken = base.assertions[1].model_copy(
                update={"object": ReplyTermObject(type="term", term="t9")}
            )
        return base.model_copy(update={"assertions": [*base.assertions, broken]})

    terms = _terms()
    assertions = _assertions()
    if case == "term_identity_duplicate":
        # A second predicate with t2's exact identity: one term id for two reply terms.
        terms.append(
            _term(
                id="t5",
                kind="predicate",
                canonical_label="Specific capacity",
                canonical_surface_forms=["specific capacity"],
                domain_class=TERM_CLASS,
            )
        )
    elif case == "term_grounding_unmatched":
        terms[0] = _term(grounding={**_grounding(CAPACITY), "sentence_hash": "0" * 64})
    elif case == "term_surface_form_unmatched":
        terms[0] = _term(
            canonical_label="Olivine framework", canonical_surface_forms=["olivine framework"]
        )
    elif case == "term_anchor_unresolved":
        terms[3] = _term(
            id=TERM_CONDITION,
            kind="condition",
            canonical_label="0.2 C charge",
            canonical_surface_forms=["0.2 C"],
            spine_anchor={"value_id": "val_" + "d" * 32, "condition_index": 0},
        )
    elif case == "term_unit_not_in_spine":
        terms[2] = _term(
            id=TERM_UNIT, kind="unit", canonical_label="Gram", canonical_surface_forms=["g"]
        )
    elif case == "assertion_evidence_unmatched":
        assertions.append(
            _assertion(
                triple="predicate",
                term=TERM_PREDICATE,
                evidence={**_grounding(CAPACITY), "span_id": "spn_" + "0" * 32},
                object={"type": "literal", "text": "150 mAh/g", "datatype": "xsd:string"},
            )
        )
    elif case == "assertion_subject_unresolved":
        assertions.append(
            _assertion(
                triple="predicate",
                term=TERM_PREDICATE,
                subject={"kind": "value", "id": "val_" + "d" * 32},
                object={"type": "literal", "text": "150 mAh/g", "datatype": "xsd:string"},
            )
        )
    elif case == "assertion_literal_unmatched":
        assertions.append(
            _assertion(
                triple="predicate",
                term=TERM_PREDICATE,
                object={"type": "literal", "text": "99 mAh/g", "datatype": "xsd:string"},
            )
        )
    elif case == "assertion_literal_whitespace_only":
        # Same characters as the cited sentence's ``150 mAh/g``, only without the space: the
        # canonical fold cannot match it, but removing all whitespace can (V14d).
        assertions.append(
            _assertion(
                triple="predicate",
                term=TERM_PREDICATE,
                object={"type": "literal", "text": "150mAh/g", "datatype": "xsd:string"},
            )
        )
    elif case == "assertion_object_unresolved":
        assertions.append(
            _assertion(
                triple="predicate",
                term=TERM_PREDICATE,
                object={"type": "spine", "kind": "value", "id": "val_" + "d" * 32},
            )
        )
    elif case == "term_not_covered":
        terms.append(
            _term(
                id="t5",
                kind="predicate",
                canonical_label="Delivers",
                canonical_surface_forms=["delivers"],
                domain_class=TERM_CLASS,
            )
        )
    elif case == "vocabulary_contract_invalid":
        # An identical second assertion yields a repeated ``ast_`` id; the closed record refuses it.
        assertions.append(dict(assertions[1]))
    else:
        raise AssertionError(f"unknown case {case!r}")
    return VocabularyReply.model_validate({"terms": terms, "assertions": assertions})


def _multi_failure_reply() -> VocabularyReply:
    """Two terms with one code, one with another, and one failing assertion, in one reply."""
    terms = _terms()
    terms[0] = _term(
        canonical_label="Olivine framework", canonical_surface_forms=["olivine framework"]
    )
    terms[1] = _term(
        id=TERM_PREDICATE,
        kind="predicate",
        canonical_label="Specific capacitance",
        canonical_surface_forms=["specific capacitance"],
        domain_class=TERM_CLASS,
    )
    terms[2] = _term(
        id=TERM_UNIT, kind="unit", canonical_label="Gram", canonical_surface_forms=["g"]
    )
    assertions = _assertions()
    assertions.append(
        _assertion(
            triple="predicate",
            term=TERM_PREDICATE,
            object={"type": "literal", "text": "not-in-the-sentence", "datatype": "xsd:string"},
        )
    )
    return _reply(terms=terms, assertions=assertions)


def _coverage_kinds_reply() -> VocabularyReply:
    """Two uncovered value terms of different closed kinds, each carrying sentinel label text."""
    terms = _terms()
    terms.append(
        _term(
            id="t5",
            kind="predicate",
            canonical_label="SENTINELCOVERAGELABEL",
            canonical_surface_forms=["delivers"],
            definition="SENTINELCOVERAGEDEFINITION",
        )
    )
    terms.append(
        _term(
            id="t6",
            kind="relation",
            canonical_label="SENTINELRELATIONLABEL",
            canonical_surface_forms=["cathode"],
        )
    )
    # No assertion names ``t5`` or ``t6``, so both value terms are uncovered.
    return _reply(terms=terms)


def _stage(world: World, reply: VocabularyReply) -> tuple[OntologyStage, InMemoryOntologySink]:
    sink = InMemoryOntologySink()
    stage = OntologyStage(
        chat=ScriptedChat(reply),
        database=world.database,
        store=world.store,
        audit=world.audit,
        extraction=world.extraction,
        sink=sink,
    )
    return stage, sink


def _run_stage(world: World, reply: VocabularyReply) -> tuple[StageRow, InMemoryOntologySink]:
    stage, sink = _stage(world, reply)
    with run_scope(RUN_ID), pass_scope(gate.GatePass(run_id=RUN_ID, _mint=gate._MINT)):
        row = asyncio.run(stage.run(world.publication))
    return row, sink


def _build_refusal(world: World, reply: VocabularyReply) -> OntologyRefused:
    """Drive ``build`` directly so the raised refusal (not just the stage row) is observable."""
    stage, _ = _stage(world, reply)
    with run_scope(RUN_ID), pass_scope(gate.GatePass(run_id=RUN_ID, _mint=gate._MINT)):
        with pytest.raises(OntologyRefused) as caught:
            asyncio.run(stage.build(world.publication))
    return caught.value


# These three checks are unreachable through the merged ``VocabularyReply``: its own cross-list
# validator refuses a dangling domain class, assertion term or object term as a contract failure
# before ``build_vocabulary`` runs. They stay defended in ``build_vocabulary``, and are exercised
# there directly with ``model_copy`` -- the same seam the reply validation guards.
_DEFENSIVE_CASES = frozenset(
    {
        "term_domain_class_unresolved",
        "assertion_term_unresolved",
        "assertion_term_object_unresolved",
    }
)


def _sentences(world: World) -> list[Any]:
    from martes.contracts.parse import Parse
    from martes.extraction.passages import read_sentences

    markdown_sha256 = world.publication.markdown_sha256
    parse_sha256 = world.publication.parse_sha256
    assert markdown_sha256 is not None and parse_sha256 is not None
    body = world.store.get(markdown_sha256)
    sidecar = Parse.from_untrusted_json(world.store.get(parse_sha256))
    return read_sentences(body, sidecar)


def _direct_refusal(world: World, reply: VocabularyReply) -> OntologyRefused:
    """Drive ``build_vocabulary`` directly: the defensive checks the merge makes unreachable."""
    from martes.state.crop_schema import read_crops_for_publication

    result = ChatResult(
        output=reply,
        role="ingestion",
        model_tag="glm-5.3-flash:cloud",
        prompt_id="martes.prompt.ontology_terms",
        prompt_version="0.1.0",
        prompt_sha256="e" * 64,
        output_mode="tool",
        requests=1,
        input_tokens=100,
        output_tokens=20,
        call_ids=(7,),
        persist_text="never",
    )
    with pytest.raises(OntologyRefused) as caught:
        build_vocabulary(
            reply,
            publication_id=PUBLICATION_ID,
            sentences=_sentences(world),
            extraction=world.extraction,
            crops=read_crops_for_publication(world.database, PUBLICATION_ID),
            result=result,
        )
    return caught.value


def _records(dump_path: Path) -> list[dict[str, Any]]:
    return [
        json.loads(line)
        for line in dump_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def _refusal_record(dump_path: Path) -> dict[str, Any]:
    """The first ``ontology_refusal`` record: the pre-repair diagnosis these tests pin (V14h).

    A grounding refusal also writes a sibling ``ontology_repair`` record before the bounded repair
    call, so the dump may hold more than one line; the refusal line the V14b/V14d checks name is
    always the first.
    """
    refusal_records = [
        record for record in _records(dump_path) if record["record"] == "ontology_refusal"
    ]
    assert refusal_records
    return refusal_records[0]


def _repair_records(dump_path: Path) -> list[dict[str, Any]]:
    return [record for record in _records(dump_path) if record["record"] == "ontology_repair"]


@pytest.mark.parametrize(
    ("literal", "expected"),
    [
        ("150mAh/g", "assertion_literal_whitespace_only"),
        ("1 50 mAh/g", "assertion_literal_whitespace_only"),
        # A different value with no stated token agreeing is the explicit residual (V14v).
        ("99 mAh/g", "assertion_literal_no_overlap"),
        # A different value that happens to be a whitespace-joined substring of the stated
        # ``150 mAh/g`` is unmatched, not whitespace-only (V14e); it needs two transforms
        # (span join *and* value inside a token), so it is the residual too (V14v).
        ("50mAh/g", "assertion_literal_no_overlap"),
    ],
)
def test_literal_classified_whitespace_only_vs_absent(
    world: World,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    literal: str,
    expected: str,
) -> None:
    """Both directions: a whitespace-only literal and a truly absent one get different codes."""
    dump_path = tmp_path / f"{expected}.jsonl"
    monkeypatch.setenv(ONTOLOGY_DEBUG_ENV, str(dump_path))
    assertions = _assertions()
    assertions.append(
        _assertion(
            triple="predicate",
            term=TERM_PREDICATE,
            object={"type": "literal", "text": literal, "datatype": "xsd:string"},
        )
    )

    refusal = _build_refusal(world, _reply(assertions=assertions))

    assert (refusal.detail, refusal.collection, refusal.index) == (expected, "assertions", 4)
    record = _refusal_record(dump_path)
    assert record["detail"] == expected
    assert record["histogram"] == {expected: [4]}
    # A literal-level refusal carries no coverage kinds.
    assert record["kinds"] == {}
    assert refusal.kinds == {}


# V14f (D2): a value the sentence only states in qualified/signed/rescaled form is unmatched, never
# "whitespace only" -- the diagnosis and the production rule agree on what the sentence states. The
# code each pair records names the relation the token fold's reach covers (V14v); the decision does
# not change.
@pytest.mark.parametrize(
    ("sentence", "literal", "expected"),
    [
        ("capacity > 150 mAh/g.", "150 mAh/g", "assertion_literal_no_overlap"),
        ("capacity > 150 mAh/g.", "150mAh/g", "assertion_literal_span_join"),
        ("capacity >150 mAh/g.", "150 mAh/g", "assertion_literal_value_inside_token"),
        ("capacity < 150 mAh/g.", "150 mAh/g", "assertion_literal_no_overlap"),
        ("below <0.1 %.", "0.1 %", "assertion_literal_value_inside_token"),
        ("the temperature was –150 degrees.", "150 degrees", "assertion_literal_sign_or_dash"),
        ("the temperature was —150 degrees.", "150 degrees", "assertion_literal_sign_or_dash"),
        ("a strain of .5 %.", "5 %", "assertion_literal_value_inside_token"),
    ],
)
def test_a_qualified_value_is_never_whitespace_only(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    sentence: str,
    literal: str,
    expected: str,
) -> None:
    """Red-on-revert: stripping ``< > – — .`` labels a qualified value whitespace-only (V14f)."""
    dump_path = tmp_path / "edge.jsonl"
    monkeypatch.setenv(ONTOLOGY_DEBUG_ENV, str(dump_path))
    world = make_world(tmp_path, {1: [CAPACITY], 2: [sentence]})
    try:
        digest = sentence_hash(sentence)
        assertions = _assertions()
        assertions.append(
            _assertion(
                # ``TERM_UNIT`` (not the predicate) keeps the added assertion off the valid reply's
                # assertion id, so the refusal under test is the literal grounding, never a
                # contract-level duplicate.
                triple="predicate",
                term=TERM_UNIT,
                evidence={
                    "sentence_hash": digest,
                    "span_id": span_id(PUBLICATION_ID, 2, BOX, digest),
                    "page": 2,
                    "origin": "text",
                },
                object={"type": "literal", "text": literal, "datatype": "xsd:string"},
            )
        )

        refusal = _build_refusal(world, _reply(assertions=assertions))

        assert (refusal.detail, refusal.collection, refusal.index) == (
            expected,
            "assertions",
            4,
        )
        assert _refusal_record(dump_path)["detail"] == expected
    finally:
        world.database.close()


@pytest.mark.parametrize(
    ("literal", "expected"),
    [
        # The unmodified valid reply already pins the numeric exact matches (``150 mAh/g``,
        # ``mAh/g``, ``0.2 C`` against a sentence-final ``0.2 C.``); this phrase proves a
        # multi-token run matches verbatim.
        ("specific capacity", None),
        # ``50`` sits inside the stated ``150``: a raw substring test would ground it (V14e). The
        # recorded code names that relation (V14v).
        ("50 mAh/g", "assertion_literal_value_inside_token"),
        # The right value in one token is not the stated two-token run; production refuses it and
        # the diagnosis names only the whitespace difference.
        ("150mAh/g", "assertion_literal_whitespace_only"),
    ],
)
def test_literal_grounding_requires_a_stated_token_run(
    world: World,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    literal: str,
    expected: str | None,
) -> None:
    """Acceptance is token-run equality, so ``50 mAh/g`` is not read out of ``150 mAh/g`` (V14e)."""
    monkeypatch.setenv(ONTOLOGY_DEBUG_ENV, str(tmp_path / "grounding.jsonl"))
    assertions = _assertions()
    assertions.append(
        _assertion(
            triple="predicate",
            term=TERM_PREDICATE,
            object={"type": "literal", "text": literal, "datatype": "xsd:string"},
        )
    )
    reply = _reply(assertions=assertions)

    if expected is None:
        row, _ = _run_stage(world, reply)
        assert (row.stage, row.state, row.reason_code) == ("ontology", "ok", None)
        return

    refusal = _build_refusal(world, reply)
    assert (refusal.detail, refusal.collection, refusal.index) == (expected, "assertions", 4)


def test_coverage_kinds_recorded(
    world: World, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Each ``term_not_covered`` term's closed ``kind`` is recorded by reply index, text-free."""
    dump_path = tmp_path / "kinds.jsonl"
    monkeypatch.setenv(ONTOLOGY_DEBUG_ENV, str(dump_path))

    refusal = _build_refusal(world, _coverage_kinds_reply())

    record = _refusal_record(dump_path)
    assert (record["detail"], record["collection"]) == ("term_not_covered", "coverage")
    assert record["histogram"] == {"term_not_covered": [4, 5]}
    assert record["kinds"] == {"4": "predicate", "5": "relation"}
    assert refusal.kinds == {"4": "predicate", "5": "relation"}
    # Only the closed kind and the index appear; the sentinel label/definition never reaches it.
    text = dump_path.read_text(encoding="utf-8")
    assert "SENTINELCOVERAGELABEL" not in text
    assert "SENTINELCOVERAGEDEFINITION" not in text
    assert "SENTINELRELATIONLABEL" not in text
    assert "delivers" not in text
    assert "cathode" not in text


def test_coverage_kinds_deterministic(
    world: World, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Two identical coverage refusals produce byte-identical lines with sorted kind keys."""
    first = tmp_path / "kinds-first.jsonl"
    second = tmp_path / "kinds-second.jsonl"
    monkeypatch.setenv(ONTOLOGY_DEBUG_ENV, str(first))
    _build_refusal(world, _coverage_kinds_reply())
    monkeypatch.setenv(ONTOLOGY_DEBUG_ENV, str(second))
    _build_refusal(world, _coverage_kinds_reply())

    assert first.read_bytes() == second.read_bytes()
    kinds = _refusal_record(first)["kinds"]
    assert list(kinds) == sorted(kinds)


def test_off_path_never_records_detail(
    world: World, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Production inertness: with the env unset the new paths persist only the reason code."""
    monkeypatch.delenv(ONTOLOGY_DEBUG_ENV, raising=False)
    for case in ("assertion_literal_whitespace_only", "term_not_covered"):
        row, _ = _run_stage(world, _reply_for(case))
        assert (row.stage, row.state, row.reason_code) == (
            "ontology",
            "failed",
            "paper_vocabulary_refused",
        )
    refusal = _build_refusal(world, _reply_for("assertion_literal_whitespace_only"))
    assert refusal.detail is None
    assert refusal.kinds == {}
    assert list(tmp_path.rglob("*.jsonl")) == []


@pytest.mark.parametrize(("case", "collection", "index"), CASES)
def test_detail_names_each_check(
    world: World,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    case: str,
    collection: str,
    index: int | None,
) -> None:
    dump_path = tmp_path / f"{case}.jsonl"
    monkeypatch.setenv(ONTOLOGY_DEBUG_ENV, str(dump_path))

    reply = _reply_for(case)
    # The merge refuses these three as a contract failure; their defensive limb is exercised
    # directly on ``build_vocabulary`` (which is where the check lives).
    refusal = (
        _direct_refusal(world, reply) if case in _DEFENSIVE_CASES else _build_refusal(world, reply)
    )

    assert (refusal.detail, refusal.collection, refusal.index) == (
        _expected_detail(case),
        collection,
        index,
    )
    assert refusal.reason_code == "paper_vocabulary_refused"
    record = _refusal_record(dump_path)
    assert record["record"] == "ontology_refusal"
    assert (record["detail"], record["collection"], record["index"]) == (
        _expected_detail(case),
        collection,
        index,
    )
    assert record["reason_code"] == "paper_vocabulary_refused"


def test_refusal_detail_carries_index_and_collection(
    world: World, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    dump_path = tmp_path / "index.jsonl"
    monkeypatch.setenv(ONTOLOGY_DEBUG_ENV, str(dump_path))
    terms = _terms()
    terms[1] = _term(
        id=TERM_PREDICATE,
        kind="predicate",
        canonical_label="Specific capacity",
        canonical_surface_forms=["specific capacity"],
        domain_class=TERM_CLASS,
        grounding={**_grounding(CAPACITY), "page": 9},
    )

    refusal = _build_refusal(world, _reply(terms=terms))

    assert (refusal.detail, refusal.collection, refusal.index) == (
        "term_grounding_unmatched",
        "terms",
        1,
    )
    record = _refusal_record(dump_path)
    assert (record["collection"], record["index"]) == ("terms", 1)


def test_the_repair_record_carries_the_submitted_grounding_tuple(
    world: World, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A fabricated grounding hash persists its tuple with ``hash_known`` False (V14s, D)."""
    dump_path = tmp_path / "grounding.jsonl"
    monkeypatch.setenv(ONTOLOGY_DEBUG_ENV, str(dump_path))

    _build_refusal(world, _reply_for("term_grounding_unmatched"))

    record = _repair_records(dump_path)[0]
    assert len(record["groundings"]) == 1
    entry = record["groundings"][0]
    # Exactly the pinned, text-free field set: ids, a closed code, a page integer, a boolean.
    assert set(entry) == {"sentence_hash", "span_id", "page", "origin", "hash_known"}
    assert entry["sentence_hash"] == "0" * 64
    assert entry["page"] == SENTENCES[CAPACITY]
    assert entry["origin"] == "text"
    assert entry["hash_known"] is False
    text = dump_path.read_text(encoding="utf-8")
    assert CAPACITY not in text
    assert "olivine cathode" not in text


def test_a_known_hash_with_a_disagreeing_field_is_hash_known(
    world: World, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The sentence exists but a field disagrees: ``hash_known`` is True (a mis-fielded tuple)."""
    dump_path = tmp_path / "misfielded.jsonl"
    monkeypatch.setenv(ONTOLOGY_DEBUG_ENV, str(dump_path))
    terms = _terms()
    terms[0] = _term(grounding={**_grounding(CAPACITY), "page": 9})

    _build_refusal(world, _reply(terms=terms))

    entry = _repair_records(dump_path)[0]["groundings"][0]
    assert entry["sentence_hash"] == sentence_hash(CAPACITY)
    assert entry["page"] == 9
    assert entry["hash_known"] is True


def test_grounding_repair_record_is_a_no_op_when_sink_unset(
    world: World, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With the dump unset the grounding-repair path writes nothing (byte-identical pipeline)."""
    monkeypatch.delenv(ONTOLOGY_DEBUG_ENV, raising=False)
    before = set(world.store.root.rglob("*"))

    row, _ = _run_stage(world, _reply_for("term_grounding_unmatched"))

    assert (row.state, row.reason_code) == ("failed", "paper_vocabulary_refused")
    assert set(world.store.root.rglob("*")) == before
    assert list(tmp_path.rglob("*.jsonl")) == []


def test_aggregated_histogram_records_every_failure(
    world: World, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    dump_path = tmp_path / "aggregate.jsonl"
    monkeypatch.setenv(ONTOLOGY_DEBUG_ENV, str(dump_path))

    refusal = _build_refusal(world, _multi_failure_reply())

    record = _refusal_record(dump_path)
    assert record["histogram"] == {
        "assertion_literal_no_overlap": [4],
        "term_surface_form_unmatched": [0, 1],
        "term_unit_not_in_spine": [2],
    }
    # The first cause in reply order is the reported detail; every cause is in the histogram.
    assert (refusal.detail, refusal.collection, refusal.index) == (
        "term_surface_form_unmatched",
        "terms",
        0,
    )
    assert refusal.histogram == record["histogram"]


def test_detail_is_text_free(world: World, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    dump_path = tmp_path / "text_free.jsonl"
    monkeypatch.setenv(ONTOLOGY_DEBUG_ENV, str(dump_path))
    terms = _terms()
    terms[0] = _term(
        canonical_label="SENTINELLABEL",
        canonical_surface_forms=["SENTINELSURFACE"],
        definition="SENTINELDEFINITION",
    )

    _build_refusal(world, _reply(terms=terms))

    text = dump_path.read_text(encoding="utf-8")
    assert "SENTINELLABEL" not in text
    assert "SENTINELSURFACE" not in text
    assert "SENTINELDEFINITION" not in text
    # The cited sentence, its material and its phrase never reach the dump either.
    assert CAPACITY not in text
    assert "LiFePO4" not in text
    assert "olivine cathode" not in text


@pytest.mark.parametrize("case", [case for case, _collection, _index in CASES])
def test_persisted_reason_code_unchanged(
    world: World, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, case: str
) -> None:
    monkeypatch.setenv(ONTOLOGY_DEBUG_ENV, str(tmp_path / f"{case}_row.jsonl"))

    row, _ = _run_stage(world, _reply_for(case))

    assert (row.stage, row.state, row.reason_code) == (
        "ontology",
        "failed",
        "paper_vocabulary_refused",
    )
    # A refusal writes no audit row and no detail code ever enters the stage's closed reason set.
    assert read_rows(world.database, AuditKey(AUDIT_KEY_TEXT)) == []
    assert "paper_vocabulary_refused" in ONTOLOGY_STAGE_REASON_CODES
    assert DETAIL_CODES.isdisjoint(ONTOLOGY_STAGE_REASON_CODES)


def test_detail_codes_are_a_closed_set() -> None:
    """The declared set is the fifteen codes plus the closed literal sub-codes, all unique."""
    assert len(ONTOLOGY_REFUSAL_DETAILS) == 15 + len(SUBCODE_CODES)
    assert len(set(ONTOLOGY_REFUSAL_DETAILS)) == 15 + len(SUBCODE_CODES)
    assert frozenset(ONTOLOGY_REFUSAL_DETAILS) == DETAIL_CODES | SUBCODE_CODES
    assert DETAIL_CODES.isdisjoint(SUBCODE_CODES)
    assert (DETAIL_CODES | SUBCODE_CODES).isdisjoint(ONTOLOGY_STAGE_REASON_CODES)


# One canonical (literal, sentence) pair per sub-code, plus the residual: the classifier must reach
# every member, and a helper that always returned the residual would fail this table (V14v, F-9).
_LITERAL_RELATION_CASES = (
    # ``50`` sits inside the stated ``150``.
    ("50 mAh/g", CAPACITY, "assertion_literal_value_inside_token"),
    # The right value joined into one token: the whitespace-free form equals a stated run, but the
    # token boundaries differ (the run is qualified, so this is not the whitespace-only path).
    ("150mAh/g", "capacity > 150 mAh/g.", "assertion_literal_span_join"),
    # Only the sign/dash on the stated token differs.
    ("150 degrees", "the temperature was –150 degrees.", "assertion_literal_sign_or_dash"),
    # Only closing punctuation left on a literal token differs.
    ("150 mAh/g.", "capacity > 150 mAh/g.", "assertion_literal_punctuation_unfolded"),
    # A numeric token that differs only by rounding precision.
    ("150 mAh/g", "the capacity is 149.7 mAh/g.", "assertion_literal_numeric_rounding"),
    # The numeric token agrees; the unit spelling differs.
    ("150 gram", "the capacity is 150 mAh/g.", "assertion_literal_unit_variant"),
    # No stated token relates to any literal token: the explicit residual.
    ("not-in-the-sentence", CAPACITY, "assertion_literal_no_overlap"),
)


def test_every_literal_sub_code_is_reachable() -> None:
    """The table reaches every member, and its code set is exactly the frozenset (V14v, F-9)."""
    reached = set()
    for literal, sentence, expected in _LITERAL_RELATION_CASES:
        code = ontology_stage._literal_relation_code(
            canonical_term_text(literal), canonical_term_text(sentence)
        )
        assert code == expected, (literal, sentence)
        reached.add(code)
    assert reached == SUBCODE_CODES
    # An absolute pin (OBJ-B1): every other check here is relative to ``SUBCODE_CODES``, so dropping
    # one member from the frozenset, its refusal-details entry and its table row together would stay
    # green. The seven names are written out so a coordinated shrink fails loudly.
    assert len(SUBCODE_CODES) == 7
    assert SUBCODE_CODES == frozenset(
        {
            "assertion_literal_no_overlap",
            "assertion_literal_numeric_rounding",
            "assertion_literal_punctuation_unfolded",
            "assertion_literal_sign_or_dash",
            "assertion_literal_span_join",
            "assertion_literal_unit_variant",
            "assertion_literal_value_inside_token",
        }
    )


# The accept/reject decision of the two literal predicates is unchanged by V14v (F-1): every
# fixture the literal tables drive is pinned here to the same (stated_run, whitespace_only) pair.
_LITERAL_DECISION_CASES = (
    ("150 mAh/g", CAPACITY, True, True),
    ("mAh/g", CAPACITY, True, True),
    ("0.2 C", CAPACITY, True, True),
    ("specific capacity", CAPACITY, True, True),
    ("3.45 V", VOLTAGE, True, True),
    ("150mAh/g", CAPACITY, False, True),
    ("1 50 mAh/g", CAPACITY, False, True),
    ("99 mAh/g", CAPACITY, False, False),
    ("50 mAh/g", CAPACITY, False, False),
    ("50mAh/g", CAPACITY, False, False),
    ("150 mAh/g", "capacity > 150 mAh/g.", False, False),
    ("150mAh/g", "capacity > 150 mAh/g.", False, False),
    ("0.1 %", "below <0.1 %.", False, False),
    ("150 degrees", "the temperature was –150 degrees.", False, False),
    ("5 %", "a strain of .5 %.", False, False),
)


def test_literal_decision_is_unchanged() -> None:
    """The stated-run and whitespace-only predicates keep every decision V14v inherits (F-1)."""
    for literal, sentence, stated_run, whitespace_only in _LITERAL_DECISION_CASES:
        folded_literal = canonical_term_text(literal)
        folded_sentence = canonical_term_text(sentence)
        assert (
            ontology_stage._literal_is_a_stated_token_run(folded_literal, folded_sentence)
            is stated_run
        ), (literal, sentence)
        assert (
            ontology_stage._literal_differs_only_by_whitespace(folded_literal, folded_sentence)
            is whitespace_only
        ), (literal, sentence)


def test_a_declared_unit_spelling_is_in_the_term_spine(world: World) -> None:
    """The term-side unit check folds too: ``mAh/g`` is in a spine stating ``mAh g-1``.

    The spine unit is read from the extraction, so the world's stated unit is moved to the declared
    alternative spelling. Without the map the term refuses; with it the vocabulary builds.
    """
    from martes.extraction.profile import M3Profile
    from martes.state.crop_schema import read_crops_for_publication

    items = list(world.extraction.items)
    items[0] = items[0].model_copy(update={"unit": "mAh g-1"})
    extraction = world.extraction.model_copy(update={"items": items})
    result = ChatResult(
        output=_valid_reply(),
        role="ingestion",
        model_tag="glm-5.3-flash:cloud",
        prompt_id="martes.prompt.ontology_terms",
        prompt_version="0.1.0",
        prompt_sha256="e" * 64,
        output_mode="tool",
        requests=1,
        input_tokens=100,
        output_tokens=20,
        call_ids=(7,),
        persist_text="never",
    )
    keywords = {
        "publication_id": PUBLICATION_ID,
        "sentences": _sentences(world),
        "extraction": extraction,
        "crops": read_crops_for_publication(world.database, PUBLICATION_ID),
        "result": result,
    }
    with pytest.raises(OntologyRefused):
        build_vocabulary(_valid_reply(), **keywords)
    record = build_vocabulary(
        _valid_reply(),
        **keywords,
        unit_equivalences=M3Profile.from_package().unit_equivalents,
    )
    assert any(term.kind == "unit" for term in record.terms)


def test_a_declared_unit_spelling_is_a_stated_run_under_the_profile() -> None:
    """One shared unit fold: a declared equivalent spelling grounds the literal (V14w L).

    The pair is the V14w refusal's shape: the literal writes ``mAh/g`` and the sentence writes
    ``mAh g-1``, both declared in the shipped profile's ``unit_surface_equivalents``. Without the
    map (the strict default) it still refuses; with the map it grounds, and a genuinely different
    unit still refuses.
    """
    from martes.extraction.profile import M3Profile

    equivalences = M3Profile.from_package().unit_equivalents
    literal = canonical_term_text("150 mAh/g")
    sentence = canonical_term_text("the discharge capacity is 150 mAh g-1 after 100 cycles.")
    assert ontology_stage._literal_is_a_stated_token_run(literal, sentence) is False
    assert ontology_stage._literal_is_a_stated_token_run(literal, sentence, equivalences) is True
    # A different unit is not made equivalent by the map.
    assert (
        ontology_stage._literal_is_a_stated_token_run(
            canonical_term_text("150 gram"),
            canonical_term_text("the capacity is 150 mAh/g."),
            equivalences,
        )
        is False
    )


def test_extraction_publication_mismatch_stays_its_own_code(
    world: World, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    dump_path = tmp_path / "mismatch.jsonl"
    monkeypatch.setenv(ONTOLOGY_DEBUG_ENV, str(dump_path))
    mismatch: Extraction = world.extraction.model_copy(update={"publication_id": "pub_" + "f" * 32})
    sink = InMemoryOntologySink()
    stage = OntologyStage(
        chat=ScriptedChat(_valid_reply()),
        database=world.database,
        store=world.store,
        audit=world.audit,
        extraction=mismatch,
        sink=sink,
    )
    with run_scope(RUN_ID), pass_scope(gate.GatePass(run_id=RUN_ID, _mint=gate._MINT)):
        row = asyncio.run(stage.run(world.publication))

    assert (row.state, row.reason_code) == ("failed", "extraction_publication_mismatch")
    # It is refused before ``build_vocabulary``, so it writes no detail line.
    assert not dump_path.exists()


def test_debug_off_is_byte_identical(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(ONTOLOGY_DEBUG_ENV, raising=False)
    assert ontology_debug_path() is None
    (tmp_path / "off").mkdir()
    (tmp_path / "on").mkdir()
    off_world = make_world(tmp_path / "off")
    on_world = make_world(tmp_path / "on")
    try:
        off_row, off_sink = _run_stage(off_world, _valid_reply())
        off_bytes = off_world.store.get(off_sink.latest.document_sha256)

        # A production contract refusal reaches ``record_ontology_refusal(None, ...)``: the
        # ``path is None`` guard must make it a no-op, never a ``None.open`` crash.
        refused_row, _ = _run_stage(off_world, _reply_for("vocabulary_contract_invalid"))

        dump_path = tmp_path / "on" / "dump.jsonl"
        monkeypatch.setenv(ONTOLOGY_DEBUG_ENV, str(dump_path))
        on_row, on_sink = _run_stage(on_world, _valid_reply())
        on_bytes = on_world.store.get(on_sink.latest.document_sha256)
    finally:
        off_world.database.close()
        on_world.database.close()

    assert (refused_row.state, refused_row.reason_code) == (
        "failed",
        "paper_vocabulary_refused",
    )
    assert (off_row.state, off_row.reason_code) == ("ok", None)
    assert (on_row.state, on_row.reason_code) == ("ok", None)
    # A successful run collects nothing, so the document bytes are identical with the dump on/off.
    assert off_bytes == on_bytes
    assert not dump_path.exists()
    assert list(tmp_path.rglob("*.jsonl")) == []


def test_unwritable_sink_is_swallowed(
    world: World, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A parent that does not exist makes ``open`` raise ``FileNotFoundError`` (an ``OSError``).
    unwritable = tmp_path / "missing-parent" / "dump.jsonl"
    monkeypatch.setenv(ONTOLOGY_DEBUG_ENV, str(unwritable))

    row, _ = _run_stage(world, _reply_for("term_surface_form_unmatched"))

    assert (row.state, row.reason_code) == ("failed", "paper_vocabulary_refused")
    assert not unwritable.exists()


def test_histogram_deterministic(
    world: World, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    first = tmp_path / "first.jsonl"
    second = tmp_path / "second.jsonl"
    monkeypatch.setenv(ONTOLOGY_DEBUG_ENV, str(first))
    _build_refusal(world, _multi_failure_reply())
    monkeypatch.setenv(ONTOLOGY_DEBUG_ENV, str(second))
    _build_refusal(world, _multi_failure_reply())

    assert first.read_bytes() == second.read_bytes()
    histogram = _refusal_record(first)["histogram"]
    codes = list(histogram)
    assert codes == sorted(codes)
    for indices in histogram.values():
        assert indices == sorted(indices)
