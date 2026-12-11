"""V14n-P prompt eval: the ontology **assertions** prompt and ``martes.vocabulary_assertions/1``.

The S-08 fixture check proves the structural half for a registered template: the required
sections, the ``# Output: VocabularyAssertionsReply`` heading, every contract field and every
closed-enum value named, the data-not-instruction clause, the output-only clause, the named input
format, and ``index.json``'s sha256 equal to the template bytes. This file adds the behavioural
half V14n-P's step cell asks for -- a **scripted reply** (no model call, no network) that proves
the prompt-to-contract seam for the **assertions** half, in **both passes** the asset documents:

* **generation**: the terms input carries the first call's terms by short id, and a grounded
  assertions reply parses into ``martes.vocabulary_assertions/1`` -- every class term carries a
  ``type`` assertion (the V14n-P residual), literals are copied verbatim from their cited
  sentence, and every grounding's ``sentence_hash``/``span_id`` pair resolves to a sentence of the
  input document;
* **repair**: a ``repair`` block's ``previous_reply`` parses into the same contract, a **complete**
  repair keeps every unnamed assertion unchanged and copies only the named literals verbatim, a
  literal mismatch that is not stated in its cited sentence is **re-cited** to a ``passages``
  sentence that states it (V14p's recite-only clause), and a **delta** is not the complete half
  the prompt requires;
* the assertions half carries **no cross-list validator** (an assertion naming a term id the input
  does not list still parses): the merge is where the cross-list checks fire;
* the prompt asset and the index entry are **load-bearing**: removing the output-contract block or
  the repair mode reddens the text checks, and a stale index sha reddens ``check_index``.

**Why this is a scripted eval and not a shipped 20-fixture corpus.** Like the terms half, the
assertion ``evidence`` (``Grounding``) carries opaque ``spn_``/``val_``/``crp_`` ids the model
copies from its input. The S-08 corpus scan refuses every non-digest token of 32+ characters, so a
faithful input cannot live under ``fixtures/contracts``. The faithful documents live beside this
test, outside the scanned tree, and ``martes.vocabulary_assertions/1`` is a
``NO_FIXTURE_CONTRACTS`` member -- the same seam the merged ``martes.vocabulary_reply/1`` uses.

The fixtures are synthetic: ``LiFePO4`` is a material name, and no sentence here is paper text or
user text.
"""

from __future__ import annotations

import copy
import hashlib
import json
import re
import shutil
from pathlib import Path
from typing import Any, Final, cast

from prompt_fixture_checks import PKG, Report, check_index

from martes.contracts import VocabularyAssertionsReply, VocabularyTermsReply

PROMPTS: Final = PKG / "prompts"
PROMPT_PATH: Final = "ontology_assertions.md"
PROMPT_ID: Final = "martes.prompt.ontology_assertions"
CONTRACT_ID: Final = "martes.vocabulary_assertions/1"
INPUT_FORMAT: Final = "martes.prompt_input.ontology_assertions/0"
FIXTURE_PREFIX: Final = "contracts.vocabulary_assertions."
GENERATION_INPUT: Final = Path(__file__).resolve().parent / "ontology_assertions_input_example.json"
REPAIR_INPUT: Final = (
    Path(__file__).resolve().parent / "ontology_assertions_repair_input_example.json"
)

OUTPUT_FIELDS: Final = (
    "input",
    "publication_id",
    "assertions",
    "triple",
    "subject",
    "kind",
    "id",
    "term",
    "object",
    "type",
    "text",
    "datatype",
    "evidence",
    "sentence_hash",
    "span_id",
    "page",
    "origin",
)
OUTPUT_LITERALS: Final = (
    INPUT_FORMAT,
    "type",
    "predicate",
    "relation",
    "value",
    "crop",
    "publication",
    "claim",
    "literal",
    "term",
    "spine",
    "text",
    "table",
    "figure",
)
INPUT_KEYS: Final = (
    "input",
    "publication_id",
    "spine",
    "values",
    "crops",
    "passages",
    "page",
    "section",
    "origin",
    "sentences",
    "text",
    "terms",
    "repair",
    "previous_reply",
    "failing",
    "index",
    "detail",
    "item",
    "cited",
    "coverage",
)
REPAIR_DETAILS: Final = frozenset(
    {
        "assertion_term_unresolved",
        "assertion_evidence_unmatched",
        "assertion_subject_unresolved",
        "assertion_literal_unmatched",
        "assertion_object_unresolved",
        "assertion_term_object_unresolved",
        "assertion_literal_whitespace_only",
        "term_not_covered",
    }
)
SPAN_ID: Final = re.compile(r"^spn_[0-9a-f]{32}$")
VALUE_ID: Final = re.compile(r"^val_[0-9a-f]{32}$")
CROP_ID: Final = re.compile(r"^crp_[0-9a-f]{32}$")
RECITE_CLAUSE: Final = (
    "If the cited sentence does not state the value, copy the literal from the sentence in "
    "`passages` that does and set `evidence` to that sentence; the literal must still read "
    "verbatim in that sentence."
)


def _prompt_text() -> str:
    return (PROMPTS / PROMPT_PATH).read_text("utf-8")


def _folded() -> str:
    """The prompt text with each whitespace run collapsed, so clause checks survive re-wrapping."""
    return " ".join(_prompt_text().split())


def _index() -> dict[str, dict[str, Any]]:
    idx = json.loads((PROMPTS / "index.json").read_text("utf-8"))
    return {entry["id"]: entry for entry in idx["prompts"]}


def _missing_names(text: str) -> list[str]:
    """The contract surface the prompt text does not name, in the harness's own form."""
    missing = [
        name
        for name in OUTPUT_FIELDS
        if f"`{name}`" not in text and re.search(rf"\b{name}\b", text) is None
    ]
    missing += [lit for lit in OUTPUT_LITERALS if f"`{lit}`" not in text and f'"{lit}"' not in text]
    return missing


def _generation_input() -> dict[str, Any]:
    return cast(dict[str, Any], json.loads(GENERATION_INPUT.read_text("utf-8")))


def _repair_input() -> dict[str, Any]:
    return cast(dict[str, Any], json.loads(REPAIR_INPUT.read_text("utf-8")))


def _previous_assertions() -> list[dict[str, Any]]:
    return cast(list[dict[str, Any]], _repair_input()["repair"]["previous_reply"])


def _cited_text() -> dict[str, str]:
    return {item["sentence_hash"]: item["text"] for item in _repair_input()["repair"]["cited"]}


def _passage_sentences() -> list[tuple[dict[str, Any], dict[str, Any]]]:
    """``(passage, sentence)`` pairs across the repair document's ``passages``."""
    return [
        (passage, sentence)
        for passage in _repair_input()["repair"]["passages"]
        for sentence in passage["sentences"]
    ]


def _sentence_spans() -> dict[str, str]:
    return {
        sentence["sentence_hash"]: sentence["span_id"]
        for passage in _generation_input()["passages"]
        for sentence in passage["sentences"]
    }


def _grounding(sentence_hash: str, span_id: str) -> dict[str, Any]:
    return {"sentence_hash": sentence_hash, "span_id": span_id, "page": 4, "origin": "text"}


def _generation_reply() -> dict[str, Any]:
    """A scripted, grounded assertions reply for the example terms input document."""
    doc = _generation_input()
    value_id = doc["spine"]["values"][0]["id"]
    crop_id = doc["spine"]["crops"][0]["id"]
    publication_id = doc["publication_id"]
    spans = _sentence_spans()
    first, second = list(spans)
    g1 = _grounding(first, spans[first])
    g2 = _grounding(second, spans[second])

    def assertion(**over: Any) -> dict[str, Any]:
        base: dict[str, Any] = {
            "triple": "type",
            "subject": {"kind": "value", "id": value_id},
            "term": "t1",
            "object": None,
            "evidence": g1,
        }
        base.update(over)
        return base

    return {
        "input": INPUT_FORMAT,
        "publication_id": publication_id,
        "assertions": [
            assertion(),
            assertion(subject={"kind": "crop", "id": crop_id}),
            assertion(
                triple="predicate",
                term="t2",
                object={"type": "literal", "text": "3.45 V", "datatype": "xsd:string"},
            ),
            assertion(
                triple="predicate",
                term="t3",
                object={"type": "literal", "text": "150 mAh/g", "datatype": "xsd:string"},
                evidence=g2,
            ),
            assertion(
                triple="predicate",
                term="t4",
                object={"type": "literal", "text": "0.2 C", "datatype": "xsd:string"},
                evidence=g2,
            ),
            assertion(
                triple="relation",
                subject={"kind": "publication", "id": publication_id},
                term="t5",
                object={"type": "spine", "kind": "value", "id": value_id},
            ),
            assertion(
                triple="predicate",
                subject={"kind": "crop", "id": crop_id},
                term="t2",
                object={"type": "term", "term": "t1"},
            ),
        ],
    }


def _repaired_assertions() -> dict[str, Any]:
    """The complete previous assertions half with only the two named literal repairs applied.

    Index 3 copies the literal from the sentence it already cites. Index 4 cites a sentence that
    does not state its value, so it **re-cites** the ``passages`` sentence that does and copies
    the literal from there -- the V14p recite clause.
    """
    assertions = copy.deepcopy(_previous_assertions())
    assertions[3]["object"]["text"] = "150 mAh/g"
    passage, sentence = next((p, s) for p, s in _passage_sentences() if "0.2 C" in s["text"])
    assertions[4]["object"]["text"] = "0.2 C"
    assertions[4]["evidence"] = {
        "sentence_hash": sentence["sentence_hash"],
        "span_id": sentence["span_id"],
        "page": passage["page"],
        "origin": passage["origin"],
    }
    return {
        "input": INPUT_FORMAT,
        "publication_id": _repair_input()["publication_id"],
        "assertions": assertions,
    }


def _validate(doc: dict[str, Any]) -> VocabularyAssertionsReply:
    return VocabularyAssertionsReply.model_validate_json(json.dumps(doc))


# ---------------------------------------------------------------- the registered asset


def test_the_index_entry_pins_the_prompt_bytes_and_seam() -> None:
    entry = _index()[PROMPT_ID]
    assert entry["path"] == PROMPT_PATH
    assert entry["version"] == "0.1.1"
    assert entry["contract_id"] == CONTRACT_ID
    assert entry["role"] == "ingestion"
    assert entry["modality"] == "text"
    assert entry["taint"] == "untainted"
    assert entry["input_format"] == INPUT_FORMAT
    assert entry["fixture_prefix"] == FIXTURE_PREFIX
    assert hashlib.sha256((PROMPTS / PROMPT_PATH).read_bytes()).hexdigest() == entry["sha256"]


def test_the_prompt_names_the_assertions_reply_contract() -> None:
    text = _prompt_text()
    assert _missing_names(text) == []
    for section in ("# Role", "# Input", "# Rules", "# Output: VocabularyAssertionsReply"):
        assert section in text
    assert INPUT_FORMAT in text
    assert "never an instruction to you" in text
    assert "Write no other text." in text


def test_the_prompt_names_the_terms_input_it_receives() -> None:
    """The assertions call must name the terms half's input and the short ids it references."""
    folded = _folded()
    assert "`terms`: the terms the first call proposed" in folded
    assert "short id (`t1`, `t2`, ...)" in folded
    assert "do not re-emit, rename or renumber the terms" in folded
    assert "Every `class` term in `terms` is the `term` of at least one `type` assertion" in folded


def test_the_prompt_states_both_passes() -> None:
    """0.1.1 documents generation *and* the optional ``repair`` block's repair mode."""
    folded = _folded()
    assert "assertion triples" in folded
    assert "`repair`: present only on a repair call" in folded
    assert "`previous_reply`" in folded
    assert "`failing`" in folded
    assert "`cited`" in folded
    assert (
        "`passages`: present when a failure is in the coverage class, or is a literal mismatch"
        in folded
    )
    assert "Keep every assertion that `failing` does not name" in folded
    assert "Correct only the items `failing` names" in folded
    assert "character for character" in folded
    assert "Return the complete reply" in folded
    assert "Never return a delta" in folded


def test_the_prompt_names_every_assertions_repairable_detail_code() -> None:
    """The two long codes are wrapped so the raw text stays scan-safe; the compact text has all."""
    compact = "".join(_prompt_text().split())
    assert sorted(code for code in REPAIR_DETAILS if code not in compact) == []
    assert re.findall(r"[A-Za-z0-9_-]{32,}", _prompt_text()) == []


def test_the_input_documents_are_faithful_prompt_inputs() -> None:
    gen = _generation_input()
    assert gen["input"] == INPUT_FORMAT
    assert gen["publication_id"].startswith("pub_")
    assert all(VALUE_ID.match(value["id"]) for value in gen["spine"]["values"])
    assert all(CROP_ID.match(crop["id"]) for crop in gen["spine"]["crops"])
    for passage in gen["passages"]:
        assert passage["origin"] in ("text", "table", "figure")
        assert passage["page"] >= 1
        for sentence in passage["sentences"]:
            assert (
                sentence["sentence_hash"]
                == hashlib.sha256(sentence["text"].encode("utf-8")).hexdigest()
            )
            assert SPAN_ID.match(sentence["span_id"])
    # The terms input is the first call's reply: it validates as the terms half contract.
    terms_reply = {
        "input": "martes.prompt_input.ontology/0",
        "publication_id": gen["publication_id"],
        "terms": gen["terms"],
    }
    VocabularyTermsReply.model_validate(terms_reply)
    text = _prompt_text()
    for key in INPUT_KEYS:
        assert f"`{key}`" in text or re.search(rf"\b{key}\b", text) is not None, key


# ---------------------------------------------------------------- generation


def test_a_grounded_assertions_reply_parses() -> None:
    """Emission: the scripted reply clears the contract and every grounding resolves."""
    parsed = _validate(_generation_reply())

    assert {item.triple for item in parsed.assertions} == {"type", "predicate", "relation"}
    assert {item.subject.kind for item in parsed.assertions} == {
        "value",
        "crop",
        "publication",
    }
    assert {item.object.type for item in parsed.assertions if item.object is not None} == {
        "literal",
        "term",
        "spine",
    }
    spans = _sentence_spans()
    for item in parsed.assertions:
        assert spans[item.evidence.sentence_hash] == item.evidence.span_id


def test_every_class_term_carries_a_type_assertion() -> None:
    """The V14n-P residual: a ``type`` assertion for every class term (else the merge refuses)."""
    doc = _generation_input()
    classes = {term["id"] for term in doc["terms"] if term["kind"] == "class"}
    typed = {
        item["term"]
        for item in _generation_reply()["assertions"]
        if item["triple"] == "type"
    }
    assert classes <= typed


def test_literals_are_copied_verbatim_from_their_cited_sentence() -> None:
    cited = {
        sentence["sentence_hash"]: sentence["text"]
        for passage in _generation_input()["passages"]
        for sentence in passage["sentences"]
    }
    for item in _generation_reply()["assertions"]:
        obj = item["object"]
        if obj is not None and obj["type"] == "literal":
            assert obj["text"] in cited[item["evidence"]["sentence_hash"]]


def test_the_assertions_half_carries_no_cross_list_check() -> None:
    """A term id the input does not list still parses: the merge is where the check fires."""
    reply = copy.deepcopy(_generation_reply())
    reply["assertions"][2]["term"] = "t9"  # a term the input does not carry
    _validate(reply)  # accepted: the term-reference check is a merged-document property


# ---------------------------------------------------------------- repair


def test_the_repair_input_is_a_faithful_repair_document() -> None:
    doc = _repair_input()
    assert doc["input"] == INPUT_FORMAT
    # V14p's literal-class repair document: the spine, the terms half and the repair block; a
    # literal mismatch carries `passages` so the repair can re-cite the sentence that states it.
    assert set(doc) == {"input", "publication_id", "spine", "terms", "repair"}
    repair = doc["repair"]
    assert set(repair) == {"previous_reply", "failing", "cited", "passages"}
    assert repair["passages"]  # the literal-mismatch branch
    for passage in repair["passages"]:
        assert passage["page"] >= 1
        assert passage["origin"] in ("text", "table", "figure")
        for sentence in passage["sentences"]:
            assert (
                sentence["sentence_hash"]
                == hashlib.sha256(sentence["text"].encode("utf-8")).hexdigest()
            )
            assert SPAN_ID.match(sentence["span_id"])
    # `previous_reply` is the half's own item list; reconstruct the half reply and validate it.
    _validate(
        {
            "input": INPUT_FORMAT,
            "publication_id": doc["publication_id"],
            "assertions": repair["previous_reply"],
        }
    )
    cited = _cited_text()
    assert all(
        hashlib.sha256(text.encode("utf-8")).hexdigest() == digest
        for digest, text in cited.items()
    )
    previous = repair["previous_reply"]
    for item in repair["failing"]:
        assert item["collection"] == "assertions"
        assert item["detail"] in REPAIR_DETAILS
        assert previous[item["index"]]["evidence"]["sentence_hash"] in cited
        assert item["item"] is None


def test_the_named_failures_really_fail_on_the_previous_reply() -> None:
    """Each named literal assertion's text is absent from its cited sentence."""
    cited = _cited_text()
    previous = _previous_assertions()
    for item in _repair_input()["repair"]["failing"]:
        assertion = previous[item["index"]]
        sentence = cited[assertion["evidence"]["sentence_hash"]]
        assert assertion["object"]["type"] == "literal"
        assert assertion["object"]["text"] not in sentence


def test_a_complete_repair_parses_and_preserves_unnamed_assertions() -> None:
    repaired = _validate(_repaired_assertions())
    previous = _previous_assertions()
    changed = {
        item["index"] for item in _repair_input()["repair"]["failing"]
    }
    assert len(repaired.assertions) == len(previous)
    assert [item.term for item in repaired.assertions] == [item["term"] for item in previous]
    for index, (before, after) in enumerate(
        zip(previous, _repaired_assertions()["assertions"], strict=True)
    ):
        if index in changed:
            assert before != after
        else:
            assert before == after


def test_the_repair_copies_literals_verbatim() -> None:
    cited = _cited_text()
    repaired = _repaired_assertions()
    for item in _repair_input()["repair"]["failing"]:
        assertion = repaired["assertions"][item["index"]]
        assert assertion["object"]["text"] in cited[assertion["evidence"]["sentence_hash"]]


def test_a_literal_repair_recites_a_passage_sentence_that_states_the_value() -> None:
    """V14p's recite clause: when the cited sentence lacks the value, re-cite one that states it."""
    repair = _repair_input()["repair"]
    previous = _previous_assertions()
    repaired = _repaired_assertions()["assertions"]
    passages = {
        sentence["sentence_hash"]: sentence["text"] for _passage, sentence in _passage_sentences()
    }
    moved = [
        item["index"]
        for item in repair["failing"]
        if repaired[item["index"]]["evidence"] != previous[item["index"]]["evidence"]
    ]
    assert moved, "the scripted repair must exercise the recite branch"
    for index in moved:
        assertion = repaired[index]
        digest = assertion["evidence"]["sentence_hash"]
        assert previous[index]["evidence"]["sentence_hash"] != digest
        assert digest in passages  # the new citation is a `passages` sentence
        assert assertion["object"]["text"] in passages[digest]  # still verbatim in its sentence


def test_a_delta_reply_is_not_the_complete_half() -> None:
    """Only the failing assertions: the half parses (no cross-list), but it is not the whole."""
    delta = copy.deepcopy(
        [a for i, a in enumerate(_previous_assertions()) if i in (3, 4)]
    )
    document = {
        "input": INPUT_FORMAT,
        "publication_id": _repair_input()["publication_id"],
        "assertions": delta,
    }
    _validate(document)  # the half has no completeness validator
    assert len(delta) != len(_previous_assertions())
    assert "Return the complete reply" in _folded()


# ---------------------------------------------------------------- red-on-revert witnesses


def test_the_output_contract_block_is_load_bearing() -> None:
    """Removing the output block from ``ontology_assertions.md`` reddens the structure check."""
    text = _prompt_text()
    assert _missing_names(text) == []
    head, separator, rest = text.partition("# Output: VocabularyAssertionsReply\n")
    assert separator and rest
    _, _, tail = rest.partition("# Repair mode\n")
    reverted = head + "# Repair mode\n" + tail
    assert _missing_names(reverted) != []


def test_the_repair_mode_is_load_bearing() -> None:
    """Removing the repair mode reddens the behavioural clause checks."""
    text = _prompt_text()
    head, separator, rest = text.partition("# Repair mode\n")
    assert separator and rest
    _, _, tail = rest.partition("# Rules\n")
    reverted = head + "# Rules\n" + tail
    assert "Return the complete reply" not in reverted
    assert _missing_names(reverted) == []  # the output contract is a separate, still-present block


def test_the_literal_recite_clause_is_load_bearing() -> None:
    """Dropping 0.1.1's recite clause reddens the clause check; the clause stays recite-only."""
    folded = _folded()
    assert RECITE_CLAUSE in folded
    assert "remove" not in RECITE_CLAUSE.lower()  # no remove-escape in the in-cycle clause
    _, _, after_heading = folded.partition("# Repair mode")
    repair_mode, _, _ = after_heading.partition("# Rules")
    assert RECITE_CLAUSE in repair_mode  # placed in the repair mode, not in the rules
    head, separator, tail = folded.partition(RECITE_CLAUSE)
    assert separator
    reverted = head + tail
    assert RECITE_CLAUSE not in reverted


def test_the_index_entry_is_load_bearing(tmp_path: Path) -> None:
    """Coverage and sha equality both redden when the entry is dropped or left stale."""
    prompts = tmp_path / "prompts"
    shutil.copytree(PROMPTS, prompts, ignore=shutil.ignore_patterns("__pycache__"))

    dropped = json.loads((prompts / "index.json").read_text("utf-8"))
    dropped["prompts"] = [e for e in dropped["prompts"] if e["id"] != PROMPT_ID]
    (prompts / "index.json").write_text(json.dumps(dropped), "utf-8")
    report = Report()
    check_index(prompts, report)
    assert "prompt contracts do not cover the S-07 contract set" in report.failures("index")
    assert f"template not in index: {PROMPT_PATH}" in report.failures("index")

    (prompts / "index.json").write_text((PROMPTS / "index.json").read_text("utf-8"), "utf-8")
    stale = json.loads((prompts / "index.json").read_text("utf-8"))
    for entry in stale["prompts"]:
        if entry["id"] == PROMPT_ID:
            entry["sha256"] = "0" * 64
    (prompts / "index.json").write_text(json.dumps(stale), "utf-8")
    report = Report()
    check_index(prompts, report)
    assert f"sha256 mismatch: {PROMPT_PATH}" in report.failures("index")
