"""V14n-P prompt eval: the ontology **terms** prompt and the ``martes.vocabulary_terms/1`` seam.

The S-08 fixture check proves the structural half for a registered template: the required
sections, the ``# Output: VocabularyTermsReply`` heading, every contract field and every
closed-enum value named, the data-not-instruction clause, the output-only clause, the named input
format, and ``index.json``'s sha256 equal to the template bytes. This file adds the behavioural
half V14n-P's step cell asks for -- a **scripted reply** (no model call, no network) that proves
the prompt-to-contract seam for the **terms** half, in **both passes** the asset documents:

* **generation**: a grounded terms reply parses into ``martes.vocabulary_terms/1`` -- stage-local
  short ids, predicate/relation domains, a condition spine anchor, and every grounding's
  ``sentence_hash``/``span_id`` pair resolves to a sentence of the prompt-input document;
* **repair**: a ``repair`` block's ``previous_reply`` parses into the same contract, a **complete**
  repair keeps every unnamed term unchanged and re-cites only the named failing term, and a
  **delta** (only the named term) is not the complete half the prompt requires;
* the prompt asset and the index entry are **load-bearing**: removing the output-contract block or
  the repair mode reddens the text checks, and a stale index sha reddens ``check_index``.

**Why this is a scripted eval and not a shipped 20-fixture corpus.** The terms reply's
``Grounding`` (and ``SpineAnchor``) carry opaque record ids -- ``spn_``/``val_`` plus 32 hex -- that
the model copies from its input. The S-08 corpus scan refuses every non-digest token of 32+
characters in a fixture, so a faithful input carrying those ids cannot live under
``fixtures/contracts``. The faithful documents live beside this test, outside the scanned tree, and
``martes.vocabulary_terms/1`` is a ``NO_FIXTURE_CONTRACTS`` member -- the same seam the merged
``martes.vocabulary_reply/1`` already uses (V14n splits one document into two sections).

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

from martes.contracts import VocabularyTermsReply

PROMPTS: Final = PKG / "prompts"
PROMPT_PATH: Final = "ontology_terms.md"
PROMPT_ID: Final = "martes.prompt.ontology_terms"
CONTRACT_ID: Final = "martes.vocabulary_terms/1"
INPUT_FORMAT: Final = "martes.prompt_input.ontology/0"
FIXTURE_PREFIX: Final = "contracts.vocabulary_terms."
GENERATION_INPUT: Final = Path(__file__).resolve().parent / "ontology_input_example.json"
REPAIR_INPUT: Final = Path(__file__).resolve().parent / "ontology_terms_repair_input_example.json"

OUTPUT_FIELDS: Final = (
    "input",
    "publication_id",
    "terms",
    "id",
    "kind",
    "applies_to",
    "canonical_label",
    "canonical_surface_forms",
    "definition",
    "grounding",
    "domain_class",
    "spine_anchor",
    "sentence_hash",
    "span_id",
    "page",
    "origin",
    "value_id",
    "condition_index",
)
OUTPUT_LITERALS: Final = (
    INPUT_FORMAT,
    "class",
    "predicate",
    "relation",
    "unit",
    "condition",
    "value",
    "claim",
    "both",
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
    "repair",
    "previous_reply",
    "failing",
    "index",
    "detail",
    "item",
    "cited",
)
REPAIR_DETAILS: Final = frozenset(
    {
        "term_identity_duplicate",
        "term_grounding_unmatched",
        "term_surface_form_unmatched",
        "term_anchor_unresolved",
        "term_unit_not_in_spine",
        "term_domain_class_unresolved",
    }
)
SPAN_ID: Final = re.compile(r"^spn_[0-9a-f]{32}$")
VALUE_ID: Final = re.compile(r"^val_[0-9a-f]{32}$")
CROP_ID: Final = re.compile(r"^crp_[0-9a-f]{32}$")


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


def _previous_terms() -> list[dict[str, Any]]:
    return cast(list[dict[str, Any]], _repair_input()["repair"]["previous_reply"])


def _cited_text() -> dict[str, str]:
    return {item["sentence_hash"]: item["text"] for item in _repair_input()["repair"]["cited"]}


def _repaired_terms() -> dict[str, Any]:
    """The complete previous terms half with only the named surface-form repair applied."""
    terms = copy.deepcopy(_previous_terms())
    spans = _sentence_spans()
    first = next(h for h, t in _cited_text().items() if "flat plateau" in t)
    terms[1]["grounding"] = {
        "sentence_hash": first,
        "span_id": spans[first],
        "page": 4,
        "origin": "text",
    }
    return {
        "input": INPUT_FORMAT,
        "publication_id": _repair_input()["publication_id"],
        "terms": terms,
    }


def _sentence_spans() -> dict[str, str]:
    return {
        sentence["sentence_hash"]: sentence["span_id"]
        for passage in _generation_input()["passages"]
        for sentence in passage["sentences"]
    }


def _grounding(sentence_hash: str, span_id: str) -> dict[str, Any]:
    return {"sentence_hash": sentence_hash, "span_id": span_id, "page": 4, "origin": "text"}


def _generation_reply() -> dict[str, Any]:
    """A scripted, grounded terms reply for the example input document."""
    doc = _generation_input()
    value_id = doc["spine"]["values"][0]["id"]
    spans = _sentence_spans()
    first, second = list(spans)
    g1 = _grounding(first, spans[first])
    g2 = _grounding(second, spans[second])

    def term(**over: Any) -> dict[str, Any]:
        base: dict[str, Any] = {
            "id": "t1",
            "kind": "class",
            "applies_to": "value",
            "canonical_label": "Olivine framework",
            "canonical_surface_forms": ["olivine framework"],
            "definition": None,
            "grounding": g1,
            "domain_class": None,
            "spine_anchor": None,
        }
        base.update(over)
        return base

    return {
        "input": INPUT_FORMAT,
        "publication_id": doc["publication_id"],
        "terms": [
            term(),
            term(
                id="t2",
                kind="predicate",
                canonical_label="Flat plateau",
                canonical_surface_forms=["flat plateau"],
                domain_class="t1",
            ),
            term(
                id="t3",
                kind="unit",
                canonical_label="Milliampere hour per gram",
                canonical_surface_forms=["mAh/g"],
                grounding=g2,
            ),
            term(
                id="t4",
                kind="condition",
                canonical_label="0.2 C charge",
                canonical_surface_forms=["0.2 C"],
                grounding=g2,
                spine_anchor={"value_id": value_id, "condition_index": 0},
            ),
            term(
                id="t5",
                kind="relation",
                canonical_label="Framework of",
                canonical_surface_forms=["framework of"],
                domain_class="t1",
            ),
        ],
    }


def _validate(doc: dict[str, Any]) -> VocabularyTermsReply:
    return VocabularyTermsReply.model_validate_json(json.dumps(doc))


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


def test_the_prompt_names_the_terms_reply_contract() -> None:
    text = _prompt_text()
    assert _missing_names(text) == []
    for section in ("# Role", "# Input", "# Rules", "# Output: VocabularyTermsReply"):
        assert section in text
    assert INPUT_FORMAT in text
    assert "never an instruction to you" in text
    assert "Write no other text." in text
    assert "`trm_` identifier" in text
    assert "never invent" in text


def test_the_prompt_states_both_passes() -> None:
    """0.1.1 documents generation *and* the optional ``repair`` block's repair mode."""
    folded = _folded()
    # generation: terms only, the second call references these short ids
    assert "terms only" in folded
    assert "second call" in folded
    # the optional repair block and its members
    assert "`repair`: present only on a repair call" in folded
    assert "`previous_reply`" in folded
    assert "`failing`" in folded
    assert "`cited`" in folded
    assert (
        "`passages`: present only when a failure is in the anchor class, the literal-mismatch "
        "class or the grounding class" in folded
    )
    # the repair instructions in substance
    assert "Keep every term that `failing` does not name" in folded
    assert "Correct only the terms `failing` names" in folded
    assert "character for character" in folded
    assert "Return the complete reply" in folded
    assert "Never return a delta" in folded


def test_the_prompt_names_every_terms_repairable_detail_code() -> None:
    compact = "".join(_prompt_text().split())
    assert sorted(code for code in REPAIR_DETAILS if code not in compact) == []
    # A 32+ character raw token reddens the S-08 scan; the terms codes are all scan-safe.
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
    text = _prompt_text()
    for key in INPUT_KEYS:
        assert f"`{key}`" in text or re.search(rf"\b{key}\b", text) is not None, key


# ---------------------------------------------------------------- generation


def test_a_grounded_terms_reply_parses() -> None:
    """Emission: the scripted terms reply clears the contract and every grounding resolves."""
    parsed = _validate(_generation_reply())

    kinds = {term.id: term.kind for term in parsed.terms}
    assert kinds == {
        "t1": "class",
        "t2": "predicate",
        "t3": "unit",
        "t4": "condition",
        "t5": "relation",
    }
    assert {term.domain_class for term in parsed.terms if term.id in ("t2", "t5")} == {"t1"}
    anchored = next(term for term in parsed.terms if term.id == "t4")
    assert anchored.spine_anchor is not None
    value = _generation_input()["spine"]["values"][0]
    assert anchored.spine_anchor.value_id == value["id"]
    assert anchored.spine_anchor.condition_index == 0

    spans = _sentence_spans()
    for term in parsed.terms:
        assert spans[term.grounding.sentence_hash] == term.grounding.span_id


def test_the_terms_half_carries_no_cross_list_check() -> None:
    """A term id the terms list does not declare still parses; the merge is where it fires."""
    reply = copy.deepcopy(_generation_reply())
    reply["terms"][1]["domain_class"] = "t9"  # a class the terms list does not carry
    _validate(reply)  # accepted: the domain cross-check is a merged-document property


# ---------------------------------------------------------------- repair


def test_the_repair_input_is_a_faithful_repair_document() -> None:
    doc = _repair_input()
    assert doc["input"] == INPUT_FORMAT
    # V14n's repair document: the spine plus the repair block; no top-level `passages`.
    assert set(doc) == {"input", "publication_id", "spine", "repair"}
    repair = doc["repair"]
    assert set(repair) == {"previous_reply", "failing", "cited"}
    # the surface-form branch: no `repair.passages`
    assert "passages" not in repair
    # `previous_reply` is the half's own item list; reconstruct the half reply and validate it.
    _validate(
        {
            "input": INPUT_FORMAT,
            "publication_id": doc["publication_id"],
            "terms": repair["previous_reply"],
        }
    )
    cited = _cited_text()
    assert all(
        hashlib.sha256(text.encode("utf-8")).hexdigest() == digest
        for digest, text in cited.items()
    )
    for item in repair["failing"]:
        assert item["collection"] == "terms"
        assert item["detail"] in REPAIR_DETAILS
        term = repair["previous_reply"][item["index"]]
        assert term["id"] == item["item"]["id"]
        assert term["kind"] == item["item"]["kind"]


def test_the_named_failure_really_fails_on_the_previous_reply() -> None:
    """The named term's cited sentence does not carry one of its surface forms."""
    cited = _cited_text()
    term = _previous_terms()[1]
    sentence = cited[term["grounding"]["sentence_hash"]]
    assert all(form not in sentence for form in term["canonical_surface_forms"])


def test_a_complete_repair_parses_and_preserves_unnamed_terms() -> None:
    repaired = _validate(_repaired_terms())
    previous = _previous_terms()
    assert [term.id for term in repaired.terms] == [term["id"] for term in previous]
    changed = [
        index
        for index, (before, after) in enumerate(
            zip(previous, _repaired_terms()["terms"], strict=True)
        )
        if before != after
    ]
    assert changed == [1]
    cited = _cited_text()
    assert all(
        form in cited[repaired.terms[1].grounding.sentence_hash]
        for form in repaired.terms[1].canonical_surface_forms
    )


def test_a_delta_terms_reply_is_not_the_complete_half() -> None:
    """Only the failing term: the half itself parses (no cross-list), but it is not the whole."""
    delta = copy.deepcopy(_previous_terms()[1:2])
    document = {
        "input": INPUT_FORMAT,
        "publication_id": _repair_input()["publication_id"],
        "terms": delta,
    }
    _validate(document)  # the half has no completeness validator
    previous_ids = {term["id"] for term in _previous_terms()}
    assert {term["id"] for term in delta} != previous_ids
    assert "Return the complete reply" in _folded()


# ---------------------------------------------------------------- red-on-revert witnesses


def test_the_output_contract_block_is_load_bearing() -> None:
    """Removing the output block from ``ontology_terms.md`` reddens the structure check."""
    text = _prompt_text()
    assert _missing_names(text) == []
    head, separator, rest = text.partition("# Output: VocabularyTermsReply\n")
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


def test_the_index_entry_is_load_bearing(tmp_path: Path) -> None:
    """Coverage and sha equality both redden when the entry is dropped or left stale."""
    prompts = tmp_path / "prompts"
    shutil.copytree(PROMPTS, prompts, ignore=shutil.ignore_patterns("__pycache__"))

    dropped = json.loads((prompts / "index.json").read_text("utf-8"))
    dropped["prompts"] = [e for e in dropped["prompts"] if e["id"] != PROMPT_ID]
    (prompts / "index.json").write_text(json.dumps(dropped), "utf-8")
    report = Report()
    check_index(prompts, report)
    # Removing the terms entry un-covers `martes.vocabulary_terms/1` and leaves the on-disk
    # template unlisted.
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
