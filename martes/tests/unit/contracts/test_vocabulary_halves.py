"""V14n: the two ontology half reply contracts, and the merge where the cross-list checks fire.

Each half validates alone and refuses a code-owned field (``extra="forbid"``). The cross-list
checks — ``reply_term_repeated``, ``reply_domain_unknown``, ``reply_object_term``,
``reply_type_kind`` and ``reply_class_untyped`` — are properties of the merged
``VocabularyReply``; they are **not** duplicated on either half, so a half carrying a
cross-list-only violation still validates, and the merged document is where the check fires.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import pytest
from pydantic import ValidationError

from martes.contracts.vocabulary_assertions import (
    ONTOLOGY_ASSERTIONS_INPUT_FORMAT,
    VocabularyAssertionsReply,
)
from martes.contracts.vocabulary_reply import VocabularyReply
from martes.contracts.vocabulary_terms import VocabularyTermsReply
from martes.ontology.stage import ONTOLOGY_INPUT_FORMAT

# The two input-document format ids each half echoes. The terms half reuses the existing ontology
# document; the assertions half names its own (the spine, the passages and the terms half's reply).
TERMS_INPUT = "martes.prompt_input.ontology/0"
ASSERTIONS_INPUT = "martes.prompt_input.ontology_assertions/0"

PUB = "pub_" + "a" * 32
SHA = "a" * 64
SPAN = "spn_" + "b" * 32
VALUE = "val_" + "c" * 32


def _grounding(page: int = 1) -> dict[str, Any]:
    return {"sentence_hash": SHA, "span_id": SPAN, "page": page, "origin": "text"}


def _term(**over: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "id": "t1",
        "kind": "class",
        "applies_to": "value",
        "canonical_label": "Olivine cathode",
        "canonical_surface_forms": ["olivine cathode"],
        "definition": None,
        "grounding": _grounding(),
        "domain_class": None,
        "spine_anchor": None,
    }
    base.update(over)
    return base


def _assertion(**over: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "triple": "type",
        "subject": {"kind": "value", "id": VALUE},
        "term": "t1",
        "object": None,
        "evidence": _grounding(),
    }
    base.update(over)
    return base


def _terms_document(*terms: dict[str, Any]) -> dict[str, Any]:
    return {"input": TERMS_INPUT, "publication_id": PUB, "terms": list(terms) or [_term()]}


def _assertions_document(*assertions: dict[str, Any]) -> dict[str, Any]:
    return {
        "input": ASSERTIONS_INPUT,
        "publication_id": PUB,
        "assertions": list(assertions) or [_assertion()],
    }


def _merge(terms_doc: dict[str, Any], assertions_doc: dict[str, Any]) -> dict[str, Any]:
    """Exactly how V14n merges: the two lists, and nothing else, into ``VocabularyReply``."""
    return {"terms": terms_doc["terms"], "assertions": assertions_doc["assertions"]}


def _error_types(call: Callable[[], object]) -> set[str]:
    with pytest.raises(ValidationError) as excinfo:
        call()
    return {str(error["type"]) for error in excinfo.value.errors()}


def test_the_format_ids_are_pinned_to_the_documents_they_name() -> None:
    assert ONTOLOGY_INPUT_FORMAT == TERMS_INPUT
    assert ONTOLOGY_ASSERTIONS_INPUT_FORMAT == ASSERTIONS_INPUT


def test_the_terms_half_validates_alone() -> None:
    reply = VocabularyTermsReply.model_validate(_terms_document(_term()))
    assert reply.contract_id == "martes.vocabulary_terms/1"
    assert [term.id for term in reply.terms] == ["t1"]


def test_the_assertions_half_validates_alone() -> None:
    # The assertion names ``t1``; the assertions half carries no terms, and must not need them.
    reply = VocabularyAssertionsReply.model_validate(_assertions_document(_assertion()))
    assert reply.contract_id == "martes.vocabulary_assertions/1"
    assert [assertion.term for assertion in reply.assertions] == ["t1"]


def test_the_terms_half_refuses_the_other_halfs_list() -> None:
    document = _terms_document(_term())
    document["assertions"] = [_assertion()]
    assert "extra_forbidden" in _error_types(lambda: VocabularyTermsReply.model_validate(document))


def test_the_assertions_half_refuses_the_other_halfs_list() -> None:
    document = _assertions_document(_assertion())
    document["terms"] = [_term()]
    assert "extra_forbidden" in _error_types(
        lambda: VocabularyAssertionsReply.model_validate(document)
    )


def test_a_code_owned_field_inside_a_term_is_refused() -> None:
    document = _terms_document(_term(term_id="trm_" + "d" * 32))
    assert "extra_forbidden" in _error_types(lambda: VocabularyTermsReply.model_validate(document))


def test_a_code_owned_field_inside_an_assertion_is_refused() -> None:
    document = _assertions_document(_assertion(assertion_id="ast_" + "d" * 32))
    assert "extra_forbidden" in _error_types(
        lambda: VocabularyAssertionsReply.model_validate(document)
    )


def test_a_half_refuses_an_input_id_it_does_not_own() -> None:
    bad = _terms_document(_term())
    bad["input"] = ASSERTIONS_INPUT  # a model answering the assertions document, not the terms one
    assert _error_types(lambda: VocabularyTermsReply.model_validate(bad)) == {"literal_error"}


# Each case is a cross-list-only violation: both halves validate, the merge is where it fails.
CROSS_LIST_CASES: list[tuple[str, list[dict[str, Any]], list[dict[str, Any]]]] = [
    (
        "reply_term_repeated",
        [
            _term(),
            _term(id="t1", canonical_label="Other", canonical_surface_forms=["other"]),
        ],
        [_assertion()],
    ),
    (
        "reply_domain_unknown",
        [
            _term(),
            _term(
                id="t2",
                kind="predicate",
                canonical_label="has capacity",
                canonical_surface_forms=["has capacity"],
                domain_class="t9",
            ),
        ],
        [_assertion()],
    ),
    (
        "reply_object_term",
        [_term()],
        [_assertion(triple="predicate", object={"type": "term", "term": "t9"})],
    ),
    (
        "reply_type_kind",
        [
            _term(),
            _term(
                id="t2",
                kind="predicate",
                canonical_label="has capacity",
                canonical_surface_forms=["has capacity"],
            ),
        ],
        [_assertion(), _assertion(term="t2")],
    ),
    (
        "reply_class_untyped",
        [
            _term(),
            _term(id="t2", canonical_label="Anode", canonical_surface_forms=["anode"]),
        ],
        [_assertion()],
    ),
]


@pytest.mark.parametrize(("code", "terms", "assertions"), CROSS_LIST_CASES)
def test_a_cross_list_validator_fires_only_on_the_merged_document(
    code: str, terms: list[dict[str, Any]], assertions: list[dict[str, Any]]
) -> None:
    terms_doc = _terms_document(*terms)
    assertions_doc = _assertions_document(*assertions)
    # Each half validates alone: the document-spanning property is invisible to it.
    VocabularyTermsReply.model_validate(terms_doc)
    VocabularyAssertionsReply.model_validate(assertions_doc)
    # The merge is where the check fires, exactly once.
    assert _error_types(
        lambda: VocabularyReply.model_validate(_merge(terms_doc, assertions_doc))
    ) == {code}


def test_a_well_formed_merge_validates() -> None:
    terms_doc = _terms_document(_term())
    assertions_doc = _assertions_document(_assertion())
    VocabularyTermsReply.model_validate(terms_doc)
    VocabularyAssertionsReply.model_validate(assertions_doc)
    merged = VocabularyReply.model_validate(_merge(terms_doc, assertions_doc))
    assert merged.contract_id == "martes.vocabulary_reply/1"
