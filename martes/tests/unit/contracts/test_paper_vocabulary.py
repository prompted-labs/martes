"""The open-vocabulary contract surface (plan V5; round 3 §2, §9; design §6.1).

One contract, two immutable documents: a ``vocabulary`` document written by ``ontology`` and a
``claim_assertions`` document appended once inside ``claimify``. This pins the partition (base
digest and subject kinds), the coverage/count arithmetic, the class-with-no-instance refusal, the
control-character rule (T34), and the ``term_id`` identity rule. The generation reply is the
model-facing seam: it names terms by stage-local short ids and code computes the real ``term_id``.
"""

from __future__ import annotations

from typing import Any

import pytest
from pydantic import ValidationError

from martes.contracts import ContractInvalid, PaperVocabulary, VocabularyReply
from martes.contracts._types import Condition as BaseCondition
from martes.contracts.paper_vocabulary import (
    Condition,
    LiteralObject,
    VocabularyTerm,
    term_id_for,
)
from martes.evidence import CAS_KINDS

SHA = "a" * 64
PUB = "pub_" + "a" * 32
SPAN = "spn_" + "b" * 32
VALUE = "val_" + "c" * 32
CLAIM = "clm_" + "d" * 32
TERM_CLASS = "trm_" + "1" * 32
TERM_PRED = "trm_" + "2" * 32
PROVENANCE = {
    "prompt_id": "martes.prompt.ontology",
    "prompt_version": "0.1.0",
    "prompt_sha256": SHA,
    "model_tag": "glm-5.3-flash:cloud",
    "model_digest": "model-1",
}


def grounding(**over: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "sentence_hash": SHA,
        "span_id": SPAN,
        "page": 1,
        "origin": "text",
    }
    base.update(over)
    return base


def term(**over: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "term_id": TERM_CLASS,
        "kind": "class",
        "applies_to": "value",
        "canonical_label": "Cathode Material",
        "canonical_surface_forms": ["cathode material"],
        "definition": None,
        "grounding": grounding(),
        "domain_class_term_id": None,
        "spine_anchor": None,
    }
    base.update(over)
    return base


def assertion(**over: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "assertion_id": "ast_" + "3" * 32,
        "triple": "type",
        "subject": {"kind": "value", "id": VALUE},
        "term_id": TERM_CLASS,
        "object": None,
        "evidence": grounding(),
    }
    base.update(over)
    return base


def vocabulary(**over: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "document_kind": "vocabulary",
        "publication_id": PUB,
        "vocabulary_version": "1.0.0",
        "base_content_digest": None,
        "terms": [term()],
        "assertions": [assertion()],
        "counts": {
            "classes": 1,
            "predicates": 0,
            "relations": 0,
            "units": 0,
            "conditions": 0,
            "refused": 0,
        },
        "coverage": {"value": 1, "claim": 0, "both": 0, "assertions": 1},
        "refused_by_reason": {},
        "provenance": PROVENANCE,
        "content_digest": SHA,
    }
    base.update(over)
    return base


def claim_document(**over: Any) -> dict[str, Any]:
    base = vocabulary(
        document_kind="claim_assertions",
        base_content_digest=SHA,
        assertions=[
            assertion(subject={"kind": "claim", "id": CLAIM}),
        ],
    )
    base.update(over)
    return base


# ---- one contract, two documents ------------------------------------------------------------


def test_a_vocabulary_document_validates_and_round_trips() -> None:
    parsed = PaperVocabulary.model_validate(vocabulary())
    assert parsed.contract_id == "martes.paper_vocabulary/1"
    assert PaperVocabulary.model_validate_json(parsed.model_dump_json()) == parsed


def test_one_contract_carries_two_immutable_documents() -> None:
    vocabulary_doc = PaperVocabulary.model_validate(vocabulary())
    claim_doc = PaperVocabulary.model_validate(claim_document())
    assert vocabulary_doc.document_kind == "vocabulary"
    assert claim_doc.document_kind == "claim_assertions"
    assert vocabulary_doc.contract_id == claim_doc.contract_id


def test_the_base_digest_is_null_on_vocabulary_and_required_on_claims() -> None:
    with pytest.raises(ValidationError):  # the vocabulary document has no base
        PaperVocabulary.model_validate(vocabulary(base_content_digest=SHA))
    with pytest.raises(ValidationError):  # the claim document names its base
        PaperVocabulary.model_validate(claim_document(base_content_digest=None))


def test_subject_kinds_partition_by_document() -> None:
    with pytest.raises(ValidationError):  # a claim assertion is not the vocabulary document's
        PaperVocabulary.model_validate(
            vocabulary(assertions=[assertion(subject={"kind": "claim", "id": CLAIM})])
        )
    with pytest.raises(ValidationError):  # the claim document asserts claim subjects only
        PaperVocabulary.model_validate(
            claim_document(assertions=[assertion(subject={"kind": "value", "id": VALUE})])
        )


# ---- coverage and counts --------------------------------------------------------------------


def test_a_class_term_needs_a_type_assertion() -> None:
    with pytest.raises(ValidationError):
        PaperVocabulary.model_validate(
            vocabulary(
                assertions=[],
                coverage={"value": 1, "claim": 0, "both": 0, "assertions": 0},
            )
        )


def test_counts_and_coverage_must_match_the_terms() -> None:
    with pytest.raises(ValidationError):  # a count that is not the term count
        PaperVocabulary.model_validate(vocabulary(counts={**vocabulary()["counts"], "classes": 2}))
    with pytest.raises(ValidationError):  # a coverage that is not the applies_to count
        PaperVocabulary.model_validate(
            vocabulary(coverage={"value": 0, "claim": 1, "both": 0, "assertions": 1})
        )
    with pytest.raises(ValidationError):  # refused is the reason counts' sum
        PaperVocabulary.model_validate(vocabulary(counts={**vocabulary()["counts"], "refused": 1}))


def test_the_domain_class_must_resolve_to_a_class_term() -> None:
    predicate = term(
        term_id=TERM_PRED,
        kind="predicate",
        canonical_label="Thickness",
        canonical_surface_forms=["thickness"],
        domain_class_term_id=TERM_PRED,
    )
    with pytest.raises(ValidationError):
        PaperVocabulary.model_validate(
            vocabulary(
                terms=[term(), predicate],
                assertions=[
                    assertion(),
                    assertion(
                        assertion_id="ast_" + "4" * 32,
                        triple="predicate",
                        term_id=TERM_PRED,
                        object={"type": "literal", "text": "12 nm", "datatype": "xsd:string"},
                    ),
                ],
                counts={
                    "classes": 1,
                    "predicates": 1,
                    "relations": 0,
                    "units": 0,
                    "conditions": 0,
                    "refused": 0,
                },
                coverage={"value": 2, "claim": 0, "both": 0, "assertions": 2},
            )
        )


def test_the_spine_anchor_belongs_to_a_condition_term() -> None:
    with pytest.raises(ValidationError):
        VocabularyTerm.model_validate(term(spine_anchor={"value_id": VALUE, "condition_index": 0}))


# ---- T34: control characters refused, Unicode kept ------------------------------------------


@pytest.mark.parametrize("bad", ["‮", "\u0007", " ", " "])
def test_bounded_text_refuses_control_format_and_separator_characters(bad: str) -> None:
    with pytest.raises(ValidationError):
        VocabularyTerm.model_validate(term(canonical_label="cathode" + bad))
    with pytest.raises(ValidationError):
        VocabularyTerm.model_validate(term(canonical_surface_forms=["cathode" + bad]))
    with pytest.raises(ValidationError):
        VocabularyTerm.model_validate(term(definition="a cathode" + bad))


def test_bounded_text_keeps_the_papers_own_unicode() -> None:
    parsed = VocabularyTerm.model_validate(
        term(
            canonical_label="Ω °C µ",
            canonical_surface_forms=["°C", "µ", "Ω"],
        )
    )
    assert parsed.canonical_label == "Ω °C µ"


@pytest.mark.parametrize("bad", ["​", ""])
def test_bounded_text_refuses_zero_width_and_private_use(bad: str) -> None:
    with pytest.raises(ValidationError):
        VocabularyTerm.model_validate(term(canonical_label="cathode" + bad))


@pytest.mark.parametrize(
    "bad",
    [
        "\u0007",  # Cc: BEL
        "‮",  # Cf: right-to-left override
        "\ud800",  # Cs: a lone surrogate
        " ",  # Zl: line separator
        " ",  # Zp: paragraph separator
        "",  # Co: private use
    ],
)
def test_a_literal_object_refuses_all_six_control_categories(bad: str) -> None:
    """F3 red-on-remove: a literal object carries the bounded control-char-refusing text type.

    ``LiteralObject.text`` was ``Sentence`` (a length bound only), so a BEL-carrying literal
    validated and was written verbatim. Revert the field type and this raises nothing.
    """
    with pytest.raises(ValidationError):
        LiteralObject.model_validate(
            {"type": "literal", "text": "12 nm" + bad, "datatype": "xsd:string"}
        )


def test_a_literal_object_keeps_the_papers_own_unicode() -> None:
    parsed = LiteralObject.model_validate(
        {"type": "literal", "text": "Ω °C µ", "datatype": "xsd:string"}
    )
    assert parsed.text == "Ω °C µ"


def test_bounded_text_is_length_capped() -> None:
    with pytest.raises(ValidationError):  # 121 characters
        VocabularyTerm.model_validate(term(canonical_label="x" * 121))
    with pytest.raises(ValidationError):  # a 17th surface form
        VocabularyTerm.model_validate(term(canonical_surface_forms=[f"s{i}" for i in range(17)]))


# ---- term identity --------------------------------------------------------------------------


def test_term_id_is_linguistic_and_global() -> None:
    identity = term_id_for("class", "Cathode Material", ["cathode material", "Cathode"])
    assert identity == term_id_for(
        "class", "  Cathode   Material ", ["Cathode", "cathode material"]
    )
    assert identity.startswith("trm_") and len(identity) == 36
    assert identity != term_id_for("predicate", "Cathode Material", ["cathode material"])


def test_the_condition_anchor_is_the_single_v1_definition_re_exported() -> None:
    import martes.contracts.paper_vocabulary as paper_vocabulary

    assert Condition is BaseCondition
    assert "Condition" in paper_vocabulary.__all__


# ---- CAS kinds ------------------------------------------------------------------------------


def test_cas_gains_only_paper_vocabulary() -> None:
    assert "paper_vocabulary" in CAS_KINDS
    assert "term_mapping" not in CAS_KINDS


# ---- the generation reply -------------------------------------------------------------------


def reply_term(**over: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "id": "t1",
        "kind": "class",
        "applies_to": "value",
        "canonical_label": "Cathode Material",
        "canonical_surface_forms": ["cathode material"],
        "definition": None,
        "grounding": grounding(),
        "domain_class": None,
        "spine_anchor": None,
    }
    base.update(over)
    return base


def reply_assertion(**over: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "triple": "type",
        "subject": {"kind": "value", "id": VALUE},
        "term": "t1",
        "object": None,
        "evidence": grounding(),
    }
    base.update(over)
    return base


def reply(**over: Any) -> dict[str, Any]:
    base: dict[str, Any] = {"terms": [reply_term()], "assertions": [reply_assertion()]}
    base.update(over)
    return base


def test_a_generation_reply_validates_and_resolves_short_refs() -> None:
    parsed = VocabularyReply.model_validate(
        reply(
            terms=[
                reply_term(),
                reply_term(
                    id="t2",
                    kind="predicate",
                    canonical_label="Thickness",
                    canonical_surface_forms=["thickness"],
                    domain_class="t1",
                ),
            ],
            assertions=[
                reply_assertion(),
                reply_assertion(
                    triple="predicate",
                    term="t2",
                    object={"type": "literal", "text": "12 nm", "datatype": "xsd:string"},
                ),
            ],
        )
    )
    assert parsed.contract_id == "martes.vocabulary_reply/1"


def test_a_generation_reply_refuses_an_unknown_term_reference() -> None:
    with pytest.raises(ValidationError):
        VocabularyReply.model_validate(reply(assertions=[reply_assertion(term="t9")]))


def test_a_generation_reply_type_assertion_names_a_class_term() -> None:
    with pytest.raises(ValidationError):
        VocabularyReply.model_validate(
            reply(
                terms=[
                    reply_term(),
                    reply_term(id="t2", kind="predicate"),
                ],
                assertions=[reply_assertion(), reply_assertion(term="t2")],
            )
        )


def test_a_generation_reply_class_term_needs_a_type_assertion() -> None:
    with pytest.raises(ValidationError):
        VocabularyReply.model_validate(reply(assertions=[]))


def test_a_generation_reply_refuses_an_opaque_term_id_on_the_wire() -> None:
    with pytest.raises(ValidationError):
        VocabularyReply.model_validate(reply(terms=[reply_term(id=TERM_CLASS)]))


def test_the_term_id_field_refuses_an_iri() -> None:
    # A record stores the global id, never an IRI; the graph builds the IRI (finding 3).
    with pytest.raises(ValidationError):
        VocabularyTerm.model_validate(
            term(term_id="https://martes.invalid/publication/x/term/" + TERM_CLASS)
        )


def test_a_bad_reply_fails_closed_through_from_untrusted() -> None:
    for bad in (
        reply(terms=[reply_term(), reply_term()]),  # duplicate term id
        reply(terms=[reply_term(kind="other")]),  # unknown kind
        reply(terms=[reply_term(id="A cathode is a material")]),  # a sentence where an id belongs
        reply(terms=[reply_term(extra="x")]),  # an extra key
        reply(terms=[reply_term(definition="x" * 1001)]),  # an over-long definition
    ):
        with pytest.raises(ContractInvalid) as caught:
            VocabularyReply.from_untrusted(bad)
        assert str(caught.value).startswith("martes.vocabulary_reply/1:")


def test_the_term_label_fold_has_one_home() -> None:
    """P1: the three call sites share one ``canonical_term_text`` (equality + import identity)."""
    from martes.contracts import paper_vocabulary
    from martes.contracts._types import canonical_term_text
    from martes.mapping.core import canonical_label
    from martes.ontology import stage as ontology_stage

    sample = "  Mixed   CASE  Å "
    assert paper_vocabulary.canonical_term_text is canonical_term_text
    assert ontology_stage.canonical_term_text is canonical_term_text
    assert canonical_label(sample) == canonical_term_text(sample)
