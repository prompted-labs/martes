"""``martes.vocabulary_reply/1``: the ontology stage's typed generation reply (plan V6).

The paper is untrusted input to the generation call; this closed typed reply is the boundary
(round 1 §2, §11.2). The model names the paper's terms — classes, predicates, relations, units
and conditions — and the assertion triples that instantiate them, each grounded on a cited
sentence. It never names a ``term_id``: code computes the global id from the kind, canonical
label and surface forms, so a term is referenced inside the reply by a stage-local short id
(``t1..tN``), mapped to the computed id as the vocabulary document is built. That mirrors the
``martes.claim_selection/2`` seam, where opaque hashes on the wire were fabricated.

An unknown kind, an unresolvable reference, a ``type`` assertion on a non-class term, or a class
term with no ``type`` assertion fails closed. Semantic quality of a grounded term is not
verifiable and is not claimed to be; the reply is verified to be grounded, typed and confined.
"""

from __future__ import annotations

from typing import Annotated, ClassVar, Final, Literal

from pydantic import Field, StringConstraints, model_validator
from pydantic_core import PydanticCustomError

from ._base import ContractModel
from ._types import VocabularyLabel, VocabularyText
from .paper_vocabulary import (
    AppliesTo,
    AssertionSubject,
    AssertionTriple,
    Grounding,
    LiteralObject,
    SpineAnchor,
    SpineObject,
    TermKind,
)

__all__ = ["VocabularyReply"]

CONTRACT_ID: Final = "martes.vocabulary_reply/1"

# A stage-local term reference: ``t`` plus a positive integer. Narrow on purpose, so a 36-character
# ``trm_`` id cannot be echoed into the reply.
ShortTermRef = Annotated[
    str, StringConstraints(pattern=r"^t[1-9][0-9]{0,3}$", min_length=2, max_length=5)
]


class ReplyTerm(ContractModel):
    """One term as the model proposes it, referenced by a short id."""

    id: ShortTermRef
    kind: TermKind
    applies_to: AppliesTo
    canonical_label: VocabularyLabel
    canonical_surface_forms: Annotated[list[VocabularyLabel], Field(max_length=16)]
    definition: VocabularyText | None = None
    grounding: Grounding
    domain_class: ShortTermRef | None = None
    spine_anchor: SpineAnchor | None = None

    @model_validator(mode="after")
    def _consistent(self) -> ReplyTerm:
        surfaces = self.canonical_surface_forms
        if len(set(surfaces)) != len(surfaces):
            raise PydanticCustomError("reply_surface_repeated", "a surface form appears once")
        if self.domain_class is not None and self.kind not in ("predicate", "relation"):
            raise PydanticCustomError(
                "reply_domain_kind", "only a predicate or relation names a domain class"
            )
        if self.spine_anchor is not None and self.kind != "condition":
            raise PydanticCustomError("reply_anchor_kind", "only a condition term is anchored")
        return self


class ReplyTermObject(ContractModel):
    type: Literal["term"]
    term: ShortTermRef


ReplyObject = Annotated[LiteralObject | ReplyTermObject | SpineObject, Field(discriminator="type")]


class ReplyAssertion(ContractModel):
    """One assertion the model proposes, referencing its term by short id."""

    triple: AssertionTriple
    subject: AssertionSubject
    term: ShortTermRef
    object: ReplyObject | None = None
    evidence: Grounding

    @model_validator(mode="after")
    def _consistent(self) -> ReplyAssertion:
        if (self.triple == "type") != (self.object is None):
            raise PydanticCustomError(
                "reply_object_shape", "a type assertion has no object; the others do"
            )
        return self


class VocabularyReply(ContractModel):
    """The ``martes.vocabulary_reply/1`` document: one paper's generated terms and their triples."""

    contract_id: ClassVar[str] = CONTRACT_ID

    terms: Annotated[list[ReplyTerm], Field(min_length=1, max_length=512)]
    assertions: Annotated[list[ReplyAssertion], Field(max_length=4000)]

    @model_validator(mode="after")
    def _consistent(self) -> VocabularyReply:
        ids = [term.id for term in self.terms]
        if len(set(ids)) != len(ids):
            raise PydanticCustomError("reply_term_repeated", "a term id appears once")
        known = set(ids)
        kinds = {term.id: term.kind for term in self.terms}

        for term in self.terms:
            if term.domain_class is not None:
                if term.domain_class not in known:
                    raise PydanticCustomError(
                        "reply_domain_unknown", "a domain class is a term in this reply"
                    )
                if kinds.get(term.domain_class) != "class":
                    raise PydanticCustomError(
                        "reply_domain_class", "a domain class is a class term"
                    )

        typed: set[str] = set()
        for assertion in self.assertions:
            if assertion.term not in known:
                raise PydanticCustomError(
                    "reply_assertion_term", "an assertion names a term in this reply"
                )
            if isinstance(assertion.object, ReplyTermObject) and assertion.object.term not in known:
                raise PydanticCustomError(
                    "reply_object_term", "an assertion object is a term in this reply"
                )
            if assertion.triple == "type":
                if kinds[assertion.term] != "class":
                    raise PydanticCustomError(
                        "reply_type_kind", "a type assertion names a class term"
                    )
                typed.add(assertion.term)

        missing = sorted(
            term_id for term_id in known if kinds[term_id] == "class" and term_id not in typed
        )
        if missing:
            raise PydanticCustomError(
                "reply_class_untyped", "a class term carries at least one type assertion"
            )
        return self
