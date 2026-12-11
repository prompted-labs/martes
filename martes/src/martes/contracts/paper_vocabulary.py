"""``martes.paper_vocabulary/1``: one paper's generated ontology, as two immutable documents.

The core spine is unchanged: this record is the **additive** per-paper layer the open-vocabulary
design adds (round 1 §2, round 3 §2). One contract carries two documents:

* ``vocabulary`` — written by the ``ontology`` stage (seq 6). Its terms are the paper's classes,
  predicates, relations, units and conditions; its assertions are the triples that instantiate
  them, each grounded on a cited sentence. Subjects are ``value``/``crop``/``publication`` nodes.
* ``claim_assertions`` — written by the named ``claim_assertions`` sub-step inside ``claimify``
  once the claim set exists. It carries ``base_content_digest`` (the vocabulary document's own
  ``content_digest``) and assertions whose subjects are ``claim`` nodes; the vocabulary document
  is never rewritten.

The split is what lets the assertion plan exist before the claims it references do, without
predicting them. ``base_content_digest`` is ``null`` on the vocabulary document and required on
the claim document; the partition is enforced here, so the two documents cannot be confused.

A term's identity is global and publication-independent (``term_id_for``): the same kind, label
and surface forms in two papers yield one ``term_id``. A ``class`` term with no ``type`` assertion
is refused — a class with no instance cannot exist downstream (round 2 §2).
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Sequence
from typing import Annotated, ClassVar, Final, Literal

from pydantic import Field, StringConstraints, model_validator
from pydantic_core import PydanticCustomError

from ._base import ContractModel
from ._types import (
    Condition,  # re-exported: the single V1 home (contracts/_types.py), never redefined here
    PublicationId,
    ReasonCode,
    RecordId,
    SemVer,
    Sha256Hex,
    SpanId,
    TermId,
    ValueId,
    VersionLabel,
    VocabularyLabel,
    VocabularyText,
    canonical_term_text,
)

__all__ = [
    "AppliesTo",
    "Assertion",
    "AssertionId",
    "AssertionSubject",
    "Condition",
    "DocumentKind",
    "Grounding",
    "PaperVocabulary",
    "SpineAnchor",
    "SubjectKind",
    "TermKind",
    "VocabularyTerm",
    "assertion_id_for",
    "counts_for",
    "coverage_for",
    "term_id_for",
]

CONTRACT_ID: Final = "martes.paper_vocabulary/1"

TermKind = Literal["class", "predicate", "relation", "unit", "condition"]
AppliesTo = Literal["value", "claim", "both"]
DocumentKind = Literal["vocabulary", "claim_assertions"]
AssertionTriple = Literal["type", "predicate", "relation"]
SubjectKind = Literal["value", "crop", "publication", "claim"]

_TERM_KINDS: Final = frozenset({"class", "predicate", "relation", "unit", "condition"})

# The canonical identity of one term (Ruling 5 §1): ``trm_`` + sha256 over kind, label and the
# sorted surface forms, each canonicalised by the shared fold. The definition and the publication
# are deliberately not inputs, so a re-worded definition keeps the id and the same term in two
# papers is one id.


def term_id_for(kind: str, canonical_label: str, canonical_surface_forms: Sequence[str]) -> str:
    """The global term id for one paper term; the one derivation every producer shares."""
    if kind not in _TERM_KINDS:
        raise ValueError("not a term kind")
    label = canonical_term_text(canonical_label)
    if not label:
        raise ValueError("a term needs a canonical label")
    surfaces = "\x00".join(
        sorted(
            form for form in {canonical_term_text(item) for item in canonical_surface_forms} if form
        )
    )
    payload = f"{kind}\x00{label}\x00{surfaces}".encode()
    return "trm_" + hashlib.sha256(payload).hexdigest()[:32]


AssertionId = Annotated[
    str, StringConstraints(pattern=r"^ast_[0-9a-f]{32}$", min_length=36, max_length=36)
]


class Grounding(ContractModel):
    """The cited sentence a term or assertion is grounded on (round 1 §2)."""

    sentence_hash: Sha256Hex
    span_id: SpanId
    page: Annotated[int, Field(ge=1)]
    origin: Literal["text", "table", "figure"]


class SpineAnchor(ContractModel):
    """The core typed condition a generated ``condition`` term names (round 2 §3)."""

    value_id: ValueId
    condition_index: Annotated[int, Field(ge=0)]


class VocabularyTerm(ContractModel):
    """One generated term. ``applies_to`` replaces round 1's per-class ``instance_domain``."""

    term_id: TermId
    kind: TermKind
    applies_to: AppliesTo
    canonical_label: VocabularyLabel
    canonical_surface_forms: Annotated[list[VocabularyLabel], Field(max_length=16)]
    definition: VocabularyText | None = None
    grounding: Grounding
    domain_class_term_id: TermId | None = None
    spine_anchor: SpineAnchor | None = None

    @model_validator(mode="after")
    def _consistent(self) -> VocabularyTerm:
        surfaces = self.canonical_surface_forms
        if len(set(surfaces)) != len(surfaces):
            raise PydanticCustomError("term_surface_repeated", "a surface form appears once")
        if surfaces != sorted(surfaces):
            raise PydanticCustomError("term_surface_order", "surface forms are sorted")
        if self.domain_class_term_id is not None and self.kind not in ("predicate", "relation"):
            raise PydanticCustomError(
                "term_domain_kind", "only a predicate or relation names a domain class"
            )
        if self.spine_anchor is not None and self.kind != "condition":
            raise PydanticCustomError("term_anchor_kind", "only a condition term is anchored")
        return self


class LiteralObject(ContractModel):
    type: Literal["literal"]
    text: VocabularyText
    datatype: RecordId


class TermObject(ContractModel):
    type: Literal["term"]
    term_id: TermId


class SpineObject(ContractModel):
    type: Literal["spine"]
    kind: SubjectKind
    id: RecordId


AssertionObject = Annotated[LiteralObject | TermObject | SpineObject, Field(discriminator="type")]


class AssertionSubject(ContractModel):
    """A core node reference — never an IRI (round 2 §2)."""

    kind: SubjectKind
    id: RecordId


class Assertion(ContractModel):
    """One triple of the assertion plan: ``type`` / ``predicate`` / ``relation``."""

    assertion_id: AssertionId
    triple: AssertionTriple
    subject: AssertionSubject
    term_id: TermId
    object: AssertionObject | None = None
    evidence: Grounding

    @model_validator(mode="after")
    def _consistent(self) -> Assertion:
        if (self.triple == "type") != (self.object is None):
            raise PydanticCustomError(
                "assertion_object_shape", "a type assertion has no object; the others do"
            )
        return self


class PaperVocabularyCounts(ContractModel):
    classes: Annotated[int, Field(ge=0)]
    predicates: Annotated[int, Field(ge=0)]
    relations: Annotated[int, Field(ge=0)]
    units: Annotated[int, Field(ge=0)]
    conditions: Annotated[int, Field(ge=0)]
    refused: Annotated[int, Field(ge=0)]


class VocabularyCoverage(ContractModel):
    """Per-``applies_to`` term counts and the assertion count (round 3 §2, coverage input)."""

    value: Annotated[int, Field(ge=0)]
    claim: Annotated[int, Field(ge=0)]
    both: Annotated[int, Field(ge=0)]
    assertions: Annotated[int, Field(ge=0)]


def assertion_id_for(
    publication_id: str,
    subject: AssertionSubject,
    term_id: str,
    obj: AssertionObject | None,
) -> str:
    """The deterministic ``ast_`` id for one assertion; the one derivation both producers share.

    ``ontology.stage`` builds the ``vocabulary`` document and ``claims.stage`` re-states its
    assertions onto claims; both must derive the same id from the same inputs, so the payload is
    built once here.
    """
    payload = {
        "publication_id": publication_id,
        "subject": {"kind": subject.kind, "id": subject.id},
        "term_id": term_id,
        "object": None if obj is None else obj.model_dump(mode="json"),
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return "ast_" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:32]


def counts_for(terms: Sequence[VocabularyTerm], *, refused: int = 0) -> PaperVocabularyCounts:
    """The per-kind term counts for a term sequence (the one sum both producers share)."""
    return PaperVocabularyCounts(
        classes=sum(1 for term in terms if term.kind == "class"),
        predicates=sum(1 for term in terms if term.kind == "predicate"),
        relations=sum(1 for term in terms if term.kind == "relation"),
        units=sum(1 for term in terms if term.kind == "unit"),
        conditions=sum(1 for term in terms if term.kind == "condition"),
        refused=refused,
    )


def coverage_for(terms: Sequence[VocabularyTerm], assertion_count: int) -> VocabularyCoverage:
    """The per-``applies_to`` term counts and the assertion count (the shared coverage sum)."""
    return VocabularyCoverage(
        value=sum(1 for term in terms if term.applies_to == "value"),
        claim=sum(1 for term in terms if term.applies_to == "claim"),
        both=sum(1 for term in terms if term.applies_to == "both"),
        assertions=assertion_count,
    )


class VocabularyProvenance(ContractModel):
    prompt_id: RecordId
    prompt_version: SemVer
    prompt_sha256: Sha256Hex
    model_tag: RecordId
    model_digest: RecordId


RefusedByReason = Annotated[
    dict[ReasonCode, Annotated[int, Field(ge=0)]],
    Field(max_length=64),
]


class PaperVocabulary(ContractModel):
    """One ``martes.paper_vocabulary/1`` document per publication and document kind."""

    contract_id: ClassVar[str] = CONTRACT_ID

    document_kind: DocumentKind
    publication_id: PublicationId
    # Starts "1": the vocabulary surface is versioned independently of the contract id.
    vocabulary_version: VersionLabel
    # Null on the vocabulary document; the vocabulary document's ``content_digest`` on the claim
    # document. The partition is enforced below.
    base_content_digest: Sha256Hex | None = None
    terms: Annotated[list[VocabularyTerm], Field(min_length=1, max_length=512)]
    assertions: Annotated[list[Assertion], Field(max_length=4000)]
    counts: PaperVocabularyCounts
    coverage: VocabularyCoverage
    refused_by_reason: RefusedByReason
    provenance: VocabularyProvenance
    content_digest: Sha256Hex

    @model_validator(mode="after")
    def _consistent(self) -> PaperVocabulary:
        if not self.vocabulary_version.startswith("1"):
            raise PydanticCustomError("vocabulary_version", "the vocabulary version starts 1")

        term_ids = [term.term_id for term in self.terms]
        if len(set(term_ids)) != len(term_ids):
            raise PydanticCustomError("vocabulary_term_repeated", "a term id appears once")
        known = set(term_ids)
        kinds = {term.term_id: term.kind for term in self.terms}

        for term in self.terms:
            if term.domain_class_term_id is not None:
                if term.domain_class_term_id not in known:
                    raise PydanticCustomError(
                        "vocabulary_domain_unknown", "a domain class is a term in this document"
                    )
                if kinds.get(term.domain_class_term_id) != "class":
                    raise PydanticCustomError(
                        "vocabulary_domain_class", "a domain class is a class term"
                    )

        assertion_ids = [assertion.assertion_id for assertion in self.assertions]
        if len(set(assertion_ids)) != len(assertion_ids):
            raise PydanticCustomError(
                "vocabulary_assertion_repeated", "an assertion id appears once"
            )
        for assertion in self.assertions:
            if assertion.term_id not in known:
                raise PydanticCustomError(
                    "vocabulary_assertion_term", "an assertion names a term in this document"
                )
            if isinstance(assertion.object, TermObject) and assertion.object.term_id not in known:
                raise PydanticCustomError(
                    "vocabulary_object_term", "an assertion object is a term in this document"
                )
            if assertion.triple == "type" and kinds[assertion.term_id] != "class":
                raise PydanticCustomError(
                    "vocabulary_type_kind", "a type assertion names a class term"
                )

        # The two documents partition by subject kind and by base digest.
        if self.document_kind == "vocabulary":
            if self.base_content_digest is not None:
                raise PydanticCustomError(
                    "vocabulary_base_digest", "the vocabulary document has no base digest"
                )
            if any(assertion.subject.kind == "claim" for assertion in self.assertions):
                raise PydanticCustomError(
                    "vocabulary_claim_subject", "a claim assertion belongs to the claim document"
                )
            # A class term with no type assertion cannot exist (round 2 §2).
            typed = {
                assertion.term_id for assertion in self.assertions if assertion.triple == "type"
            }
            missing = sorted(
                term_id for term_id in known if kinds[term_id] == "class" and term_id not in typed
            )
            if missing:
                raise PydanticCustomError(
                    "vocabulary_class_untyped", "a class term carries at least one type assertion"
                )
        else:
            if self.base_content_digest is None:
                raise PydanticCustomError(
                    "vocabulary_base_required", "the claim document names its base document"
                )
            if any(assertion.subject.kind != "claim" for assertion in self.assertions):
                raise PydanticCustomError(
                    "vocabulary_claim_only", "the claim document asserts claim subjects only"
                )

        by_kind = {
            kind: sum(1 for value in kinds.values() if value == kind) for kind in _TERM_KINDS
        }
        if (
            self.counts.classes != by_kind["class"]
            or self.counts.predicates != by_kind["predicate"]
            or self.counts.relations != by_kind["relation"]
            or self.counts.units != by_kind["unit"]
            or self.counts.conditions != by_kind["condition"]
        ):
            raise PydanticCustomError("vocabulary_counts", "each kind count is its term count")
        if self.counts.refused != sum(self.refused_by_reason.values()):
            raise PydanticCustomError(
                "vocabulary_refused_count", "the refused count is the reason counts' sum"
            )

        by_applies = {
            applies: sum(1 for term in self.terms if term.applies_to == applies)
            for applies in ("value", "claim", "both")
        }
        if (
            self.coverage.value != by_applies["value"]
            or self.coverage.claim != by_applies["claim"]
            or self.coverage.both != by_applies["both"]
        ):
            raise PydanticCustomError("vocabulary_coverage", "coverage counts each applies_to term")
        if self.coverage.assertions != len(self.assertions):
            raise PydanticCustomError(
                "vocabulary_coverage_assertions", "coverage states the assertion count"
            )
        return self
