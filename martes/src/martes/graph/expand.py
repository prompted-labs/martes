"""The graph expansion: typed records to one inline-context JSON-LD document to quads (D5).

The blessed write path is one expansion per stage (round 2 §B.6.1): the same document is hashed
into the ``jsonld`` CAS object and expanded into quads, so the record and the graph cannot
diverge. The expander decides what is an **asserted fact**, which is why it lives here and not
in the stage adapter:

* a value is published iff its ``disposition`` is ``asserted`` — ``disputed`` (D5: absent as an
  asserted fact) and ``duplicate`` (plan D-P1: a duplicate asserts nothing a node does not
  already assert) add no node;
* a claim is published iff it is ``verified`` **and** carries no ``withheld_reason`` — the same
  conjunction ``martes.claim_set/1`` enforces when a store id is present, re-checked here so a
  caller cannot pass a withheld claim past the contract by leaving its store ids null;
* a material node is emitted for every entity an asserted value names, and ``materialFormula``
  carries a confirmed deterministic key when one exists, else the lexicographically smallest
  material mention of that entity's asserted values (a deterministic tie-break, so a re-run on
  the same records yields the same graph).

Every node is beneath the publication's named graph (``iri.py``), and every term comes from the
versioned ontology (``ontology.py``); a node's properties are the contracts' provenance fields.

**The publication node carries its origin.** Every publication node emits ``publicationOrigin``
(``"doi"`` or ``"document"``) and exactly one identifier set beside it: a DOI publication keeps
``publicationDoi``; a document-origin publication carries ``documentId`` and ``documentStatement``
and **no** DOI. A node with neither origin or both is refused at this boundary with the stage's
named ``graph_expansion_refused`` — the fail-closed property SHACL loses (round 2 §4.5, SEC-O3).

**The generated layer is additive (V8).** When the paper's ``paper_vocabulary`` documents are
passed, the same expansion also carries one typed term node per generated term and the document's
assertion triples: a ``type`` assertion emits ``?s a <term-IRI>``, a ``predicate``/``relation``
assertion emits ``?s <term-IRI> <object>``. ``graph`` expands the vocabulary document's non-claim
assertions; ``graph_claims`` expands the claim document's claim-subject assertions. Every
generated IRI is built under this publication's graph, so no generated term can name outside it,
and the only core-namespace triples on a term node are the two anchor class types.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Final

from pyoxigraph import Quad

from martes.contracts.claim_set import Claim
from martes.contracts.crop import Crop
from martes.contracts.entity_identity import EntityIdentity
from martes.contracts.extraction import ExtractedValue
from martes.contracts.paper_vocabulary import (
    AssertionSubject,
    LiteralObject,
    PaperVocabulary,
    SpineObject,
    TermObject,
)
from martes.contracts.publish import Publication
from martes.graph.errors import GraphStageRefused
from martes.graph.iri import (
    claim_iri,
    crop_iri,
    material_iri,
    property_iri,
    publication_graph_iri,
    sentence_iri,
    term_iri,
    unit_iri,
    value_iri,
)
from martes.graph.jsonld import expand, jsonld_document

__all__ = ["Expansion", "claims_document", "expand_claims", "expand_graph", "graph_document"]

_MARTES: Final = "martes:"

# One node object of the document: ``@id``, ``@type`` and property values.
Node = dict[str, object]


@dataclass(frozen=True)
class Expansion:
    """One stage's expansion: the JSON-LD document, its digest, and the quads it expands to."""

    document: Mapping[str, object]
    quads: tuple[Quad, ...]

    @property
    def document_bytes(self) -> bytes:
        """The canonical bytes of the document — exactly what the ``jsonld`` CAS object holds.

        The digest is taken over these bytes, so the object the store keeps and the name it is
        kept under cannot disagree: one expansion, one record, one name.
        """
        return json.dumps(
            self.document, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")

    @property
    def document_sha256(self) -> str:
        """The deterministic digest of the document — the ``jsonld`` CAS object's name."""
        return hashlib.sha256(self.document_bytes).hexdigest()


def _ref(iri: str) -> dict[str, str]:
    return {"@id": iri}


def _publication_node(publication: Publication, markdown_sha256: str, version: str) -> Node:
    """The publication node, carrying its origin discriminator and the one identifier it owns.

    The ``martes.publish/1`` contract already refuses a row with neither or both origins, so a
    validated row always passes. This is the **expansion boundary's** own check (SEC-O3): the
    graph is written under the expansion, so a node carrying no origin, or an identifier set
    that is not exactly one, must not reach the store even if a caller bypassed contract
    validation — the fail-closed property a node-level ``sh:or`` cannot express in the closed
    ``martes.shacl_report/1`` record. A refusal is the stage's named ``graph_expansion_refused``.
    """
    doi = publication.doi
    document = publication.document_origin
    if (doi is None) == (document is None):
        raise GraphStageRefused("graph_expansion_refused")
    node: dict[str, object] = {
        "@id": publication_graph_iri(publication.publication_id),
        "@type": _MARTES + "Publication",
        _MARTES + "publicationOrigin": "doi" if doi is not None else "document",
        _MARTES + "markdownSha256": markdown_sha256,
        _MARTES + "ontologyVersion": version,
    }
    if doi is not None:
        node[_MARTES + "publicationDoi"] = doi
    elif document is not None:
        node[_MARTES + "documentId"] = document.document_id
        node[_MARTES + "documentStatement"] = document.statement
    return node


def _graph_iri(publication: Publication) -> str:
    graph = publication_graph_iri(publication.publication_id)
    if publication.graph_iri is not None and publication.graph_iri != graph:
        raise ValueError("the publication row names a graph this publication id does not build")
    return graph


def _sentence(hash_value: str, graph: str) -> Node:
    node: dict[str, object] = {
        "@id": sentence_iri(graph, hash_value),
        "@type": _MARTES + "Sentence",
        _MARTES + "sentenceHash": hash_value,
        _MARTES + "publication": _ref(graph),
    }
    return node


def _value_node(graph: str, value: ExtractedValue) -> Node:
    node: dict[str, object] = {
        "@id": value_iri(graph, value.value_id),
        "@type": _MARTES + "ExtractionValue",
        _MARTES + "valueId": value.value_id,
        _MARTES + "publication": _ref(graph),
        _MARTES + "property": _ref(property_iri(graph, value.property_id)),
        _MARTES + "unit": _ref(unit_iri(graph, value.unit)),
        _MARTES + "confidence": value.confidence,
        _MARTES + "sourceSentence": _ref(sentence_iri(graph, value.source.sentence_hash)),
        _MARTES + "sentenceHash": value.source.sentence_hash,
        _MARTES + "spanId": value.source.span_id,
        _MARTES + "page": value.source.page,
        _MARTES + "origin": value.source.origin,
    }
    if value.value is not None:
        node[_MARTES + "value"] = value.value
    if value.source.section is not None:
        node[_MARTES + "section"] = value.source.section
    if value.material_entity_id is not None:
        node[_MARTES + "material"] = _ref(material_iri(graph, value.material_entity_id))
    return node


def _claim_node(graph: str, claim: Claim) -> Node:
    expected = claim_iri(graph, claim.claim_id)
    if claim.graph_node_id is not None and claim.graph_node_id != expected:
        raise ValueError("a claim names a graph node this publication graph does not build")
    node: dict[str, object] = {
        "@id": expected,
        "@type": _MARTES + "Claim",
        _MARTES + "claimId": claim.claim_id,
        _MARTES + "claimText": claim.statement,
        _MARTES + "publication": _ref(graph),
        _MARTES + "property": _ref(property_iri(graph, claim.property_id)),
        _MARTES + "sourceSentence": _ref(sentence_iri(graph, claim.source.sentence_hash)),
        _MARTES + "sentenceHash": claim.source.sentence_hash,
        _MARTES + "spanId": claim.source.span_id,
        _MARTES + "page": claim.source.page,
        _MARTES + "origin": claim.source.origin,
        _MARTES + "verificationOutcome": claim.verification,
    }
    if claim.value is not None:
        node[_MARTES + "value"] = claim.value
    if claim.unit is not None:
        node[_MARTES + "unit"] = _ref(unit_iri(graph, claim.unit))
    if claim.material_entity_id is not None:
        node[_MARTES + "material"] = _ref(material_iri(graph, claim.material_entity_id))
    if claim.source.section is not None:
        node[_MARTES + "section"] = claim.source.section
    return node


def _crop_node(graph: str, crop: Crop) -> Node:
    node_id = crop_iri(graph, crop.crop_id)
    if crop.graph_node_id != node_id:
        raise ValueError("a crop names a graph node this publication graph does not build")
    node: dict[str, object] = {
        "@id": node_id,
        "@type": _MARTES + "Crop",
        _MARTES + "publication": _ref(graph),
        _MARTES + "cropKind": crop.kind,
        _MARTES + "cropImageSha256": crop.image_sha256,
        _MARTES + "captionSha256": crop.caption_sha256,
        _MARTES + "page": crop.page,
    }
    if crop.parent_crop_id is not None:
        node[_MARTES + "parentCrop"] = _ref(crop_iri(graph, crop.parent_crop_id))
    return node


def _material_node(graph: str, entity_id: str, key: str | None, mentions: Sequence[str]) -> Node:
    node: dict[str, object] = {
        "@id": material_iri(graph, entity_id),
        "@type": _MARTES + "Material",
    }
    formula = key if key is not None else (min(mentions) if mentions else None)
    if formula is not None:
        node[_MARTES + "materialFormula"] = formula
    return node


def _property_node(graph: str, property_id: str) -> Node:
    node: dict[str, object] = {
        "@id": property_iri(graph, property_id),
        "@type": _MARTES + "Property",
    }
    return node


def _unit_node(graph: str, unit: str) -> Node:
    node: dict[str, object] = {
        "@id": unit_iri(graph, unit),
        "@type": _MARTES + "Unit",
        _MARTES + "unitText": unit,
    }
    return node


def _subject_iri(graph: str, subject: AssertionSubject) -> str:
    """The core node one assertion subject names, built — never accepted — from its id.

    A generated assertion never names an IRI: the record carries a ``kind`` and a core id, and
    this boundary builds the node exactly as the spine does. ``publication`` is the graph IRI
    itself; ``claim`` is the claim node the claims document publishes.
    """
    if subject.kind == "value":
        return value_iri(graph, subject.id)
    if subject.kind == "crop":
        return crop_iri(graph, subject.id)
    if subject.kind == "publication":
        if subject.id != graph.rsplit("/", 1)[-1]:
            raise ValueError("a publication subject does not name this publication")
        return graph
    if subject.kind == "claim":
        return claim_iri(graph, subject.id)
    raise ValueError("a generated subject names no core node kind")


def _object_value(graph: str, obj: object) -> object:
    """The JSON-LD value of an assertion object: a literal, a term node or a core node."""
    if isinstance(obj, LiteralObject):
        # The record's ``datatype`` is informational (the prompt fixes ``xsd:string``); the
        # expander's literal space is xsd:string, which is what a plain string becomes.
        return obj.text
    if isinstance(obj, TermObject):
        return _ref(term_iri(graph, obj.term_id))
    if isinstance(obj, SpineObject):
        return _ref(_subject_iri(graph, AssertionSubject(kind=obj.kind, id=obj.id)))
    raise ValueError("a generated assertion object is not a literal, term or spine node")


def _term_nodes(graph: str, vocabulary: PaperVocabulary) -> list[Node]:
    """One node per generated term, typed only with the two core anchors (round 1 T18).

    A term's meaning lives in the record, not in new core predicates, so the node carries the
    anchor class and — for a condition term — the second anchor. Every term gets a node, so a
    predicate/relation term used as an IRI in an assertion is also a typed term node.
    """
    nodes: list[Node] = []
    for vocabulary_term in vocabulary.terms:
        types = [_MARTES + "VocabularyTerm"]
        if vocabulary_term.kind == "condition":
            types.append(_MARTES + "Condition")
        nodes.append({"@id": term_iri(graph, vocabulary_term.term_id), "@type": types})
    return nodes


def _assertion_nodes(graph: str, vocabulary: PaperVocabulary) -> list[Node]:
    """One node per assertion: ``?s a <term-IRI>`` for a type, else ``?s <term-IRI> <object>``.

    Assertions are sorted by id so the merged node properties keep one deterministic order
    regardless of the record's list order. A generated predicate/relation IRI is absolute and
    under this publication's graph, never the core ``/ontology/1#`` namespace (round 1 T18).
    """
    nodes: list[Node] = []
    for assertion in sorted(vocabulary.assertions, key=lambda item: item.assertion_id):
        node: Node = {"@id": _subject_iri(graph, assertion.subject)}
        if assertion.triple == "type":
            node["@type"] = [term_iri(graph, assertion.term_id)]
        else:
            node[term_iri(graph, assertion.term_id)] = _object_value(graph, assertion.object)
        nodes.append(node)
    return nodes


def _merge(existing: Node, incoming: Node) -> None:
    """Fold a second node object with the same ``@id`` into the first (repeated ids collapse)."""
    for prop, value in incoming.items():
        if prop == "@id":
            continue
        current = existing.get(prop)
        if current is None:
            existing[prop] = value
            continue
        if prop == "@type" or current != value:
            merged = list(current) if isinstance(current, list) else [current]
            for item in value if isinstance(value, list) else [value]:
                if item not in merged:
                    merged.append(item)
            existing[prop] = merged if len(merged) > 1 else merged[0]


def _ordered(nodes: Iterable[Node]) -> list[Node]:
    """Repeated ``@id``s collapse to one node; nodes are sorted by ``@id``.

    Sorting is content-determined, not caller-determined: a stage that passes the same records
    in a different order produces the same document and therefore the same ``jsonld`` digest.
    A repeated id whose node objects differ (the spine node plus a generated type, or two values
    of one predicate) is merged, so the generated layer augments the spine rather than replacing
    it.
    """
    seen: dict[str, Node] = {}
    for node in nodes:
        key = str(node["@id"])
        if key in seen:
            _merge(seen[key], node)
        else:
            seen[key] = dict(node)
    return [seen[key] for key in sorted(seen)]


def _entities_by_id(entities: Iterable[EntityIdentity]) -> dict[str, EntityIdentity]:
    return {entity.entity_id: entity for entity in entities if entity.review_status == "confirmed"}


def graph_document(
    publication: Publication,
    *,
    values: Sequence[ExtractedValue],
    crops: Sequence[Crop],
    entities: Sequence[EntityIdentity],
    markdown_sha256: str,
    ontology_version: str,
    vocabulary: PaperVocabulary | None = None,
) -> dict[str, object]:
    """The ``graph`` stage's document: the publication, asserted values, crops and materials.

    ``vocabulary`` is the paper's generated-vocabulary document. When present, its term nodes and
    its non-claim assertion triples ride in the same expansion, so the spine and the generated
    layer are written by one pass and one SHACL gate (V8). A ``claim``-subject assertion cannot
    appear here: the contract forbids it in the vocabulary document.
    """
    graph = _graph_iri(publication)
    confirmed = _entities_by_id(entities)
    asserted = [value for value in values if value.disposition == "asserted"]

    mentions: dict[str, list[str]] = {}
    for value in asserted:
        if value.material_entity_id is not None and value.material_mention is not None:
            mentions.setdefault(value.material_entity_id, []).append(value.material_mention)

    nodes: list[Node] = [_publication_node(publication, markdown_sha256, ontology_version)]
    for value in asserted:
        nodes.append(_value_node(graph, value))
        nodes.append(_property_node(graph, value.property_id))
        nodes.append(_unit_node(graph, value.unit))
        nodes.append(_sentence(value.source.sentence_hash, graph))
    for crop in crops:
        nodes.append(_crop_node(graph, crop))
    for entity_id in sorted(mentions):
        identity = confirmed.get(entity_id)
        nodes.append(
            _material_node(
                graph,
                entity_id,
                identity.material_key if identity is not None else None,
                mentions[entity_id],
            )
        )
    if vocabulary is not None:
        nodes.extend(_term_nodes(graph, vocabulary))
        nodes.extend(_assertion_nodes(graph, vocabulary))
    return jsonld_document(graph, _ordered(nodes))


def claims_document(
    publication: Publication,
    *,
    claims: Sequence[Claim],
    markdown_sha256: str,
    ontology_version: str,
    vocabulary: PaperVocabulary | None = None,
    claim_assertions: PaperVocabulary | None = None,
) -> dict[str, object]:
    """The ``graph_claims`` stage's document: the publication node plus the verified claims.

    The publication node is repeated so the claims stage's own SHACL pass validates a
    self-contained graph — node-local shapes must not need a node another stage wrote
    (round 2 §B.6.1 residual 8). Repeating the triples is idempotent: RDF is a set.

    The claim document is the second immutable ``paper_vocabulary/1`` document ``claimify``
    appends. Its term nodes and its claim-subject assertions ride here (V8); assertions for a
    claim that is not in this pass's publishable set are left out, so the graph carries no claim
    node the stage did not write. ``vocabulary`` supplies the term nodes only when the claim
    document is absent (a pre-vocabulary run), and never contributes claim triples.
    """
    graph = _graph_iri(publication)
    published = [
        claim
        for claim in claims
        if claim.verification == "verified" and claim.withheld_reason is None
    ]
    nodes: list[Node] = [_publication_node(publication, markdown_sha256, ontology_version)]
    for claim in published:
        nodes.append(_claim_node(graph, claim))
        nodes.append(_property_node(graph, claim.property_id))
        nodes.append(_sentence(claim.source.sentence_hash, graph))
        if claim.unit is not None:
            nodes.append(_unit_node(graph, claim.unit))
        if claim.material_entity_id is not None:
            nodes.append(_material_node(graph, claim.material_entity_id, None, ()))
    terms_source = claim_assertions if claim_assertions is not None else vocabulary
    if terms_source is not None:
        nodes.extend(_term_nodes(graph, terms_source))
    if claim_assertions is not None:
        published_ids = {claim.claim_id for claim in published}
        nodes.extend(
            _assertion_nodes(
                graph,
                _claim_assertions_for(claim_assertions, published_ids),
            )
        )
    return jsonld_document(graph, _ordered(nodes))


def _claim_assertions_for(
    claim_assertions: PaperVocabulary, published_ids: set[str]
) -> PaperVocabulary:
    """The claim document narrowed to the assertions whose subject claim this pass publishes.

    A narrowing of the same record, not a new document: the term list and provenance are kept so
    the term nodes and their anchors are identical to the appended document's.
    """
    kept = [
        assertion
        for assertion in claim_assertions.assertions
        if assertion.subject.kind == "claim" and assertion.subject.id in published_ids
    ]
    if len(kept) == len(claim_assertions.assertions):
        return claim_assertions
    return claim_assertions.model_copy(update={"assertions": kept})


def _expansion(document: Mapping[str, object]) -> Expansion:
    return Expansion(document=document, quads=tuple(expand(document)))


def expand_graph(
    publication: Publication,
    *,
    values: Sequence[ExtractedValue],
    crops: Sequence[Crop],
    entities: Sequence[EntityIdentity],
    markdown_sha256: str,
    ontology_version: str,
    vocabulary: PaperVocabulary | None = None,
) -> Expansion:
    """Expand the ``graph`` stage in one pass: document, digest and quads."""
    return _expansion(
        graph_document(
            publication,
            values=values,
            crops=crops,
            entities=entities,
            markdown_sha256=markdown_sha256,
            ontology_version=ontology_version,
            vocabulary=vocabulary,
        )
    )


def expand_claims(
    publication: Publication,
    *,
    claims: Sequence[Claim],
    markdown_sha256: str,
    ontology_version: str,
    vocabulary: PaperVocabulary | None = None,
    claim_assertions: PaperVocabulary | None = None,
) -> Expansion:
    """Expand the ``graph_claims`` stage in one pass: document, digest and quads."""
    return _expansion(
        claims_document(
            publication,
            claims=claims,
            markdown_sha256=markdown_sha256,
            ontology_version=ontology_version,
            vocabulary=vocabulary,
            claim_assertions=claim_assertions,
        )
    )
