"""``martes.ontology/1`` as a document: the versioned term inventory the graph is written under.

Design §2.1 fixes the namespace and the term families; round 2 added the ``Crop`` term set when
the crop record landed, and the document-origin surface (round 2 §4.5) adds ``publicationOrigin``,
``documentId`` and ``documentStatement``, with the version label moving ``1`` → ``1.1`` while the
namespace IRI stays ``/1#``. This module is the one home of the term constants, and
:data:`M3_ONTOLOGY` is the record a reviewer can diff and a test can pin. The ontology's version is
the ``ontologyVersion`` the publish row carries and the graph's publication node asserts.

**Two terms beyond design §2.1's printed list, and why each is not a placeholder.** ``Crop`` and
its property set are round 2's addition (§B.2). ``Sentence`` is added here because §2.1 prints
``sourceSentence`` among the **object** properties but names no class for its range; an object
property with no range is not a shape, it is a hole. A sentence node holds the hash and its
publication, so the D5 provenance path is walkable structurally instead of by a string join.
Every declared term is emitted by :mod:`martes.graph.expand`; none is declared and left empty.

``unit`` is a **datatype** property here, not an object property as §2.1 prints it. A unit string
such as ``W/(m*K)`` is not IRI-safe (``(`` is outside ``MartesIri``), so an object-valued unit
would need a digest-keyed node; the graph carries the unit as a literal and, for the ``Unit``
class the contract requires, one digest-keyed node per distinct unit carrying ``unitText``.
That is a shape change §2.1 itself invites ("the shape is replaceable") and it is recorded in
the step report rather than hidden.
"""

from __future__ import annotations

from typing import Final

from martes.contracts.ontology import NAMESPACE, Ontology

__all__ = [
    "CLASSES",
    "DATATYPE_PROPERTIES",
    "M3_ONTOLOGY",
    "NAMESPACE",
    "OBJECT_PROPERTIES",
    "ONTOLOGY_VERSION",
    "PREFIX",
    "term",
]

ONTOLOGY_VERSION: Final = "1.2"
# The compact prefix the JSON-LD inline context declares and the templates expand.
PREFIX: Final = "martes"

CLASSES: Final = (
    "Material",
    "Publication",
    "ExtractionValue",
    "Claim",
    "Property",
    "Unit",
    "Crop",
    "Sentence",
    # The two core anchors the open-vocabulary layer types: one generated term node, and the
    # condition a generated `condition` term may name (round 3 §9).
    "VocabularyTerm",
    "Condition",
)

# Every object property points at a node of a class this inventory declares.
OBJECT_PROPERTIES: Final = (
    "material",
    "property",
    "unit",
    "publication",
    "sourceSentence",
    "parentCrop",
)

# The flattened provenance fields D5 requires on every asserted value and verified claim, plus
# the publication identity the D5 provenance query walks, the crop set round 2 fixes, the
# ``Sentence`` node's hash, the ``unitText`` a digest-keyed unit node carries, and the
# document-origin surface (round 2 §4.5): the origin discriminator every publication node now
# carries, and the two identifiers a document-origin publication carries in place of a DOI.
DATATYPE_PROPERTIES: Final = (
    "publicationDoi",
    "publicationOrigin",
    "documentId",
    "documentStatement",
    "markdownSha256",
    "ontologyVersion",
    "materialFormula",
    "claimText",
    "claimId",
    "valueId",
    "sentenceHash",
    "spanId",
    "page",
    "section",
    "origin",
    "value",
    "confidence",
    "verificationOutcome",
    "unitText",
    "cropKind",
    "cropImageSha256",
    "captionSha256",
)


M3_ONTOLOGY: Final = Ontology(
    namespace=NAMESPACE,
    version=ONTOLOGY_VERSION,
    classes=list(CLASSES),
    object_properties=list(OBJECT_PROPERTIES),
    datatype_properties=list(DATATYPE_PROPERTIES),
)


def term(name: str) -> str:
    """The full IRI of one declared term. An undeclared name is a programming error."""
    if name not in CLASSES + OBJECT_PROPERTIES + DATATYPE_PROPERTIES:
        raise ValueError("a term not in the ontology")
    return f"{NAMESPACE}{name}"
