"""The ``ontology`` lane: one paper's generated vocabulary (plan V7).

The stage lives in :mod:`martes.ontology.stage`; this package exists so the lane has one import
surface, mirroring ``martes.extraction`` and ``martes.graph``.
"""

from martes.ontology.stage import (
    ONTOLOGY_ASSERTIONS_PROMPT_ID,
    ONTOLOGY_INPUT_FORMAT,
    ONTOLOGY_STAGE_REASON_CODES,
    ONTOLOGY_TERMS_PROMPT_ID,
    InMemoryOntologySink,
    OntologyOutcome,
    OntologyRefused,
    OntologySink,
    OntologyStage,
)

__all__ = [
    "ONTOLOGY_ASSERTIONS_PROMPT_ID",
    "ONTOLOGY_INPUT_FORMAT",
    "ONTOLOGY_STAGE_REASON_CODES",
    "ONTOLOGY_TERMS_PROMPT_ID",
    "InMemoryOntologySink",
    "OntologyOutcome",
    "OntologyRefused",
    "OntologySink",
    "OntologyStage",
]
