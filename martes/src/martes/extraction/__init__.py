"""The extraction lane: typed values and their provenance before anything is persisted (plan S11).

The stage reads one publication's canonical body (``martes/markdown/canonical.py``) and its
``martes.parse/1`` sidecar, builds the ``martes.prompt_input.extraction/0`` document the shipped
prompt documents (``prompts/extraction.md``), and calls the ``extract`` role through the one
ingestion-agent construction helper (``martes.agents.ingestion``). The model's reply is already a
``martes.extraction/1`` record (pydantic-ai validates it against the contract and retries within
``OUTPUT_RETRIES``), so this package implements only the work the prompt defers to code:

* the **code-owned fields** — ``value_id`` (derived), ``span_id`` (from the sidecar), the
  ``prompt_id``/``prompt_version``/``model_tag`` triple (from the registry and the binding), and
  ``material_key``/``material_entity_id`` (from ``martes.entity.key``, the deterministic key the
  prompt says code derives);
* the **provenance limbs** of design §B.4.1 and round 3 §B.3 — the sentence hash resolves, the
  quote is in that line, the page matches, the span resolves, value/unit/material are stated, and
  the property has a declared surface form (or is attestation-grade);
* **intra-publication conflict detection** (§B.4.3) — equal values collapse to one asserted value
  and its duplicates (plan D-P1); differing values are all ``disputed`` under one conflict group;
* the **review rows** a drop or a conflict writes (design §B.10.1: ids and counts only).

The modules import by submodule path until S28 adds the package re-exports (lane rule 2):

* ``profile`` -- the shipped M3 extraction profile and its surface-form matcher;
* ``normalise`` -- the pinned matching normalisation and the numeric-token rule (round 3 §B.3);
* ``passages`` -- the body + sidecar → the prompt input document;
* ``provenance`` -- the limbs, and the wrong-material crossing guard;
* ``conflicts`` -- ``disputed``/``duplicate`` and the conflict group;
* ``stage`` -- the ``extract`` stage over the S27 seam, and the extraction sink the wire passes.

Nothing here logs or stores a paper sentence: a review row carries a reason code, a count and
ids; the ``Extraction`` record is returned to the caller, never written by this package.
"""

from martes.extraction.errors import ExtractionError
from martes.extraction.profile import M3Profile, SurfaceVerdict
from martes.extraction.stage import (
    ExtractionOutcome,
    ExtractionSink,
    ExtractionStage,
    InMemoryExtractionSink,
)

__all__ = [
    "ExtractionError",
    "ExtractionOutcome",
    "ExtractionSink",
    "ExtractionStage",
    "InMemoryExtractionSink",
    "M3Profile",
    "SurfaceVerdict",
]
