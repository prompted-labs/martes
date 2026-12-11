"""The markdown lane: the canonical body, its sections, its captioned crops and transcription.

* ``canonical`` -- assemble and read the ``martes.markdown/1`` body, and verify it against its
  ``martes.parse/1`` sidecar without needing the paper's text;
* ``sections`` -- the closed ``section`` vocabulary and the deterministic heading map;
* ``crops`` -- D2's caption predicate over ``martes.crop/1`` rows, one parent per captioned figure;
* ``transcription`` -- the one vision call's page selection, numeric reconciliation and seam;
* ``stage`` -- the ``transcribe`` and ``markdown`` stages over the S27 seam.

Imported by submodule path (``from martes.markdown.crops import ...``) until S28 adds the package
re-exports; this module only lists the names, so nothing else in the engine has a reason to import
the package root early.
"""

from martes.markdown.canonical import (
    BodyLine,
    BodyMarker,
    CanonicalMismatch,
    assemble_body,
    body_sha256,
    read_body,
    sentences_by_page,
    verify_body,
)
from martes.markdown.crops import (
    CropError,
    RenderedFigure,
    RenderedPanel,
    caption_lines,
    crop_id,
    crop_iri,
    detect_crops,
)
from martes.markdown.sections import (
    SECTION_VOCABULARY,
    SectionName,
    classify_heading,
    section_offsets,
    section_positions,
    spans_with_sections,
)

__all__ = [
    "SECTION_VOCABULARY",
    "BodyLine",
    "BodyMarker",
    "CanonicalMismatch",
    "CropError",
    "RenderedFigure",
    "RenderedPanel",
    "SectionName",
    "assemble_body",
    "body_sha256",
    "caption_lines",
    "classify_heading",
    "crop_id",
    "crop_iri",
    "detect_crops",
    "read_body",
    "section_offsets",
    "section_positions",
    "sentences_by_page",
    "spans_with_sections",
    "verify_body",
]
