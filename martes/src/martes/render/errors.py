"""The renderer's one named error (design C-18; plan S-46).

A result holds model sentences and request-derived selections, so the message is fixed per code
and never quotes a formula, a sentence or a value. Unknown terminology names and unreadable
terminology files are ``ConfigInvalid`` (exit 6), raised by ``martes.render.terminology``.
"""

from __future__ import annotations

from typing import Final

__all__ = ["REASON_CODES", "RenderInvalid"]

REASON_CODES: Final = {
    "style_unknown": "the output style is pi or audit",
    "format_unknown": "the output format is html, md or terminal",
    "verbosity_unknown": "the output verbosity is brief, standard or full",
    "candidate_dossier_missing": "a ranked candidate has no dossier",
    "sentence_slot_missing": "a validated sentence names no candidate slot",
    "sentence_slot_unknown": "a validated sentence names a slot that is not in the ranking",
    "result_invalid": "the master result does not satisfy its contract",
    "template_failed": "a template could not be rendered",
}


class RenderInvalid(Exception):
    """The renderer refused its input. ``reason_code`` names the failure; the message is fixed."""

    def __init__(self, reason_code: str) -> None:
        if reason_code not in REASON_CODES:
            raise ValueError("unknown render reason code")
        super().__init__(REASON_CODES[reason_code])
        self.reason_code = reason_code
