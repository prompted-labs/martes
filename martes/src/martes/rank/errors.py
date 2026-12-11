"""The ranker's one named error (design C-16; plan S-45).

A ``QuerySpec`` is interpret output and therefore tainted (A21, MF-4), so the message is fixed per
reason code and never quotes a formula, a property id or a weight.
"""

from __future__ import annotations

from typing import Final

__all__ = ["REASON_CODES", "RankInputInvalid"]

REASON_CODES: Final = {
    "input_type": "rank takes a QuerySpec, an evidence snapshot and dossiers",
    "registry_mismatch": "the snapshot was frozen under another registry version",
    "formula_filter_invalid": "a formula filter cannot be evaluated",
    "settings_preset_unknown": "the rank preset is not in the registry",
    "settings_property_unknown": "a rank setting names a property the registry does not have",
    "settings_weight_invalid": "a rank weight is a finite number from 0 to 1",
    "settings_missing_rule_invalid": "a missing rule is exclude, penalize or ignore",
    "settings_truncated_invalid": "truncated providers are provider identifiers",
    "dossier_duplicate": "a candidate id appears in one dossier only",
    "dossier_foreign_evidence": "a dossier cites evidence that is not in the snapshot",
    "dossier_property_absent": "a dossier was not built for a property the ranking uses",
}


class RankInputInvalid(Exception):
    """The ranker refused its input. ``reason_code`` names the failure; the message is fixed."""

    def __init__(self, reason_code: str) -> None:
        if reason_code not in REASON_CODES:
            raise ValueError("unknown rank reason code")
        super().__init__(REASON_CODES[reason_code])
        self.reason_code = reason_code
