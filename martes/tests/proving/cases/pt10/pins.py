"""The fixed inputs of the PT-10 cases: the governing leg's pin, the retired label, the paths.

The digest is the one the run record records for the pulled build (a recorded decision; the change
record § 5 (a) and N1) -- the single governing leg (plan A2; the change record § 5.1). The S-53a-r
addendum (the post-freeze change record) realises that decision here: the old two-model
designation (``gpt-oss-safeguard:20b`` + ``qwen3:4b``) is retired with the seam, the challenger
leg is **recorded retired** (S-65b superseded; nothing may claim a challenger run), and the
designation re-points to ``autotrust-jev:35b``.
"""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from types import MappingProxyType
from typing import Final

__all__ = [
    "CHALLENGER_TAG",
    "CLASSIFIER_EVALS",
    "FIXTURES_FILE",
    "INPUTS_NAME",
    "MANIFEST_DEV",
    "MANIFEST_GATE",
    "MARTES_ROOT",
    "MODEL_PINS",
    "PRIMARY_TAG",
]

MARTES_ROOT: Final = Path(__file__).resolve().parents[4]
CLASSIFIER_EVALS: Final = MARTES_ROOT / "evals" / "c26_v1" / "classifier"
MANIFEST_GATE: Final = CLASSIFIER_EVALS / "manifest_gate.jsonl"
MANIFEST_DEV: Final = CLASSIFIER_EVALS / "manifest_dev.jsonl"
FIXTURES_FILE: Final = CLASSIFIER_EVALS / "parser_fixtures.json"
INPUTS_NAME: Final = "pt10_inputs.json"
"""The run inputs file, placed by the review in the evidence directory (the runner passes only
``MARTES_PROVING_EVIDENCE`` through, so that is where a case can find it)."""

PRIMARY_TAG: Final = "autotrust-jev:35b"
CHALLENGER_TAG: Final = "qwen3:4b"
"""The challenger leg's tag, kept only as the recorded retirement (the post-freeze change record
constraint 2): absent from ``MODEL_PINS``, so an assembled challenger run is refused
(``pt10_model_unpinned``) and the leg cannot claim a run. The name stays because the retired
case's flow, judge-failure names and inputs fixtures still need it; the retirement is the plan's
(superseded S-65b), never an executable leg."""
MODEL_PINS: Final[Mapping[str, str]] = MappingProxyType(
    {PRIMARY_TAG: "973a7b9bdf9faa82a21359b151945f67184a131e143a07839a32301a63abc178"}
)
