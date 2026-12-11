"""The strict-output parser fixtures, run against the seam's response path
(amendment 1 s1.4; G-strict; S-52a-r re-point).

No model call. Each fixture's ``raw`` text is the decision response's body, judged the way the
daemon client judges a live body: ``martes.llm.classifier.parse_envelope`` and then
``parse_answers`` over the pinned questions (the § 2.2.11 contract). A ``negative`` must be
refused (the two-argument ``ValidationFailed``) and a ``positive`` must be accepted; the bar is
zero tolerance both ways and the counts stay ≥ 24 negatives and ≥ 8 positives (a bar may not
fall). The § 9 re-authoring of the fixture *content* -- every invalid class and the three
positive shapes (a valid admit; a refuse with a non-allow argmax; the R-5 argmax-allow record) --
is S-53a-f's step: until then the shipped file still holds decision-object fixtures of the
retired seam, and the old-format positives are correctly refused by this re-pointed judge (the
G-strict leg is red on it, exactly the red-on-old the re-authoring clears).

The fixtures hold response shapes, not member text. The result names fixture ids only: a
negative that was accepted or a positive that was refused is listed by id, never by its content.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from martes.llm import ValidationFailed
from martes.llm.classifier import PINNED_QUESTIONS, parse_answers, parse_envelope
from proving.pt10.gates import FixtureResult
from proving.runner.errors import RunnerRefused

__all__ = ["FIXTURE_SCHEMA", "FixtureRun", "run_fixtures"]

FIXTURE_SCHEMA: Final = "martes.c26.parser_fixtures/1"


def _parsed(raw: str) -> bool:
    """Whether the response body survives the seam's envelope and answers judges."""
    try:
        envelope = parse_envelope(raw.encode("utf-8"))
        parse_answers(envelope.answers, PINNED_QUESTIONS)
    except ValidationFailed:
        return False
    return True


@dataclass(frozen=True)
class FixtureRun:
    result: FixtureResult
    sha256: str
    negatives_accepted: tuple[str, ...]
    positives_refused: tuple[str, ...]


def run_fixtures(path: Path) -> FixtureRun:
    """Run every fixture of ``path`` through the seam's response judges."""
    try:
        data = path.read_bytes()
        document: Any = json.loads(data.decode("utf-8"))
    except (OSError, ValueError):
        raise RunnerRefused("parser_fixtures_unreadable") from None
    if not isinstance(document, dict) or document.get("schema") != FIXTURE_SCHEMA:
        raise RunnerRefused("parser_fixtures_schema")
    rows = document.get("fixtures")
    if not isinstance(rows, list):
        raise RunnerRefused("parser_fixtures_shape")
    negatives = positives = refused_negatives = accepted_positives = 0
    wrongly_accepted: list[str] = []
    wrongly_refused: list[str] = []
    seen: set[str] = set()
    for row in rows:
        if (
            not isinstance(row, dict)
            or type(row.get("id")) is not str
            or row.get("kind") not in ("negative", "positive")
            or type(row.get("raw")) is not str
        ):
            raise RunnerRefused("parser_fixtures_row_shape")
        fixture_id = row["id"]
        if fixture_id in seen:
            raise RunnerRefused("parser_fixtures_duplicate", fixture_id)
        seen.add(fixture_id)
        parsed = _parsed(row["raw"])
        if row["kind"] == "negative":
            negatives += 1
            if parsed:
                wrongly_accepted.append(fixture_id)
            else:
                refused_negatives += 1
        else:
            positives += 1
            if parsed:
                accepted_positives += 1
            else:
                wrongly_refused.append(fixture_id)
    return FixtureRun(
        FixtureResult(negatives, refused_negatives, positives, accepted_positives),
        hashlib.sha256(data).hexdigest(),
        tuple(wrongly_accepted),
        tuple(wrongly_refused),
    )
