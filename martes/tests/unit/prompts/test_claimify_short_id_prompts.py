"""S48: the two Claimify prompts answer with short ids, never hashes (G2 amendment 16).

The S-08 fixture check proves the structural contract: the ``# Output: ClaimSelectionReply``
section, the reply fields and their literals, the named input format, the data-not-instruction
clause and the output-only clause. These assertions pin the rest of S48's own success criterion,
which no other check reads from the prompt text: the no-hash rule, the id form, and the
stage-global slice convention (a window carries a contiguous slice such as ``s121..s180``, never
``1..60`` per request) that makes a cross-window id bleed detectable in the first place.

Deterministic and offline: bytes only, no model call, no network.
"""

from __future__ import annotations

import hashlib
import json
from typing import Final

import pytest
from prompt_fixture_checks import PKG

PROMPTS = PKG / "prompts"
SHORT_ID_PATTERN = "^s[1-9][0-9]{0,8}$"

S48_PROMPTS: Final = (
    (
        "martes.prompt.claimify_select",
        "claimify_select.md",
        "martes.prompt_input.claimify_select/1",
        (
            "no_property_value",
            "no_material",
            "not_a_statement",
            "question_or_opinion",
            "reference_only",
        ),
    ),
    (
        "martes.prompt.claimify_disambiguate",
        "claimify_disambiguate.md",
        "martes.prompt_input.claimify_disambiguate/1",
        ("ambiguous_mention", "unresolved_mention", "multiple_materials"),
    ),
)


def _index() -> dict[str, dict[str, object]]:
    idx = json.loads((PROMPTS / "index.json").read_text("utf-8"))
    return {entry["id"]: entry for entry in idx["prompts"]}


@pytest.mark.parametrize(
    ("prompt_id", "path", "input_format", "reason_codes"),
    S48_PROMPTS,
    ids=["select", "disambiguate"],
)
def test_the_prompt_answers_with_short_ids(
    prompt_id: str,
    path: str,
    input_format: str,
    reason_codes: tuple[str, ...],
) -> None:
    text = (PROMPTS / path).read_text("utf-8")
    lowered = text.lower()
    entry = _index()[prompt_id]

    # The index agrees with the file and with the seam it serves.
    assert entry["input_format"] == input_format
    assert entry["version"] == "0.2.0"
    assert entry["contract_id"] == "martes.claim_selection/2"
    assert hashlib.sha256((PROMPTS / path).read_bytes()).hexdigest() == entry["sha256"]

    # The seam's whole point: no hash-shaped field is named on the wire.
    assert "sentence_hash" not in text

    # S48's stated rule, the accepted id form, and the slice convention.
    assert "never write a 64-character hash" in lowered
    assert SHORT_ID_PATTERN in text
    assert "slice of one stage-global numbering" in text
    assert "renumbered `1..60`" in text

    # The reply shape and the input sentence shape.
    assert "# Output: ClaimSelectionReply" in text
    assert "`{id, text}`" in text
    assert "`{id, decision, reason_code}`" in text

    # The write-only fields the /2 reply drops must not be asked for.
    assert "`publication_id`" not in text.split("# Output:", 1)[1]

    # Every decision rule and reason code is unchanged by the seam move.
    assert "`selected`" in text and "`dropped`" in text
    for code in reason_codes:
        assert f"`{code}`" in text
