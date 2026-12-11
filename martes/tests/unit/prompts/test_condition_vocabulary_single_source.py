"""The condition vocabulary is declared once and restated in four prompts (FU-M3-118).

`condition_kind` and `condition_qualifier` are closed sets in ``contracts/_types.py``; the
extraction and claim prompts restate them in prose so the model knows them. Four copies drift.
This test binds every copy to the contract: a kind added to the contract but not to a prompt, or
a prompt that drops one, reddens here.

It does not change the vocabulary. A generic non-electrochemistry condition path is a separate
decision (FU-M3-118's second half), not this test.
"""

from __future__ import annotations

from importlib.resources import files
from typing import get_args

from martes.contracts._types import ConditionKind, ConditionQualifier

PROMPTS = ("extraction", "ontology_assertions", "ontology_terms", "claim_set")
KINDS = get_args(ConditionKind)
QUALIFIERS = get_args(ConditionQualifier)


def _prompt_text(name: str) -> str:
    return files("martes.prompts").joinpath(f"{name}.md").read_text("utf-8")


def test_the_contract_states_the_four_kinds_and_four_qualifiers() -> None:
    assert KINDS == ("rate", "cycle_count", "temperature", "voltage")
    assert QUALIFIERS == ("charge", "discharge", "initial", "restored")


def test_every_prompt_restates_the_contract_vocabulary() -> None:
    for name in PROMPTS:
        text = _prompt_text(name)
        for member in (*KINDS, *QUALIFIERS):
            assert f"`{member}`" in text, (name, member)
