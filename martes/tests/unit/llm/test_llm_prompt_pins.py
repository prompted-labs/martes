"""The ontology prompts pin their reasoning effort, and no other prompt may set it.

GLM-5.3 always reasons (observed 2026-12-11), so a 331,756-token ontology document spent
every output budget on reasoning and never answered (three 600 s daemon timeouts). The ontology
prompts pin `openai_reasoning_effort: low`; the settings guard admits the key only for a pinned
prompt and only at the pinned value.
"""

from __future__ import annotations

import pytest
from pydantic_ai.messages import ModelResponse, TextPart
from pydantic_ai.models.function import FunctionModel

from martes.llm.binding import _check_settings
from martes.llm.ledger import CallLedger
from martes.llm.model import LedgeredModel
from martes.llm.prompts import package_prompt_registry
from martes.llm.roles import PROMPT_PINNED_SETTINGS, ROLE_SPECS, RoleBinding
from martes.ontology.stage import (
    MODEL_ROLE,
    ONTOLOGY_ASSERTIONS_PROMPT_ID,
    ONTOLOGY_TERMS_PROMPT_ID,
)
from martes.state import Database

OTHER_PROMPT = "martes.prompt.crop_check"


def _model(database: Database, prompt_id: str) -> LedgeredModel:
    def respond(_messages: object, _info: object) -> ModelResponse:
        return ModelResponse(parts=[TextPart("x")])

    binding = RoleBinding(ROLE_SPECS["ingestion"], "glm-5.3-flash:cloud", None, "site")
    return LedgeredModel(
        FunctionModel(respond),
        binding=binding,
        prompt=package_prompt_registry().get(prompt_id),
        output_mode="tool",
        ledger=CallLedger(database),
    )


def test_the_pinned_table_names_exactly_the_ontology_prompts() -> None:
    """The stage's own constants and the table agree: repair calls reuse the same prompt ids."""
    pinned = {prompt for role, prompt in PROMPT_PINNED_SETTINGS if role == MODEL_ROLE}
    assert pinned == {ONTOLOGY_TERMS_PROMPT_ID, ONTOLOGY_ASSERTIONS_PROMPT_ID}


def test_the_ontology_models_send_the_pinned_effort(database: Database) -> None:
    for prompt_id in (ONTOLOGY_TERMS_PROMPT_ID, ONTOLOGY_ASSERTIONS_PROMPT_ID):
        model = _model(database, prompt_id)
        sent = model.merged_settings(None)
        assert sent["openai_reasoning_effort"] == "low"
        # The role pins still ride, and the merged settings pass the guard.
        assert sent["temperature"] == 0.0 and sent["seed"] == 20261129
        assert _check_settings(sent, model._content.pins) is None


def test_an_unpinned_prompt_sends_no_effort(database: Database) -> None:
    model = _model(database, OTHER_PROMPT)
    sent = model.merged_settings(None)
    assert "openai_reasoning_effort" not in sent
    assert _check_settings(sent, model._content.pins) is None


@pytest.mark.parametrize(
    ("settings", "reason"),
    [
        pytest.param({"openai_reasoning_effort": "low"}, "pass_content_setting_pinned", id="unpinned"),
        pytest.param({"openai_reasoning_effort": "medium"}, "pass_content_settings", id="bad-level"),
        pytest.param({"openai_reasoning_effort": "none"}, "pass_content_settings", id="disabled"),
        pytest.param({"openai_reasoning_effort": 1}, "pass_content_settings", id="not-a-string"),
    ],
)
def test_the_guard_refuses_effort_on_an_unpinned_prompt_or_at_bad_levels(
    settings: dict[str, object], reason: str
) -> None:
    assert _check_settings(settings, {"temperature": 0.0, "seed": 20261129}) == reason


def test_a_caller_cannot_widen_the_ontology_pin(database: Database) -> None:
    model = _model(database, ONTOLOGY_TERMS_PROMPT_ID)
    sent = model.merged_settings({"openai_reasoning_effort": "high"})
    # The caller's value wins the merge on purpose, so the content check is what refuses it.
    assert _check_settings(sent, model._content.pins) == "pass_content_setting_pinned"
