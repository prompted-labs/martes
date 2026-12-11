"""Minting the helper children (plan S-94; UD-2/UD-3): three per property, registered text.

The minted specs carry the registered template (identity, focus, task), the limits and a
fresh budget; a refused plan minted nothing. The tools a child will carry are named, per the
C-03 registry, and nothing here constructs a tool set.
"""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from martes.agents.helpers.errors import MintingRefused
from martes.agents.helpers.limits import ChildBudget, ChildLimits
from martes.agents.helpers.mint import CHILD_TOOL_NAMES, ChildSpec, mint_children
from martes.agents.helpers.templates import RegisteredTemplate
from martes.contracts import ResearchPlan
from martes.contracts.research_plan import AngleTask, PlannedProperty

PROPERTY = "band_gap"


def _tasks(templates: tuple[RegisteredTemplate, ...]) -> list[AngleTask]:
    return [AngleTask(angle=t.angle, focus=t.focus, task=t.task) for t in templates]


def _plan(templates: tuple[RegisteredTemplate, ...]) -> ResearchPlan:
    return ResearchPlan(
        properties=[PlannedProperty(property=PROPERTY, angle_tasks=_tasks(templates))]
    )


def test_three_specs_per_property_one_per_registered_template(
    templates: tuple[RegisteredTemplate, ...], limits: ChildLimits
) -> None:
    minted = mint_children(_plan(templates), templates=templates, limits=limits)
    assert len(minted) == 1
    (children,) = minted
    assert len(children) == 3
    assert [child.template.angle for child in children] == [
        template.angle for template in templates
    ]
    for child, template in zip(children, templates, strict=True):
        assert isinstance(child, ChildSpec)
        assert child.property_id == PROPERTY
        # The spec carries the REGISTERED text, not a copy the plan could alter.
        assert child.template is template
        assert child.template.focus == template.focus and child.template.task == template.task


def test_two_properties_mint_six_children_in_template_order(
    templates: tuple[RegisteredTemplate, ...], limits: ChildLimits
) -> None:
    plan = ResearchPlan(
        properties=list(_plan(templates).properties)
        + [PlannedProperty(property="density", angle_tasks=_tasks(templates))]
    )
    minted = mint_children(plan, templates=templates, limits=limits)
    assert [spec.property_id for group in minted for spec in group] == [
        PROPERTY,
        PROPERTY,
        PROPERTY,
        "density",
        "density",
        "density",
    ]


def test_every_budget_starts_empty_and_its_limits_are_the_ones_given(
    templates: tuple[RegisteredTemplate, ...], limits: ChildLimits
) -> None:
    (children,) = mint_children(_plan(templates), templates=templates, limits=limits)
    for child in children:
        assert child.budget.limits is limits
        assert child.budget.queries_used == 0 and child.budget.pages_used == 0


def test_a_minting_refusal_names_its_code_and_minted_nothing(
    templates: tuple[RegisteredTemplate, ...], limits: ChildLimits
) -> None:
    with pytest.raises(ValidationError):
        # The contract itself refuses fewer than three angle tasks per property.
        ResearchPlan(
            properties=[PlannedProperty(property=PROPERTY, angle_tasks=_tasks(templates)[:2])]
        )
    # And a copy that differs by one character is refused by the cross-check, not repaired.
    first = templates[0]
    tampered = ResearchPlan(
        properties=[
            PlannedProperty(
                property=PROPERTY,
                angle_tasks=[
                    AngleTask(angle=first.angle, focus=first.focus + "x", task=first.task),
                    *_tasks(templates)[1:],
                ],
            )
        ]
    )
    with pytest.raises(MintingRefused) as caught:
        mint_children(tampered, templates=templates, limits=limits)
    assert caught.value.reason_code == "focus_mismatch"


def test_the_child_tool_names_are_the_registry_helper_set() -> None:
    # The names the minting will request from the C-03 registry for every child — nothing
    # else is constructed locally.
    assert CHILD_TOOL_NAMES == ("web_search", "fetch_page", "scholarly_search")


def test_a_child_budget_is_not_shared_between_children(
    templates: tuple[RegisteredTemplate, ...], limits: ChildLimits
) -> None:
    (children,) = mint_children(_plan(templates), templates=templates, limits=limits)
    first, second, _third = children
    assert first.budget is not second.budget
    first.budget.charge_query()
    assert second.budget.queries_used == 0
    assert isinstance(second.budget, ChildBudget)
