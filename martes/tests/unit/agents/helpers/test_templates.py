"""The registered templates and the plan cross-check (plan S-94; design:355, :628).

The three registered angle templates parse from martes's own prompt assets; their focus and
task are the martes-written text the helpers run under. A ``ResearchPlan`` is accepted only
when every planned property copies that text character for character, in template order;
every planted difference is refused with its fixed code, and no template text is quoted back.
Offline: the templates come from the package registry; no model, no network.
"""

from __future__ import annotations

import pytest

from martes.agents.helpers.errors import MintingRefused
from martes.agents.helpers.templates import (
    RegisteredTemplate,
    cross_check_plan,
    plan_templates,
)
from martes.contracts import ResearchPlan
from martes.contracts.research_plan import AngleTask, PlannedProperty


def _tasks(
    templates: tuple[RegisteredTemplate, ...], **overrides: dict[str, str]
) -> list[AngleTask]:
    """The three copies of the registered text, with per-angle field overrides."""
    tasks = []
    for template in templates:
        values = {"angle": template.angle, "focus": template.focus, "task": template.task}
        values.update(overrides.get(template.angle, {}))
        tasks.append(AngleTask(**values))
    return tasks


def _plan(
    templates: tuple[RegisteredTemplate, ...],
    property_id: str = "band_gap",
    tasks: list[AngleTask] | None = None,
) -> ResearchPlan:
    """A plan whose copies are the registered text, or whose angle tasks are given."""
    return ResearchPlan(
        properties=[PlannedProperty(property=property_id, angle_tasks=tasks or _tasks(templates))]
    )


def test_exactly_three_templates_in_the_registered_order(
    templates: tuple[RegisteredTemplate, ...],
) -> None:
    assert len(templates) == 3
    angles = [template.angle for template in templates]
    assert angles == ["primary_literature", "reviews_and_handbooks", "application_datasets"]


def test_every_template_carries_martes_written_focus_task_and_keywords(
    templates: tuple[RegisteredTemplate, ...],
) -> None:
    for template in templates:
        assert template.focus and template.task
        assert len(template.keywords) == 6, template.angle
        for keyword in template.keywords:
            assert " " not in keyword, keyword
            assert keyword == keyword.strip(), keyword
        assert template.prompt_id.startswith("martes.prompt.research_angle_")
        assert template.version.count(".") == 2
        assert len(template.sha256) == 64


def test_the_planning_input_is_the_registered_focus_and_task(
    templates: tuple[RegisteredTemplate, ...],
) -> None:
    input_rows = plan_templates(templates)
    assert input_rows == tuple(
        {"angle": t.angle, "focus": t.focus, "task": t.task} for t in templates
    )


def test_a_verbatim_copy_of_every_template_is_accepted(
    templates: tuple[RegisteredTemplate, ...],
) -> None:
    cross_check_plan(_plan(templates), templates)  # no refusal
    cross_check_plan(_plan(templates, property_id="density"), templates)  # another property
    cross_check_plan(_plan(templates), templates)  # idempotent


@pytest.mark.parametrize(
    ("angle", "field", "bad_marker"),
    [
        ("primary_literature", "focus", "TAMPERED-FOCUS-0"),
        ("reviews_and_handbooks", "task", "TAMPERED-TASK-0"),
        ("application_datasets", "focus", "A shorter focus."),
    ],
)
def test_a_single_character_of_difference_in_a_copy_is_refused(
    templates: tuple[RegisteredTemplate, ...], angle: str, field: str, bad_marker: str
) -> None:
    planted = _plan(templates, tasks=_tasks(templates, **{angle: {field: bad_marker}}))
    with pytest.raises(MintingRefused) as caught:
        cross_check_plan(planted, templates)
    assert caught.value.reason_code == ("focus_mismatch" if field == "focus" else "task_mismatch")
    # No template text and no planted text in the refusal: fixed codes only.
    assert bad_marker not in str(caught.value)
    assert templates[0].focus not in str(caught.value)


def test_an_angle_out_of_template_order_is_refused(
    templates: tuple[RegisteredTemplate, ...],
) -> None:
    plan = _plan(templates, tasks=list(_tasks(tuple(reversed(templates)))))
    with pytest.raises(MintingRefused) as caught:
        cross_check_plan(plan, templates)
    assert caught.value.reason_code == "angle_order_invalid"


def test_two_properties_are_each_checked_against_the_registered_text(
    templates: tuple[RegisteredTemplate, ...],
) -> None:
    good = ResearchPlan(
        properties=[
            PlannedProperty(property="band_gap", angle_tasks=_tasks(templates)),
            PlannedProperty(property="density", angle_tasks=_tasks(templates)),
        ]
    )
    cross_check_plan(good, templates)  # no refusal
    planted = ResearchPlan(
        properties=[
            PlannedProperty(property="band_gap", angle_tasks=_tasks(templates)),
            PlannedProperty(
                property="density",
                angle_tasks=[
                    AngleTask(
                        angle=templates[2].angle,
                        focus="not the text",
                        task=templates[2].task,
                    ),
                    AngleTask(
                        angle=templates[0].angle,
                        focus=templates[0].focus,
                        task=templates[0].task,
                    ),
                    AngleTask(
                        angle=templates[1].angle,
                        focus=templates[1].focus,
                        task=templates[1].task,
                    ),
                ],
            ),
        ]
    )
    with pytest.raises(MintingRefused) as caught:
        cross_check_plan(planted, templates)
    assert caught.value.reason_code == "angle_order_invalid"
