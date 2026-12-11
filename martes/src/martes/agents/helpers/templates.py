"""The registered research templates (design:355, design:628; pack § 2a; plan S-89/S-94).

The three angle templates are shipped prompt assets (``martes/prompt.research_angle_*``);
their ``# Focus`` and ``# Task`` sections are **martes's written text** — the words a helper
child runs under. This module is their only code-side reader: it parses the registered
sections once, hands the planning prompt its ``templates`` list, and cross-checks every
``ResearchPlan`` against the registered text character for character (a plan whose copy
differs by a single character is refused — the model never mints a template's focus or task,
D2's reading; S-88 pins the same rule on the contract side).

The parse is structural (section headers, in file order) and never follows page, pointer or
instruction content: template files are package data, not model output.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Final

from martes.agents.helpers.errors import MintingRefused
from martes.contracts import ResearchPlan
from martes.llm.prompts import PromptRegistry, package_prompt_registry

__all__ = [
    "ANGLE_PROMPT_ID_PREFIX",
    "RegisteredTemplate",
    "registered_templates",
    "plan_templates",
    "cross_check_plan",
]

ANGLE_PROMPT_ID_PREFIX: Final = "martes.prompt.research_angle_"
# The template order: the order the three prompt assets themselves declare in their ``# Role``
# section ("the first...second...third of martes's three fixed research helpers"), as
# registered prompt ids (the ``suffix`` of ``martes.prompt.research_angle_<suffix>``). A test
# pins each file's declared ordinal against this order, so the two cannot drift.
_TEMPLATE_ORDER: Final = ("literature", "handbooks", "dataset")
_ANGLE: Final = re.compile(r"^-\s*`angle`: the registered template id `([a-z_0-9]+)`\.\s*$")
_ORDINALS: Final = ("first", "second", "third")


@dataclass(frozen=True, slots=True)
class RegisteredTemplate:
    """One registered angle template: its id, its martes-written text, and the registry
    identity the brief row resolves it to — all from martes's own assets."""

    angle: str
    focus: str
    task: str
    keywords: tuple[str, ...]
    prompt_id: str
    version: str
    sha256: str


def _section(text: str, name: str) -> str:
    """The body of one ``# `` section, up to the next section header. A missing or malformed
    section is a shipped-asset defect the loader's own sha256 pin already guards against."""
    head = f"# {name}\n"
    body_at = text.index(head) + len(head) if text.startswith(head) else None
    if body_at is None:
        body_at = text.index(f"\n# {name}\n") + len(f"\n# {name}\n")
    following = text.find("\n# ", body_at)
    return text[body_at : following if following != -1 else len(text)].strip()


def _angle_id(text: str) -> str:
    for line in text.splitlines():
        matched = _ANGLE.match(line.strip())
        if matched is not None:
            return matched.group(1)
    raise MintingRefused("template_angle_missing")


def _keywords(text: str) -> tuple[str, ...]:
    """The ``# Keywords`` list: comma-separated registered words, in file order. A template
    without its keywords section is a shipped-asset defect (MintingRefused)."""
    words: list[str] = []
    for word in _section(text, "Keywords").replace("\n", ",").split(","):
        cleaned = word.strip()
        if cleaned:
            words.append(cleaned)
    return tuple(words)


def registered_templates(
    registry: PromptRegistry | None = None,
) -> tuple[RegisteredTemplate, ...]:
    """The three registered angle templates, in the index's registration order.

    There are exactly three (the eval-exclusion check pins the count); any other number is a
    shipped-asset defect this reader refuses.
    """
    loaded = registry if registry is not None else package_prompt_registry()
    found: list[RegisteredTemplate] = []
    for ordinal, suffix in enumerate(_TEMPLATE_ORDER):
        prompt_id = f"{ANGLE_PROMPT_ID_PREFIX}{suffix}"
        if prompt_id not in loaded:
            raise MintingRefused("template_registered_missing")
        template = loaded.get(prompt_id)
        text = template.text
        if _ORDINALS[ordinal] not in _section(text, "Role"):
            raise MintingRefused("template_order_disagrees")
        found.append(
            RegisteredTemplate(
                angle=_angle_id(text),
                focus=_section(text, "Focus"),
                task=_section(text, "Task"),
                keywords=_keywords(text),
                prompt_id=prompt_id,
                version=template.version,
                sha256=template.sha256,
            )
        )
    registered = {pid for pid in loaded.ids() if pid.startswith(ANGLE_PROMPT_ID_PREFIX)}
    if len(registered) != len(_TEMPLATE_ORDER):
        # Exactly three angle templates are registered (the eval-exclusion check pins the
        # count); a fourth or a missing one is a shipped-asset defect this reader refuses.
        raise MintingRefused("template_count_not_three")
    return tuple(found)


def plan_templates(templates: tuple[RegisteredTemplate, ...]) -> tuple[dict[str, str], ...]:
    """The ``templates`` input the planning prompt receives: ``{angle, focus, task}`` per
    template, in template order — the planning prompt's data, never an instruction."""
    return tuple(
        {"angle": template.angle, "focus": template.focus, "task": template.task}
        for template in templates
    )


def cross_check_plan(plan: ResearchPlan, templates: tuple[RegisteredTemplate, ...]) -> None:
    """Refuse unless every planned property copies the registered templates exactly.

    The check, per property: the three angles are the registered ones **in template order**
    (a property's ``angle_tasks`` are in template order by the contract's own shape), and
    each ``focus`` and ``task`` is the template's registered text, character for character.
    The first failure is the one fixed refusal code; no template text is quoted back.
    """
    for planned in plan.properties:
        angles = [entry.angle for entry in planned.angle_tasks]
        if angles != [template.angle for template in templates]:
            raise MintingRefused("angle_order_invalid")
        for entry, template in zip(planned.angle_tasks, templates, strict=True):
            if not isinstance(entry.focus, str) or entry.focus != template.focus:
                raise MintingRefused("focus_mismatch")
            if not isinstance(entry.task, str) or entry.task != template.task:
                raise MintingRefused("task_mismatch")
