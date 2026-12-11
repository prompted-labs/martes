"""Minting the helper children (design:355, design:158; UD-2/UD-3; plan S-94).

The research planning step produces ``martes.research_plan/1``; from it martes mints the
helper children: **exactly three per researched property**, one per registered template, each
running the template's own martes-written focus and task. What is minted here:

* ``ChildSpec`` — one child's complete static shape: the property, the registered template it
  runs (identity, focus, task, keywords), the tools it will be bound (the registry's helper
  set, requested by name only — agents receive tools only from C-03), its limits and its
  budget;
* ``mint_children`` — the plan → children map: the plan is cross-checked against the
  registered templates first (``cross_check_plan``), then every property yields exactly
  ``len(templates)`` specs, one per template, in template order. Anything else — a fourth
  template, a copied-incorrectly focus, a model-written task — is refused, not repaired.

The plan's ``focus`` and ``task`` sentences are never used directly: the spec carries the
**registered** template's text, which the plan was allowed only to copy. A helper run with no
martes-written focus falsifies D2's reading (S-12).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final

from martes.agents.helpers.limits import ChildBudget, ChildLimits
from martes.agents.helpers.templates import RegisteredTemplate, cross_check_plan
from martes.contracts import ResearchPlan
from martes.tools import HELPER_TOOL_NAMES, refuse_eval_run_tools

__all__ = ["CHILD_TOOL_NAMES", "ChildSpec", "mint_children"]

# The helper tools by their registry names, per role the C-03 registry holds them: the tools
# a helper child is bound. An **alias** of the registry's one set (S-99u; S-99p F2), so a
# fourth helper tool cannot reach the role while minting keeps the old three. Nothing here
# binds the tools itself.
CHILD_TOOL_NAMES: Final = HELPER_TOOL_NAMES


@dataclass(frozen=True, slots=True)
class ChildSpec:
    """One minted child's static shape: everything the harness child is built from, and
    nothing a model supplied beyond the plan's verified copy."""

    property_id: str
    template: RegisteredTemplate
    limits: ChildLimits
    budget: ChildBudget


def mint_children(
    plan: ResearchPlan,
    *,
    templates: tuple[RegisteredTemplate, ...],
    limits: ChildLimits,
) -> tuple[tuple[ChildSpec, ...], ...]:
    """Three child specs per planned property, one per registered template, in template order.

    The eval guard is consulted first (``martes.tools.registry.refuse_eval_run_tools``; Brave
    ruling §3.3): an eval run minting helper children is refused — at M2 no eval run calls the
    live search provider, and the refusal names no tool. The plan is cross-checked second; a
    refused plan minted nothing. Exactly three templates are registered and exactly three
    specs are minted per property — one per angle, no fewer, no more (UD-2/UD-3); the count
    is this code's, never the model's. The specs are the minting's output — the harness
    children (tools, pass, agent instances) are built from them by the wiring side, which
    requests the tools from the C-03 registry by these names and never constructs a tool set
    of its own.
    """
    refuse_eval_run_tools(CHILD_TOOL_NAMES)
    cross_check_plan(plan, templates)
    children: list[tuple[ChildSpec, ...]] = []
    for planned in plan.properties:
        children.append(
            tuple(
                ChildSpec(
                    property_id=planned.property,
                    template=template,
                    limits=limits,
                    budget=ChildBudget(limits=limits),
                )
                for template in templates
            )
        )
    return tuple(children)
