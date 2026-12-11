"""The per-child caps and limits (plan S-94: caps enforced in code, never in a prompt).

Charging a cap that is exhausted is refused with the fixed code, in code, before any bound
surface is reached. The design-shape limits carry the harness backstops (one delegation per
child, depth 3) beside the configured query and page caps.
"""

from __future__ import annotations

import dataclasses

import pytest

from martes.agents.helpers.errors import HelperRefused
from martes.agents.helpers.limits import ChildBudget, ChildLimits


def test_the_design_shape_carries_the_pinned_harness_bounds() -> None:
    limits = ChildLimits.the_design_shape(max_queries=8, max_pages=5)
    assert limits.max_delegations == 1
    assert limits.max_depth == 3
    assert limits.max_queries == 8
    assert limits.max_pages == 5
    assert limits.timeout_seconds > 0
    assert limits.tool_calls_limit == limits.max_queries + limits.max_pages


def test_a_query_over_cap_is_refused_in_code() -> None:
    budget = ChildBudget(limits=ChildLimits.the_design_shape(max_queries=2, max_pages=5))
    budget.charge_query()
    budget.charge_query()
    assert budget.queries_left == 0
    with pytest.raises(HelperRefused) as caught:
        budget.charge_query()
    assert caught.value.reason_code == "query_cap"
    # The refusal charges nothing: the count stays at the cap.
    with pytest.raises(HelperRefused):
        budget.charge_query()
    assert budget.queries_used == 2


def test_a_page_over_cap_is_refused_in_code() -> None:
    budget = ChildBudget(limits=ChildLimits.the_design_shape(max_queries=8, max_pages=1))
    budget.charge_page()
    assert budget.pages_left == 0
    with pytest.raises(HelperRefused) as caught:
        budget.charge_page()
    assert caught.value.reason_code == "page_cap"


def test_the_query_and_page_caps_are_independent() -> None:
    budget = ChildBudget(limits=ChildLimits.the_design_shape(max_queries=1, max_pages=1))
    budget.charge_query()
    with pytest.raises(HelperRefused):
        budget.charge_query()
    budget.charge_page()  # the exhausted query cap does not touch the page cap
    with pytest.raises(HelperRefused):
        budget.charge_page()


@pytest.mark.parametrize(
    "bad",
    [
        {"max_queries": 0},
        {"max_pages": -1},
        {"max_delegations": 0},
        {"max_depth": 0},
        {"request_limit": 0},
        {"tool_calls_limit": 0},
        {"timeout_seconds": 0},
        {"timeout_seconds": -1.0},
        {"max_queries": True},
        {"timeout_seconds": "300"},
    ],
)
def test_an_unusable_limit_is_refused_at_construction(bad: dict[str, object]) -> None:
    base = ChildLimits.the_design_shape(max_queries=1, max_pages=1)
    with pytest.raises(ValueError):  # noqa: PT011 - a constructor value refusal
        dataclasses.replace(base, **bad)  # type: ignore[arg-type]
