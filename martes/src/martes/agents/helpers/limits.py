"""Per-child limits and budgets (design:158; phaseR § 2a; plan S-94).

One helper child's outward surface is bounded **in code, never in a prompt**:

* ``ChildLimits`` — the child's static bounds: the query and page caps (the shipped
  ``search.max_queries_per_child`` / ``search.max_pages_per_child`` values, passed in — this
  package never reads configuration), the harness child's delegation bound (one task per
  child: exactly three minted children per researched property), its harness usage limits and
  timeout, and the harness depth (3, the design's pin);
* ``ChildBudget`` — the per-child counters those bounds charge: a query over cap and a page
  over cap are refused by this module with the fixed codes ``query_cap`` and ``page_cap``
  before the bound surface is reached, so a cap is a stop in code whatever any text says.

The budget's counts are the audit's too: every charged query is one outbound helper call, and
every one of those gets its one ``helper_query`` row where the call happens.
"""

from __future__ import annotations

from dataclasses import dataclass

from martes.agents.helpers.errors import HelperRefused

__all__ = ["ChildBudget", "ChildLimits"]


@dataclass(frozen=True, slots=True)
class ChildLimits:
    """One helper child's bounds. Every value is a bound this package enforces or hands to
    the harness child exactly as given."""

    max_queries: int
    max_pages: int
    timeout_seconds: float
    # The harness child's own bounds: exactly one delegation task per minted child, the
    # design's max depth for the whole swarm, and the usage-limit pair a child may not
    # exceed across its requests.
    max_delegations: int
    max_depth: int
    request_limit: int
    tool_calls_limit: int

    def __post_init__(self) -> None:
        for name, value in (
            ("max_queries", self.max_queries),
            ("max_pages", self.max_pages),
            ("max_delegations", self.max_delegations),
            ("max_depth", self.max_depth),
            ("request_limit", self.request_limit),
            ("tool_calls_limit", self.tool_calls_limit),
        ):
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise ValueError(f"{name} is a positive integer")
        if isinstance(self.timeout_seconds, bool) or not isinstance(
            self.timeout_seconds, int | float
        ):
            raise ValueError("timeout_seconds is a number")
        if self.timeout_seconds <= 0:
            raise ValueError("timeout_seconds is positive")

    @classmethod
    def the_design_shape(cls, *, max_queries: int, max_pages: int) -> ChildLimits:
        """The shipped bound set (plan S-94: per-child tools, ``max_calls``, ``usage_limits``,
        ``timeout_seconds``, depth 3): one delegation per child, depth 3, and request and
        tool-call limits sized to the query and page caps — the caps themselves remain the
        refusal surface, these are the harness backstops."""
        return cls(
            max_queries=max_queries,
            max_pages=max_pages,
            timeout_seconds=300.0,
            max_delegations=1,
            max_depth=3,
            # A child's model requests: its searches, its fetch decisions and the brief. The
            # caps above (in code) refuse the work long before these stop the harness.
            request_limit=2 + 2 * max_queries + 2 * max_pages,
            tool_calls_limit=max_queries + max_pages,
        )


@dataclass(slots=True)
class ChildBudget:
    """One child's outbound-call budget, charged and enforced here. Starts empty; the child's
    tools charge it immediately before each dispatched call."""

    limits: ChildLimits
    queries_used: int = 0
    pages_used: int = 0

    @property
    def queries_left(self) -> int:
        return self.limits.max_queries - self.queries_used

    @property
    def pages_left(self) -> int:
        return self.limits.max_pages - self.pages_used

    def charge_query(self) -> None:
        """Charge one outbound query; refuse the charge the code cap refuses."""
        if self.queries_used >= self.limits.max_queries:
            raise HelperRefused("query_cap")
        self.queries_used += 1

    def charge_page(self) -> None:
        """Charge one page fetch; refuse the charge the code cap refuses."""
        if self.pages_used >= self.limits.max_pages:
            raise HelperRefused("page_cap")
        self.pages_used += 1
