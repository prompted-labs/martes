"""The harness proving case of S-22 (plan S-13): PT-6, children on the deepseek tag."""

from __future__ import annotations

import pytest

from proving.cases.authorise import Authorisation
from proving.cases.catalog import case
from proving.cases.harness import LiveHarness
from proving.cases.livesupport import bind_legs, conclude_and_settle
from proving.cases.pt6 import run_pt6


@pytest.mark.live
def test_pt6_harness_children(live_case: Authorisation) -> None:
    """PT-6 (M0; harness at its pinned version, with deepseek). Typed child output, per-child tools, `max_calls`, usage, spend, timeouts and depth demonstrated live, and network-capable capabilities inventoried. A failure routes as a UD-2 change for the user.

    The parent is a scripted model so that the controls, not the parent model's choice to delegate,
    are what is tested; every child runs live on the deepseek tag through the product's ledgered
    model (real C-04 transport, real C-06 client, a shipped-fixture pass). Observed as facts:
    a validated typed output (the `QuerySpec` contract), a child tool's call counter,
    `max_calls=1` refusing a second delegation, a one-request usage limit and a 50 ms timeout each
    returning the soft marker, a one-token `SpendLimits` budget raising `SpendLimitExceeded`, and
    a run at `max_depth` having no `delegate_task` (read off scripted levels; it needs no model).
    The network inventory is static (an AST scan of the installed harness package). No child
    output is recorded. A failure is a UD-2 change for the user, routed, not fixed here.
    """  # noqa: E501
    spec = case("PT-6")
    with LiveHarness.open(spec, live_case) as h:
        layer = h.layer("pt6", {})
        with h.launcher(site=layer) as launcher:
            h.record_images(launcher)
            outcome = run_pt6(bind_legs(h, launcher, layer))
        conclude_and_settle(h, spec, outcome)
