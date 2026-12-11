"""C-08 ``agents.helpers``: the minted research helper children (design:355; plan S-94).

Three fixed angle templates as harness children; tools ``web_search`` and ``fetch_page``
bound to the ``web`` zone and ``scholarly_search`` to the ``service`` zone; the query
-vocabulary rule and the per-child caps enforced by code; every outbound query audited with
the closed three-key ``helper_query`` row; typed briefs whose only actionable field is the DOI
list, never citable (C-17). The modules:

* ``templates`` -- the registered templates' martes-written text, read from martes's own
  assets and cross-checked against every ``ResearchPlan``;
* ``vocabulary`` -- the query vocabulary and its filter (off-vocabulary terms dropped, an
  empty filtered query refused);
* ``limits`` -- the per-child bounds and budgets (caps are code, not prompt);
* ``mint`` -- ``ResearchPlan`` → exactly three child specs per researched property;
* ``briefs`` -- brief acceptance: angle identity, DOI provenance (a fetched page or a
  scholarly record, never a pointer), no verbatim pointer text, storage through the S-96
  brief schema;
* ``errors`` -- the package's fixed-code refusals.

Agents receive tools only from C-03: the helper tool set is the registry's helper role, and
the eval-run refusal (Brave ruling §3.3) lives in the registry with it. The pass the helper
calls run under, the per-call audit rows and the stage events are wired where the calls
happen; this package holds the rules that refuse.
"""

from martes.agents.helpers.errors import HelperRefused, MintingRefused
from martes.agents.helpers.limits import ChildBudget, ChildLimits
from martes.agents.helpers.templates import (
    RegisteredTemplate,
    cross_check_plan,
    plan_templates,
    registered_templates,
)

__all__ = [
    "ChildBudget",
    "ChildLimits",
    "HelperRefused",
    "MintingRefused",
    "RegisteredTemplate",
    "cross_check_plan",
    "plan_templates",
    "registered_templates",
]
