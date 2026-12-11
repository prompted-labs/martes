"""C-04 ``egress``: the only product HTTP path (design T-3 C-04, T-4; plan S-05; K-03).

* ``EgressTransport`` -- the one ``httpx2`` transport, bound to one zone (``ServiceZone``,
  ``DaemonZone`` or ``InternalZone``), taking its policy only as ``policy=``
  (``martes.egress.transport``); ``egress_client`` wraps it in an ``httpx2.AsyncClient``.
* ``EgressPolicy`` and ``load_package_policy`` -- the policy values, from the ``policy/`` data
  files (``martes.egress.rules``; format in ``policy/README.md``); ``extend_policy`` adds the
  site layer's validated refused ranges (additions only).
* ``RefusedAddressSet`` -- the refused address set (``martes.egress.addresses``).
* ``pin_daemon_endpoint`` / ``pin_internal_endpoint`` -- endpoint checks and pinning
  (``martes.egress.endpoints``).
* ``DaemonPass`` / ``pass_scope`` -- the call-context pass seam for the ``daemon`` zone
  (``martes.egress.passes``).
* ``WebZone`` / ``AcquireZone`` / ``RobotsHook`` -- the two M2 open zones and the robots
  decision seam (``martes.egress.transport``; plan S-91); ``RobotsDecision`` -- the decision
  itself, the ruling's branch table (``martes.egress.robots``; plan S-92);
  ``ACQUIRE_DOI_EXTENSION`` names the DOI an ``acquire`` request is for.
* ``RateBudget`` / ``RateBudgets`` / ``load_package_rate_budgets`` -- the machine-scoped
  fetch budgets keyed by service identity (``martes.egress.rules``); ``MachineRateBudget`` /
  ``BudgetLease`` -- the lock-guarded machine budget behind them (``martes.egress.ratelimit``;
  robots ruling § 3).
* ``MaterialsProjectClient`` / ``OptimadeClient`` -- the thin service clients
  (``martes.egress.services``); ``OptimadeClient.probe`` and ``info_probe_degraded`` are the only
  route from the transport's timeout and redirect evidence to doctor's ``degraded``.
"""

from martes.egress.addresses import IPAddress, RefusedAddressSet
from martes.egress.endpoints import (
    DaemonEndpoint,
    DaemonProfile,
    InternalEndpoint,
    pin_daemon_endpoint,
    pin_internal_endpoint,
)
from martes.egress.errors import (
    TIMEOUT_PHASES,
    DependencyAuthFailed,
    DependencyError,
    DependencyRateLimited,
    DependencyUnavailable,
    EgressError,
    EgressPolicyInvalid,
    EgressRefused,
    GatePassMissing,
)
from martes.egress.passes import DaemonPass, current_pass, pass_scope
from martes.egress.ratelimit import BudgetLease, MachineRateBudget
from martes.egress.robots import RobotsDecision
from martes.egress.rules import (
    DaemonPathRule,
    DaemonZonePolicy,
    EgressPolicy,
    HostRule,
    InternalZonePolicy,
    RateBudget,
    RateBudgets,
    RoleClass,
    ServiceZonePolicy,
    ZoneLimits,
    extend_policy,
    load_package_documents,
    load_package_policy,
    load_package_rate_budgets,
    policy_from_documents,
    rate_budgets_from_document,
)
from martes.egress.services import (
    DEGRADED_TIMEOUT_PHASES,
    InfoProbe,
    MaterialsProjectClient,
    OptimadeClient,
    info_probe_degraded,
)
from martes.egress.transport import (
    ACQUIRE_DOI_EXTENSION,
    REDIRECT_HOPS_EXTENSION,
    AcquireZone,
    DaemonZone,
    EgressTransport,
    InternalZone,
    RobotsFetch,
    RobotsHook,
    ServiceZone,
    WebZone,
    egress_client,
)

__all__ = [
    "ACQUIRE_DOI_EXTENSION",
    "DEGRADED_TIMEOUT_PHASES",
    "REDIRECT_HOPS_EXTENSION",
    "TIMEOUT_PHASES",
    "AcquireZone",
    "BudgetLease",
    "DaemonEndpoint",
    "DaemonPass",
    "DaemonPathRule",
    "DaemonProfile",
    "DaemonZone",
    "DaemonZonePolicy",
    "DependencyAuthFailed",
    "DependencyError",
    "DependencyRateLimited",
    "DependencyUnavailable",
    "EgressError",
    "EgressPolicy",
    "EgressPolicyInvalid",
    "EgressRefused",
    "EgressTransport",
    "GatePassMissing",
    "HostRule",
    "InfoProbe",
    "IPAddress",
    "InternalEndpoint",
    "InternalZone",
    "InternalZonePolicy",
    "MachineRateBudget",
    "MaterialsProjectClient",
    "OptimadeClient",
    "RateBudget",
    "RateBudgets",
    "RefusedAddressSet",
    "RobotsDecision",
    "RobotsFetch",
    "RobotsHook",
    "RoleClass",
    "ServiceZone",
    "ServiceZonePolicy",
    "WebZone",
    "ZoneLimits",
    "current_pass",
    "egress_client",
    "extend_policy",
    "info_probe_degraded",
    "load_package_documents",
    "load_package_policy",
    "load_package_rate_budgets",
    "pass_scope",
    "pin_daemon_endpoint",
    "pin_internal_endpoint",
    "policy_from_documents",
    "rate_budgets_from_document",
]
