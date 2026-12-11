"""The CLI's one composition point for the C-04 egress policy (plan S-14m integration).

Every product egress transport the CLI builds takes its ``policy=`` from
``effective_egress_policy``: the package policy files (``egress.load_package_policy``) plus the
site layer's additions that C-01 validated (``Snapshot.site_additions``). Additions only: no
layer can remove a package value (C-01 protected set; ``egress/policy/README.md``).

Which site additions C-04 applies:

* ``egress.refused_addresses`` -- added to the refused address set (``egress.extend_policy``);
* ``egress.blocklist`` -- added to the blocklist host set (``egress.extend_policy``); since
  M2's ``web`` and ``acquire`` zones land (S-91, plan; ``zones.json`` flags ``blocklist`` for
  exactly those two), C-04 applies it, so the site's right to add blocklist hosts is finally
  enforced, not only accepted (the M0 gap V14-07 named is closed);
* ``role_class.remote_name_suffixes`` -- read by C-06 from the snapshot itself, not by C-04.

Nothing is unapplied any more, so ``UNAPPLIED_AT_M0`` is empty; the ``site_unapplied_*`` fields
stay in ``config show`` and ``doctor`` output (their shape is stable) and read zero.
"""

from __future__ import annotations

import ipaddress
from typing import Final

from martes.config import PROTECTED, LoadedConfig
from martes.egress import EgressPolicy, extend_policy, load_package_policy
from martes.obs.results import ResultValue

__all__ = [
    "BLOCKLIST_MEMBER",
    "REFUSED_MEMBER",
    "UNAPPLIED_AT_M0",
    "effective_egress_policy",
    "missing_refused_ranges",
    "site_extension_fields",
]

REFUSED_MEMBER: Final = "egress.refused_addresses"
BLOCKLIST_MEMBER: Final = "egress.blocklist"
# Site additions to extendable members that no C-04 component applies. M2's zone landing
# (S-91) applied the last one, so this is empty; the report fields stay and read zero.
UNAPPLIED_AT_M0: Final = ()


def effective_egress_policy(config: LoadedConfig) -> EgressPolicy:
    """The package policy extended by the validated site additions (raises ``EgressError``)."""
    return extend_policy(
        load_package_policy(),
        refused_networks=config.snapshot.additions(REFUSED_MEMBER),
        blocked_hosts=config.snapshot.additions(BLOCKLIST_MEMBER),
    )


def missing_refused_ranges(policy: EgressPolicy, config: LoadedConfig) -> int:
    """How many package or site-added refused ranges ``policy`` does not refuse (0: all held)."""
    held = set(policy.refused.ipv4) | set(policy.refused.ipv6)
    package = load_package_policy().refused
    wanted = set(package.ipv4) | set(package.ipv6)
    wanted |= {ipaddress.ip_network(text) for text in config.snapshot.additions(REFUSED_MEMBER)}
    return len(wanted - held)


def site_extension_fields(config: LoadedConfig) -> dict[str, ResultValue]:
    """Whether the site extended any protected member, and which additions nothing applies.

    ``site_extended`` is true when any extendable member carries a validated site addition;
    ``site_unapplied_additions`` counts the additions to members nothing applies (``UNAPPLIED_
    AT_M0``), empty since M2's zones landed, so the fields stay and read zero — the applied
    state, named by the zero count. Counts and member names only, never the added values.
    """
    snapshot = config.snapshot
    extendable = sorted(name for name, member in PROTECTED.items() if member.site_may_extend)
    extended = [name for name in extendable if snapshot.additions(name)]
    unapplied = [name for name in extended if name in UNAPPLIED_AT_M0]
    return {
        "site_extended": bool(extended),
        "site_extended_members": ",".join(extended),
        "site_added_count": sum(len(snapshot.additions(name)) for name in extended),
        "site_unapplied_additions": sum(len(snapshot.additions(name)) for name in unapplied),
        "site_unapplied_members": ",".join(unapplied),
    }
