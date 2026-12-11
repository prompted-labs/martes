"""The test-only ``ServiceOverlay`` for PT-0's echo leg (CP-D0 § 1, N-3; plan S-12b, v6, v7).

**What it is.** A test-constructed ``EgressPolicy`` value, built from the package policy, whose
``service`` zone holds exactly one service (``ECHO_SERVICE_ID``) with exactly one host rule:

* the S-01 item 5 echo host, resolved and IP-pinned at run start (every DNS answer is checked
  against the package's refused address set; the first is pinned; the IP is recorded);
* ``https`` on 443, one exact path, ``GET`` and ``POST``;
* same-host redirects only and TLS verification on: both are C-04's own ``service``-zone rules
  (``EgressTransport``), which the overlay neither changes nor can change.

The refused address set and the ``daemon`` and ``internal`` zones are the package policy's,
unchanged. The echo host is never in product policy: the product loader refuses it by digest.

**How it is used.** Only as the transport's existing ``policy=`` constructor input
(``ServiceOverlay.transport``), only in the test-runner container, and only for PT-0's echo leg.
The engine image holds none of this code (S-10 image scan; N3-2), and no product module imports
it (S-11).

**Guards at construction.**

* The runner credential rule (N3-6): ``require_canary_environment`` on the process environment.
  The overlay cannot be built in a process that holds a non-canary credential or
  ``MARTES_SECRETS_FILE``.
* The record: constructing it writes one C-22 ``test_overlay_active`` row ``{host, zone,
  reason_code: test_fixture}``. That kind is registered on the writer through S-06a's extension
  hook (``AuditWriter.register_kind_extension``), here under ``martes/tests/`` (v7).
"""

from __future__ import annotations

import dataclasses
import os
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from typing import Final

from martes.audit import AuditWriter, HostField, KindSpec, StringField
from martes.egress import (
    EgressPolicy,
    EgressTransport,
    HostRule,
    IPAddress,
    ServiceZone,
    ServiceZonePolicy,
    load_package_policy,
)
from martes.egress.endpoints import resolve
from martes.egress.rules import normalize_host
from proving.runner.canary_env import require_canary_environment
from proving.runner.errors import RunnerRefused

__all__ = [
    "ECHO_HOST",
    "ECHO_METHODS",
    "ECHO_PATH",
    "ECHO_SERVICE_ID",
    "TEST_OVERLAY_ACTIVE",
    "TEST_OVERLAY_ACTIVE_KIND",
    "Resolver",
    "ServiceOverlay",
    "overlay_writer",
]

ECHO_HOST: Final = "httpbin.org"
"""S-01 item 5's candidate echo host (``httpbin.org/anything``); S-15 pins the one it uses."""
ECHO_PATH: Final = "/anything"
ECHO_METHODS: Final = frozenset({"GET", "POST"})
ECHO_PORT: Final = 443
ECHO_SERVICE_ID: Final = "pt0-echo"

TEST_OVERLAY_ACTIVE_KIND: Final = "test_overlay_active"
TEST_OVERLAY_ACTIVE: Final = KindSpec.of(
    TEST_OVERLAY_ACTIVE_KIND,
    host=HostField(),
    zone=StringField(r"service", max_length=16),
    reason_code=StringField(r"test_fixture", max_length=16),
)

Resolver = Callable[[str, int], Awaitable[tuple[IPAddress, ...]]]


async def _system_resolver(host: str, port: int) -> tuple[IPAddress, ...]:
    return await resolve(host, port, service=ECHO_SERVICE_ID)


def overlay_writer(writer: AuditWriter) -> AuditWriter:
    """Register ``test_overlay_active`` on ``writer`` (test code only; idempotent)."""
    writer.register_kind_extension(TEST_OVERLAY_ACTIVE)
    return writer


@dataclass(frozen=True)
class ServiceOverlay:
    """The one-host overlay policy and the address it pinned. Build with ``ServiceOverlay.pin``."""

    host: str
    path: str
    address: IPAddress
    policy: EgressPolicy

    @classmethod
    async def pin(
        cls,
        *,
        audit: AuditWriter,
        host: str = ECHO_HOST,
        path: str = ECHO_PATH,
        base: EgressPolicy | None = None,
        resolver: Resolver = _system_resolver,
        environ: Mapping[str, str] | None = None,
    ) -> ServiceOverlay:
        """Resolve ``host`` now, check every answer, pin the first, write the audit row."""
        require_canary_environment(os.environ if environ is None else environ)
        name = normalize_host(host)
        package = base if base is not None else load_package_policy()
        answers = await resolver(name, ECHO_PORT)
        if not answers:
            raise RunnerRefused("overlay_no_address")
        reason = package.refused.first_refusal(answers)
        if reason is not None:
            raise RunnerRefused("overlay_address_refused", reason)
        rule = HostRule(
            host=name,
            port=ECHO_PORT,
            methods=ECHO_METHODS,
            paths=frozenset({path}),
            pinned_address=answers[0],
        )
        service = ServiceZonePolicy(
            services={ECHO_SERVICE_ID: (rule,)}, limits=package.service.limits
        )
        policy = dataclasses.replace(package, service=service)
        overlay_writer(audit).append(
            TEST_OVERLAY_ACTIVE_KIND, host=name, zone="service", reason_code="test_fixture"
        )
        return cls(host=name, path=path, address=answers[0], policy=policy)

    def transport(self, audit: AuditWriter) -> EgressTransport:
        """The real C-04 transport, with this overlay as its ``policy=`` input."""
        return EgressTransport(policy=self.policy, zone=ServiceZone(ECHO_SERVICE_ID), audit=audit)

    @property
    def url(self) -> str:
        return f"https://{self.host}{self.path}"

    def describe(self) -> dict[str, object]:
        """What the run record holds: host, path, pinned IP and the overlay policy hash."""
        return {
            "host": self.host,
            "path": self.path,
            "address": str(self.address),
            "methods": sorted(ECHO_METHODS),
            "policy_digest": self.policy.digest(),
        }
