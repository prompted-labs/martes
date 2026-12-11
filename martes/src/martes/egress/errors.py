"""Named egress errors (design T-4 "External interfaces"; C-04).

Every message is fixed text. No error carries a URL, a host, a header, a body, a credential or
a query value: callers read ``reason_code`` (a stable snake_case name) and, for the dependency
errors, ``service`` (a package-coded service id such as ``materials-project``).

A ``DependencyUnavailable`` also carries closed-code evidence for doctor's ``degraded`` outcome
(S-26 egress ruling): ``timeout_phase``, ``tls_verified`` and ``hops`` on an ``egress_timeout``,
and ``redirect_followed`` on every one. None of them is text, a host or an address, and none of
them changes ``str(exc)``.
"""

from __future__ import annotations

from typing import Final

__all__ = [
    "DependencyAuthFailed",
    "DependencyError",
    "DependencyRateLimited",
    "DependencyUnavailable",
    "EgressError",
    "EgressPolicyInvalid",
    "EgressRefused",
    "GatePassMissing",
    "TIMEOUT_PHASES",
]

# The closed set of ``timeout_phase`` codes (S-26 egress ruling, condition 3). ``resolve`` and
# ``rate_limit_wait`` are martes's own stages; the other phases come from the hop's trace;
# ``unknown`` is every case the evidence does not establish (a pool wait, a reused connection, a
# trace that failed, a deadline between stages).
TIMEOUT_PHASES: Final = frozenset(
    {
        "resolve",
        "rate_limit_wait",
        "connect",
        "tls",
        "request_send",
        "awaiting_response",
        "reading_body",
        "unknown",
    }
)


class EgressError(Exception):
    """Base of the egress errors. ``reason_code`` is the stable snake_case failure name."""

    reason_code: str = "egress_error"


class EgressPolicyInvalid(EgressError):
    """A policy document or value is missing, unreadable or invalid. Policy fails closed."""

    def __init__(self, reason_code: str) -> None:
        super().__init__("the egress policy is invalid")
        self.reason_code = reason_code


class EgressRefused(EgressError):
    """C-04 refused a request before any byte of it left the process.

    ``zone`` is the zone that refused it. The refusal is logged, counted and written as a C-22
    ``egress_denied`` row by the transport that raised it.
    """

    def __init__(self, reason_code: str, *, zone: str) -> None:
        super().__init__("the egress layer refused this request")
        self.reason_code = reason_code
        self.zone = zone


class GatePassMissing(EgressRefused):
    """A ``daemon``-zone path that needs a pass was called with none in the call context."""

    def __init__(self) -> None:
        super().__init__("gate_pass_missing", zone="daemon")


class DependencyError(EgressError):
    """A real dependency failed. ``service`` names it; the message never does."""

    def __init__(self, service: str, reason_code: str, message: str) -> None:
        super().__init__(message)
        self.service = service
        self.reason_code = reason_code


class DependencyUnavailable(DependencyError):
    """Unreachable, timed out, closed without a response, 5xx, or an unusable response.

    ``redirect_followed`` is ``False`` only when the caller proved that no redirect was followed
    on the way to this outcome; anything else, the default included, reads as followed (fail
    closed). ``timeout_phase``, ``tls_verified`` and ``hops`` are set only by ``timed_out``: on
    any other instance they are ``None``, ``False`` and ``None``.
    """

    def __init__(
        self,
        service: str,
        reason_code: str = "dependency_unavailable",
        *,
        redirect_followed: bool = True,
    ) -> None:
        super().__init__(service, reason_code, "a dependency is unavailable")
        self.redirect_followed: bool = redirect_followed is not False
        self.timeout_phase: str | None = None
        self.tls_verified: bool = False
        self.hops: int | None = None

    @classmethod
    def timed_out(
        cls, service: str, *, timeout_phase: str, tls_verified: bool, hops: int
    ) -> DependencyUnavailable:
        """The zone's time cap ran out (``egress_timeout``), with where it ran out.

        ``timeout_phase`` outside ``TIMEOUT_PHASES`` becomes ``unknown``; ``tls_verified`` is
        true only for ``True`` itself; ``hops`` (redirects followed before the failing hop) is
        kept only as a non-negative ``int``.
        """
        error = cls(service, "egress_timeout")
        known = type(timeout_phase) is str and timeout_phase in TIMEOUT_PHASES
        error.timeout_phase = timeout_phase if known else "unknown"
        error.tls_verified = tls_verified is True
        error.hops = hops if type(hops) is int and hops >= 0 else None
        error.redirect_followed = error.hops != 0
        return error


class DependencyAuthFailed(DependencyError):
    """The dependency refused the credential: 401 or 403, or a status the service itself
    documents as a credential rejection (Brave Search's 422)."""

    def __init__(self, service: str, reason_code: str = "dependency_auth_failed") -> None:
        super().__init__(service, reason_code, "a dependency refused the credential")


class DependencyRateLimited(DependencyError):
    """The dependency answered 429, or the per-host limit would wait past the time cap."""

    def __init__(self, service: str, reason_code: str = "dependency_rate_limited") -> None:
        super().__init__(service, reason_code, "a dependency is rate limiting")
