"""Command time budgets (fixL5, fixL6): sized from the work, never a silent
constant.

A one-off container that makes model calls through the daemon zone is given

    budget = calls x (requests_per_call x per_request_limit + backoff_per_call) + margin

Each term:

* ``calls`` is what the leg declares it will make. ``proving.cases.livesupport.leg_budget``
  derives it from the leg's own arguments.
* ``per_request_limit`` is the product's daemon-zone ``timeout_seconds``, read from the
  packaged egress policy (``load_package_policy().daemon.limits``). It is 600 s (raised from
  300 s).
* ``requests_per_call``, for a typed-output call, is the product's worst case,
  ``(1 + OUTPUT_RETRIES) x (1 + TRANSIENT_RETRIES)`` (fixL6). That is 3 x 3 = 9 at M0:
  * ``1 + OUTPUT_RETRIES`` is the agent's ``UsageLimits(request_limit=...)``;
  * each of those model requests may itself be retried ``TRANSIENT_RETRIES`` times in
    ``martes.llm.model`` (on a timeout, 5xx or 429).

  For an embedding call through the product client (``DaemonClient.embed``) it is
  ``EMBED_REQUESTS_PER_CALL`` = 3: ``GET /api/tags`` before, the ``POST /api/embed``, and
  ``GET /api/tags`` after (the identity check), each under the same daemon limit (fixL7).
  The product has no constant for it, so it is pinned by value here; a test checks it
  against the product client's source. A raw ``POST /api/embed`` made by a leg itself
  (``raw=True``) is 1 request, with no retry.
* ``backoff_per_call`` is the product's worst-case sleep between those transient retries.
  For each typed attempt it is ``sum(BACKOFF_SECONDS[min(a, len - 1)] for a in
  range(TRANSIENT_RETRIES))``, the formula of ``martes.llm.model``. That is 1.5 s per attempt
  and 4.5 s per call at M0.
* ``margin`` (``LEG_MARGIN_SECONDS``) covers container start, engine open and the report.

Every product number is read from the product at call time, never copied here.

The S-19 PT-2 Transcription series (20 calls) was killed by the fixed 600 s at 899 s, though
every call stayed under the then-shipped 300 s. Its budget is now
20 x (9 x 600 + 4.5) + 120 = 108 210 s.

Every budget carries a ``basis`` string. The per-command evidence line records the budget
(``budget_s``) and its basis (``budget_basis``). A command the caller gives no budget runs on
the launcher's default timeout, recorded as basis ``launcher_default``.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final

from proving.runner.errors import RunnerRefused

__all__ = [
    "EMBED_REQUESTS_PER_CALL",
    "LEG_MARGIN_SECONDS",
    "MAX_BUDGET_SECONDS",
    "LegBudget",
    "daemon_request_limit",
    "transient_backoff_per_attempt",
    "transient_requests_per_attempt",
    "typed_attempts_per_call",
    "typed_requests_per_call",
]

LEG_MARGIN_SECONDS: Final = 120.0
EMBED_REQUESTS_PER_CALL: Final = 3
"""Daemon requests of one ``DaemonClient.embed``: tags read, embed POST, tags read."""
MAX_CALLS: Final = 1000
# 96 h: the same headroom over the largest live-window leg (50 typed calls, 9 requests each) that
# 48 h gave at the former 300 s daemon wall. Doubling that wall to 600 s doubled
# the leg's worst-case budget (37.6 h -> 75.1 h); a 48 h cap would refuse it as ``too_long``.
MAX_BUDGET_SECONDS: Final = 96 * 3600.0
_BASIS_CHARS: Final = frozenset("abcdefghijklmnopqrstuvwxyz0123456789_.=x*+-")


def daemon_request_limit() -> float:
    """The product's per-request limit for the daemon zone, in seconds (packaged policy)."""
    from martes.egress.rules import load_package_policy  # noqa: PLC0415 - product, lazily

    return float(load_package_policy().daemon.limits.timeout_seconds)


def typed_attempts_per_call() -> int:
    """Model requests one typed-output call may issue: ``1 + OUTPUT_RETRIES`` (the product's
    own ``UsageLimits(request_limit=...)``)."""
    from martes.llm import OUTPUT_RETRIES  # noqa: PLC0415 - product, lazily

    return 1 + int(OUTPUT_RETRIES)


def transient_requests_per_attempt() -> int:
    """HTTP requests one model request may become: ``1 + TRANSIENT_RETRIES``
    (``martes.llm.model``)."""
    from martes.llm.model import TRANSIENT_RETRIES  # noqa: PLC0415 - product, lazily

    return 1 + int(TRANSIENT_RETRIES)


def transient_backoff_per_attempt() -> float:
    """The worst-case backoff sleep of one model request's transient retries, by the formula
    of ``martes.llm.model``: ``BACKOFF_SECONDS[min(attempt, len - 1)]`` before each retry."""
    from martes.llm.model import BACKOFF_SECONDS, TRANSIENT_RETRIES  # noqa: PLC0415

    steps = tuple(float(x) for x in BACKOFF_SECONDS)
    if not steps:
        return 0.0
    return sum(steps[min(attempt, len(steps) - 1)] for attempt in range(int(TRANSIENT_RETRIES)))


def typed_requests_per_call() -> int:
    """Worst-case HTTP requests of one typed-output call: attempts x transient requests."""
    return typed_attempts_per_call() * transient_requests_per_attempt()


@dataclass(frozen=True)
class LegBudget:
    """``calls x (requests_per_call x per_request_s + backoff_per_call_s) + margin_s``
    seconds, with its basis."""

    calls: int
    requests_per_call: int
    per_request_s: float
    margin_s: float
    basis: str
    backoff_per_call_s: float = 0.0

    def __post_init__(self) -> None:
        if type(self.calls) is not int or not 1 <= self.calls <= MAX_CALLS:
            raise RunnerRefused("leg_budget_invalid", "calls")
        if type(self.requests_per_call) is not int or not 1 <= self.requests_per_call <= 50:
            raise RunnerRefused("leg_budget_invalid", "requests_per_call")
        if not 0 < float(self.per_request_s) <= 3600:
            raise RunnerRefused("leg_budget_invalid", "per_request_s")
        if not 0 <= float(self.margin_s) <= 3600:
            raise RunnerRefused("leg_budget_invalid", "margin_s")
        if not 0 <= float(self.backoff_per_call_s) <= 600:
            raise RunnerRefused("leg_budget_invalid", "backoff_per_call_s")
        if not self.basis or len(self.basis) > 120 or set(self.basis) - _BASIS_CHARS:
            raise RunnerRefused("leg_budget_invalid", "basis")
        if self.seconds > MAX_BUDGET_SECONDS:
            raise RunnerRefused("leg_budget_invalid", "too_long")

    @property
    def seconds(self) -> float:
        per_call = self.requests_per_call * float(self.per_request_s) + float(
            self.backoff_per_call_s
        )
        return self.calls * per_call + float(self.margin_s)

    @classmethod
    def daemon_calls(
        cls,
        calls: int,
        *,
        basis: str,
        typed: bool = True,
        raw: bool = False,
        margin_s: float = LEG_MARGIN_SECONDS,
    ) -> LegBudget:
        """The budget of ``calls`` daemon-zone calls: a typed-output call with its output and
        transient retries and their backoff; otherwise an embedding call through the product
        client (``EMBED_REQUESTS_PER_CALL`` requests), or with ``raw`` one raw request."""
        if typed and raw:
            raise RunnerRefused("leg_budget_invalid", "typed_and_raw")
        if typed:
            requests = typed_requests_per_call()
        else:
            requests = 1 if raw else EMBED_REQUESTS_PER_CALL
        return cls(
            calls=calls,
            requests_per_call=requests,
            per_request_s=daemon_request_limit(),
            margin_s=margin_s,
            basis=basis,
            backoff_per_call_s=(
                typed_attempts_per_call() * transient_backoff_per_attempt() if typed else 0.0
            ),
        )

    def as_data(self) -> dict[str, object]:
        return {
            "calls": self.calls,
            "requests_per_call": self.requests_per_call,
            "per_request_s": float(self.per_request_s),
            "margin_s": float(self.margin_s),
            "backoff_per_call_s": float(self.backoff_per_call_s),
            "seconds": self.seconds,
            "basis": self.basis,
        }
