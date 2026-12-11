"""Glue the live tests share: bind a harness, launcher and layer into a ``LegCall``.

**Leg budgets (fixL5, fixL6; S-19 PT-2).** Every leg ``bind_legs`` runs gets a ``LegBudget``.
The budget is sized from the calls the leg makes (``proving.runner.budget``), so a series is
never killed by a fixed constant. A typed-output call counts the product's output retries, its
transient retries and their backoff; a raw embedding request counts once. A leg listed in
``LEG_CALLS`` declares its daemon calls from its own arguments or its fixtures:

* ``legs_pt1.series``: ``n`` typed-output calls;
* ``legs_pt1.window_series``: ``per_prompt`` x the prompts of ``role`` -- or x the pinned
  ``prompts`` (comma-separated ids) when the leg is given them, the exact set it calls;
* ``legs_pt2_pt4.transcribe_pages``: one call per page of the PT-4 ground truth;
* ``legs_pt5.embed_window`` and ``legs_pt5.throughput``: ``batches`` embedding requests;
* ``legs_pt5.nan_and_dimension``: at most ``fixtures`` embedding requests;
* ``legs_pt5.crop_recall``: one request for the page text layers, plus one per crop of
  ``vision.crops_truth`` (the crops it pairs are a subset of those). Its requests are raw
  ``POST /api/embed`` calls (no client identity check), so it is budgeted at one request per
  call (``RAW_LEGS``, ``raw=True``), not the client's three.

A listed leg missing its argument is refused (``leg_budget_arg_missing``). Every other leg makes
at most a few daemon requests and gets ``UNLISTED_LEG_CALLS`` typed calls, recorded with basis
``unlisted_leg``.

**Reply names (S-19 security ruling section 2).** The reply-name payload of
``replynames.REPLY_NAME_LEGS`` is taken out of the leg report here, staged only after the host's
own canary scan scores 0 (``replynames.stage``), and replaced by counts and flags.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any, Final

from proving.cases.catalog import CaseSpec
from proving.cases.counts import LegCall, bracketed_leg_call
from proving.cases.harness import LiveHarness
from proving.cases.outcome import CaseOutcome, settle
from proving.cases.replynames import REPLY_NAME_LEGS
from proving.cases.replynames import stage as stage_reply_names
from proving.runner.budget import LegBudget
from proving.runner.compose import ComposeLauncher
from proving.runner.errors import RunnerRefused

__all__ = [
    "LEG_CALLS",
    "RAW_LEGS",
    "UNLISTED_LEG_CALLS",
    "bind_legs",
    "conclude_and_settle",
    "leg_budget",
]

UNLISTED_LEG_CALLS: Final = 2
PT4_TRUTH_ID: Final = "vision.ground_truth.pt4"
CROPS_TRUTH_ID: Final = "vision.crops_truth"


def _arg(args: Mapping[str, str], name: str, leg: str) -> int:
    try:
        value = int(args[name])
    except (KeyError, ValueError):
        raise RunnerRefused("leg_budget_arg_missing", f"{leg}:{name}") from None
    if value < 1:
        raise RunnerRefused("leg_budget_arg_missing", f"{leg}:{name}")
    return value


def _role_prompts(role: str) -> int:
    from martes.llm import package_prompt_registry  # noqa: PLC0415 - product, lazily

    registry = package_prompt_registry()
    count = sum(1 for pid in registry.ids() if registry.get(pid).role == role)
    if count < 1:
        raise RunnerRefused("leg_budget_arg_missing", f"role:{role}")
    return count


def _window_prompts(args: Mapping[str, str]) -> int:
    """The set ``legs_pt1.window_series`` calls: its pinned ``prompts`` (comma-separated ids)
    when it is given them -- the exact set the leg iterates -- else every prompt ``role`` binds.

    Mirrors the leg's own split (``legs_pt1.window_series``): an empty value is absent, and a
    value yields its non-empty ids. Counting the role instead would bill a pinned window at the
    live membership, which is the accounting error S10a's two new ingestion prompts exposed."""
    pinned = args.get("prompts", "")
    if pinned:
        return sum(1 for pid in pinned.split(",") if pid)
    return _role_prompts(args.get("role", ""))


def _pt4_pages() -> int:
    import json  # noqa: PLC0415

    from martes.fixtures.loader import package_fixture_manifest  # noqa: PLC0415

    truth = json.loads(package_fixture_manifest().load(PT4_TRUTH_ID).text())
    return len(truth["pages"])


def _crop_recall_requests() -> int:
    """``legs_pt5.crop_recall``: one embed of every page text layer, then at most one embed per
    shipped crop of the crops truth."""
    import json  # noqa: PLC0415

    from martes.fixtures.loader import package_fixture_manifest  # noqa: PLC0415

    truth = json.loads(package_fixture_manifest().load(CROPS_TRUTH_ID).text())
    return 1 + len(truth["crops"])


LEG_CALLS: Final[Mapping[str, tuple[Callable[[Mapping[str, str]], int], bool]]] = {
    "legs_pt1.series": (lambda a: _arg(a, "n", "legs_pt1.series"), True),
    "legs_pt1.window_series": (
        lambda a: _arg(a, "per_prompt", "legs_pt1.window_series") * _window_prompts(a),
        True,
    ),
    "legs_pt2_pt4.transcribe_pages": (lambda a: _pt4_pages(), True),
    "legs_pt5.embed_window": (lambda a: _arg(a, "batches", "legs_pt5.embed_window"), False),
    "legs_pt5.throughput": (lambda a: _arg(a, "batches", "legs_pt5.throughput"), False),
    "legs_pt5.nan_and_dimension": (
        lambda a: _arg(a, "fixtures", "legs_pt5.nan_and_dimension"),
        False,
    ),
    "legs_pt5.crop_recall": (lambda a: _crop_recall_requests(), False),
}
"""leg -> (daemon calls from the leg's arguments, typed output with retries?)."""

RAW_LEGS: Final = frozenset({"legs_pt5.crop_recall"})
"""Legs whose daemon calls are single raw requests (``LegBudget.daemon_calls(raw=True)``)."""


def leg_budget(leg: str, args: Mapping[str, str]) -> LegBudget:
    """The ``LegBudget`` of one leg run (see the module docstring)."""
    listed = LEG_CALLS.get(leg)
    if listed is None:
        return LegBudget.daemon_calls(UNLISTED_LEG_CALLS, basis="unlisted_leg")
    count, typed = listed
    calls = count(args)
    return LegBudget.daemon_calls(calls, basis=f"{leg}={calls}", typed=typed, raw=leg in RAW_LEGS)


def bind_legs(h: LiveHarness, launcher: ComposeLauncher, layer: Path) -> LegCall:
    """``(leg, label, args) -> report`` over ``LiveHarness.run_leg`` (test-runner). Every leg
    whose window the case reads in the daemon log is bracketed by two read-only host
    ``GET /api/version`` requests (``counts.bracketed_leg_call``; S-17 security ruling 3)."""

    def call(leg: str, label: str, args: Mapping[str, str]) -> Mapping[str, Any] | None:
        budget = leg_budget(leg, args)
        report = h.run_leg(launcher, leg, label=label, args=args, layer=layer, budget=budget).report
        if leg in REPLY_NAME_LEGS and isinstance(report, Mapping):
            # the reply-name payload never reaches the case outcome: staged (canary-gated) or not
            return stage_reply_names(
                report,
                canaries=h.session.canaries(),
                evidence=h.evidence_directory(),
                run_id=h.run_id,
                label=label,
            )
        return report

    return bracketed_leg_call(call, case_id=h.case_id)


def conclude_and_settle(
    h: LiveHarness, spec: CaseSpec, outcome: CaseOutcome, *, image: str | None = "test_runner"
) -> None:
    """Record the outcome against the image that ran it (``None``: host only), then settle it."""
    settle(h.conclude(spec, outcome, image=image))
