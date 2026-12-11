"""The helper-call audit: one ``helper_query`` row per outbound call, and the stage event
(manifest C3; S-87 registry; G1 amendment 2 §3; plan S-94).

**The audit row.** Exactly one row per outbound helper call — ``web_search``, ``fetch_page``,
``scholarly_search`` — with the closed key set ``{provider, query_id, counts}`` and no other
field the shape admits. ``query_id`` is martes-minted 32-hex, drawn at random per call, never
derived from the terms, the request or a provider echo; a provider-issued id is never used.
No query term, URL, path, header, body, title, snippet or provider-issued id may enter the
row — the kind's closed shape refuses them at the writer, and the tests pin that.

``provider`` naming, read carefully (obs/schema/m2_events.json, vocabularies.provider):
``brave`` on a ``fetch_page`` row means **the origin of the fetched URL** — the search provider
returned that URL in the same run — not the party that answered the fetch. The fetch's answer
came from whatever host the URL named; the row's provider names the provenance binding, which
is Brave's, for every ``fetch_page`` call.

**The stage event.** One ``helper_query`` line and one ``helper_query_count`` counter per
outbound call, per the S-87 registry: ``provider`` is a counter label and an audit-row value,
never a line field; the line carries ``duration_ms`` and, when failed, ``reason_code`` and
``error_type`` from the M2 vocabularies. A refused call that never dispatched (a cap, an empty
filtered query) makes no row — there was no outbound call to account — and still names its
failure on the line. A call that dispatched and then failed writes one row with ``counts`` zero:
it was paid for, so it is audited (S-99c F5).
"""

from __future__ import annotations

import secrets
import time
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Final

from martes.agents.helpers.errors import HelperRefused, MintingRefused
from martes.audit import AuditWriter
from martes.egress.errors import (
    DependencyAuthFailed,
    DependencyRateLimited,
    DependencyUnavailable,
    EgressRefused,
)
from martes.obs import counter, get_logger

__all__ = ["mint_query_id", "helper_call", "write_helper_query_row"]

_log = get_logger("martes.agents.helpers")

# failure_reason_code (M2 vocabulary) and error_type per failure class. A robots refusal is an
# ``EgressRefused`` carrying its own ruling reason code, so it passes through by that code.
_CLASS_FAILURES: Final[dict[type[BaseException], str]] = {
    DependencyUnavailable: "dependency_unavailable",
    DependencyAuthFailed: "dependency_auth_failed",
    DependencyRateLimited: "dependency_rate_limited",
    EgressRefused: "egress_refused",
    HelperRefused: "quota_exhausted",
    MintingRefused: "validation_failed",
}

# The helper-refusal instance codes the M2 ``failure_reason_code`` vocabulary admits as
# first-class values (an operational ruling, ADD). Only these pass through; every other
# HelperRefused or MintingRefused code keeps its class's mapped code below, so no off-vocabulary
# ``template_*``, ``property_unknown`` or ``url_not_provider_returned`` value reaches a line.
_ADMITTED_INSTANCE_CODES: Final = frozenset(
    {
        "brief_doi_unsourced",
        "brief_pointer_text",
        "brief_angle_mismatch",
        "query_empty",
        "page_cap",
        "query_cap",
    }
)

# The pre-dispatch HelperRefused codes: a cap, an empty query or a URL no search returned is a
# refusal of the call itself, without an outbound exchange, so no audit row exists for it.
_PRE_DISPATCH_CODES: Final = frozenset(
    {"query_cap", "page_cap", "query_empty", "url_not_provider_returned"}
)


def mint_query_id() -> str:
    """A martes-minted ``query_id``: 32 lowercase hex per call, never query-derived.

    32 hex is the shipped audit spec's own shape (S-87; manifest C3); the draw is random per
    call. The search client's own ``SearchResults.query_id`` is a shorter martes-minted
    marker and never fills this row: the row's id is this mint, whichever tool dispatched.
    """
    return secrets.token_hex(16)


def failure_reason_of(error: BaseException) -> tuple[str, str]:
    """The closed ``(reason_code, error_type)`` a stage failure is named with."""
    if (
        isinstance(error, (HelperRefused, MintingRefused))
        and error.reason_code in _ADMITTED_INSTANCE_CODES
    ):
        return error.reason_code, type(error).__name__
    for cls, reason in _CLASS_FAILURES.items():
        if isinstance(error, cls):
            if isinstance(error, EgressRefused):
                return error.reason_code, "EgressRefused"
            return reason, type(error).__name__
    return "internal_error", type(error).__name__


def should_write_row(error: BaseException | None, *, dispatched: bool) -> bool:
    """Whether the call's audit row is written.

    A dispatched call writes one — it was paid for and counted, so it must be auditable — unless
    the refusal came before the request went out (a cap, an empty query, a URL no search
    returned). A call that never dispatched writes none.
    """
    if not dispatched:
        return False
    return not (isinstance(error, HelperRefused) and error.reason_code in _PRE_DISPATCH_CODES)


@contextmanager
def helper_call(provider: str, *, audit: AuditWriter, run_id: str) -> Iterator[dict[str, object]]:
    """One outbound helper call's stage boundary: timing, the row, the line, the counter.

    The yielded dict is the call's scratch state: the tool sets ``dispatched = True`` before the
    outbound await (so a transport failure is still a dispatched call, not an invisible one) and
    ``query_id`` is the call's one martes-minted id. On clean exit the tool writes the ok row and
    this boundary writes the ok line and counter. On failure this boundary writes exactly one
    ``helper_query`` row with ``counts`` zero — a dispatched call was paid for, and without the
    row the audit cannot tell "no query" from "every query failed" (S-99c F5) — then the failed
    line and counter. A pre-dispatch refusal writes no row: there was no outbound exchange to
    account for.
    """
    scratch: dict[str, object] = {"dispatched": False, "query_id": mint_query_id()}
    started = time.monotonic()
    try:
        yield scratch
    except BaseException as error:  # noqa: BLE001 - every failure is named and closed
        duration = round((time.monotonic() - started) * 1000, 3)
        reason, error_type = failure_reason_of(error)
        if should_write_row(error, dispatched=bool(scratch["dispatched"])):
            write_helper_query_row(
                audit,
                run_id=run_id,
                provider=provider,
                query_id=str(scratch["query_id"]),
                counts=0,
            )
        counter("helper_query_count").add(outcome="failed", reason_code=reason, provider=provider)
        _log.error("helper_query", duration_ms=duration, reason_code=reason, error_type=error_type)
        raise
    duration = round((time.monotonic() - started) * 1000, 3)
    counter("helper_query_count").add(outcome="ok", provider=provider)
    _log.info("helper_query", duration_ms=duration)


def write_helper_query_row(
    audit: AuditWriter, *, run_id: str, provider: str, query_id: str, counts: int
) -> None:
    """The one ``helper_query`` row of one outbound call; the kind's shape validates the keys."""
    audit.append("helper_query", run_id=run_id, provider=provider, query_id=query_id, counts=counts)
