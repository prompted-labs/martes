"""The resolver adapters' widened candidate surface (S58; G2 amendment 20 §2 and §6).

The candidate rule is a pure function of the provider payload, so these tests read the
adapters' ``_locations`` seam directly: a synthetic body in, the ordered ``OaLocation`` tuple
out. No wire is opened and no provider is called. Both adapters are exercised because they
differ exactly in the fields the rule reads (``pdf_url``/``landing_page_url`` vs
``url_for_pdf``/``url_for_landing_page``/``url``).
"""

from __future__ import annotations

import asyncio
from collections.abc import Sequence
from typing import Any, Final

import pytest

from martes.audit import AuditWriter
from martes.contracts.provider import OaLocation
from martes.egress import EgressPolicy
from martes.egress.errors import DependencyUnavailable
from martes.egress.services import OpenAlexClient, UnpaywallClient

KEY: Final = "CANARY-s58-service-key-0123456789abcdef"
CONTACT: Final = "martes-contact@example.test"

LANDING: Final = "https://landing.stub.test/article"
OTHER_LANDING: Final = "https://landing.stub.test/other"
PDF_ONE: Final = "https://pmc.stub.test/pdf/one.pdf"
PDF_TWO: Final = "https://repo.stub.test/two.pdf"

_ADAPTERS: Final = ("openalex", "unpaywall")
_SERVICES: Final = {"openalex": "openalex", "unpaywall": "unpaywall"}


def _entry(
    adapter: str,
    *,
    pdf: str | None = None,
    landing: str | None = None,
    is_oa: bool | None = None,
) -> dict[str, Any]:
    """One location object in the adapter's own field naming."""
    if adapter == "openalex":
        entry: dict[str, Any] = {"pdf_url": pdf, "landing_page_url": landing}
    else:
        entry = {"url_for_pdf": pdf, "url_for_landing_page": landing, "url": landing}
    if is_oa is not None:
        entry["is_oa"] = is_oa
    return entry


def _body(
    adapter: str, *, best: dict[str, Any], entries: Sequence[dict[str, Any]] | None
) -> dict[str, Any]:
    """A synthetic provider body; ``entries=None`` omits the array entirely."""
    body: dict[str, Any] = {"best_oa_location": best}
    if entries is not None:
        body["locations" if adapter == "openalex" else "oa_locations"] = list(entries)
    return body


def _locations(
    adapter: str, body: dict[str, Any], policy: EgressPolicy, audit: AuditWriter
) -> tuple[OaLocation, ...]:
    client: OpenAlexClient | UnpaywallClient = (
        OpenAlexClient(policy=policy, audit=audit, api_key=KEY)
        if adapter == "openalex"
        else UnpaywallClient(policy=policy, audit=audit, email=CONTACT)
    )
    try:
        return client._locations(body)
    finally:
        asyncio.run(client.aclose())


def _urls(locations: Sequence[Any]) -> tuple[str, ...]:
    return tuple(location.url for location in locations)


# ------------------------------------------------------------------------ W3: the order


@pytest.mark.parametrize("adapter", _ADAPTERS)
def test_the_candidate_order_is_pdf_first_then_best_landing(
    adapter: str, policy: EgressPolicy, audit: AuditWriter
) -> None:
    """W3. Best = landing-only; the array carries the two files.

    The mutation -- concatenate best + array without the partition -- yields
    ``(landing, pdf#1, pdf#2)``. A best that carries a file contributes no landing at all.
    """
    best = _entry(adapter, landing=LANDING)
    array = [best, _entry(adapter, pdf=PDF_ONE), _entry(adapter, pdf=PDF_TWO)]

    ordered = _locations(adapter, _body(adapter, best=best, entries=array), policy, audit)

    assert _urls(ordered) == (PDF_ONE, PDF_TWO, LANDING)
    assert ordered[-1].url == LANDING  # the best landing is last

    with_file = _entry(adapter, pdf=PDF_ONE, landing=LANDING)
    only = _locations(adapter, _body(adapter, best=with_file, entries=[with_file]), policy, audit)
    assert _urls(only) == (PDF_ONE,)  # no landing page follows a best that carries a file


# ------------------------------------------------------------------------ W5: the filter


@pytest.mark.parametrize("adapter", _ADAPTERS)
def test_a_non_oa_location_is_not_a_candidate(
    adapter: str, policy: EgressPolicy, audit: AuditWriter
) -> None:
    """W5. An explicit ``is_oa: false`` is skipped, the best location included.

    The mutation -- drop the filter -- lets a non-OA URL enter the fetch set.
    """
    closed_best = _entry(adapter, pdf=PDF_ONE, is_oa=False)
    open_entry = _entry(adapter, pdf=PDF_TWO)

    ordered = _locations(
        adapter,
        _body(adapter, best=closed_best, entries=[closed_best, open_entry]),
        policy,
        audit,
    )
    assert _urls(ordered) == (PDF_TWO,)  # the closed best is skipped, the open entry remains

    only_closed = _locations(adapter, _body(adapter, best=closed_best, entries=None), policy, audit)
    assert only_closed == ()  # a record whose only location is non-OA contributes nothing


# ---------------------------------------------------------------------- W7: fail closed


@pytest.mark.parametrize("adapter", _ADAPTERS)
def test_a_malformed_location_faults_the_record(
    adapter: str, policy: EgressPolicy, audit: AuditWriter
) -> None:
    """W7. An array entry with an unusable URL is the service's invalid-response fault.

    The mutation -- swallow the error -- makes the malformed location vanish, which is the
    silent-discard path this rule refuses to introduce.
    """
    best = _entry(adapter, pdf=PDF_ONE)
    malformed = _entry(adapter, pdf="ftp://host/x")  # a scheme the zone never admits

    with pytest.raises(DependencyUnavailable) as caught:
        _locations(adapter, _body(adapter, best=best, entries=[best, malformed]), policy, audit)

    assert caught.value.service == _SERVICES[adapter]
    assert caught.value.reason_code == "dependency_response_invalid"


# ------------------------------------------------------------- the compatibility fallback


@pytest.mark.parametrize("adapter", _ADAPTERS)
def test_a_body_without_an_array_still_yields_its_best_location(
    adapter: str, policy: EgressPolicy, audit: AuditWriter
) -> None:
    """A payload with no array key (an older record shape) still yields the best location."""
    best = _entry(adapter, pdf=PDF_ONE, landing=LANDING)

    ordered = _locations(adapter, _body(adapter, best=best, entries=None), policy, audit)

    assert _urls(ordered) == (PDF_ONE,)
