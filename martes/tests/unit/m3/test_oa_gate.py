"""The O-SEC-3 egress gate: the condition's four falsifiers and the transport seam (plan S32).

Amendment 12 §4 and ``security``'s ruling fix the condition; this file pins it against the
four falsifiers that would let the build drift, and proves the seam with a recording transport
rather than by reading the code:

1. too loose — a bare boolean attestation (``attested=1``, the other three absent) refuses
   ``operator_attestation_invalid``;
2. cross-branch leak — an ``oa_location`` row with ``license=NULL`` refuses ``licence_unknown``
   even when it carries a valid-looking attestation;
3. openness outranks attestation — a non-open ``oa_status`` refuses ``oa_status_not_open`` even
   with a complete attestation;
4. too strict — an ``operator_local`` row with an open status, ``license=NULL`` and a complete
   attestation **allows**.

Across the four refusals the ingestion call site makes **zero** transport calls; the allow
makes exactly one. The licence is never "verified": the allow basis is the attested one.
"""

from __future__ import annotations

import asyncio
from typing import Any

import pytest

from martes.agents.ingestion import chat_ingestion
from martes.cli.exit_codes import exit_code_for
from martes.contracts.extraction import Extraction
from martes.contracts.inbox_job import InboxJob, InboxOaLocation
from martes.llm import ChatResult, OaEgressRefused, gate
from martes.llm.oa_gate import ALLOW_BASIS, ALLOW_WORDING, oa_egress_allowed, require_oa_egress
from martes.obs.counters import counters_delta, counters_snapshot, m3_counter, series_by
from martes.orchestrate.failure import failure_of

DOI = "10.1234/example"
TS = "2026-12-07T00:00:00Z"

# A complete, well-formed attestation: the four ``operator_rights_*`` fields together.
_ATTESTATION: dict[str, Any] = {
    "operator_rights_attested": True,
    "operator_rights_attested_by": "operator-1",
    "operator_rights_attested_at": TS,
    "operator_rights_statement": "licensed-copy-v1",
}


def _row(**over: Any) -> InboxJob:
    """A valid, open ``oa_location`` row with a captured licence."""
    values: dict[str, Any] = {
        "job_id": "inbox:run1:1",
        "doi": DOI,
        "doi_verified_by": "crossref",
        "resolver": "unpaywall",
        "oa_status": "gold",
        "license": "cc-by-4.0",
        "oa_location": InboxOaLocation(
            host="example.org",
            scheme="https",
            url_without_query_or_fragment="https://example.org/paper.pdf",
        ),
        "location_query_stripped": False,
        "sha256": "a" * 64,
        "byte_length": 1234,
        "digest_source": "oa_location",
        "fetch_run_id": "run1",
        "evidence_id": "ev-acquire-9f2c1e",
        "created_at": TS,
        "contract_version": "martes.inbox/2",
    }
    values.update(over)
    return InboxJob(**values)


def _operator_local(**over: Any) -> InboxJob:
    """An ``operator_local`` row: the licence is neither required nor read, ``license`` is NULL."""
    values: dict[str, Any] = {"digest_source": "operator_local", "license": None, **_ATTESTATION}
    values.update(over)
    return _row(**values)


def _unvalidated(**over: Any) -> InboxJob:
    """A row built without validation, for the shapes the contract refuses to construct.

    A stored row can only reach a caller through ``read_inbox_job``, which re-validates; the
    gate still re-checks, so the falsifiers use ``model_construct`` to stand in for a legacy or
    hand-built row.
    """
    values = _row().model_dump()
    values.update(over)
    return InboxJob.model_construct(**values)


class RecordingChat:
    """The ingestion call site's collaborator: records every call and returns a typed reply."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, str]] = []

    async def chat(self, role: str, prompt_id: str, granted: Any) -> ChatResult:
        self.calls.append((role, prompt_id))
        return ChatResult(
            output=Extraction(
                profile_id="profile.m3.1", publication_id="pub_" + "a" * 32, items=[]
            ),
            role=role,
            model_tag="glm-5.3-flash:cloud",
            prompt_id=prompt_id,
            prompt_version="0.3.0",
            prompt_sha256="e" * 64,
            output_mode="tool",
            requests=1,
            input_tokens=0,
            output_tokens=0,
            call_ids=(),
            persist_text="never",
        )


def _call(chat: RecordingChat, row: InboxJob) -> ChatResult:
    """One ingestion call at the seam, with the gate pass the stage would hold."""
    granted = gate.GatePass(run_id="run1", payload=("a document",), _mint=gate._MINT)
    return asyncio.run(
        chat_ingestion(
            chat,
            role="extract",
            prompt_id="martes.prompt.extraction",
            granted=granted,
            row=row,
        )
    )


# ---- the condition, branch by branch ------------------------------------------------------


def test_openness_is_checked_first_for_every_row() -> None:
    assert oa_egress_allowed(_row()) == (True, None)
    assert oa_egress_allowed(_row(oa_status="closed")) == (False, "oa_status_not_open")
    # No attestation can upgrade a closed row.
    assert oa_egress_allowed(_operator_local(oa_status="closed")) == (
        False,
        "oa_status_not_open",
    )


def test_a_bare_boolean_attestation_is_refused_as_invalid() -> None:
    row = _unvalidated(
        digest_source="operator_local",
        license=None,
        operator_rights_attested=True,
        operator_rights_attested_by=None,
        operator_rights_attested_at=None,
        operator_rights_statement=None,
    )
    assert oa_egress_allowed(row) == (False, "operator_attestation_invalid")


def test_an_operator_local_row_without_an_attestation_is_unestablished() -> None:
    # The all-NULL operator_local row stays representable; the gate, not the table, refuses it.
    assert oa_egress_allowed(_row(digest_source="operator_local", license=None)) == (
        False,
        "operator_licence_unestablished",
    )


def test_a_declined_attestation_is_unestablished() -> None:
    values: dict[str, Any] = {
        "digest_source": "operator_local",
        "license": None,
        **_ATTESTATION,
        "operator_rights_attested": False,
    }
    assert oa_egress_allowed(_unvalidated(**values)) == (
        False,
        "operator_licence_unestablished",
    )


def test_an_oa_location_row_without_a_licence_refuses_even_with_an_attestation() -> None:
    row = _unvalidated(digest_source="oa_location", license=None, **_ATTESTATION)
    assert oa_egress_allowed(row) == (False, "licence_unknown")


def test_a_complete_operator_attestation_allows_without_a_licence() -> None:
    # The too-strict falsifier: refusing here re-imposes the provider's licence on the
    # operator's bytes, the category error the user's decision removed.
    assert oa_egress_allowed(_operator_local()) == (True, None)


# ---- the seam: zero transport calls across the four refusals, one on the allow ------------

# The four refusal shapes, each with the one reason the gate must name. Shared by the transport
# and counter tests so the two cannot drift.
_REFUSALS: list[tuple[InboxJob, str]] = [
    (_operator_local(oa_status="closed"), "oa_status_not_open"),
    (
        _unvalidated(digest_source="oa_location", license=None, **_ATTESTATION),
        "licence_unknown",
    ),
    (
        _row(digest_source="operator_local", license=None),
        "operator_licence_unestablished",
    ),
    (
        _unvalidated(
            digest_source="operator_local",
            license=None,
            operator_rights_attested=True,
            operator_rights_attested_by=None,
            operator_rights_attested_at=None,
            operator_rights_statement=None,
        ),
        "operator_attestation_invalid",
    ),
]


@pytest.mark.parametrize(("row", "reason"), _REFUSALS)
def test_a_refused_row_reaches_no_transport(row: InboxJob, reason: str) -> None:
    chat = RecordingChat()
    with pytest.raises(OaEgressRefused) as caught:
        _call(chat, row)
    assert caught.value.reason_code == reason
    assert chat.calls == []


def test_the_valid_attestation_reaches_the_transport_once() -> None:
    chat = RecordingChat()
    result = _call(chat, _operator_local())
    assert chat.calls == [("ingestion", "martes.prompt.extraction")]
    assert isinstance(result.output, Extraction)


# ---- the refusal record: an exit 6, a counter, and the honest basis -----------------------


def test_the_refusal_is_exit_six() -> None:
    refusal = OaEgressRefused("oa_status_not_open")
    assert refusal.exit_code == 6
    assert exit_code_for(refusal) == 6
    assert exit_code_for(OaEgressRefused("operator_attestation_invalid")) == 6
    # The composed run path reads the same code through ``failure_of``.
    assert failure_of(refusal).exit_code == 6


@pytest.mark.parametrize(("row", "reason"), _REFUSALS)
def test_a_refusal_increments_the_counter_under_its_own_reason(row: InboxJob, reason: str) -> None:
    """The labelled counter tells the four causes apart; a total would not."""
    before = counters_snapshot()
    with pytest.raises(OaEgressRefused):
        require_oa_egress(row)
    delta = counters_delta(before, counters_snapshot())
    assert series_by(delta, "oa_egress_refused_count", "reason") == {reason: 1}


def test_the_counter_label_enforces_the_reason_shape_not_the_four_literals() -> None:
    """Measured boundary of the landed label, not an assumption.

    ``m3_events.json`` declares ``labels: ["reason"]`` and ``counters.py`` binds ``reason`` to
    ``counter_reason_label``, a bounded snake_case *shape* (the registry's own note: "not a
    fixed list"). A malformed or absent reason is refused; a well-shaped reason outside the
    four is accepted. The gate cannot emit one of those: ``oa_egress_allowed`` returns only the
    four literals, so the label still distinguishes every refusal the gate can produce.
    """
    counter = m3_counter("oa_egress_refused_count")
    with pytest.raises(ValueError):
        counter.add(reason="Not A Reason")
    with pytest.raises(ValueError):
        counter.add()

    before = counters_snapshot()
    counter.add(reason="a_well_shaped_but_unlisted_reason")
    delta = counters_delta(before, counters_snapshot())
    assert series_by(delta, "oa_egress_refused_count", "reason") == {
        "a_well_shaped_but_unlisted_reason": 1
    }


def test_the_allow_basis_is_the_attested_one_never_verified() -> None:
    # No record may say a licence was verified: an allow names the attested basis only, and the
    # one permitted sentence says "not verified".
    assert ALLOW_BASIS == "operator_attestation"
    assert "verified" not in ALLOW_BASIS
    assert ALLOW_WORDING == "operator attested rights to the supplied copy — not verified"
