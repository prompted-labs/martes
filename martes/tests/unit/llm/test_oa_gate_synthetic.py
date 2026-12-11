"""The synthetic-document egress limb (plan S69; design §1.4; round 8 §2; 8e §8; F72).

A document row names no DOI and carries no OA record. It is decided by a code-owned limb that
runs **before** the openness condition, entered only on ``row.document_origin is not None``.
This file pins the limb against the two ways it could go wrong:

* **too loose** — a row that names a DOI, an OA status, an unknown origin kind, a wrong
  statement, or an ill-formed authorship/id must refuse, each under its own counter label; a
  document row without the marker must still take the OA path and refuse ``oa_status_not_open``;
* **crashing** — a flat-string ``document_origin`` must refuse ``document_origin_unknown``
  rather than raising ``AttributeError`` (F72).

And against the regression that matters most: **a DOI row's decision must be byte-unchanged**.
That is proved differentially against a copy of the frozen pre-change DOI branch, over the full
``oa_status`` × ``digest_source`` × ``licence`` × ``attestation`` matrix, not by reading code.

The allow is proved at the seam, twice: a recording transport shows zero calls across every
refusal and exactly one on the allow; and the real metered client shows the allow writes one
``llm_call_ledger`` row — the egress ledger records it.
"""

from __future__ import annotations

import asyncio
from typing import Any

import pytest
from llm_support import REMOTE_TAG, Engine, LoopbackDaemon, tool_reply

from martes.agents.ingestion import chat_ingestion
from martes.contracts import ExtractionReply
from martes.contracts.inbox_job import DocumentOrigin, InboxJob, InboxOaLocation
from martes.contracts.provider import OA_OPEN_STATUSES
from martes.llm import ChatResult, DaemonClient, OaEgressRefused, gate
from martes.llm.oa_gate import (
    ALLOW_BASIS,
    DOCUMENT_ALLOW_BASIS,
    DOCUMENT_ALLOW_WORDING,
    oa_egress_allowed,
    require_oa_egress,
    valid_attestation,
)
from martes.obs.counters import counters_delta, counters_snapshot, series_by

DOI = "10.1234/example"
TS = "2026-12-07T00:00:00Z"
DOCUMENT_ID = "doc_" + "c" * 32
STATEMENT = "synthetic-document-v1"

_ATTESTATION: dict[str, Any] = {
    "operator_rights_attested": True,
    "operator_rights_attested_by": "operator-1",
    "operator_rights_attested_at": TS,
    "operator_rights_statement": "licensed-copy-v1",
}


# ---- row builders ------------------------------------------------------------------------


def _oa_row(**over: Any) -> InboxJob:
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
    values: dict[str, Any] = {"digest_source": "operator_local", "license": None, **_ATTESTATION}
    values.update(over)
    return _oa_row(**values)


def _origin(**over: Any) -> DocumentOrigin:
    values: dict[str, Any] = {
        "kind": "synthetic",
        "document_id": DOCUMENT_ID,
        "statement": STATEMENT,
        "authored_by": "operator-1",
    }
    values.update(over)
    return DocumentOrigin(**values)


def _document(**over: Any) -> InboxJob:
    """A valid document row: no DOI, no OA record, only the nested origin."""
    values: dict[str, Any] = {
        "job_id": "inbox:run1:2",
        "doi": None,
        "doi_verified_by": None,
        "resolver": None,
        "oa_status": None,
        "license": None,
        "oa_location": None,
        "document_origin": _origin(),
        "location_query_stripped": False,
        "sha256": "b" * 64,
        "byte_length": 4096,
        "digest_source": "operator_local",
        "fetch_run_id": "run1",
        "evidence_id": "ev-document-1",
        "created_at": TS,
        "contract_version": "martes.inbox/2",
    }
    values.update(over)
    return InboxJob(**values)


def _row_values(**over: Any) -> dict[str, Any]:
    """A document row's field values as a dict, for ``model_construct`` (unvalidated) rows."""
    row = _document()
    values = {name: getattr(row, name) for name in InboxJob.model_fields}
    values.update(over)
    return values


def _constructed_origin(**over: Any) -> DocumentOrigin:
    """An origin built without validation, for shapes ``DocumentOrigin`` refuses to construct."""
    values = {name: getattr(_origin(), name) for name in DocumentOrigin.model_fields}
    values.update(over)
    return DocumentOrigin.model_construct(**values)


# ---- the limb, branch by branch ----------------------------------------------------------


def test_a_document_row_is_allowed() -> None:
    row = _document()
    assert oa_egress_allowed(row) == (True, None)
    require_oa_egress(row)  # does not raise


def test_a_document_row_without_the_marker_takes_the_oa_path_and_refuses() -> None:
    """The limb is entered on ``document_origin is not None``, not on ``doi is None``."""
    row = InboxJob.model_construct(**_row_values(document_origin=None))
    assert oa_egress_allowed(row) == (False, "oa_status_not_open")


def test_the_allow_requires_the_code_owned_statement() -> None:
    wrong = InboxJob.model_construct(
        **_row_values(document_origin=_constructed_origin(statement="licensed-copy-v1"))
    )
    assert oa_egress_allowed(wrong) == (False, "document_statement_mismatch")
    assert oa_egress_allowed(_document()) == (True, None)


def test_an_unknown_kind_refuses() -> None:
    row = InboxJob.model_construct(
        **_row_values(document_origin=_constructed_origin(kind="scraped"))
    )
    assert oa_egress_allowed(row) == (False, "document_origin_unknown")


def test_a_flat_string_origin_refuses_rather_than_raising() -> None:
    """F72: a malformed origin is a refusal, never an ``AttributeError`` the seam cannot map."""
    row = InboxJob.model_construct(**_row_values(document_origin="synthetic"))
    assert oa_egress_allowed(row) == (False, "document_origin_unknown")


@pytest.mark.parametrize("authored_by", [" ", "\t", "  \t ", ""])
def test_whitespace_authorship_refuses(authored_by: str) -> None:
    """A whitespace-only attester is not an attester; stripping decides, not ``len``."""
    row = InboxJob.model_construct(
        **_row_values(document_origin=_constructed_origin(authored_by=authored_by))
    )
    assert oa_egress_allowed(row) == (False, "document_authorship_invalid")


def test_a_malformed_document_id_refuses() -> None:
    row = InboxJob.model_construct(
        **_row_values(document_origin=_constructed_origin(document_id="doc_nothex"))
    )
    assert oa_egress_allowed(row) == (False, "document_authorship_invalid")


def test_a_row_carrying_both_a_doi_and_an_origin_refuses() -> None:
    row = InboxJob.model_construct(**_row_values(doi=DOI))
    assert oa_egress_allowed(row) == (False, "document_row_carries_doi")


def test_a_document_row_carrying_an_oa_status_refuses() -> None:
    row = InboxJob.model_construct(**_row_values(oa_status="gold"))
    assert oa_egress_allowed(row) == (False, "document_row_carries_oa_status")


# The five refusal codes, each with one row that reaches it. Shared by the counter, the
# transport and the "authors nothing" tests so the three cannot drift.
_REFUSALS: list[tuple[str, InboxJob]] = [
    (
        "document_row_carries_doi",
        InboxJob.model_construct(**_row_values(doi=DOI)),
    ),
    (
        "document_row_carries_oa_status",
        InboxJob.model_construct(**_row_values(oa_status="gold")),
    ),
    (
        "document_origin_unknown",
        InboxJob.model_construct(**_row_values(document_origin="synthetic")),
    ),
    (
        "document_statement_mismatch",
        InboxJob.model_construct(
            **_row_values(document_origin=_constructed_origin(statement="licensed-copy-v1"))
        ),
    ),
    (
        "document_authorship_invalid",
        InboxJob.model_construct(
            **_row_values(document_origin=_constructed_origin(authored_by=" "))
        ),
    ),
]


@pytest.mark.parametrize(("reason", "row"), _REFUSALS, ids=[code for code, _ in _REFUSALS])
def test_a_refusal_increments_the_counter_under_its_own_reason(reason: str, row: InboxJob) -> None:
    assert oa_egress_allowed(row) == (False, reason)
    before = counters_snapshot()
    with pytest.raises(OaEgressRefused) as caught:
        require_oa_egress(row)
    assert caught.value.reason_code == reason
    delta = counters_delta(before, counters_snapshot())
    assert series_by(delta, "oa_egress_refused_count", "reason") == {reason: 1}


@pytest.mark.parametrize(("reason", "row"), _REFUSALS, ids=[code for code, _ in _REFUSALS])
def test_the_limb_authors_nothing_on_the_row(reason: str, row: InboxJob) -> None:
    """No OA status (or any other field) is written: the gate decides, it does not record."""
    before = dict(row.__dict__)
    oa_egress_allowed(row)
    assert dict(row.__dict__) == before


# ---- the DOI branch is byte-unchanged ----------------------------------------------------


def _baseline_doi_decision(row: InboxJob) -> tuple[bool, str | None]:
    """The pre-change DOI branch, copied verbatim from the frozen S32 condition.

    ``oa_egress_allowed``'s DOI path must stay unchanged by the document limb; this copy is the
    differential oracle. It is a copy of the *code*, not of the old binary — the evidence records
    that limit honestly.
    """
    if row.oa_status not in OA_OPEN_STATUSES:
        return False, "oa_status_not_open"
    if row.digest_source == "oa_location":
        if row.license is None:
            return False, "licence_unknown"
        return True, None
    if not row.operator_rights_attested:
        return False, "operator_licence_unestablished"
    if not valid_attestation(row):
        return False, "operator_attestation_invalid"
    return True, None


def _doi_matrix() -> list[tuple[str, InboxJob]]:
    cases: list[tuple[str, InboxJob]] = []
    statuses = sorted(OA_OPEN_STATUSES) + ["closed"]
    for oa_status in statuses:
        for digest_source in ("oa_location", "operator_local"):
            for license_value in (None, "cc-by-4.0"):
                for attestation in ("absent", "valid", "invalid"):
                    values: dict[str, Any] = {
                        "oa_status": oa_status,
                        "digest_source": digest_source,
                        "license": license_value,
                    }
                    if attestation == "valid":
                        values.update(_ATTESTATION)
                    elif attestation == "invalid":
                        values.update(
                            {
                                "operator_rights_attested": True,
                                "operator_rights_attested_by": None,
                                "operator_rights_attested_at": None,
                                "operator_rights_statement": None,
                            }
                        )
                    label = "/".join((oa_status, digest_source, str(license_value), attestation))
                    cases.append((label, InboxJob.model_construct(**_oa_row().__dict__ | values)))
    return cases


_DOI_MATRIX = _doi_matrix()


@pytest.mark.parametrize(("label", "row"), _DOI_MATRIX, ids=[label for label, _ in _DOI_MATRIX])
def test_a_doi_rows_decision_is_unchanged(label: str, row: InboxJob) -> None:
    assert row.document_origin is None  # every matrix row is on the DOI path
    assert oa_egress_allowed(row) == _baseline_doi_decision(row)


def test_the_matrix_covers_every_oa_status_and_both_branches() -> None:
    """The matrix test is only meaningful if it reaches both branches and every status."""
    assert {row.oa_status for _, row in _DOI_MATRIX} == set(OA_OPEN_STATUSES) | {"closed"}
    assert {row.digest_source for _, row in _DOI_MATRIX} == {
        "oa_location",
        "operator_local",
    }
    assert len(_DOI_MATRIX) == (len(OA_OPEN_STATUSES) + 1) * 2 * 2 * 3


# ---- the seam: zero transport calls across the refusals, one on the allow -----------------


class RecordingChat:
    """The ingestion call site's collaborator: records every call and returns a typed reply."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, str]] = []

    async def chat(self, role: str, prompt_id: str, granted: Any) -> ChatResult:
        self.calls.append((role, prompt_id))
        return ChatResult(
            output=ExtractionReply(
                input="martes.prompt_input.extraction/1",
                profile_id="profile.m3.1",
                publication_id="pub_" + "a" * 32,
                items=[],
            ),
            role=role,
            model_tag=REMOTE_TAG,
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


def _pass(run_id: str = "run1") -> gate.GatePass:
    return gate.GatePass(run_id=run_id, payload=("a document",), _mint=gate._MINT)


def _call(chat: RecordingChat, row: InboxJob) -> ChatResult:
    return asyncio.run(
        chat_ingestion(
            chat,
            role="extract",
            prompt_id="martes.prompt.extraction",
            granted=_pass(),
            row=row,
        )
    )


@pytest.mark.parametrize(("reason", "row"), _REFUSALS, ids=[code for code, _ in _REFUSALS])
def test_a_refused_document_row_reaches_no_transport(reason: str, row: InboxJob) -> None:
    chat = RecordingChat()
    with pytest.raises(OaEgressRefused) as caught:
        _call(chat, row)
    assert caught.value.reason_code == reason
    assert chat.calls == []


def test_an_allowed_document_row_reaches_the_transport_once() -> None:
    chat = RecordingChat()
    result = _call(chat, _document())
    assert chat.calls == [("ingestion", "martes.prompt.extraction")]
    assert isinstance(result.output, ExtractionReply)


# ---- the egress ledger records the allow -------------------------------------------------


def test_the_document_allow_writes_one_egress_ledger_row(engine: Engine, run: str) -> None:
    """The allow is not just a boolean: the metered call happens and the ledger records it."""

    async def scenario(client: DaemonClient, daemon: LoopbackDaemon) -> None:
        daemon.chat_replies.append(
            tool_reply(
                REMOTE_TAG,
                {
                    "input": "martes.prompt_input.extraction/1",
                    "profile_id": "profile.m3.1",
                    "publication_id": "pub_" + "a" * 32,
                    "items": [],
                },
            )
        )
        granted = gate.GatePass(run_id=run, payload=("a document",), _mint=gate._MINT)
        result = await chat_ingestion(
            client,
            role="extract",
            prompt_id="martes.prompt.extraction",
            granted=granted,
            row=_document(),
        )
        assert isinstance(result.output, ExtractionReply)

    daemon = engine.run(scenario)
    posts = [request for request in daemon.requests if request.path == "/v1/chat/completions"]
    assert len(posts) == 1
    (record,) = engine.rows()
    assert (record.role, record.prompt_id, record.status) == (
        "ingestion",
        "martes.prompt.extraction",
        "ok",
    )  # fmt: skip


# ---- the pinned allow basis --------------------------------------------------------------


def test_the_document_allow_basis_names_the_authored_document_never_verified() -> None:
    assert DOCUMENT_ALLOW_BASIS == "authored_document"
    assert "verified" not in DOCUMENT_ALLOW_BASIS
    assert str(DOCUMENT_ALLOW_BASIS) != str(ALLOW_BASIS)
    assert (
        DOCUMENT_ALLOW_WORDING
        == "operator attested authorship of the supplied document — not verified"
    )
