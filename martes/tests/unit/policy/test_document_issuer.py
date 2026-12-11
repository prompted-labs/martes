"""``DocumentIssuer``: the mint is the egress predicate, run-bound and row-bound (S88).

``admitting`` is the product's only path to a ``DocumentPass``. These tests hold its five
refusals, in the order the design pins them, and the constructor discipline that keeps a caller
from reaching the gate issuer:

* a non-``InboxJob`` is a ``TypeError``;
* an issuer outside its own run refuses ``document_issuer_run_mismatch``;
* a second mint in one run refuses ``document_pass_already_issued``;
* a row that is not a document row refuses ``document_pass_row_not_document`` (F-D3a), and the
  kind check precedes the egress predicate so a DOI row is never read for a document id;
* ``require_oa_egress`` **is** the mint predicate (F-D3b): a DOI-carrying, an ``oa_status``-
  carrying and a blank-authorship row each raise ``OaEgressRefused`` and bump
  ``oa_egress_refused_count``.

The malformed-origin row is deliberately in the first group, not the second: the seam's code and
the issuer's code answer two different questions (F-D20).
"""

from __future__ import annotations

import copy
import inspect
import pickle
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from martes.audit import AuditWriter, read_key_file
from martes.contracts.inbox_job import (
    SYNTHETIC_DOCUMENT_STATEMENT,
    DocumentOrigin,
    InboxJob,
    InboxOaLocation,
)
from martes.llm import DocumentIssuer, DocumentPass, DocumentPassRefused, OaEgressRefused
from martes.llm.gate import document_pass_minted
from martes.obs import run_scope
from martes.obs.counters import counters_delta, counters_snapshot, series_by
from martes.policy.data import load_policy_data
from martes.policy.gate import PolicyGate
from martes.state import Database, prepare_data_directory

RUN = "docrun1"
OTHER = "docrun2"
DOCUMENT_ID = "doc_" + "c" * 32
DOI = "10.1234/example"
TS = "2026-12-07T00:00:00Z"


# ---------------------------------------------------------------- row builders


def _origin(**over: Any) -> DocumentOrigin:
    values: dict[str, Any] = {
        "kind": "synthetic",
        "document_id": DOCUMENT_ID,
        "statement": SYNTHETIC_DOCUMENT_STATEMENT,
        "authored_by": "operator-1",
    }
    values.update(over)
    return DocumentOrigin(**values)


def _document(**over: Any) -> InboxJob:
    values: dict[str, Any] = {
        "job_id": "inbox:docrun1:2",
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
        "fetch_run_id": RUN,
        "evidence_id": "ev-document-s88",
        "created_at": TS,
        "contract_version": "martes.inbox/2",
    }
    values.update(over)
    return InboxJob(**values)


def _doi_row(**over: Any) -> InboxJob:
    values: dict[str, Any] = {
        "job_id": "inbox:docrun1:1",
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
        "document_origin": None,
        "location_query_stripped": False,
        "sha256": "c" * 64,
        "byte_length": 1234,
        "digest_source": "oa_location",
        "fetch_run_id": RUN,
        "evidence_id": "ev-acquire-9f2c1e",
        "created_at": TS,
        "contract_version": "martes.inbox/2",
    }
    values.update(over)
    return InboxJob(**values)


def _row_values(**over: Any) -> dict[str, Any]:
    row = _document()
    values = {name: getattr(row, name) for name in InboxJob.model_fields}
    values.update(over)
    return values


def _constructed_origin(**over: Any) -> DocumentOrigin:
    values = {name: getattr(_origin(), name) for name in DocumentOrigin.model_fields}
    values.update(over)
    return DocumentOrigin.model_construct(**values)


# ---------------------------------------------------------------- fixtures


@pytest.fixture
def env(tmp_path: Path) -> Iterator[tuple[Database, AuditWriter, Any]]:
    data_dir = prepare_data_directory(tmp_path / "data")
    database = Database.open(data_dir)
    key_file = tmp_path / "keys" / "audit.key"
    audit = AuditWriter.from_key_file(database, key_file, data_dir=data_dir.root)
    key = read_key_file(key_file, data_dir=data_dir.root)
    try:
        yield database, audit, key
    finally:
        database.close()


def _issuer() -> DocumentIssuer:
    with run_scope(RUN):
        return DocumentIssuer(run_id=RUN)


# ---------------------------------------------------------------- the mint


def test_admitting_mints_a_document_pass_for_its_own_row(env: Any) -> None:
    with run_scope(RUN):
        granted = DocumentIssuer(run_id=RUN).admitting(_document())
    assert type(granted) is DocumentPass
    assert (granted.run_id, granted.document_id, granted.payload) == (RUN, DOCUMENT_ID, ())
    assert document_pass_minted(granted)


def test_a_second_mint_in_one_run_refuses(env: Any) -> None:
    with run_scope(RUN):
        issuer = DocumentIssuer(run_id=RUN)
        issuer.admitting(_document())
        with pytest.raises(DocumentPassRefused) as caught:
            issuer.admitting(_document())
    assert caught.value.reason_code == "document_pass_already_issued"


def test_a_non_inbox_row_is_a_type_error(env: Any) -> None:
    with run_scope(RUN):
        with pytest.raises(TypeError):
            DocumentIssuer(run_id=RUN).admitting("row")  # type: ignore[arg-type]


def test_the_mint_takes_no_text(env: Any) -> None:
    """F-D6: the one parameter is the row, and its annotation is ``InboxJob``."""
    with run_scope(RUN):
        issuer = DocumentIssuer(run_id=RUN)
    signature = inspect.signature(issuer.admitting, eval_str=True)
    parameters = list(signature.parameters.values())
    assert [parameter.name for parameter in parameters] == ["row"]
    assert parameters[0].annotation is InboxJob


# ---------------------------------------------------------------- the run binding


def test_an_issuer_outside_its_own_run_refuses_to_construct(env: Any) -> None:
    with run_scope(OTHER):
        with pytest.raises(DocumentPassRefused) as caught:
            DocumentIssuer(run_id=RUN)
    assert caught.value.reason_code == "document_issuer_run_mismatch"


def test_an_issuer_refuses_to_mint_under_another_run(env: Any) -> None:
    with run_scope(RUN):
        issuer = DocumentIssuer(run_id=RUN)
    with run_scope(OTHER):
        with pytest.raises(DocumentPassRefused) as caught:
            issuer.admitting(_document())
    assert caught.value.reason_code == "document_issuer_run_mismatch"


# ------------------------------------------------ the row-kind refusal (F-D3a, F-D20)


def test_a_doi_row_is_not_a_document_row(env: Any) -> None:
    with run_scope(RUN):
        with pytest.raises(DocumentPassRefused) as caught:
            DocumentIssuer(run_id=RUN).admitting(_doi_row())
    assert caught.value.reason_code == "document_pass_row_not_document"


def test_a_malformed_origin_is_the_issuers_row_not_document_code(env: Any) -> None:
    """F-D3a/F-D20: a malformed origin refuses at step (d), never an ``AttributeError``."""
    row = InboxJob.model_construct(**_row_values(document_origin="synthetic"))
    with run_scope(RUN):
        with pytest.raises(DocumentPassRefused) as caught:
            DocumentIssuer(run_id=RUN).admitting(row)
    assert caught.value.reason_code == "document_pass_row_not_document"


# ---------------------------------------------------------------- the egress predicate (F-D3b)


def _egress_refusals() -> list[tuple[str, InboxJob]]:
    return [
        ("document_row_carries_doi", InboxJob.model_construct(**_row_values(doi=DOI))),
        (
            "document_row_carries_oa_status",
            InboxJob.model_construct(**_row_values(oa_status="gold")),
        ),
        (
            "document_authorship_invalid",
            InboxJob.model_construct(
                **_row_values(document_origin=_constructed_origin(authored_by=" "))
            ),
        ),
    ]


@pytest.mark.parametrize(
    ("reason", "row"), _egress_refusals(), ids=[code for code, _ in _egress_refusals()]
)
def test_the_mint_predicate_is_the_egress_predicate(env: Any, reason: str, row: InboxJob) -> None:
    """F-D3b: replacing ``require_oa_egress`` with a direct mint lets these rows mint."""
    before = counters_snapshot()
    with run_scope(RUN):
        with pytest.raises(OaEgressRefused) as caught:
            DocumentIssuer(run_id=RUN).admitting(row)
    assert caught.value.reason_code == reason
    delta = counters_delta(before, counters_snapshot())
    assert series_by(delta, "oa_egress_refused_count", "reason") == {reason: 1}


def test_a_refused_mint_issues_nothing(env: Any) -> None:
    with run_scope(RUN):
        issuer = DocumentIssuer(run_id=RUN)
        with pytest.raises(OaEgressRefused):
            issuer.admitting(InboxJob.model_construct(**_row_values(doi=DOI)))
        # The one-shot latch is not spent by a refusal: a good row still mints.
        granted = issuer.admitting(_document())
    assert document_pass_minted(granted)


# ---------------------------------------------------------------- the constructor discipline


def test_the_issuer_holds_no_gate_issuer_and_cannot_be_copied(env: Any) -> None:
    issuer = _issuer()
    assert DocumentIssuer.__slots__ == ("_issued", "_run_id")
    assert not hasattr(issuer, "issue")
    assert not hasattr(issuer, "_gate_issuer")
    for operation in (copy.copy, copy.deepcopy, pickle.dumps):
        with pytest.raises(TypeError):
            operation(issuer)


def test_the_policy_gate_constructs_and_exposes_the_document_issuer(env: Any) -> None:
    """The one construction site: ``PolicyGate`` builds the issuer beside the other two."""
    database, audit, key = env
    data = load_policy_data()
    with run_scope(RUN):
        gate = PolicyGate(client=object(), audit=audit, key=key, run_id=RUN, data=data)  # type: ignore[arg-type]
        first = gate.document_issuer
        assert type(first) is DocumentIssuer
        assert gate.document_issuer is first
        assert id(first) != id(gate.render_issuer)
        granted = first.admitting(_document())
    assert document_pass_minted(granted)
