"""``DocumentPass``, its issuer, and the document lane's pass seams (S88; F-D2/F-D5/F-D8/F-D19).

The document lane has no request text to judge, so its authorization basis is the admitted inbox
row. These tests hold the properties that make the pass a control rather than a container:

* **the type** — final, no ``__dict__``, refuses copy/pickle, ``payload_class == "paper"`` and
  ``persist_text == "never"``, ``str``-only payloads, and a ``__repr__`` that names the run and the
  document id and never a payload value;
* **the seal** — constructible only through the issuer's private mint, and an instance built
  around ``__init__`` (``DaemonPass.__new__``) is in no mint set and is refused by the predicate;
* **the run binding** — a pass minted in run A is not admitted in run B, and the issuer refuses to
  construct outside its own run;
* **the row binding** — ``admitted_pass_for_row`` is the one mutual-exclusion rule: a DOI row
  admits an admitted ``GatePass``, a document row admits only an admitted ``DocumentPass`` for its
  own ``document_id``, and a malformed origin refuses rather than raising;
* **the model layer** — a ``DocumentPass`` with a ``str`` payload is admitted (F-D7), an image can
  never ride it, and the pass binds the one model role the lane uses (F-D14).
"""

from __future__ import annotations

import asyncio
import copy
import pickle
from typing import Any

import pytest
from llm_support import LoopbackDaemon
from pydantic_ai.messages import BinaryContent, UserContent
from test_llm_pass_binding import GOOD, Fake, agent, output_call

from martes.agents.ingestion import INGESTION_ROLES
from martes.contracts import RequestDerived
from martes.contracts.inbox_job import (
    SYNTHETIC_DOCUMENT_STATEMENT,
    DocumentOrigin,
    InboxJob,
    InboxOaLocation,
)
from martes.egress import DaemonPass, pass_scope
from martes.egress.passes import PASS_KINDS
from martes.llm import (
    DOCUMENT_PASS_MODEL_ROLE,
    DaemonClient,
    DocumentPass,
    DocumentPassRefused,
    gate,
)
from martes.llm.binding import _shipped_content
from martes.llm.errors import PassContentRefused
from martes.llm.gate import (
    DocumentIssuer,
    admitted_pass_for_row,
    document_pass_admitted,
    document_pass_minted,
)
from martes.llm.ledger import CallLedger
from martes.llm.model import LedgeredModel
from martes.llm.prompts import package_prompt_registry
from martes.llm.roles import ROLE_SPECS, RoleBinding
from martes.obs import run_scope
from martes.obs.context import stage_context
from martes.state import Database, ensure_ledger
from martes.tools import REGISTRY

RUN_A = "docruna"
RUN_B = "docrunb"
DOCUMENT_A = "doc_" + "a" * 32
DOCUMENT_B = "doc_" + "b" * 32
PDF_SHA_A = "a" * 64
DOI = "10.1234/example"
TS = "2026-12-07T00:00:00Z"
PROMPT = "martes.prompt.crop_check"
REMOTE_TAG = "glm-5.3-flash:cloud"


@pytest.fixture(autouse=True)
def _ledger(database: Database) -> None:
    ensure_ledger(database)


# ---------------------------------------------------------------- row builders


def _origin(**over: Any) -> DocumentOrigin:
    values: dict[str, Any] = {
        "kind": "synthetic",
        "document_id": DOCUMENT_A,
        "statement": SYNTHETIC_DOCUMENT_STATEMENT,
        "authored_by": "operator-1",
    }
    values.update(over)
    return DocumentOrigin(**values)


def _document_row(**over: Any) -> InboxJob:
    values: dict[str, Any] = {
        "job_id": "inbox:runa:2",
        "doi": None,
        "doi_verified_by": None,
        "resolver": None,
        "oa_status": None,
        "license": None,
        "oa_location": None,
        "document_origin": _origin(),
        "location_query_stripped": False,
        "sha256": PDF_SHA_A,
        "byte_length": 4096,
        "digest_source": "operator_local",
        "fetch_run_id": RUN_A,
        "evidence_id": "ev-document-s88",
        "created_at": TS,
        "contract_version": "martes.inbox/2",
    }
    values.update(over)
    return InboxJob(**values)


def _doi_row(**over: Any) -> InboxJob:
    values: dict[str, Any] = {
        "job_id": "inbox:runa:1",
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
        "fetch_run_id": RUN_A,
        "evidence_id": "ev-acquire-9f2c1e",
        "created_at": TS,
        "contract_version": "martes.inbox/2",
    }
    values.update(over)
    return InboxJob(**values)


def _row_values(**over: Any) -> dict[str, Any]:
    """A document row's field values as a dict, for ``model_construct`` (unvalidated) rows."""
    row = _document_row()
    values = {name: getattr(row, name) for name in InboxJob.model_fields}
    values.update(over)
    return values


# ---------------------------------------------------------------- mint helpers


def _mint(*payload: str, run_id: str = RUN_A, document_id: str = DOCUMENT_A) -> DocumentPass:
    """A minted ``DocumentPass`` built with the issuer's private mint (the product path is the
    issuer; these tests mint directly, as ``llm_support.mint_gate_pass`` does for ``GatePass``)."""
    return gate.DocumentPass(
        run_id=run_id, document_id=document_id, payload=tuple(payload), _mint=gate._MINT
    )


def _pass_kwargs(**over: Any) -> dict[str, Any]:
    fields: dict[str, Any] = {
        "run_id": RUN_A,
        "document_id": DOCUMENT_A,
        "payload": (),
        "_mint": gate._MINT,
    }
    fields.update(over)
    return fields


# ---------------------------------------------------------------- the type (F-D2, F-D5, F-D19)


def test_a_document_pass_cannot_be_constructed_directly() -> None:
    with run_scope(RUN_A):
        for kwargs in (
            {k: v for k, v in _pass_kwargs().items() if k != "_mint"},
            _pass_kwargs(_mint=None),
            _pass_kwargs(_mint=object()),
            _pass_kwargs(_mint=True),
        ):
            with pytest.raises(TypeError):
                DocumentPass(**kwargs)


def test_a_document_pass_cannot_be_subclassed() -> None:
    with pytest.raises(TypeError):

        class Sub(DocumentPass):  # type: ignore[misc]
            pass


@pytest.mark.parametrize("operation", [copy.copy, copy.deepcopy, pickle.dumps])
def test_a_document_pass_is_never_copied_or_pickled(operation: Any) -> None:
    with run_scope(RUN_A):
        granted = _mint("text")
        with pytest.raises(TypeError):
            operation(granted)


def test_a_forged_document_pass_is_not_minted() -> None:
    """F-D2's second limb: ``DaemonPass.__new__`` builds an instance that is in no mint set."""
    with run_scope(RUN_A):
        forged = DaemonPass.__new__(DocumentPass)
        assert type(forged) is DocumentPass
        assert document_pass_minted(forged) is False
        assert document_pass_admitted(forged) is None
        # ... and a minted one is.
        assert document_pass_minted(_mint("text")) is True


def test_a_document_pass_rejects_a_non_str_payload() -> None:
    """F-D5: a request-derived value is refused by type, unlike a ``GatePass`` payload."""
    with run_scope(RUN_A):
        with pytest.raises(TypeError):
            DocumentPass(**_pass_kwargs(payload=(RequestDerived("x"),)))
        with pytest.raises(TypeError):
            DocumentPass(**_pass_kwargs(payload=(b"bytes",)))
        with pytest.raises(TypeError):
            _mint("text").carrying(RequestDerived("x"))  # type: ignore[arg-type]


def test_carrying_keeps_the_run_and_document_and_is_minted() -> None:
    with run_scope(RUN_A):
        granted = _mint("a")
        carried = granted.carrying("b", "c")
        assert (carried.run_id, carried.document_id, carried.payload) == (
            RUN_A,
            DOCUMENT_A,
            ("b", "c"),
        )
        assert document_pass_minted(carried)


@pytest.mark.parametrize("document_id", ["doc_XYZ", "doc_" + "a" * 31, "doc_" + "g" * 32, ""])
def test_a_document_pass_needs_the_document_id_shape(document_id: str) -> None:
    with run_scope(RUN_A):
        with pytest.raises(ValueError):
            DocumentPass(**_pass_kwargs(document_id=document_id))


def test_the_type_contract_is_paper_and_never() -> None:
    with run_scope(RUN_A):
        granted = _mint("text")
        assert granted.payload_class == "paper"
        assert granted.persist_text == "never"


def test_the_repr_names_run_and_document_and_no_payload() -> None:
    """F-D19: no payload value reaches a repr (OPS5)."""
    with run_scope(RUN_A):
        granted = _mint("ZQDOCPAYLOADCANARY")
        rendered = repr(granted)
        assert RUN_A in rendered and DOCUMENT_A in rendered
        assert "ZQDOCPAYLOADCANARY" not in rendered


def test_the_pass_kind_is_designed() -> None:
    assert DocumentPass.pass_kind == "DocumentPass"  # noqa: S105 - a pass kind, not a secret
    assert "DocumentPass" in PASS_KINDS


# ---------------------------------------------------------------- the run binding (F-D8)


def test_a_pass_minted_in_one_run_is_not_admitted_in_another() -> None:
    with run_scope(RUN_A):
        granted = _mint("text")
        assert document_pass_admitted(granted) is not None
    with run_scope(RUN_B):
        assert document_pass_admitted(granted) is None
    with run_scope(RUN_B):
        with pytest.raises(DocumentPassRefused) as caught:
            DocumentIssuer(run_id=RUN_A)
        assert caught.value.reason_code == "document_issuer_run_mismatch"


# ---------------------------------------------------------------- the row binding (F-D1, F-D17)


def test_a_doi_row_admits_only_an_admitted_gate_pass() -> None:
    with run_scope(RUN_A):
        row = _doi_row()
        gate_pass = gate.GatePass(run_id=RUN_A, _mint=gate._MINT)
        assert admitted_pass_for_row(gate_pass, row) is gate_pass
        assert admitted_pass_for_row(_mint("text"), row) is None
        assert admitted_pass_for_row(None, row) is None


def test_a_document_row_admits_only_a_matching_document_pass() -> None:
    with run_scope(RUN_A):
        row = _document_row()
        matching = _mint("text")
        assert admitted_pass_for_row(matching, row) is matching
        # Wrong kind: a GatePass never rides a document row.
        gate_pass = gate.GatePass(run_id=RUN_A, _mint=gate._MINT)
        assert admitted_pass_for_row(gate_pass, row) is None
        # Wrong document: id A's pass is not id B's pass.
        assert admitted_pass_for_row(_mint("text", document_id=DOCUMENT_B), row) is None


def test_a_malformed_origin_refuses_rather_than_raising() -> None:
    """F-D17: the type guard reads no attribute of an unvalidated origin."""
    with run_scope(RUN_A):
        row = InboxJob.model_construct(**_row_values(document_origin="synthetic"))
        assert admitted_pass_for_row(_mint("text"), row) is None
        assert admitted_pass_for_row(None, row) is None


def test_the_shipped_content_of_a_document_pass_is_its_payload_only() -> None:
    with run_scope(RUN_A):
        granted = _mint("table text")
        assert _shipped_content(granted) == (
            frozenset(),
            frozenset({"table text"}),
            frozenset(),
        )
        assert _shipped_content(_mint()) is None  # an empty payload has no content


# ---------------------------------------------------------------- the model layer (F-D7)


def _model(database: Database, fake: Fake, role: str = "ingestion") -> LedgeredModel:
    binding = RoleBinding(ROLE_SPECS[role], REMOTE_TAG, None, "site")
    return LedgeredModel(
        fake.model(),
        binding=binding,
        prompt=package_prompt_registry().get(PROMPT),
        output_mode="tool",
        ledger=CallLedger(database),
    )


def test_the_model_admits_a_document_pass_text_payload(
    database: Database, run: str
) -> None:
    """F-D7: the ``_check_pass`` and ``_shipped_content`` branches admit the pass's payload.

    Removing either branch reddens this: the first yields ``GatePassMissing``, the second
    ``pass_content_pass_part``.
    """
    granted = _mint("table text", run_id=run)
    fake = Fake(output_call(GOOD))
    model = _model(database, fake)

    async def admitted() -> Any:
        with pass_scope(granted):
            return await agent(model).run("table text")

    result = asyncio.run(admitted())
    assert fake.calls == 1
    assert result.output.crop_id == "crop-1"


def test_the_model_refuses_an_image_under_a_document_pass(database: Database, run: str) -> None:
    """The image rides no document pass: the branch sets no binaries (the corrected breadth)."""
    granted = _mint("table text", run_id=run)
    fake = Fake(output_call(GOOD))
    model = _model(database, fake)
    image_content: list[UserContent] = [
        "table text",
        BinaryContent(data=b"\x89PNG\r\n\x1a\ndocpass-image", media_type="image/png"),
    ]

    async def refused() -> None:
        with pass_scope(granted):
            await agent(model).run(image_content)

    with pytest.raises(PassContentRefused) as caught:
        asyncio.run(refused())
    assert caught.value.reason_code == "pass_content_user_prompt"
    assert fake.calls == 0


def test_an_empty_document_payload_refuses_as_pass_content_pass_part(
    database: Database, run: str
) -> None:
    granted = _mint(run_id=run)
    fake = Fake(output_call(GOOD))
    model = _model(database, fake)

    async def refused() -> None:
        with pass_scope(granted):
            await agent(model).run([])

    with pytest.raises(PassContentRefused) as caught:
        asyncio.run(refused())
    assert caught.value.reason_code == "pass_content_pass_part"
    assert fake.calls == 0


# ---------------------------------------------------------------- the role binding (F-D14)


def test_the_role_binding_is_the_ingestion_model_role(database: Database, run: str) -> None:
    """F-D14: the constant equals the registry's mapping for every ingestion agent role."""
    assert DOCUMENT_PASS_MODEL_ROLE == "ingestion"  # noqa: S105 - a role, not a secret
    assert {REGISTRY.model_role(role) for role in INGESTION_ROLES} == {DOCUMENT_PASS_MODEL_ROLE}


def test_chat_refuses_a_document_pass_under_another_role_before_remote_model(
    engine: Any, run: str
) -> None:
    """F-D14's early refusal: ``chat`` refuses before ``remote_model`` builds or dispatches."""
    granted = _mint("table text", run_id=run)
    daemon = LoopbackDaemon()
    reached: list[tuple[Any, ...]] = []

    def spy(*args: Any, **kwargs: Any) -> Any:
        reached.append((args, kwargs))
        raise AssertionError("document_pass_role_mismatch must precede remote_model")

    async def drive() -> None:
        async with daemon:
            client = await DaemonClient.start(
                engine.config(daemon),
                policy=engine.policy,
                audit=engine.audit,
                database=engine.database,
            )
            try:
                object.__setattr__(client, "remote_model", spy)
                with stage_context("extract"):
                    await client.chat("martes", PROMPT, granted)
            finally:
                await client.aclose()

    with pytest.raises(DocumentPassRefused) as caught:
        asyncio.run(drive())

    assert caught.value.reason_code == "document_pass_role_mismatch"
    assert reached == []


def test_the_per_request_check_refuses_a_non_ingestion_binding(
    database: Database, run: str
) -> None:
    """F-D14's backstop: ``_check_pass`` refuses a document pass under any other model role."""
    granted = _mint("table text", run_id=run)
    fake = Fake(output_call(GOOD))
    model = _model(database, fake, role="martes")

    async def refused() -> None:
        with pass_scope(granted):
            await agent(model).run("table text")

    with pytest.raises(DocumentPassRefused) as caught:
        asyncio.run(refused())
    assert caught.value.reason_code == "document_pass_role_mismatch"
    assert fake.calls == 0
