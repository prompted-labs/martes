"""``RenderPass``, its run binding, and the vision seam's pass check (S85; F65-C/D, F78, F82,
F91, F92).

The pass is the one thing an image rides to a remote role. These tests hold the four properties
that make it a control rather than a container:

* **the type** — final, no ``__dict__``, refuses copy/pickle, ``payload_class == "paper"`` and
  ``persist_text == "never"``, and its ``__repr__`` prints neither the prompt document nor the
  image (F78's type half, SEC-R8-9);
* **the issuer holds no issuer** — ``RenderIssuer`` is a plain class with no ``GatePassIssuer``
  reachable through its slots, its class attributes or pickle, and no callable ``issue`` (F78);
* **the run binding** — a pass minted in run A is not admitted in run B, and an instance built
  around ``__init__`` is in no mint set (F82);
* **the page id re-derives** — ``rendering()`` refuses a shape-valid page id that is not
  ``page_id_for(publication_id, page, sha256(image))`` (F92, SEC-R8-15);
* **the four checkpoints** — removing ``_check_pass``'s branch yields ``GatePassMissing`` at the
  model layer (F65-C), and removing ``_shipped_content``'s branch yields
  ``pass_content_pass_part`` (F65-D); a ``GatePass`` admits prompt text but not an image, and a
  call with no pass refuses before the transport is reached (F91).
"""

from __future__ import annotations

import asyncio
import copy
import hashlib
import pickle
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from llm_support import mint_gate_pass
from pydantic_ai.messages import BinaryContent, UserContent
from test_llm_pass_binding import GOOD, Fake, agent, ledgered, output_call

from martes.audit import AuditWriter, read_key_file
from martes.contracts import RequestDerived
from martes.egress import DaemonPass, GatePassMissing, pass_scope
from martes.llm import ClassifierReply, gate
from martes.llm.binding import _shipped_content
from martes.llm.errors import GatePassRefused, PassContentRefused
from martes.llm.gate import (
    MAX_IMAGE_BYTES,
    GatePassIssuer,
    RenderIssuer,
    RenderPass,
    render_pass_admitted,
    render_pass_minted,
)
from martes.markdown.visuals import page_id_for, transcription_input
from martes.obs import run_scope
from martes.policy.gate import PolicyGate
from martes.state import Database, ensure_ledger

RUN_A = "renderruna"
RUN_B = "renderrunb"
PUBLICATION = "pub_" + "a" * 32
PAGE = 12
PAGE_NUMBER = 12
ROLE = "ingestion"
PROMPT_ID = "martes.prompt.transcription"
IMAGE = b"\x89PNG\r\n\x1a\nRENDERPASSIMAGE-bytes"
IMAGE_SHA = hashlib.sha256(IMAGE).hexdigest()
PAGE_ID = page_id_for(PUBLICATION, PAGE, IMAGE_SHA)
PROMPT_INPUT = transcription_input(PAGE_ID, PAGE_NUMBER)


@pytest.fixture(autouse=True)
def _ledger(database: Database) -> None:
    ensure_ledger(database)


def _render_kwargs(**overrides: Any) -> dict[str, Any]:
    fields: dict[str, Any] = {
        "run_id": RUN_A,
        "publication_id": PUBLICATION,
        "page": PAGE,
        "page_id": PAGE_ID,
        "page_number": PAGE_NUMBER,
        "image": IMAGE,
        "image_sha256": IMAGE_SHA,
        "prompt_input": PROMPT_INPUT,
        "role": ROLE,
        "prompt_id": PROMPT_ID,
        "_mint": gate._MINT,
    }
    fields.update(overrides)
    return fields


def _mint(**overrides: Any) -> RenderPass:
    return RenderPass(**_render_kwargs(**overrides))


def _issuer(run_id: str = RUN_A) -> RenderIssuer:
    return RenderIssuer(run_id=run_id)


def _render(issuer: RenderIssuer, **overrides: Any) -> RenderPass:
    kwargs: dict[str, Any] = {
        "publication_id": PUBLICATION,
        "page": PAGE,
        "page_number": PAGE_NUMBER,
        "image": IMAGE,
        "page_id": PAGE_ID,
        "role": ROLE,
        "prompt_id": PROMPT_ID,
    }
    kwargs.update(overrides)
    return issuer.rendering(**kwargs)


# ---------------------------------------------------------------- the type (F78, SEC-R8-9)


def test_a_render_pass_cannot_be_constructed_directly() -> None:
    with run_scope(RUN_A):
        for kwargs in (
            {k: v for k, v in _render_kwargs().items() if k != "_mint"},
            _render_kwargs(_mint=None),
            _render_kwargs(_mint=object()),
            _render_kwargs(_mint=True),
        ):
            with pytest.raises(TypeError):
                RenderPass(**kwargs)


def test_a_render_pass_cannot_be_subclassed() -> None:
    with pytest.raises(TypeError):

        class Sub(RenderPass):  # type: ignore[misc]
            pass


@pytest.mark.parametrize("operation", [copy.copy, copy.deepcopy, pickle.dumps])
def test_a_render_pass_is_never_copied_or_pickled(
    operation: Callable[[Any], Any],
) -> None:
    with run_scope(RUN_A):
        granted = _render(_issuer())
    with pytest.raises(TypeError):
        operation(granted)


def test_a_render_pass_is_paper_and_never_and_is_immutable() -> None:
    with run_scope(RUN_A):
        granted = _render(_issuer())
    assert granted.payload_class == "paper"
    assert granted.persist_text == "never"
    assert granted.page == PAGE and granted.page_id == PAGE_ID
    assert granted.image == IMAGE and granted.image_sha256 == IMAGE_SHA
    assert granted.prompt_input == PROMPT_INPUT
    assert granted.role == ROLE and granted.prompt_id == PROMPT_ID
    assert granted.run_id == RUN_A and granted.publication_id == PUBLICATION
    with pytest.raises(TypeError):
        vars(granted)  # no ``__dict__``: nothing can be hung off a minted pass
    for name in ("_run_id", "_image", "_prompt_input", "anything"):
        with pytest.raises(AttributeError):
            setattr(granted, name, "substituted")
        with pytest.raises(AttributeError):
            delattr(granted, name)


def test_a_render_pass_repr_names_neither_the_document_nor_the_image() -> None:
    with run_scope(RUN_A):
        granted = _render(_issuer())
    text = repr(granted)
    assert str(PAGE) in text and RUN_A in text
    assert PROMPT_INPUT not in text
    assert "RENDERPASSIMAGE" not in text


# ---------------------------------------------------------------- the issuer (F78)


def test_the_render_issuer_is_a_plain_class_holding_no_issuer() -> None:
    with run_scope(RUN_A):
        issuer = _issuer()
        # A value of every slot, and every class attribute, is not a GatePassIssuer.
        for slot in RenderIssuer.__slots__:
            value = object.__getattribute__(issuer, slot)
            assert not isinstance(value, GatePassIssuer)
        for name in dir(issuer):
            attribute = getattr(issuer, name, None)
            assert not isinstance(attribute, GatePassIssuer), name
            # No attribute reachable from the instance yields a callable ``issue``.
            assert not callable(getattr(attribute, "issue", None)), name
        assert not hasattr(issuer, "issue")
        with pytest.raises(TypeError):
            vars(issuer)  # no ``__dict__``
    for operation in (copy.copy, copy.deepcopy, pickle.dumps):
        with pytest.raises(TypeError):
            operation(issuer)


class _NoClassify:
    """A classifier client the render-issuer test never reaches (``PolicyGate`` only stores it)."""

    async def classify(self, request: RequestDerived) -> ClassifierReply:
        raise AssertionError("the render issuer is not reached by classifying")


def test_the_policy_gate_exposes_the_render_issuer(
    audit: AuditWriter, data_dir: Any, tmp_path: Path
) -> None:
    """F78's path: ``policy_gate.render_issuer`` mints, and carries no ``issue``."""
    key = read_key_file(tmp_path / "keys" / "audit.key", data_dir=data_dir.root)
    with run_scope(RUN_A):
        policy_gate = PolicyGate(client=_NoClassify(), audit=audit, key=key, run_id=RUN_A)
        issuer = policy_gate.render_issuer
        assert type(issuer) is RenderIssuer and not hasattr(issuer, "issue")
        granted = _render(issuer)
        assert render_pass_admitted(granted) is granted


def test_the_render_issuer_is_bound_to_its_run() -> None:
    with run_scope(RUN_A):
        with pytest.raises(GatePassRefused) as caught:
            RenderIssuer(run_id=RUN_B)
        assert caught.value.reason_code == "render_issuer_run_mismatch"
    with run_scope(RUN_A), pytest.raises(ValueError):
        RenderIssuer(run_id="Not A Run Id!")


# ---------------------------------------------------------------- the run binding (F82)


def test_a_render_pass_of_another_run_is_not_admitted() -> None:
    with run_scope(RUN_A):
        granted = _render(_issuer())
    assert render_pass_minted(granted)
    assert render_pass_admitted(granted) is None  # no run in progress
    with run_scope(RUN_B):
        assert render_pass_admitted(granted) is None
    with run_scope(RUN_A):
        assert render_pass_admitted(granted) is granted


def test_a_render_pass_built_around_init_is_not_minted() -> None:
    forged = DaemonPass.__new__(RenderPass)
    assert type(forged) is RenderPass
    assert not render_pass_minted(forged)
    assert render_pass_admitted(forged) is None


# ---------------------------------------------------------------- construction refusals


@pytest.mark.parametrize(
    "overrides",
    [
        pytest.param({"run_id": "Not A Run Id!"}, id="run-id-shape"),
        pytest.param({"publication_id": ""}, id="publication-empty"),
        pytest.param({"page": 0}, id="page-zero"),
        pytest.param({"page": True}, id="page-bool"),
        pytest.param({"page_number": 0}, id="page-number-zero"),
        pytest.param({"page_id": "not-a-page"}, id="page-id-shape"),
        pytest.param({"image": b""}, id="image-empty"),
        pytest.param({"image": b"not-a-png"}, id="image-not-png"),
        pytest.param({"image": b"\x89PNG\r\n\x1a\n" + b"x" * MAX_IMAGE_BYTES}, id="image-oversize"),
        pytest.param({"image_sha256": "0" * 64}, id="image-sha-mismatch"),
        pytest.param({"prompt_input": '{"input":"x"}'}, id="prompt-input-wrong"),
        pytest.param({"role": ""}, id="role-empty"),
        pytest.param({"prompt_id": ""}, id="prompt-id-empty"),
    ],
)
def test_render_pass_construction_refuses(overrides: dict[str, Any]) -> None:
    with run_scope(RUN_A):
        with pytest.raises((TypeError, ValueError)):
            _mint(**overrides)


# ---------------------------------------------------------------- the page id re-derives (F92)


def test_rendering_refuses_a_page_id_that_does_not_re_derive() -> None:
    with run_scope(RUN_A):
        issuer = _issuer()
        # A shape-valid id: 32 lowercase hex characters behind ``pg_``, but not this triple's id.
        shape_valid_wrong = "pg_" + "0" * 32
        with pytest.raises(ValueError) as caught:
            _render(issuer, page_id=shape_valid_wrong)
        assert str(caught.value) == "render_page_id_unresolved"
        # Another page's honest id for the same image is also refused.
        with pytest.raises(ValueError):
            _render(issuer, page_id=page_id_for(PUBLICATION, PAGE + 1, IMAGE_SHA))
        # The honest triple mints, and the issuer derives the hash and the document itself.
        granted = _render(issuer)
        assert granted.image_sha256 == IMAGE_SHA
        assert granted.prompt_input == transcription_input(PAGE_ID, PAGE_NUMBER)


def test_rendering_refuses_a_non_bytes_image() -> None:
    with run_scope(RUN_A):
        with pytest.raises(TypeError):
            _render(_issuer(), image="not bytes")


# ---------------------------------------------------------- the checkpoints (F65-C/D, F91)


def test_check_pass_admits_a_minted_render_pass_and_refuses_a_forged_one(
    database: Database,
) -> None:
    model = ledgered(database, Fake(output_call(GOOD)))
    with run_scope(RUN_A):
        granted = _render(_issuer())
        with pass_scope(granted):
            assert model._check_pass() is granted
        forged = DaemonPass.__new__(RenderPass)
        with pass_scope(forged):
            with pytest.raises(GatePassMissing):
                model._check_pass()


def test_shipped_content_reads_the_document_and_the_image() -> None:
    with run_scope(RUN_A):
        granted = _render(_issuer())
    assert _shipped_content(granted) == (
        frozenset(),
        frozenset({PROMPT_INPUT}),
        frozenset({(IMAGE, "image/png")}),
    )


def _run_agent(model: Any, content: Any) -> Any:
    async def main() -> Any:
        return await agent(model).run(content)

    return main()


def test_the_model_admits_the_render_document_and_image_and_a_gate_pass_admits_no_image(
    database: Database,
) -> None:
    """F65-D and F91 at the model layer: the image rides only the ``RenderPass``."""
    image_content: list[UserContent] = [
        PROMPT_INPUT,
        BinaryContent(data=IMAGE, media_type="image/png"),
    ]
    with run_scope(RUN_A):
        render_pass = _render(_issuer())
        fake = Fake(output_call(GOOD))
        model = ledgered(database, fake)

        async def admitted() -> Any:
            with pass_scope(render_pass):
                return await agent(model).run(image_content)

        result = asyncio.run(admitted())
        assert fake.calls == 1 and result.output.crop_id == "crop-1"

        # A GatePass admits the prompt document as text ...
        gate_pass = mint_gate_pass(RUN_A, PROMPT_INPUT)
        text_fake = Fake(output_call(GOOD))
        text_model = ledgered(database, text_fake)

        async def text_only() -> Any:
            with pass_scope(gate_pass):
                return await agent(text_model).run(PROMPT_INPUT)

        asyncio.run(text_only())
        assert text_fake.calls == 1

        # ... but the same pass cannot admit the image: the vision call refuses before the
        # transport is reached (zero inner calls).
        image_fake = Fake(output_call(GOOD))
        image_model = ledgered(database, image_fake)

        async def refused_image() -> None:
            with pass_scope(gate_pass):
                with pytest.raises(PassContentRefused) as caught:
                    await agent(image_model).run(image_content)
                assert caught.value.reason_code == "pass_content_user_prompt"

        asyncio.run(refused_image())
        assert image_fake.calls == 0


def test_a_document_pass_admits_a_text_payload_and_never_an_image(database: Database) -> None:
    """The same assertion for ``DocumentPass`` (S88): text rides, the image never does.

    The document pass sets ``fixtures=()`` and ``payload=granted.payload`` and no binaries, so a
    text-only call is admitted and a call carrying an image refuses at content binding.
    """
    with run_scope(RUN_A):
        document_pass = gate.DocumentPass(
            run_id=RUN_A,
            document_id="doc_" + "a" * 32,
            payload=(PROMPT_INPUT,),
            _mint=gate._MINT,
        )
        assert _shipped_content(document_pass) == (
            frozenset(),
            frozenset({PROMPT_INPUT}),
            frozenset(),
        )
        text_fake = Fake(output_call(GOOD))
        text_model = ledgered(database, text_fake)

        async def text_only() -> Any:
            with pass_scope(document_pass):
                return await agent(text_model).run(PROMPT_INPUT)

        asyncio.run(text_only())
        assert text_fake.calls == 1

        image_fake = Fake(output_call(GOOD))
        image_model = ledgered(database, image_fake)
        image_content: list[UserContent] = [
            PROMPT_INPUT,
            BinaryContent(data=IMAGE, media_type="image/png"),
        ]

        async def refused_image() -> None:
            with pass_scope(document_pass):
                with pytest.raises(PassContentRefused) as caught:
                    await agent(image_model).run(image_content)
                assert caught.value.reason_code == "pass_content_user_prompt"

        asyncio.run(refused_image())
        assert image_fake.calls == 0


def test_a_call_with_no_pass_refuses_before_transport(database: Database) -> None:
    fake = Fake(output_call(GOOD))
    model = ledgered(database, fake)

    async def main() -> None:
        with pytest.raises(GatePassMissing):
            await agent(model).run(PROMPT_INPUT)

    with run_scope(RUN_A):
        asyncio.run(main())
    assert fake.calls == 0
