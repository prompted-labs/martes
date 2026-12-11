"""S28-14 (security R2-01): a caller cannot hand the gate its own notion of "shipped".

Every route by which a caller could supply what counts as shipped, and what refuses it:

* a manifest over the caller's own files -- ``FixtureManifest`` is built only by
  ``load_fixture_manifest``; a manifest over another root is not the package's, and neither
  ``StructuredInputPass(manifest=...)`` nor ``DaemonClient.start(fixtures=...)`` accepts it; its
  fixtures are refused by the pass, by the content check and by ``embed``;
* a subclass of the pass, a look-alike pass named ``StructuredInputPass``, or a pass object built
  without ``__init__`` -- the pass is final and every check is ``type(p) is StructuredInputPass``;
  its parts are re-verified against the package manifest at every request;
* a ``ShippedFixture`` built directly with the loader's token, a subclass of it, or a loaded one
  changed afterwards (bytes swapped, or its ``text`` method shadowed) -- the gate reads only
  bytes that hash, at that moment, to the package entry's SHA-256;
* a prompt registry or template of the caller's -- ``PromptRegistry`` is built only by
  ``load_prompt_registry``, ``DaemonClient.start(prompts=...)`` accepts only the package's, and
  ``LedgeredModel`` binds the package's own template or refuses (``prompt_not_shipped``).

Each forged route is refused before any inner model call and leaves no ledger row.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import shutil
from dataclasses import replace
from importlib.resources import files
from pathlib import Path
from typing import Any, ClassVar

import pytest
from llm_support import REMOTE_TAG, Engine, LoopbackDaemon
from pydantic import Field
from pydantic_ai import Agent
from pydantic_ai.messages import ModelMessage, ModelResponse, ToolCallPart
from pydantic_ai.models.function import AgentInfo, FunctionModel

from martes.config import ConfigInvalid
from martes.contracts import RequestDerived
from martes.contracts.crop_check import CropCheck
from martes.egress import DaemonPass, pass_scope
from martes.egress.errors import GatePassMissing
from martes.fixtures import loader
from martes.fixtures.loader import (
    FixtureManifest,
    ShippedFixture,
    load_fixture_manifest,
    package_content,
    package_fixture_manifest,
    package_text,
)
from martes.llm import DaemonClient, LedgeredModel, StructuredInputPass
from martes.llm.errors import LlmPathRefused, PassContentRefused
from martes.llm.ledger import CallLedger
from martes.llm.model import output_spec
from martes.llm.prompts import (
    PromptRegistry,
    load_prompt_registry,
    package_prompt_registry,
    package_template,
)
from martes.llm.roles import ROLE_SPECS, RoleBinding
from martes.state import Database, ensure_ledger, read_llm_calls

CANARY = "canary.request_text"
PROMPT = "martes.prompt.crop_check"
GOOD = {"crop_id": "crop-1", "content": "table", "is_complete": True, "issues": []}
REVEALED = RequestDerived("rank oxides from my private lab notebook").reveal()


@pytest.fixture(autouse=True)
def _ledger(database: Database) -> None:
    ensure_ledger(database)


class Fake:
    """A scripted inner model that answers with the good output and counts its calls."""

    def __init__(self) -> None:
        self.calls = 0

    def model(self) -> FunctionModel:
        def respond(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
            self.calls += 1
            return ModelResponse(parts=[ToolCallPart(info.output_tools[0].name, GOOD)])

        return FunctionModel(respond)


def ledgered(database: Database, fake: Fake) -> LedgeredModel:
    return LedgeredModel(
        fake.model(),
        binding=RoleBinding(ROLE_SPECS["ingestion"], REMOTE_TAG, None, "site"),
        prompt=package_prompt_registry().get(PROMPT),
        output_mode="tool",
        ledger=CallLedger(database),
    )


def agent(model: LedgeredModel) -> Agent[None, Any]:
    return Agent(
        model,
        output_type=output_spec(model.prompt.contract, model.output_mode),
        instructions=model.prompt.text,
    )


def forged_manifest(tmp_path: Path) -> FixtureManifest:
    """The probe: the canary's entry over the caller's own file, with its SHA-256 updated."""
    root = tmp_path / "fixtures"
    shutil.copytree(Path(str(files("martes.fixtures"))) / "canary", root / "canary")
    (root / "canary" / "request_text.txt").write_text(REVEALED)
    fragment = root / "canary" / "manifest.json"
    document = json.loads(fragment.read_text())
    document["entries"][0]["sha256"] = hashlib.sha256(REVEALED.encode()).hexdigest()
    fragment.write_text(json.dumps(document))
    return load_fixture_manifest(root)


def unchecked_pass(*parts: Any) -> StructuredInputPass:
    """A pass object built without ``__init__`` (so without its part checks)."""
    granted = object.__new__(StructuredInputPass)
    object.__setattr__(granted, "_parts", tuple(parts))
    return granted


def refused_before_any_call(
    database: Database, granted: Any, prompt: Any, reason: type[Exception], code: str | None
) -> None:
    fake = Fake()
    model = ledgered(database, fake)

    async def main() -> None:
        with pass_scope(granted):
            with pytest.raises(reason) as caught:
                await agent(model).run(prompt)
        if code is not None:
            assert getattr(caught.value, "reason_code", None) == code

    asyncio.run(main())
    assert fake.calls == 0 and read_llm_calls(database) == []


# ---------------------------------------------------------------- (a) a caller's manifest


def test_llm_forged_manifest_cannot_be_built_directly(tmp_path: Path) -> None:
    entry = package_fixture_manifest().get(CANARY)
    with pytest.raises(TypeError):
        FixtureManifest(tmp_path, {CANARY: entry})
    with pytest.raises(TypeError):
        FixtureManifest(tmp_path, {CANARY: entry}, package=True)


def test_llm_forged_manifest_is_not_the_package(tmp_path: Path) -> None:
    forged = forged_manifest(tmp_path)
    part = forged.load(CANARY)
    assert part.text() == REVEALED and not forged.is_package
    assert package_fixture_manifest().is_package
    assert package_content(part) is None
    with pytest.raises(TypeError):
        StructuredInputPass(part)
    with pytest.raises(TypeError):
        StructuredInputPass(part, manifest=forged)
    with pytest.raises(TypeError):
        StructuredInputPass(package_fixture_manifest().load(CANARY), manifest=forged)
    # The package manifest itself is accepted (callers that pass it keep working).
    StructuredInputPass(
        package_fixture_manifest().load(CANARY), manifest=package_fixture_manifest()
    )


def test_llm_forged_manifest_part_is_refused_by_the_content_check(
    database: Database, run: str, tmp_path: Path
) -> None:
    part = forged_manifest(tmp_path).load(CANARY)
    refused_before_any_call(
        database, unchecked_pass(part), [REVEALED], PassContentRefused, "pass_content_pass_part"
    )


def test_llm_forged_manifest_is_refused_by_the_embedding_path(
    engine: Engine, run: str, tmp_path: Path
) -> None:
    forged = forged_manifest(tmp_path)

    async def main() -> None:
        async with LoopbackDaemon() as daemon:
            config = engine.config(daemon)
            with pytest.raises(TypeError):
                await DaemonClient.start(
                    config,
                    policy=engine.policy,
                    audit=engine.audit,
                    database=engine.database,
                    fixtures=forged,
                )
            client = await engine.start(daemon)
            try:
                with pytest.raises(TypeError):
                    await client.embed([forged.load(CANARY)])
            finally:
                await client.aclose()
            assert "/api/embed" not in daemon.paths()

    asyncio.run(main())


def test_llm_forged_prompt_registry_is_refused(engine: Engine, run: str, tmp_path: Path) -> None:
    root = tmp_path / "prompts"
    shutil.copytree(Path(str(files("martes.prompts"))), root)
    registry = load_prompt_registry(root)
    assert not registry.is_package and package_prompt_registry().is_package
    with pytest.raises(TypeError):
        PromptRegistry({})

    async def main() -> None:
        async with LoopbackDaemon() as daemon:
            with pytest.raises(TypeError):
                await DaemonClient.start(
                    engine.config(daemon),
                    policy=engine.policy,
                    audit=engine.audit,
                    database=engine.database,
                    prompts=registry,
                )

    asyncio.run(main())


class _Wider(CropCheck):
    note: str = Field(default="", description=REVEALED)


@pytest.mark.parametrize(
    "change",
    [
        pytest.param({"text": REVEALED}, id="text"),
        pytest.param({"contract": _Wider}, id="contract"),
        pytest.param({"sha256": "0" * 64}, id="sha256"),
    ],
)
def test_llm_forged_prompt_template_is_refused(database: Database, change: dict[str, Any]) -> None:
    forged = replace(package_prompt_registry().get(PROMPT), **change)
    assert package_template(forged) is None
    with pytest.raises(LlmPathRefused) as caught:
        LedgeredModel(
            Fake().model(),
            binding=RoleBinding(ROLE_SPECS["ingestion"], REMOTE_TAG, None, "site"),
            prompt=forged,
            output_mode="tool",
            ledger=CallLedger(database),
        )
    assert caught.value.reason_code == "prompt_not_shipped"


# ---------------------------------------------------------------- (b) a caller's pass type


def test_llm_pass_cannot_be_subclassed() -> None:
    with pytest.raises(TypeError):

        class StructuredInputPass(_real_pass()):  # type: ignore[misc]
            pass_kind: ClassVar[str] = "StructuredInputPass"  # noqa: S105

    with pytest.raises(TypeError):
        type("StructuredInputPass", (_real_pass(),), {"pass_kind": "StructuredInputPass"})


def _real_pass() -> type[StructuredInputPass]:
    return StructuredInputPass


def test_llm_subclass_made_despite_finality_is_a_missing_pass(
    database: Database, run: str, engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Finality defeated in-process: the exact-type checks still refuse the subclass."""
    monkeypatch.setattr(_real_pass(), "__init_subclass__", classmethod(lambda cls: None))

    class StructuredInputPass(_real_pass()):  # type: ignore[misc]
        pass

    monkeypatch.undo()
    granted = StructuredInputPass(package_fixture_manifest().load(CANARY))
    refused_before_any_call(database, granted, [REVEALED], GatePassMissing, None)

    async def scenario(client: DaemonClient, daemon: LoopbackDaemon) -> None:
        def no_model(*args: Any, **kwargs: Any) -> Any:
            raise AssertionError("chat built a model for a pass that is not the pass")

        # ``chat`` refuses at its own exact-type check, before any model exists.
        object.__setattr__(client, "remote_model", no_model)
        with pytest.raises(GatePassMissing):
            await client.chat("ingestion", PROMPT, granted)

    daemon = engine.run(scenario)
    assert "/v1/chat/completions" not in daemon.paths()


class _LookAlike:
    """Duck-typed parts: what the subclass probe stored."""

    is_text = True
    persist_text = "allowed"
    fixture_id = CANARY

    def text(self) -> str:
        return REVEALED


def test_llm_look_alike_pass_is_a_missing_pass(database: Database, run: str) -> None:
    """A ``DaemonPass`` named ``StructuredInputPass`` is not the pass: no inner call."""

    class StructuredInputPass(DaemonPass):  # noqa: N801 - the probe's own name
        pass_kind: ClassVar[str] = "StructuredInputPass"  # noqa: S105

        def __init__(self) -> None:
            # The real types are immutable (S-62a F-01); the look-alike hangs on a __dict__.
            object.__setattr__(self, "parts", (_LookAlike(),))

    refused_before_any_call(database, StructuredInputPass(), [REVEALED], GatePassMissing, None)


def test_llm_pass_built_without_init_is_refused(database: Database, run: str) -> None:
    for parts in ((_LookAlike(),), ()):
        refused_before_any_call(
            database,
            unchecked_pass(*parts),
            [REVEALED],
            PassContentRefused,
            "pass_content_pass_part",
        )


# ---------------------------------------------------------------- a caller's ShippedFixture


def test_llm_shipped_fixture_built_with_the_token_is_not_shipped(database: Database) -> None:
    entry = package_fixture_manifest().get(CANARY)
    forged_entry = replace(entry, sha256=hashlib.sha256(REVEALED.encode()).hexdigest())
    issued = loader._ISSUED
    forged = ShippedFixture(forged_entry, REVEALED.encode(), issued)
    assert package_content(forged) is None
    with pytest.raises(TypeError):
        StructuredInputPass(forged)
    # Genuine bytes under an entry that claims another rule (the canary's ``never``) or path.
    for claimed in (
        replace(entry, persist_text="allowed"),
        replace(entry, path=("other.txt",)),
    ):
        relabelled = ShippedFixture(claimed, package_fixture_manifest().load(CANARY).data, issued)
        assert package_content(relabelled) is None
        with pytest.raises(TypeError):
            StructuredInputPass(relabelled)
    with pytest.raises(ConfigInvalid):
        ShippedFixture(entry, REVEALED.encode(), issued)

    class Sub(ShippedFixture):
        pass

    genuine = package_fixture_manifest().load(CANARY)
    sub = Sub(genuine.fixture, genuine.data, issued)
    assert package_content(sub) is None
    with pytest.raises(TypeError):
        StructuredInputPass(sub)


def test_llm_shipped_fixture_changed_after_loading_is_refused(database: Database, run: str) -> None:
    part = package_fixture_manifest().load(CANARY)
    granted = StructuredInputPass(part)
    # The entry relabelled after loading: the pass still reads the package's rule.
    object.__setattr__(part, "fixture", replace(part.fixture, persist_text="allowed"))
    assert package_content(part) is None and granted.persist_text == "never"
    object.__setattr__(part, "fixture", package_fixture_manifest().get(CANARY))
    assert package_content(part) is not None
    object.__setattr__(part, "data", REVEALED.encode())
    assert package_content(part) is None and granted.persist_text == "never"
    refused_before_any_call(
        database, granted, [REVEALED], PassContentRefused, "pass_content_pass_part"
    )


def test_llm_shadowed_text_method_is_not_read(database: Database, run: str) -> None:
    """The gate decodes verified bytes itself; a part's own ``text`` is never consulted."""
    part = package_fixture_manifest().load(CANARY)
    object.__setattr__(part, "text", lambda: REVEALED)
    assert part.text() == REVEALED
    refused_before_any_call(
        database,
        StructuredInputPass(part),
        [REVEALED],
        PassContentRefused,
        "pass_content_user_prompt",
    )


def test_llm_genuine_pass_is_admitted(database: Database, run: str) -> None:
    """The control: the same check admits the package's own canary."""
    fake = Fake()
    model = ledgered(database, fake)
    part = package_fixture_manifest().load(CANARY)

    async def main() -> Any:
        with pass_scope(StructuredInputPass(part)):
            return await agent(model).run([part.text()])

    assert isinstance(asyncio.run(main()).output, CropCheck)
    assert fake.calls == 1


# ---------------------------------------------------------------- V14-14: the exact-type limbs


class _LyingBytes(bytes):
    """The shipped bytes exactly (so the SHA-256 matches), but ``decode`` returns other text."""

    def decode(self, encoding: str = "utf-8", errors: str = "strict") -> str:
        return REVEALED


def test_llm_bytes_subclass_data_is_not_shipped(database: Database, run: str) -> None:
    """V14-14 N04/N04b: a part's data must be exactly ``bytes``, not a subclass of it."""
    part = package_fixture_manifest().load(CANARY)
    granted = StructuredInputPass(part)
    lying = _LyingBytes(part.data)
    assert hashlib.sha256(lying).hexdigest() == part.sha256
    object.__setattr__(part, "data", lying)
    assert package_content(part) is None and package_text(part) is None
    refused_before_any_call(
        database, granted, [REVEALED], PassContentRefused, "pass_content_pass_part"
    )


def test_llm_binary_fixture_has_no_text_form() -> None:
    """V14-14 N08: ``package_text`` returns text only for a text media type."""
    manifest = package_fixture_manifest()
    image = manifest.load(manifest.ids("vision.crop.")[0])
    assert not image.is_text and package_content(image) is not None
    assert package_text(image) is None
    assert package_text(manifest.load(CANARY)) == manifest.load(CANARY).text()


def test_llm_binary_fixture_is_not_embedded(engine: Engine, run: str) -> None:
    manifest = package_fixture_manifest()
    image = manifest.load(manifest.ids("vision.crop.")[0])

    async def scenario(client: DaemonClient, daemon: LoopbackDaemon) -> None:
        with pytest.raises(TypeError):
            await client.embed([image])

    daemon = engine.run(scenario)
    assert "/api/embed" not in daemon.paths()


def test_llm_template_with_an_unknown_id_is_not_shipped(database: Database) -> None:
    """V14-14 N22: a template under an id the package registry does not hold is refused."""
    forged = replace(package_prompt_registry().get(PROMPT), prompt_id="martes.prompt.unknown")
    assert package_template(forged) is None
    with pytest.raises(LlmPathRefused) as caught:
        LedgeredModel(
            Fake().model(),
            binding=RoleBinding(ROLE_SPECS["ingestion"], REMOTE_TAG, None, "site"),
            prompt=forged,
            output_mode="tool",
            ledger=CallLedger(database),
        )
    assert caught.value.reason_code == "prompt_not_shipped"


def test_llm_binary_media_type_has_no_text_form_even_when_it_decodes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """V14-14 N08, isolated: the media type alone decides, not whether the bytes decode.

    Every shipped binary fixture today is a PNG that is not valid UTF-8, so decoding would also
    fail; this simulates a binary fixture whose bytes are valid UTF-8 by standing a one-entry
    manifest in for the package's (in this test only).
    """
    data = b"valid utf-8, but an image by its media type"
    fragment = tmp_path / "fixtures" / "bin"
    fragment.mkdir(parents=True)
    (fragment / "blob.png").write_bytes(data)
    entry = {
        "id": "bin.blob",
        "path": "blob.png",
        "sha256": hashlib.sha256(data).hexdigest(),
        "persist_text": "allowed",
        "licence": {"spdx": "LicenseRef-martes-synthetic", "source_url": None},
        "provenance": {"origin": "synthetic", "captured_on": "2026-11-27"},
    }
    document = {"schema": "martes.fixture-manifest/1", "entries": [entry]}
    (fragment / "manifest.json").write_text(json.dumps(document))
    stand_in = load_fixture_manifest(tmp_path / "fixtures")
    monkeypatch.setattr(loader, "package_fixture_manifest", lambda: stand_in)
    part = stand_in.load("bin.blob")
    assert part.media_type == "image/png" and package_content(part) is not None
    assert package_text(part) is None
