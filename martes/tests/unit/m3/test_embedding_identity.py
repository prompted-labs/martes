"""The embedding-identity boot assertion (plan S17; design §B.9.4; amendments 2 §2 and 4 §1).

The assertion is limbs (a), (c) and (d):

* (a) the configured tag's ``/api/tags`` digest equals ``models.embedding.digest``;
* (c) ``/api/embed`` on a text input returns exactly 768 floats;
* (d) ``/api/embed`` on the single-object media form returns 200 and a vector **different** from
  (c).

Limb (b) — ``/api/show`` reporting ``embedding`` and ``vision`` — is **intentionally not
consulted**: ``/api/show`` is absent from ``daemon_binding.json`` (the five bound paths are
``/v1/chat/completions``, ``/v1/systemone``, ``/api/embed``, ``/api/tags`` and ``/api/version``),
so a product call would be refused ``path_not_bound`` before any byte left; and a body-carrying
binding would flip a shipped T4 refusal that proves the same thing. Limb (d) covers vision both
ways: a text-only tag has no vision tower and answers 400, and a vision-ignoring tag returns a
vector equal to the text-only one.

The 768 dimension is read from the **returned vector**, never from ``/api/show``'s
``embedding length: 512`` metadata field (amendments 2 §2 and 3 §3.3). A pin "fixed" to 512
refuses a healthy model; the wrong-dimension test below is what a later reader would break.

A ``LoopbackDaemon`` fake stands in for the host daemon: no request reaches 11434 and nothing
here is live. The fakes prove the client's shape and the assertion's refusals; the live
image-vs-absence measurement belongs to the verifier (S21).
"""

from __future__ import annotations

import base64
import sys
from collections.abc import Iterator
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "llm"))
from llm_support import (  # noqa: E402
    EMBED_DIGEST,
    EMBED_TAG,
    RUN_ID,
    Engine,
    LoopbackDaemon,
    audit_writer,
    json_reply,
    synthetic_digest,
    tags_entry,
)

from martes.cli.exit_codes import exit_code_for
from martes.egress import load_package_policy
from martes.llm import DaemonClient
from martes.obs import run_scope
from martes.state import Database, prepare_data_directory
from martes.vector import (
    EMBEDDING_DIMENSION,
    EmbeddingIdentity,
    EmbeddingIdentityMismatch,
    assert_embedding_identity,
)

CROP = b"\x89PNG\r\n\x1a\n synthetic crop bytes"


def _vector(fill: float) -> list[float]:
    return [fill] * EMBEDDING_DIMENSION


def _embed_ok(vectors: list[list[float]]) -> tuple[int, bytes]:
    return json_reply({"model": EMBED_TAG, "embeddings": vectors, "prompt_eval_count": 4})


@pytest.fixture
def engine(tmp_path: Path) -> Iterator[Engine]:
    data_dir = prepare_data_directory(tmp_path / "data")
    database = Database.open(data_dir)
    audit = audit_writer(database, tmp_path / "keys" / "audit.key", data_dir.root)
    try:
        yield Engine(tmp_path, load_package_policy(), audit, database)
    finally:
        database.close()


@pytest.fixture
def run() -> Iterator[str]:
    with run_scope(RUN_ID) as run_id:
        yield run_id


def test_the_boot_assertion_passes_on_the_measured_identity(engine: Engine, run: str) -> None:
    async def scenario(client: DaemonClient, daemon: LoopbackDaemon) -> None:
        daemon.embed_replies += [_embed_ok([_vector(0.1)]), _embed_ok([_vector(0.9)])]
        identity = await assert_embedding_identity(client)
        assert identity == EmbeddingIdentity(EMBED_TAG, EMBED_DIGEST, EMBEDDING_DIMENSION, True)

    daemon = engine.run(scenario)
    # Limb (a) reads the list; limbs (c) and (d) each run check 7's before/after reads.
    assert daemon.paths("POST") == ["/api/embed", "/api/embed"]


def test_a_text_only_tag_fails_with_embedding_identity_mismatch(engine: Engine, run: str) -> None:
    async def scenario(client: DaemonClient, daemon: LoopbackDaemon) -> None:
        # The text-only tag answers the text call, and 400s the media call (no vision tower).
        daemon.embed_replies += [
            _embed_ok([_vector(0.1)]),
            json_reply({"error": {"message": "synthetic"}}, 400),
        ]
        with pytest.raises(EmbeddingIdentityMismatch) as caught:
            await assert_embedding_identity(client)
        assert caught.value.limb == "image"
        assert caught.value.reason_code == "embedding_identity_mismatch"
        assert caught.value.possible_disclosure is False
        assert exit_code_for(caught.value) == 6

    engine.run(scenario)


def test_a_vision_ignoring_tag_fails_when_the_image_does_not_move_the_vector(
    engine: Engine, run: str
) -> None:
    async def scenario(client: DaemonClient, daemon: LoopbackDaemon) -> None:
        daemon.embed_replies += [_embed_ok([_vector(0.1)]), _embed_ok([_vector(0.1)])]
        with pytest.raises(EmbeddingIdentityMismatch) as caught:
            await assert_embedding_identity(client)
        assert caught.value.limb == "image"

    engine.run(scenario)


def test_a_digest_mismatch_fails_before_any_embed_request(engine: Engine, run: str) -> None:
    async def scenario(client: DaemonClient, daemon: LoopbackDaemon) -> None:
        daemon.tags = [tags_entry(EMBED_TAG, digest=synthetic_digest("not-the-pin"))]
        with pytest.raises(EmbeddingIdentityMismatch) as caught:
            await assert_embedding_identity(client)
        assert caught.value.limb == "digest"

    daemon = engine.run(scenario)
    assert "/api/embed" not in daemon.paths()


def test_a_wrong_dimension_fails_against_the_measured_value_not_the_metadata(
    engine: Engine, run: str
) -> None:
    async def scenario(client: DaemonClient, daemon: LoopbackDaemon) -> None:
        # 512 is what /api/show reports; it is not an output length, and it must fail here.
        daemon.embed_replies.append(_embed_ok([_vector(0.1)[:512]]))
        with pytest.raises(EmbeddingIdentityMismatch) as caught:
            await assert_embedding_identity(client)
        assert caught.value.limb == "dimension"

    engine.run(scenario)


def test_the_client_sends_the_pinned_media_shape(engine: Engine, run: str) -> None:
    async def scenario(client: DaemonClient, daemon: LoopbackDaemon) -> None:
        daemon.embed_replies += [_embed_ok([_vector(0.1)]), _embed_ok([_vector(0.9)])]
        await client.embed_text("a claim sentence")
        await client.embed_image(CROP, text="a claim sentence")

    daemon = engine.run(scenario)
    text_body, media_body = [r.json() for r in daemon.requests if r.path == "/api/embed"]
    assert text_body["input"] == ["a claim sentence"]
    assert media_body["input"] == {
        "text": "a claim sentence",
        "image": base64.b64encode(CROP).decode("ascii"),
    }
    assert "images" not in media_body
