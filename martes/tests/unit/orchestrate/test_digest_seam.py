"""The embedding-digest seam, end to end on the real producer (ruling D1 §1.5).

The unit doubles used to supply ``sha256:``-prefixed digests while every real producer emits the
bare 64-hex identity form, so the unit lane structurally could not see the point constructor's
validation. This file exercises the real chain -- a bare site pin, the real ``DaemonClient``
embed call, ``contract_embedding_digest`` -- into a ``VectorPoint``, and pins the refusals that
make the seam falsifiable:

* the real client returns the bare pin, and the helper joins it to the contract form;
* a prefixed or empty ``EmbeddingResult.model_digest`` is refused at construction (F-D1b);
* the helper refuses anything that is not bare 64 lowercase hex (F-D1c);
* a ``VectorPoint`` refuses the bare form, so the helper is load-bearing, not cosmetic.
"""

from __future__ import annotations

import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "llm"))
from llm_support import (  # noqa: E402
    EMBED_DIGEST,
    EMBED_TAG,
    Engine,
    LoopbackDaemon,
    audit_writer,
    json_reply,
)

from martes.contracts import ContractInvalid
from martes.contracts.vector_point import VectorPoint, contract_embedding_digest
from martes.egress import load_package_policy
from martes.llm import DaemonClient
from martes.llm.embeddings import EmbeddingResult
from martes.llm.errors import ValidationFailed
from martes.obs import run_scope
from martes.state import Database, prepare_data_directory
from martes.vector.identity import EMBEDDING_DIMENSION

RUN_ID = "digestseam1"
PUBLICATION_ID = "pub_" + "a" * 32
CROP_ID = "crp_" + "b" * 32
CROP_NODE = f"https://martes.invalid/publication/{PUBLICATION_ID}/crop/{CROP_ID}"


def _crop_point(**over: Any) -> VectorPoint:
    """A minimal valid crop point, the same shape ``_crop_point`` builds in the pipeline."""
    values: dict[str, Any] = {
        "kind": "crop",
        "graph_node_id": CROP_NODE,
        "publication_id": PUBLICATION_ID,
        "publication_origin": "doi",
        "doi": "10.1234/seam.1",
        "page": 1,
        "origin": "figure",
        "crop_id": CROP_ID,
        "image_sha256": "1" * 64,
        "caption_sha256": "2" * 64,
        "detector_version": "martes.crop/1",
        "embedding_tag": EMBED_TAG,
        "embedding_digest": "sha256:" + EMBED_DIGEST,
        "embedding_dim": EMBEDDING_DIMENSION,
        "embedding_source": "image",
    }
    values.update(over)
    return VectorPoint(**values)


def _embed_ok(vector: list[float]) -> tuple[int, bytes]:
    return json_reply({"model": EMBED_TAG, "embeddings": [vector], "prompt_eval_count": 4})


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


def test_the_real_embed_client_yields_the_bare_pin_that_joins_a_point(
    engine: Engine, run: str
) -> None:
    """The producer's real form flows, through the helper, to a valid ``VectorPoint``."""

    async def scenario(client: DaemonClient, daemon: LoopbackDaemon) -> None:
        daemon.embed_replies += [_embed_ok([0.1] * EMBEDDING_DIMENSION)]
        result = await client.embed_text("The specific capacity of LiFePO4 is 150 mAh/g.")
        assert result.model_digest == EMBED_DIGEST
        assert not result.model_digest.startswith("sha256:")
        digest = contract_embedding_digest(result.model_digest)
        assert digest == "sha256:" + EMBED_DIGEST
        assert _crop_point(embedding_digest=digest).embedding_digest == digest

    engine.run(scenario)


def test_a_prefixed_or_empty_embedding_result_is_refused() -> None:
    """F-D1b: without ``__post_init__`` a prefixed digest would construct and reach a point."""
    vectors = ((0.0,) * EMBEDDING_DIMENSION,)
    for bad in ("sha256:" + EMBED_DIGEST, ""):
        with pytest.raises(ValidationFailed):
            EmbeddingResult(
                vectors=vectors,
                dimension=EMBEDDING_DIMENSION,
                model_tag=EMBED_TAG,
                model_digest=bad,
                input_tokens=1,
                duration_ms=1.0,
                call_id=1,
                fixture_ids=(),
            )


def test_the_contract_helper_refuses_anything_not_bare_hex() -> None:
    """F-D1c: no lenient normalisation and no idempotent acceptance of the prefixed form."""
    for bad in ("sha256:" + EMBED_DIGEST, "A" * 64, EMBED_DIGEST[:-1], ""):
        with pytest.raises(ContractInvalid):
            contract_embedding_digest(bad)
    assert contract_embedding_digest(EMBED_DIGEST) == "sha256:" + EMBED_DIGEST


def test_a_point_refuses_the_bare_form() -> None:
    """The point's own contract needs the prefixed form, so the helper is load-bearing."""
    with pytest.raises(ValidationError):
        _crop_point(embedding_digest=EMBED_DIGEST)
