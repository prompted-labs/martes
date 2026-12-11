"""The embedding identity: the measured dimension and the pinned manifest digest (D7; §B.9.4).

S03 measured ``embeddinggemma-2:440m`` on the pinned daemon (Ollama 0.40.20): ``/api/tags``
reports the manifest digest ``sha256:1740d08dd29c…``, and ``/api/embed`` returns exactly **768**
floats for text, for an image, and for both in one input. ``/api/show`` reports
``embedding_gemma2.embedding_length = 512``; that **metadata field is not the endpoint's output
length**, and no pin is derived from it. This is why the assertion measures the returned vector:
a reader who "fixes" the pin to 512 would refuse a healthy model.

The assertion is limbs (a), (c) and (d) — never ``/api/show`` limb (b), which is absent from the
daemon binding and would be refused ``path_not_bound`` before any byte leaves:

* (a) the ``/api/tags`` digest for ``models.embedding.tag`` equals ``models.embedding.digest``;
* (c) ``/api/embed`` on a text input returns a vector of exactly ``EMBEDDING_DIMENSION`` floats;
* (d) ``/api/embed`` on the single-object media form returns 200 and a vector **different** from
  (c) — the text-only ``:270m`` tag has no vision tower, so the media call answers 400.

Every failure is ``EmbeddingIdentityMismatch`` (exit 6), so the run refuses before the first
point is written rather than storing vectors in the wrong space. The wire that calls this at
engine start is S28's (the lane build's core/wire split): S17 ships the assertion and proves it.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Final

from martes.egress import DependencyError
from martes.fixtures.loader import package_content, package_fixture_manifest
from martes.llm.identity import find_entry
from martes.vector.errors import EmbeddingIdentityMismatch

if TYPE_CHECKING:
    from martes.llm.client import DaemonClient

__all__ = [
    "BOOT_IMAGE_FIXTURE",
    "BOOT_TEXT",
    "EMBEDDING_DIMENSION",
    "EmbeddingIdentity",
    "assert_embedding_identity",
]

EMBEDDING_DIMENSION: Final = 768
"""The measured ``/api/embed`` output length (S03). Never ``/api/show``'s 512 metadata field."""

BOOT_TEXT: Final = "a bar chart"
"""The synthetic text of the media limb — the single-object shape plan amendment 4 §1 pinned."""

BOOT_IMAGE_FIXTURE: Final = "vision.crop.blank-margin"
"""The smallest shipped PNG (3.2 KB), verified against the package manifest before use."""


@dataclass(frozen=True)
class EmbeddingIdentity:
    """What one boot assertion established: the tag, its digest and the measured dimension."""

    tag: str
    digest: str
    dimension: int
    image_distinct: bool


def _boot_image() -> bytes:
    """The verified bytes of the shipped boot image (never a caller's image)."""
    content = package_content(package_fixture_manifest().load(BOOT_IMAGE_FIXTURE))
    if content is None:
        raise EmbeddingIdentityMismatch("image")
    return content[1]


async def assert_embedding_identity(client: DaemonClient) -> EmbeddingIdentity:
    """Run limbs (a), (c) and (d) against the daemon; refuse the run on any failure."""
    binding = client.registry.binding("embedding")
    tag = binding.tag
    if tag is None or binding.digest_pin is None:
        raise EmbeddingIdentityMismatch("pin")
    entry = find_entry(await client.read_tags(), tag)
    if entry is None or entry.digest is None or entry.digest != binding.digest_pin:
        raise EmbeddingIdentityMismatch("digest")
    text = await client.embed_text(BOOT_TEXT)
    if text.dimension != EMBEDDING_DIMENSION:
        raise EmbeddingIdentityMismatch("dimension")
    try:
        media = await client.embed_image(_boot_image(), text=BOOT_TEXT)
    except DependencyError:
        raise EmbeddingIdentityMismatch("image") from None
    if media.dimension != EMBEDDING_DIMENSION:
        raise EmbeddingIdentityMismatch("dimension")
    if media.vectors == text.vectors:
        raise EmbeddingIdentityMismatch("image")
    return EmbeddingIdentity(
        tag=tag, digest=entry.digest, dimension=text.dimension, image_distinct=True
    )
