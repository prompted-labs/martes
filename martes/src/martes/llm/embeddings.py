"""The embeddings wire shape and its checks (design C-06 "embeddings client"; PT-5 (a)(b)).

``POST /api/embed`` takes ``{"model": <tag>, "input": [<text>, ...]}`` for a text batch, or
``{"model": <tag>, "input": {"text": <str>, "image": <base64>}}`` for one media entry (the
single-object form pinned in plan amendment 4 §1), and answers
``{"model": ..., "embeddings": [[<number>, ...], ...], "prompt_eval_count": <int>, ...}``.
Media rides **inside** the input entry: a top-level ``images`` array is dropped by the daemon's
non-strict request schema, so the call returns 200 with a text-only vector and nothing errors
(S03 probe, negative control).

``parse_embeddings`` refuses, as ``ValidationFailed("embedding")`` (exit 4):

* a body that is not that shape, or a vector that holds anything but numbers;
* a NaN or infinite value (``embedding_not_finite``), whether written as ``NaN`` or as a number
  too large for a float;
* a vector count that differs from the input count;
* vectors of different lengths, an empty vector, or a length other than the expected dimension
  when the caller states one (``embedding_dimension_mismatch``).

PT-5 (a) measures the dimension from live output; the measured value is ``dimension`` on the
result, for the caller to pin.
"""

from __future__ import annotations

import json
import math
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Final

from martes.contracts._types import Sha256Hex
from martes.llm.errors import ValidationFailed

__all__ = ["EMBED_STEP", "EmbeddingResult", "ParsedEmbeddings", "embed_body", "parse_embeddings"]

EMBED_STEP: Final = "embedding"
MAX_DIMENSION: Final = 65_536
# The bare identity form (``_types.Sha256Hex``): 64 lowercase hex, no ``sha256:`` prefix.
_BARE_SHA256: Final = re.compile(r"^[0-9a-f]{64}$")


@dataclass(frozen=True)
class ParsedEmbeddings:
    vectors: tuple[tuple[float, ...], ...]
    dimension: int
    input_tokens: int


@dataclass(frozen=True)
class EmbeddingResult:
    """Checked vectors, with the model id they came from (tag and pinned digest)."""

    vectors: tuple[tuple[float, ...], ...] = field(repr=False)
    dimension: int
    model_tag: str
    model_digest: Sha256Hex
    input_tokens: int
    duration_ms: float
    call_id: int
    fixture_ids: tuple[str, ...]

    def __post_init__(self) -> None:
        # ``Sha256Hex`` is static-only on a dataclass, so enforce the bare identity form here
        # (ruling D1 §2): a prefixed or empty digest must never reach a point constructor. The
        # reason code is the existing embedding one -- no new vocabulary.
        if _BARE_SHA256.fullmatch(self.model_digest) is None:
            raise ValidationFailed(EMBED_STEP, "embedding_response_invalid")


def embed_body(model_tag: str, inputs: Sequence[str] | Mapping[str, str]) -> bytes:
    """The ``/api/embed`` request body (see the module docstring).

    ``inputs`` is either a batch of texts (the plain-list form, which every existing text caller
    keeps) or one media entry as ``{"text": <str>, "image": <base64>}`` — the single-object form,
    never a top-level ``images`` array.
    """
    if isinstance(inputs, Mapping):
        if not inputs or not set(inputs) <= {"text", "image"}:
            raise ValueError("a media input carries only 'text' and 'image'")
        body: object = dict(inputs)
    elif isinstance(inputs, str) or not all(isinstance(text, str) for text in inputs):
        raise TypeError("a text batch is a sequence of strings")
    else:
        body = list(inputs)
    return json.dumps({"model": model_tag, "input": body}, ensure_ascii=False).encode("utf-8")


class _NonFinite(ValueError):
    pass


def _constant(_: str) -> Any:
    raise _NonFinite


def _invalid(reason_code: str) -> ValidationFailed:
    return ValidationFailed(EMBED_STEP, reason_code)


def _vector(item: Any) -> tuple[float, ...]:
    if not isinstance(item, list) or not item or len(item) > MAX_DIMENSION:
        raise _invalid("embedding_dimension_mismatch")
    values: list[float] = []
    for value in item:
        if isinstance(value, bool) or not isinstance(value, int | float):
            raise _invalid("embedding_value_invalid")
        number = float(value)
        if not math.isfinite(number):
            raise _invalid("embedding_not_finite")
        values.append(number)
    return tuple(values)


def parse_embeddings(body: bytes, *, inputs: int, dimension: int | None) -> ParsedEmbeddings:
    """Parse and check an ``/api/embed`` response body (see the module docstring)."""
    try:
        document = json.loads(body.decode("utf-8"), parse_constant=_constant)
    except _NonFinite:
        raise _invalid("embedding_not_finite") from None
    except (UnicodeDecodeError, ValueError):
        raise _invalid("embedding_response_invalid") from None
    if not isinstance(document, dict) or not isinstance(document.get("embeddings"), list):
        raise _invalid("embedding_response_invalid")
    vectors = tuple(_vector(item) for item in document["embeddings"])
    if len(vectors) != inputs:
        raise _invalid("embedding_count_mismatch")
    lengths = {len(v) for v in vectors}
    if len(lengths) != 1:
        raise _invalid("embedding_dimension_mismatch")
    measured = lengths.pop()
    if dimension is not None and measured != dimension:
        raise _invalid("embedding_dimension_mismatch")
    tokens = document.get("prompt_eval_count", 0)
    if isinstance(tokens, bool) or not isinstance(tokens, int) or tokens < 0:
        tokens = 0
    return ParsedEmbeddings(vectors=vectors, dimension=measured, input_tokens=tokens)
