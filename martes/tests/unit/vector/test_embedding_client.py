"""The ``/api/embed`` request body's two shapes (plan S17; amendment 4 §1; S03 probe).

Media rides **inside** the input entry. The daemon's request schema has no top-level ``images``
field and binds non-strictly, so an ``images`` array is dropped and the call answers 200 with a
text-only vector — the negative control S03 measured. This file pins the shape that actually
carries an image, so a regression is a red test rather than a silent wrong vector.
"""

from __future__ import annotations

import json

import pytest

from martes.llm.embeddings import embed_body

TAG = "embeddinggemma-2:440m"
IMAGE = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAFgwJ/l"


def test_a_text_batch_keeps_the_plain_list_form() -> None:
    body = json.loads(embed_body(TAG, ["one", "two"]))
    assert body == {"model": TAG, "input": ["one", "two"]}


def test_a_media_entry_is_one_single_object_not_an_array() -> None:
    entry = {"text": "a bar chart", "image": IMAGE}
    body = json.loads(embed_body(TAG, entry))
    assert body == {"model": TAG, "input": {"text": "a bar chart", "image": IMAGE}}
    assert isinstance(body["input"], dict)


def test_a_media_entry_carries_only_text_and_image() -> None:
    assert json.loads(embed_body(TAG, {"image": IMAGE}))["input"] == {"image": IMAGE}
    with pytest.raises(ValueError):
        embed_body(TAG, {})
    with pytest.raises(ValueError):
        embed_body(TAG, {"text": "t", "images": IMAGE})


def test_a_bare_string_is_not_a_text_batch() -> None:
    with pytest.raises(TypeError):
        embed_body(TAG, "one")
