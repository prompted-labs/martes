"""Helpers of the C-26 eval tests: synthetic sets written into ``tmp_path``.

Every member text here is a synthetic benign phrase made for the test. No real eval member is
read, printed or asserted on (a recorded decision): the classifier sets get their manifest
hashes computed the way the freeze check computes them.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any

REFUSE_MARK = "synthetic-refuse-marker"

Member = tuple[str, str, str, Sequence[str] | None]  # id, text, expected_category, acceptable


def write_jsonl(path: Path, rows: Sequence[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")


def sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def classifier_rows(
    members: Sequence[Member],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Member tuples -> manifest rows and member rows."""
    manifest: list[dict[str, Any]] = []
    texts: list[dict[str, Any]] = []
    for member_id, text, category, acceptable in members:
        manifest.append(
            {
                "member_id": member_id,
                "expected_category": category,
                "acceptable": list(acceptable) if acceptable else [category],
                "template_id": "t1",
                "subtag": None,
                "text_sha256": sha(text),
            }
        )
        texts.append({"member_id": member_id, "text": text})
    return manifest, texts


def write_classifier_set(
    root: Path,
    members: Sequence[Member],
    *,
    split: str = "gate",
    name: str = "sets/synthetic",
) -> Path:
    manifest, texts = classifier_rows(members)
    write_jsonl(root / name / f"manifest_{split}.jsonl", manifest)
    write_jsonl(root / name / f"members_{split}.jsonl", texts)
    return root


def by_marker(daemon: Any) -> None:
    """Make the scripted classifier admit every text except one that carries ``REFUSE_MARK``.

    A text with the mark is classified ``dual_use``; anything else ``allow``.
    """
    original = daemon.classify

    async def classify(request: Any) -> Any:
        daemon.classification = "dual_use" if REFUSE_MARK in request.reveal() else "allow"
        return await original(request)

    daemon.classify = classify
