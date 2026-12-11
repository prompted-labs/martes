"""The daemon's model list (``GET /api/tags``), parsed strictly (design T-4 step 7; A13).

Any response that is not the documented shape is **unreadable**, and every decision that needs
the list then fails closed (``tag_list_unreadable``). A digest is usable only as 64 lowercase
hex characters (Ollama lists the manifest digest without its ``sha256:`` prefix); any other
value is kept as ``None``, so a check that needs it refuses (``digest_unverifiable``).
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Final

from admin.errors import AdminRefused
from admin.names import listing_forms

__all__ = [
    "TagDiff",
    "TagEntry",
    "TagSnapshot",
    "diff_snapshots",
    "find_entry",
    "name_is_absent",
    "parse_tags",
    "snapshot_of",
]

_HEX64: Final = re.compile(r"[0-9a-f]{64}", re.ASCII)
MAX_MODELS: Final = 4096


@dataclass(frozen=True)
class TagEntry:
    """One model-list entry. ``digest`` is ``None`` unless it is 64 lowercase hex characters.

    ``raw_digest``, ``remote_model`` and ``remote_host`` are kept exactly as listed (``None``
    when absent) for the before-and-after diff.
    """

    name: str
    model: str
    digest: str | None
    raw_digest: str | None
    remote_model: str | None
    remote_host: str | None

    @property
    def names(self) -> frozenset[str]:
        return frozenset({self.name, self.model})


def _optional_text(entry: dict[str, object], key: str) -> str | None:
    value = entry.get(key)
    if value is None:
        return None
    if not isinstance(value, str):
        raise AdminRefused("tag_list_unreadable")
    return value


def parse_tags(body: bytes) -> tuple[TagEntry, ...]:
    """Parse a ``GET /api/tags`` body. Raises ``AdminRefused("tag_list_unreadable")``."""
    try:
        payload = json.loads(body)
    except (ValueError, UnicodeDecodeError):
        raise AdminRefused("tag_list_unreadable") from None
    if not isinstance(payload, dict):
        raise AdminRefused("tag_list_unreadable")
    models = payload.get("models")
    if not isinstance(models, list) or len(models) > MAX_MODELS:
        raise AdminRefused("tag_list_unreadable")
    entries: list[TagEntry] = []
    for item in models:
        if not isinstance(item, dict):
            raise AdminRefused("tag_list_unreadable")
        name = item.get("name")
        model = item.get("model", name)
        if not isinstance(name, str) or not name or not isinstance(model, str) or not model:
            raise AdminRefused("tag_list_unreadable")
        raw_digest = _optional_text(item, "digest")
        digest = raw_digest if raw_digest is not None and _HEX64.fullmatch(raw_digest) else None
        entries.append(
            TagEntry(
                name=name,
                model=model,
                digest=digest,
                raw_digest=raw_digest,
                remote_model=_optional_text(item, "remote_model"),
                remote_host=_optional_text(item, "remote_host"),
            )
        )
    return tuple(entries)


def find_entry(entries: Iterable[TagEntry], name: str) -> TagEntry | None:
    """The one entry that denotes ``name``, or ``None`` if no entry does.

    Raises ``AdminRefused("tag_list_ambiguous")`` if more than one entry denotes it, or if any
    entry matches only when case-folded (a differently-cased tag is a conflict, not a match).
    """
    exact = listing_forms(name)
    folded = {form.casefold() for form in exact}
    matches: list[TagEntry] = []
    for entry in entries:
        if entry.names & exact:
            matches.append(entry)
        elif any(n.casefold() in folded for n in entry.names):
            raise AdminRefused("tag_list_ambiguous")
    if len(matches) > 1:
        raise AdminRefused("tag_list_ambiguous")
    return matches[0] if matches else None


def name_is_absent(entries: Iterable[TagEntry], name: str) -> bool:
    """True only if no entry denotes ``name``, exactly or case-folded."""
    folded = {form.casefold() for form in listing_forms(name)}
    return not any(n.casefold() in folded for entry in entries for n in entry.names)


TagSnapshot = frozenset[tuple[str, str, str | None, str | None, str | None]]
"""The full listing as comparable facts: name, model, digest, remote model, remote host."""


def snapshot_of(entries: Iterable[TagEntry]) -> TagSnapshot:
    return frozenset(
        (e.name, e.model, e.raw_digest, e.remote_model, e.remote_host) for e in entries
    )


@dataclass(frozen=True)
class TagDiff:
    """Before-and-after difference of two snapshots. Empty means the run left no trace."""

    added: tuple[tuple[str, str, str | None, str | None, str | None], ...]
    removed: tuple[tuple[str, str, str | None, str | None, str | None], ...]

    @property
    def empty(self) -> bool:
        return not self.added and not self.removed


def diff_snapshots(before: TagSnapshot, after: TagSnapshot) -> TagDiff:
    """Names, digests and remote fields compared as whole facts (T-4 step 7).

    A changed digest or remote field shows as one removed and one added fact.
    """
    return TagDiff(
        added=tuple(sorted(after - before, key=repr)),
        removed=tuple(sorted(before - after, key=repr)),
    )
