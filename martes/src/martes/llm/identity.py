"""Local-role identity: the model-list entry checks (design T-4 floor checks 4 and 7; K-41).

The daemon's ``GET /api/tags`` lists each model with ``name``, ``model``, ``digest`` and, for a
remote model, ``remote_model`` and ``remote_host``. For a **local** role the entry must, in this
order:

* (a) exist;
* (b) report no remote origin: ``remote_model`` and ``remote_host`` absent or empty -- the
  primary check. Any other non-empty ``remote_*`` field counts as a remote origin too
  (fail closed);
* (c) not have a remote-backed name form (``:cloud``, ``-cloud`` or a site-added form);
* (d) carry the site's pinned digest.

``check_local_entry`` applies them and returns the first failure as a reason code.
``identity_change`` compares the entries read immediately before and after a call: any change in
digest or remote fields is a change. Both rest on what the listener on the daemon's address
reports about itself (a recorded decision): **checked, not proven**.
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Final

from martes.llm.roles import RoleBinding, normalize_digest, remote_name_form

__all__ = [
    "TagEntry",
    "TagsUnreadable",
    "check_local_entry",
    "find_entry",
    "identity_change",
    "parse_tags",
]

_REMOTE_PREFIX: Final = "remote_"
_PRIMARY_REMOTE: Final = ("remote_model", "remote_host")
MAX_ENTRIES: Final = 10_000


class TagsUnreadable(ValueError):
    """The ``/api/tags`` body is not the documented shape. ``reason_code`` names why."""

    def __init__(self, reason_code: str) -> None:
        super().__init__("the model list is unreadable")
        self.reason_code = reason_code


@dataclass(frozen=True)
class TagEntry:
    """One ``/api/tags`` entry, reduced to what the identity checks read.

    ``remote_fields`` holds every ``remote_*`` field with a non-empty value, by name, so a
    comparison sees any change to any of them.
    """

    name: str
    model: str | None
    digest: str | None
    remote_fields: Mapping[str, str]

    @property
    def remote_model(self) -> str | None:
        return self.remote_fields.get("remote_model")

    @property
    def remote_host(self) -> str | None:
        return self.remote_fields.get("remote_host")

    @property
    def is_remote(self) -> bool:
        return bool(self.remote_fields)

    def names(self) -> tuple[str, ...]:
        return (self.name,) if self.model in (None, self.name) else (self.name, self.model)


def _refuse_constant(_: str) -> Any:
    raise TagsUnreadable("tags_not_json")


def _non_empty(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, str):
        return value if value.strip() else None
    if isinstance(value, bool | int | float) and not value:
        return None
    if isinstance(value, list | dict) and not value:
        return None
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def _entry(item: Any) -> TagEntry:
    if not isinstance(item, dict):
        raise TagsUnreadable("tags_entry_invalid")
    name = item.get("name")
    model = item.get("model")
    digest = item.get("digest")
    if not isinstance(name, str) or not name:
        raise TagsUnreadable("tags_entry_invalid")
    if model is not None and not isinstance(model, str):
        raise TagsUnreadable("tags_entry_invalid")
    if digest is not None and not isinstance(digest, str):
        raise TagsUnreadable("tags_entry_invalid")
    remote: dict[str, str] = {}
    for key, value in item.items():
        if isinstance(key, str) and key.startswith(_REMOTE_PREFIX):
            shown = _non_empty(value)
            if shown is not None:
                remote[key] = shown
    return TagEntry(
        name=name,
        model=model or None,
        digest=normalize_digest(digest) if digest else None,
        remote_fields=dict(sorted(remote.items())),
    )


def parse_tags(body: bytes) -> tuple[TagEntry, ...]:
    """The entries of a ``GET /api/tags`` response body. Raises ``TagsUnreadable``."""
    try:
        document = json.loads(body.decode("utf-8"), parse_constant=_refuse_constant)
    except (UnicodeDecodeError, ValueError) as exc:
        if isinstance(exc, TagsUnreadable):
            raise
        raise TagsUnreadable("tags_not_json") from None
    if not isinstance(document, dict) or not isinstance(document.get("models"), list):
        raise TagsUnreadable("tags_shape_invalid")
    models = document["models"]
    if len(models) > MAX_ENTRIES:
        raise TagsUnreadable("tags_too_many")
    return tuple(_entry(item) for item in models)


def find_entry(entries: Sequence[TagEntry], tag: str) -> TagEntry | None:
    """The entry listed under ``tag`` (its ``name`` or ``model``). Two matches: ambiguous."""
    found = [e for e in entries if tag in e.names()]
    if len(found) > 1:
        raise TagsUnreadable("tags_entry_ambiguous")
    return found[0] if found else None


def check_local_entry(
    binding: RoleBinding, entry: TagEntry | None, suffixes: tuple[str, ...]
) -> str | None:
    """The first failing local-role rule for ``entry``, as a reason code, or ``None``."""
    if entry is None:
        return "tag_absent"
    if any(entry.remote_fields.get(key) for key in _PRIMARY_REMOTE):
        return "remote_field_present"
    if entry.is_remote:
        return "remote_field_present"
    if any(remote_name_form(name, suffixes) for name in entry.names()):
        return "remote_name_form"
    if binding.digest_pin is None:
        return "digest_pin_missing"
    if entry.digest is None:
        return "digest_absent"
    if entry.digest != binding.digest_pin:
        return "digest_mismatch"
    return None


def identity_change(before: TagEntry, after: TagEntry | None) -> str | None:
    """Why the entry read after a call differs from the one read before it, or ``None``."""
    if after is None:
        return "tag_absent_after_call"
    if after.remote_fields != before.remote_fields:
        return "remote_fields_changed"
    if after.digest != before.digest:
        return "digest_changed"
    return None
