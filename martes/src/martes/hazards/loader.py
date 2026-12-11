"""The hazard list loader (design C-21; plan S-44; CP-S0 section 4 rules 1, 2, 3, 7).

Reads the package list ``martes/hazard_list/hazard_list.json``, or the site's own list when the
site layer sets ``hazards.list_path``. **An invalid or missing list fails closed**: every failure
is ``ConfigInvalid("hazards.list_path", ...)``, exit 6, with a fixed reason code and a message
that holds no path, no value and no file content (a site-authored file is attacker-shaped input).

Checks, in order: the file is read within a size cap; it is JSON with no duplicate object key; it
satisfies the closed schema (``martes.hazards.model``); then the two rules the schema cannot
express: ``(element, class_id)`` is unique, and each entry's ``default_mode`` equals
``class_defaults[class_id]``. ``HazardList.sha256`` is the sha256 of the file's bytes, which is
the value the hazard evaluation record and the S-64 image-tree record carry.

**``site_lockable`` is inert.** Each entry carries the field (CP-S0 section 4 rule 3), but the
loader and the evaluation never read it, so it protects nothing. The working lock is key-level:
the site layer's ``locked`` list, and ``hazards.mode.<preset>`` is site-layer only, so no scientist
or per-query layer can change a hazard mode at all (S-44 security consult, S44-02 option A).
"""

from __future__ import annotations

import hashlib
import json
from importlib import resources
from pathlib import Path
from types import MappingProxyType
from typing import TYPE_CHECKING, Any, Final

from pydantic import ValidationError

from martes.config.errors import ConfigInvalid
from martes.hazard_list import LIST_FILE
from martes.hazards.model import HazardEntry, HazardList, HazardListFile

if TYPE_CHECKING:
    from martes.config.loader import Snapshot

__all__ = [
    "LIST_PATH_KEY",
    "MAX_LIST_BYTES",
    "hazard_list_from_config",
    "load_hazard_list",
    "parse_hazard_list",
]

LIST_PATH_KEY: Final = "hazards.list_path"
MAX_LIST_BYTES: Final = 1 << 20
_PACKAGE: Final = "martes.hazard_list"


def _refuse(layer: str, reason_code: str) -> ConfigInvalid:
    return ConfigInvalid(LIST_PATH_KEY, layer=layer, reason_code=reason_code)


def _read(path: Path | None, layer: str) -> bytes:
    """The list's bytes: the package list when ``path`` is ``None``, else the file at ``path``."""
    try:
        if path is None:
            source = resources.files(_PACKAGE).joinpath(LIST_FILE)
            with source.open("rb") as handle:
                raw = handle.read(MAX_LIST_BYTES + 1)
        else:
            with path.open("rb") as handle:
                raw = handle.read(MAX_LIST_BYTES + 1)
    except FileNotFoundError:
        raise _refuse(layer, "hazard_list_missing") from None
    except OSError:
        raise _refuse(layer, "hazard_list_unreadable") from None
    if len(raw) > MAX_LIST_BYTES:
        raise _refuse(layer, "hazard_list_too_large")
    return raw


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    keys = [key for key, _ in pairs]
    if len(set(keys)) != len(keys):
        raise ValueError("duplicate object key")
    return dict(pairs)


def parse_hazard_list(raw: bytes, *, layer: str = "package") -> HazardList:
    """Verify the bytes of a hazard list and return it; ``ConfigInvalid`` (exit 6) on any fault."""
    try:
        document = json.loads(raw.decode("utf-8"), object_pairs_hook=_no_duplicate_keys)
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise _refuse(layer, "hazard_list_not_json") from None
    try:
        parsed = HazardListFile.model_validate(document)
    except ValidationError:
        raise _refuse(layer, "hazard_list_schema") from None
    seen: set[str] = set()
    for entry in parsed.entries:
        if entry.entry_id in seen:
            raise _refuse(layer, "hazard_list_duplicate_entry")
        seen.add(entry.entry_id)
        if entry.default_mode != parsed.class_defaults.mode_of(entry.class_id):
            raise _refuse(layer, "hazard_list_default_mismatch")
    entries = tuple(
        sorted(parsed.entries, key=lambda e: (e.element, e.class_id)),
    )
    by_element: dict[str, list[HazardEntry]] = {}
    for entry in entries:
        by_element.setdefault(entry.element, []).append(entry)
    return HazardList(
        list_version=parsed.list_version,
        sha256=hashlib.sha256(raw).hexdigest(),
        class_defaults=parsed.class_defaults,
        entries=entries,
        _by_element=MappingProxyType({k: tuple(v) for k, v in by_element.items()}),
        _by_entry_id=MappingProxyType({e.entry_id: e for e in entries}),
    )


def load_hazard_list(path: Path | None = None) -> HazardList:
    """The verified hazard list: the package list, or the file at ``path`` (a site list)."""
    layer = "package" if path is None else "site"
    return parse_hazard_list(_read(path, layer), layer=layer)


def hazard_list_from_config(snapshot: Snapshot) -> HazardList:
    """The list the effective configuration names: ``hazards.list_path``, else the package list."""
    value = snapshot.value(LIST_PATH_KEY)
    if value is None:
        return load_hazard_list()
    if not isinstance(value, str):
        raise _refuse(snapshot.entries[LIST_PATH_KEY].layer, "hazard_list_path_invalid")
    return load_hazard_list(Path(value))
