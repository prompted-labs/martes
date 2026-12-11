"""Terminology maps for the renderer (design C-18; plan S-46, S-38, NQ-4).

``output.terminology_map`` is a registered name or, from the site and scientist layers only, an
absolute path. The per-query layer takes a name only, so resolving it opens a packaged file and
never a path the flag chose. A map relabels a *closed* key set; it can change a word, never the
order, membership or number of anything shown:

* ``property.<id>``  -- a registry property id;
* ``status.<s>``, ``confidence.<c>``, ``completeness.<c>`` -- the dossier and rank vocabularies;
* ``hazard.<outcome>``, ``caveat.<code>``, ``exclusion.<reason>`` -- hazard, caveat and
  exclusion codes.

Format (``martes.terminology/1``)::

    {"schema": "martes.terminology/1", "terms": {"status.observed": "found in a database"}}

A label is a short single line with no control character. Every label is escaped on output
(HTML), escaped or fenced (Markdown) and stripped of control characters (terminal), whatever the
file holds. A name or file that does not resolve is ``ConfigInvalid`` (exit 6), with a fixed
reason code and the key name, never the value.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import Final

from martes.config.errors import ConfigInvalid
from martes.registry import package_registry

__all__ = [
    "DEFAULT_LABELS",
    "KEY",
    "MAX_FILE_BYTES",
    "SCHEMA_ID",
    "Terminology",
    "load_terminology",
    "packaged_names",
    "valid_keys",
]

KEY: Final = "output.terminology_map"
SCHEMA_ID: Final = "martes.terminology/1"
MAX_FILE_BYTES: Final = 64 * 1024
_MAX_TERMS: Final = 256
_NAME: Final = re.compile(r"[a-z][a-z0-9_-]{0,63}")
_LABEL: Final = re.compile(r"[^\x00-\x1f\x7f-\x9f]{1,80}")
# The data directory shares this module's name. It has no ``__init__.py``, so the import system
# resolves ``martes.render.terminology`` to this module (a module outranks a namespace directory).
_DIR: Final = Path(__file__).resolve().parent / "terminology"

_STATUS: Final = ("observed", "missing", "conflicting")
_CONFIDENCE: Final = ("high", "medium", "low", "none")
_COMPLETENESS: Final = ("complete", "partial", "minimal")
_CAVEATS: Final = (
    "hazard_caveat",
    "hazard_excluded",
    "property_conflict",
    "properties_missing",
    "no_space_group",
)
_EXCLUSIONS: Final = ("hard_filter", "hazard", "missing_required")

# The words the renderer uses when no map is set: the registry title for a property, the code
# itself for every other key.
DEFAULT_LABELS: Final[Mapping[str, str]] = MappingProxyType(
    {
        **{f"property.{p.id}": p.title for p in package_registry().properties},
        **{f"status.{v}": v for v in _STATUS},
        **{f"confidence.{v}": v for v in _CONFIDENCE},
        **{f"completeness.{v}": v for v in _COMPLETENESS},
        "hazard.none": "no hazard flag",
        "hazard.caveat": "hazard caveat",
        "hazard.excluded": "hazard excluded",
        **{f"caveat.{v}": v.replace("_", " ") for v in _CAVEATS},
        **{f"exclusion.{v}": v.replace("_", " ") for v in _EXCLUSIONS},
    }
)


def valid_keys() -> frozenset[str]:
    """The closed key set a map may relabel."""
    return frozenset(DEFAULT_LABELS)


@dataclass(frozen=True)
class Terminology:
    """A resolved map: ``name`` is the registered name, ``source`` ``name`` or ``path``."""

    name: str | None = None
    source: str = "default"
    sha256: str | None = None
    terms: Mapping[str, str] = field(default_factory=lambda: MappingProxyType({}))

    def label(self, key: str, fallback: str | None = None) -> str:
        """The map's label for ``key``, else the default word, else ``fallback``, else the tail."""
        if key in self.terms:
            return self.terms[key]
        if key in DEFAULT_LABELS:
            return DEFAULT_LABELS[key]
        return fallback if fallback is not None else key.rpartition(".")[2]


def packaged_names() -> tuple[str, ...]:
    """The registered names, sorted: the ``*.json`` files shipped under ``render/terminology/``."""
    return tuple(sorted(p.stem for p in _DIR.glob("*.json") if _NAME.fullmatch(p.stem)))


def load_terminology(value: str | None, *, layer: str = "package") -> Terminology:
    """Resolve ``output.terminology_map``: ``None``, a registered name or an absolute path."""
    if value is None:
        return Terminology()
    if not isinstance(value, str):
        raise ConfigInvalid(KEY, layer=layer, reason_code="value_invalid")
    if _NAME.fullmatch(value):
        path = _DIR / f"{value}.json"
        if value not in packaged_names():
            raise ConfigInvalid(KEY, layer=layer, reason_code="terminology_unknown")
        return _read(path, name=value, source="name", layer=layer)
    candidate = Path(value)
    if not candidate.is_absolute():
        raise ConfigInvalid(KEY, layer=layer, reason_code="value_invalid")
    return _read(candidate, name=None, source="path", layer=layer)


def _read(path: Path, *, name: str | None, source: str, layer: str) -> Terminology:
    try:
        if not path.is_file() or path.stat().st_size > MAX_FILE_BYTES:
            raise ConfigInvalid(KEY, layer=layer, reason_code="terminology_unreadable")
        raw = path.read_bytes()
        document = json.loads(raw.decode("utf-8"))
    except (OSError, ValueError):
        raise ConfigInvalid(KEY, layer=layer, reason_code="terminology_unreadable") from None
    terms = _terms_of(document)
    if terms is None:
        raise ConfigInvalid(KEY, layer=layer, reason_code="terminology_invalid")
    return Terminology(
        name=name,
        source=source,
        sha256=hashlib.sha256(raw).hexdigest(),
        terms=MappingProxyType(terms),
    )


def _terms_of(document: object) -> dict[str, str] | None:
    if not isinstance(document, dict) or set(document) != {"schema", "terms"}:
        return None
    terms = document["terms"]
    if document["schema"] != SCHEMA_ID or not isinstance(terms, dict) or len(terms) > _MAX_TERMS:
        return None
    allowed = valid_keys()
    for key, label in terms.items():
        if key not in allowed or not isinstance(label, str) or _LABEL.fullmatch(label) is None:
            return None
    return dict(terms)
