"""The extraction-profile catalog reader (design §4.8).

The catalog is ``prompts/extraction_profiles/index.json`` (``martes.profile_catalog/1``). An
entry's ``file`` is relative to the **prompts root** (``src/martes/prompts/``), not to the
catalog's own subdirectory: M3's ``m3_extraction_profile.json`` stays in place at that root and
the catalog's profiles live under ``extraction_profiles/``, so one root resolves both without a
``..`` path. This reader loads the index, validates it against the contract, and — when a
profile is asked for — reads the file and checks **both** pins the design names:
the SHA-256 of the bytes against the entry's ``sha256`` and the document's own ``profile_id``
against the entry's ``profile_id``. Any failure is ``ConfigInvalid("extraction_profiles")``
(exit 6), never a partly-loaded catalog: the loader seam fails closed (MS-15).

An entry's key is the class a caller asks for, not a claim about the profile document's own
``material_class``: ``battery_cathode`` names M3's registry-wide profile (``profile.m3.2``, whose
document says ``material_class: "unspecified"``), which serves every class; the entry's
``profile_id``, ``version`` and ``sha256`` pin exactly which profile that is.

A class with no entry returns ``None`` from :func:`read_profile`; the caller records
``gap(no_extraction_profile)``. That is a gap, not a configuration error.

No model call and no network: this module only reads files. The catalog data is another
owner's asset; this module consumes it.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from importlib.resources import files
from importlib.resources.abc import Traversable
from pathlib import PurePosixPath
from typing import Final

from pydantic import ValidationError

from martes.config import ConfigInvalid
from martes.contracts.profile_catalog import ProfileCatalog
from martes.obs.schema import parse_json_strict

__all__ = [
    "CATALOG_DIR",
    "CATALOG_FILE",
    "ProfileAsset",
    "load_profile_catalog",
    "read_profile",
]

CATALOG_DIR: Final = "extraction_profiles"
CATALOG_FILE: Final = "index.json"
_KEY: Final = "extraction_profiles"
_MAX_PROFILE_BYTES: Final = 256 * 1024


def _invalid(reason_code: str) -> ConfigInvalid:
    return ConfigInvalid(_KEY, layer="package", reason_code=reason_code)


@dataclass(frozen=True)
class ProfileAsset:
    """One verified profile: the catalog entry's facts and the file's text.

    ``file`` is the profile file's **name**; the catalog entry's own ``file`` is the
    prompts-root-relative path used to resolve it (the two differ when a profile lives under
    ``extraction_profiles/``). ``version`` is copied from the entry and is not read from the
    document by this reader.
    """

    material_class: str
    profile_id: str
    version: str
    sha256: str
    file: str
    text: str = field(repr=False)


def _prompts_root(root: Traversable | None) -> Traversable:
    """The prompts root the catalog and every profile path are relative to (default: package)."""
    return files("martes.prompts") if root is None else root


def load_profile_catalog(root: Traversable | None = None) -> ProfileCatalog:
    """Read and validate ``extraction_profiles/index.json`` under ``root`` (default: package)."""
    base = _prompts_root(root).joinpath(CATALOG_DIR)
    try:
        data = base.joinpath(CATALOG_FILE).read_bytes()
    except OSError:
        raise _invalid("catalog_missing") from None
    try:
        return ProfileCatalog.model_validate(parse_json_strict(data.decode("utf-8")))
    except (UnicodeDecodeError, ValueError, ValidationError):
        raise _invalid("catalog_invalid") from None


def read_profile(
    catalog: ProfileCatalog,
    material_class: str,
    *,
    root: Traversable | None = None,
) -> ProfileAsset | None:
    """The verified profile for ``material_class``, or ``None`` when the class has no entry.

    ``file`` is resolved relative to the prompts root; the contract's ``ProfileFile`` pattern is
    what keeps it inside that root (no ``..``, no absolute path). The file's bytes are hashed
    against the entry's ``sha256`` and the document's ``profile_id`` is compared with the
    entry's; either mismatch fails closed (F-PR3's one-byte alteration).
    """
    entry = catalog.profiles.get(material_class)
    if entry is None:
        return None
    node = _prompts_root(root).joinpath(*PurePosixPath(entry.file).parts)
    try:
        if not node.is_file():
            raise _invalid("profile_file_missing")
        data = node.read_bytes()
    except OSError:
        raise _invalid("profile_file_unreadable") from None
    if len(data) > _MAX_PROFILE_BYTES:
        raise _invalid("profile_file_too_large")
    if hashlib.sha256(data).hexdigest() != entry.sha256:
        raise _invalid("profile_sha256_mismatch")
    try:
        document = parse_json_strict(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise _invalid("profile_not_json") from None
    if not isinstance(document, dict) or document.get("profile_id") != entry.profile_id:
        raise _invalid("profile_id_mismatch")
    return ProfileAsset(
        material_class=material_class,
        profile_id=entry.profile_id,
        version=entry.version,
        sha256=entry.sha256,
        file=PurePosixPath(entry.file).name,
        text=data.decode("utf-8"),
    )
