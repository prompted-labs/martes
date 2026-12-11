"""The fixture manifest loader (design T-4 "Passes": ``ShippedFixture``; plan S-06, O-2).

Every fixture directory under ``martes/fixtures/`` holds one manifest **fragment**,
``manifest.json`` (schema ``martes.fixture-manifest/1``, ``manifest.schema.json`` beside this
module). The loader finds every fragment in the package, checks each against the schema's closed
shape, and merges them. Fixture ids must be unique across fragments.

Each entry is checked when the manifest loads, and again whenever its bytes are read:

* the path is relative, stays inside its fragment's directory, and names a regular file;
* the file's SHA-256 equals the entry's ``sha256``.

Any failure fails closed with ``ConfigInvalid("fixtures.manifest")`` (exit 6): a fixture that does
not match its manifest is a damaged package, not an input to work around.

``ShippedFixture`` is a fixture's verified bytes, read from the package only. It is the one part a
``StructuredInputPass`` can be built from (``martes.llm.passes``). ``ShippedFixture`` values come
only from ``FixtureManifest.load``; the constructor refuses any other caller.

**What "shipped" means at the gate (S28-14).** Only the **package** manifest decides it:
``package_content(part)`` returns a part's bytes only when the part is an exact ``ShippedFixture``
whose entry equals the package manifest's entry for its id and whose bytes hash, at that moment, to
that entry's SHA-256. A manifest built over another root (``load_fixture_manifest(root)``, kept for
the loader's own tests) is not the package's (``is_package`` is false), and its fixtures are not
shipped for any pass, chat or embedding. ``FixtureManifest`` is built only by
``load_fixture_manifest``; the constructor refuses any other caller. There is no environment,
configuration or path override of the package root: it is ``importlib.resources`` for the
imported ``martes.fixtures`` package.

Residuals Python cannot close, recorded: code running in the process can monkeypatch this module
(``package_fixture_manifest``, ``_ISSUED``) or the installed package files; that is code with the
process's own authority, not an input. The installed files are covered by the image build's pins.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from functools import lru_cache
from importlib.resources import files
from importlib.resources.abc import Traversable
from types import MappingProxyType
from typing import Final, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from martes.config import ConfigInvalid
from martes.obs.schema import parse_json_strict

__all__ = [
    "FRAGMENT_NAME",
    "MANIFEST_SCHEMA",
    "Fixture",
    "FixtureManifest",
    "PersistText",
    "ShippedFixture",
    "load_fixture_manifest",
    "package_content",
    "package_text",
    "package_fixture_manifest",
]

FRAGMENT_NAME: Final = "manifest.json"
MANIFEST_SCHEMA: Final = "martes.fixture-manifest/1"
MANIFEST_KEY: Final = "fixtures.manifest"
# Fixture directories are shallow (``contracts/<contract>/NN.json``, ``vision/pages/...``); the
# walk stops below this depth rather than following an unexpected tree.
MAX_DEPTH: Final = 4
MAX_FIXTURE_BYTES: Final = 16 * 1024 * 1024
MEDIA_TYPES: Final[Mapping[str, str]] = MappingProxyType(
    {
        ".json": "application/json",
        ".txt": "text/plain",
        ".md": "text/markdown",
        ".png": "image/png",
    }
)
TEXT_MEDIA_TYPES: Final = frozenset({"application/json", "text/plain", "text/markdown"})
_SKIP_DIRS: Final = frozenset({"__pycache__"})
_ID: Final = r"^[a-z0-9][a-z0-9._-]*$"
_PATH_PART: Final = r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}"
_SHA256: Final = r"^[0-9a-f]{64}$"
_DATE: Final = r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$"

PersistText = Literal["never", "allowed"]


class _Closed(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)


class _Licence(_Closed):
    spdx: str = Field(min_length=1)
    source_url: str | None


class _Provenance(_Closed):
    origin: Literal["synthetic", "public_source", "live_capture"]
    captured_on: str = Field(pattern=_DATE)
    service: str | None = None
    source_url: str | None = None
    doi: str | None = None
    model_tag: str | None = None
    database_version: str | None = None
    model_digest: str | None = None
    notes: str | None = None


class _Entry(_Closed):
    id: str = Field(pattern=_ID, max_length=128)
    path: str = Field(
        min_length=1, max_length=256, pattern=rf"^{_PATH_PART}(/{_PATH_PART}){{0,7}}$"
    )
    sha256: str = Field(pattern=_SHA256)
    persist_text: PersistText
    licence: _Licence
    provenance: _Provenance


class _Fragment(_Closed):
    schema_: Literal["martes.fixture-manifest/1"] = Field(alias="schema")
    entries: list[_Entry] = Field(min_length=1)


def _invalid(reason_code: str) -> ConfigInvalid:
    return ConfigInvalid(MANIFEST_KEY, layer="package", reason_code=reason_code)


@dataclass(frozen=True)
class Fixture:
    """One manifest entry: where the fixture is, its digest and its persistence rule."""

    fixture_id: str
    fragment: tuple[str, ...]
    path: tuple[str, ...]
    sha256: str
    persist_text: PersistText
    media_type: str
    origin: str

    @property
    def relative_path(self) -> str:
        """The fixture's path under ``martes/fixtures/`` (for records; never a host path)."""
        return "/".join((*self.fragment, *self.path))


_ISSUED: Final = object()


@dataclass(frozen=True, eq=False)
class ShippedFixture:
    """A fixture's verified bytes, read from the package (``FixtureManifest.load`` only)."""

    fixture: Fixture
    data: bytes = field(repr=False)
    _issuer: object = field(default=None, repr=False, compare=False)

    def __post_init__(self) -> None:
        if self._issuer is not _ISSUED:
            raise TypeError("a ShippedFixture comes only from FixtureManifest.load")
        if hashlib.sha256(self.data).hexdigest() != self.fixture.sha256:
            raise _invalid("fixture_sha256_mismatch")

    @property
    def fixture_id(self) -> str:
        return self.fixture.fixture_id

    @property
    def sha256(self) -> str:
        return self.fixture.sha256

    @property
    def persist_text(self) -> PersistText:
        return self.fixture.persist_text

    @property
    def media_type(self) -> str:
        return self.fixture.media_type

    @property
    def is_text(self) -> bool:
        return self.fixture.media_type in TEXT_MEDIA_TYPES

    def text(self) -> str:
        """The fixture as text (UTF-8). Only text media types have a text form."""
        if not self.is_text:
            raise TypeError("this fixture is not a text fixture")
        try:
            return self.data.decode("utf-8")
        except UnicodeDecodeError:
            raise _invalid("fixture_not_utf8") from None


class FixtureManifest:
    """Every fixture manifest fragment of one fixture root, merged and checked.

    Built only by ``load_fixture_manifest``. ``is_package`` is true only for the package's own
    root, read with no ``root`` argument.
    """

    def __init__(
        self,
        root: Traversable,
        fixtures: Mapping[str, Fixture],
        *,
        package: bool = False,
        _issuer: object = None,
    ) -> None:
        if _issuer is not _ISSUED:
            raise TypeError("a FixtureManifest comes only from load_fixture_manifest")
        self._root = root
        self._fixtures: Mapping[str, Fixture] = MappingProxyType(dict(fixtures))
        self._package = package is True

    @property
    def is_package(self) -> bool:
        """True for the package's own manifest (``load_fixture_manifest()`` with no root)."""
        return self._package

    def __contains__(self, fixture_id: object) -> bool:
        return fixture_id in self._fixtures

    def __len__(self) -> int:
        return len(self._fixtures)

    def ids(self, prefix: str = "") -> tuple[str, ...]:
        """Fixture ids, sorted, optionally only those starting with ``prefix``."""
        return tuple(sorted(i for i in self._fixtures if i.startswith(prefix)))

    def get(self, fixture_id: str) -> Fixture:
        """The manifest entry for ``fixture_id``. An unknown id is ``KeyError``."""
        try:
            return self._fixtures[fixture_id]
        except KeyError:
            raise KeyError("no fixture with this id in the package manifest") from None

    def load(self, fixture_id: str) -> ShippedFixture:
        """Read ``fixture_id``'s bytes from the package and verify them against the manifest."""
        fixture = self.get(fixture_id)
        data = _read_checked(_resolve(self._root, (*fixture.fragment, *fixture.path)))
        return ShippedFixture(fixture, data, _ISSUED)

    def verifies(self, part: ShippedFixture) -> bool:
        """True if ``part`` is this manifest's fixture with the same id, digest and rule."""
        known = self._fixtures.get(part.fixture_id)
        return known is not None and known == part.fixture


def _resolve(root: Traversable, parts: tuple[str, ...]) -> Traversable:
    node = root
    for part in parts:
        if part in ("", ".", "..") or "\\" in part:
            raise _invalid("fixture_path_invalid")
        node = node.joinpath(part)
    return node


def _read_checked(node: Traversable) -> bytes:
    try:
        if not node.is_file():
            raise _invalid("fixture_missing")
        data = node.read_bytes()
    except OSError:
        raise _invalid("fixture_unreadable") from None
    if len(data) > MAX_FIXTURE_BYTES:
        raise _invalid("fixture_too_large")
    return data


def _media_type(name: str) -> str:
    for suffix, media_type in MEDIA_TYPES.items():
        if name.lower().endswith(suffix):
            return media_type
    raise _invalid("fixture_media_type_unknown")


def _fragments(node: Traversable, prefix: tuple[str, ...], depth: int) -> Iterator[tuple[str, ...]]:
    if depth > MAX_DEPTH:
        return
    for child in sorted(node.iterdir(), key=lambda c: c.name):
        if child.is_dir():
            if child.name not in _SKIP_DIRS and not child.name.startswith("."):
                yield from _fragments(child, (*prefix, child.name), depth + 1)
        elif child.name == FRAGMENT_NAME and prefix:
            yield prefix


def _parse_fragment(root: Traversable, fragment: tuple[str, ...]) -> list[Fixture]:
    data = _read_checked(_resolve(root, (*fragment, FRAGMENT_NAME)))
    try:
        document = parse_json_strict(data.decode("utf-8"))
        parsed = _Fragment.model_validate(document)
    except (UnicodeDecodeError, ValueError, ValidationError):
        raise _invalid("fragment_invalid") from None
    found: list[Fixture] = []
    for entry in parsed.entries:
        path = tuple(entry.path.split("/"))
        node = _resolve(root, (*fragment, *path))
        if hashlib.sha256(_read_checked(node)).hexdigest() != entry.sha256:
            raise _invalid("fixture_sha256_mismatch")
        found.append(
            Fixture(
                fixture_id=entry.id,
                fragment=fragment,
                path=path,
                sha256=entry.sha256,
                persist_text=entry.persist_text,
                media_type=_media_type(path[-1]),
                origin=entry.provenance.origin,
            )
        )
    return found


def load_fixture_manifest(root: Traversable | None = None) -> FixtureManifest:
    """Read and check every fragment under ``root`` (default: the package's ``martes/fixtures``).

    The root itself holds the fragment schema, not a fragment: fragments sit in its
    subdirectories (``contracts/``, ``vision/``, ``canary/``).
    """
    base = files("martes.fixtures") if root is None else root
    merged: dict[str, Fixture] = {}
    fragments = list(_fragments(base, (), 0))
    if not fragments:
        raise _invalid("no_fragments")
    for fragment in fragments:
        for fixture in _parse_fragment(base, fragment):
            if fixture.fixture_id in merged:
                raise _invalid("fixture_id_duplicate")
            merged[fixture.fixture_id] = fixture
    return FixtureManifest(base, merged, package=root is None, _issuer=_ISSUED)


@lru_cache(maxsize=1)
def package_fixture_manifest() -> FixtureManifest:
    """The package's fixture manifest, loaded and checked once per process."""
    return load_fixture_manifest()


def package_content(part: object) -> tuple[Fixture, bytes] | None:
    """``part``'s package entry and bytes, or ``None`` if it is not shipped (S28-14).

    Shipped means: ``type(part) is ShippedFixture`` (no subclass, no look-alike), its entry equals
    the **package** manifest's entry for its id (another root's manifest never counts), and its
    bytes are exactly ``bytes`` hashing, now, to that entry's SHA-256 (an instance changed after
    loading is caught here, at every use).
    """
    if type(part) is not ShippedFixture:
        return None
    fixture = part.fixture
    data = part.data
    if type(fixture) is not Fixture or type(data) is not bytes:
        return None
    known = package_fixture_manifest()._fixtures.get(fixture.fixture_id)
    if known is None or known != fixture:
        return None
    if hashlib.sha256(data).hexdigest() != known.sha256:
        return None
    return known, data


def package_text(part: object) -> str | None:
    """``part``'s text, decoded from its verified package bytes; ``None`` if not shipped text."""
    content = package_content(part)
    if content is None or content[0].media_type not in TEXT_MEDIA_TYPES:
        return None
    try:
        return content[1].decode("utf-8")
    except UnicodeDecodeError:
        return None
