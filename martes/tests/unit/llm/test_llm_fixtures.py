"""The fixture-manifest loader and the shipped canary fixture (S-06; DoD 1 manifest rule; PT-0).

The loader reads every ``manifest.json`` fragment under ``martes/fixtures/``, checks each entry's
closed shape and each file's SHA-256 at load, and refuses duplicate ids. ``canary.request_text``
is shipped in its own fragment with ``persist_text: never``.
"""

from __future__ import annotations

import hashlib
import json
import re
import shutil
from importlib.resources import files
from pathlib import Path

import pytest

from martes.config import ConfigInvalid
from martes.fixtures.loader import (
    Fixture,
    ShippedFixture,
    load_fixture_manifest,
    package_fixture_manifest,
)

CANARY = "canary.request_text"


def _package_root() -> Path:
    return Path(str(files("martes.fixtures")))


def _copy_canary(tmp_path: Path) -> Path:
    root = tmp_path / "fixtures"
    shutil.copytree(_package_root() / "canary", root / "canary")
    return root


def test_llm_package_manifest_reads_every_fragment() -> None:
    manifest = package_fixture_manifest()
    assert CANARY in manifest
    assert manifest.ids("vision.") and manifest.ids("contracts.")
    assert len(manifest) == len(set(manifest.ids()))


def test_llm_canary_fixture_is_shipped_never_persisted() -> None:
    manifest = package_fixture_manifest()
    entry = manifest.get(CANARY)
    assert entry.persist_text == "never"
    assert entry.relative_path == "canary/request_text.txt"
    shipped = manifest.load(CANARY)
    assert shipped.is_text and shipped.media_type == "text/plain"
    assert re.search(r"CANARY-[A-Za-z0-9_-]{16,}", shipped.text())
    assert manifest.verifies(shipped)


def test_llm_canary_fragment_is_its_own_manifest() -> None:
    fragment = json.loads((_package_root() / "canary" / "manifest.json").read_text())
    assert [f["id"] for f in fragment["entries"]] == [CANARY]


def test_llm_tampered_fixture_is_refused(tmp_path: Path) -> None:
    root = _copy_canary(tmp_path)
    target = root / "canary" / "request_text.txt"
    target.write_bytes(target.read_bytes() + b"tampered")
    with pytest.raises(ConfigInvalid) as caught:
        load_fixture_manifest(root)
    assert caught.value.reason_code == "fixture_sha256_mismatch"


def test_llm_duplicate_fixture_id_is_refused(tmp_path: Path) -> None:
    root = _copy_canary(tmp_path)
    shutil.copytree(root / "canary", root / "again")
    with pytest.raises(ConfigInvalid) as caught:
        load_fixture_manifest(root)
    assert caught.value.reason_code == "fixture_id_duplicate"


def test_llm_unknown_entry_field_is_refused(tmp_path: Path) -> None:
    root = _copy_canary(tmp_path)
    path = root / "canary" / "manifest.json"
    document = json.loads(path.read_text())
    document["entries"][0]["extra"] = True
    path.write_text(json.dumps(document))
    with pytest.raises(ConfigInvalid) as caught:
        load_fixture_manifest(root)
    assert caught.value.reason_code == "fragment_invalid"


def test_llm_shipped_fixture_comes_only_from_the_loader() -> None:
    entry: Fixture = package_fixture_manifest().get(CANARY)
    with pytest.raises(TypeError):
        ShippedFixture(entry, b"free text")


def test_llm_fixture_from_another_root_is_not_verified(tmp_path: Path) -> None:
    """A same-id fixture with other bytes (and its own matching digest) is not the package's."""
    root = _copy_canary(tmp_path)
    target = root / "canary" / "request_text.txt"
    target.write_bytes(b"other synthetic text\n")
    path = root / "canary" / "manifest.json"
    document = json.loads(path.read_text())
    document["entries"][0]["sha256"] = hashlib.sha256(target.read_bytes()).hexdigest()
    path.write_text(json.dumps(document))
    other = load_fixture_manifest(root).load(CANARY)
    assert not package_fixture_manifest().verifies(other)
