"""The extraction-profile catalog reader (design §4.8; MS-15, F-PR3).

An entry's ``file`` is relative to the **prompts root** (``src/martes/prompts/``): M3's
``m3_extraction_profile.json`` lives at that root, and the catalog's own profiles live under
``extraction_profiles/``. This test builds both layouts under ``tmp_path`` and reads them
through the real loader. The load-bearing cases are F-PR3's (a profile altered by one byte is
refused against its ``(profile_id, sha256)`` pin) and the traversal guard (a ``file`` that would
leave the prompts root is refused at catalog validation, before any file is opened). Nothing
here reads the package's catalog or the operator's data directory.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from martes.config import ConfigInvalid
from martes.prompts.profile_catalog import load_profile_catalog, read_profile

BATTERY = (
    b'{"schema": "martes.extraction_profile.m3/1", "profile_id": "profile.m3.1",'
    b' "profile_version": "1.1.0"}'
)
OXIDE = (
    b'{"schema": "martes.extraction_profile.m3/1",'
    b' "profile_id": "profile.m4.oxide_dielectric.1", "profile_version": "1.0.0"}'
)


def _prompts(
    tmp_path: Path,
    *,
    battery: bytes = BATTERY,
    oxide: bytes = OXIDE,
    battery_pin: bytes | None = None,
    oxide_pin: bytes | None = None,
    battery_file: str = "m3_extraction_profile.json",
    oxide_file: str = "extraction_profiles/oxide_dielectric.json",
    battery_id: str = "profile.m3.1",
    oxide_id: str = "profile.m4.oxide_dielectric.1",
) -> Path:
    """A prompts root: ``index.json`` under ``extraction_profiles/``, files relative to the root."""
    root = tmp_path / "prompts"
    (root / "extraction_profiles").mkdir(parents=True)
    for relative, data in ((battery_file, battery), (oxide_file, oxide)):
        target = root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    index = {
        "schema": "martes.profile_catalog/1",
        "profiles": {
            "battery_cathode": {
                "profile_id": battery_id,
                "file": battery_file,
                "version": "1.1.0",
                "sha256": hashlib.sha256(battery_pin if battery_pin else battery).hexdigest(),
            },
            "oxide_dielectric": {
                "profile_id": oxide_id,
                "file": oxide_file,
                "version": "1.0.0",
                "sha256": hashlib.sha256(oxide_pin if oxide_pin else oxide).hexdigest(),
            },
        },
    }
    (root / "extraction_profiles" / "index.json").write_text(json.dumps(index), encoding="utf-8")
    return root


def _index_only(tmp_path: Path, file_value: str) -> Path:
    """A catalog whose single entry names ``file_value``; no profile file is written."""
    root = tmp_path / "prompts"
    (root / "extraction_profiles").mkdir(parents=True)
    index = {
        "schema": "martes.profile_catalog/1",
        "profiles": {
            "oxide_dielectric": {
                "profile_id": "profile.m4.oxide_dielectric.1",
                "file": file_value,
                "version": "1.0.0",
                "sha256": "a" * 64,
            }
        },
    }
    (root / "extraction_profiles" / "index.json").write_text(json.dumps(index), encoding="utf-8")
    return root


def _invalid(exc: pytest.ExceptionInfo[ConfigInvalid]) -> str:
    assert exc.value.key == "extraction_profiles"
    return exc.value.reason_code


def test_both_catalog_entries_resolve_and_load(tmp_path: Path) -> None:
    root = _prompts(tmp_path)
    catalog = load_profile_catalog(root)

    battery = read_profile(catalog, "battery_cathode", root=root)
    assert battery is not None
    assert battery.file == "m3_extraction_profile.json"  # M3's file, in place at the prompts root
    assert battery.profile_id == "profile.m3.1"
    assert battery.sha256 == hashlib.sha256(BATTERY).hexdigest()
    assert battery.text == BATTERY.decode("utf-8")

    # The entry names the root-relative path; the asset reports the file's name.
    assert catalog.profiles["oxide_dielectric"].file == "extraction_profiles/oxide_dielectric.json"
    oxide = read_profile(catalog, "oxide_dielectric", root=root)
    assert oxide is not None
    assert oxide.file == "oxide_dielectric.json"
    assert oxide.profile_id == "profile.m4.oxide_dielectric.1"
    assert oxide.sha256 == hashlib.sha256(OXIDE).hexdigest()
    assert oxide.text == OXIDE.decode("utf-8")


def test_a_class_with_no_entry_is_a_gap_not_an_error(tmp_path: Path) -> None:
    root = _prompts(tmp_path)
    catalog = load_profile_catalog(root)
    assert read_profile(catalog, "no_such_class", root=root) is None


def test_a_one_byte_altered_profile_is_refused(tmp_path: Path) -> None:
    """F-PR3: the altered copy still parses, so it is the hash pin that refuses it."""
    altered = OXIDE.replace(b'"1.0.0"', b'"1.0.1"')
    assert len(altered) == len(OXIDE)
    assert altered != OXIDE
    root = _prompts(tmp_path, oxide=altered, oxide_pin=OXIDE)
    catalog = load_profile_catalog(root)
    with pytest.raises(ConfigInvalid) as exc:
        read_profile(catalog, "oxide_dielectric", root=root)
    assert _invalid(exc) == "profile_sha256_mismatch"


def test_a_profile_id_not_matching_its_entry_is_refused(tmp_path: Path) -> None:
    payload = OXIDE.replace(b"profile.m4.oxide_dielectric.1", b"profile.m4.other_________.1")
    root = _prompts(tmp_path, oxide=payload, oxide_pin=payload)
    catalog = load_profile_catalog(root)
    with pytest.raises(ConfigInvalid) as exc:
        read_profile(catalog, "oxide_dielectric", root=root)
    assert _invalid(exc) == "profile_id_mismatch"


def test_a_missing_catalog_or_profile_fails_closed(tmp_path: Path) -> None:
    with pytest.raises(ConfigInvalid) as missing_catalog:
        load_profile_catalog(tmp_path / "nowhere")
    assert _invalid(missing_catalog) == "catalog_missing"

    root = _prompts(tmp_path / "present")
    (root / "extraction_profiles" / "oxide_dielectric.json").unlink()
    catalog = load_profile_catalog(root)
    with pytest.raises(ConfigInvalid) as missing_profile:
        read_profile(catalog, "oxide_dielectric", root=root)
    assert _invalid(missing_profile) == "profile_file_missing"


def test_a_malformed_catalog_fails_closed(tmp_path: Path) -> None:
    root = tmp_path / "prompts"
    (root / "extraction_profiles").mkdir(parents=True)
    (root / "extraction_profiles" / "index.json").write_text(
        '{"schema": "martes.profile_catalog/1"}', encoding="utf-8"
    )
    with pytest.raises(ConfigInvalid) as exc:
        load_profile_catalog(root)
    assert _invalid(exc) == "catalog_invalid"


@pytest.mark.parametrize(
    "file_value",
    (
        "../m3_extraction_profile.json",  # one level above the prompts root
        "extraction_profiles/../../m3_extraction_profile.json",  # traversal inside a subpath
        "/etc/passwd",  # an absolute path
        "/srv/m3_extraction_profile.json",  # an absolute path with a .json suffix
        "a/b/m3_extraction_profile.json",  # deeper than the one subdirectory the design needs
    ),
)
def test_a_file_path_cannot_leave_the_prompts_root(tmp_path: Path, file_value: str) -> None:
    """The contract's ``ProfileFile`` pattern refuses it at catalog load; no file is opened."""
    root = _index_only(tmp_path, file_value)
    with pytest.raises(ConfigInvalid) as exc:
        load_profile_catalog(root)
    assert _invalid(exc) == "catalog_invalid"
